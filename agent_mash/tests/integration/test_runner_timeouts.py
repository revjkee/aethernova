import json
from pathlib import Path
import subprocess
import sys

import pytest


RUNNER = Path(__file__).resolve().parents[2] / "tools/cli/run_agents.py"

AGENTS = """import asyncio
from pathlib import Path
from threading import Event

entered = Event()

def mark(label):
    with open("markers", "a") as stream:
        print(label, file=stream)

def slow():
    if Path("markers").exists():
        mark("retry-enter")
        entered.set()
        return "retried"
    mark("first-enter")
    entered.wait(2)
    mark("first-exit")
    return "late"

def next_agent():
    mark("next-enter")
    entered.set()
    return "done"

def own_timeout():
    mark("own-error")
    raise TimeoutError("callable-source-marker")

async def late_return():
    mark("entered")
    try:
        await asyncio.sleep(4)
    except asyncio.CancelledError:
        mark("cancelled")
        return "suppressed-cancel-value"

async def async_retry():
    if Path("markers").exists():
        mark("async-retry")
        return "done"
    mark("async-enter")
    try:
        await asyncio.sleep(4)
    finally:
        await asyncio.sleep(0.05)
        mark("cleanup-done")
"""


def run_cli(directory, names, retries, timeout):
    (directory / "local_probe.py").write_text(AGENTS)
    config = {
        "max_concurrency": 1,
        "default_retries": retries,
        "default_timeout_s": timeout,
        "default_retry_backoff_s": 0,
        "agents": [{"id": name, "callable": f"local_probe:{name}"} for name in names],
    }
    (directory / "config.json").write_text(json.dumps(config))
    child = subprocess.run(
        [sys.executable, str(RUNNER), "--config", "config.json", "--json-logs", "--print-summary"],
        cwd=directory, env={"PYTHONPATH": str(directory)}, text=True, capture_output=True, timeout=10,
    )
    *events, summary = [json.loads(line) for line in child.stdout.splitlines()]
    results = {result["agent_id"]: result for result in summary["results"]}
    return child.returncode, results, events, (directory / "markers").read_text().splitlines()


@pytest.mark.parametrize("queued", [False, True], ids=["retry", "one-slot"])
def test_sync_deadline(tmp_path, queued):
    names = ["slow", "next_agent"] if queued else ["slow"]
    code, results, events, markers = run_cli(tmp_path, names, 0 if queued else 1, 1)
    assert markers == ["first-enter", "first-exit"] + (["next-enter"] if queued else [])
    assert code == 2
    assert results["slow"]["attempts"] == 1
    assert results["slow"]["error"] == "timeout after 1s"
    assert [e["status"] for e in events if e["event"] == "agent_timeout"] == ["failed"]


@pytest.mark.parametrize("retries", [0, 1])
def test_callable_timeout(tmp_path, retries):
    code, results, events, markers = run_cli(tmp_path, ["own_timeout"], retries, 5)
    assert code == 2
    assert results["own_timeout"]["attempts"] == retries + 1
    assert results["own_timeout"]["error"] == "TimeoutError: callable-source-marker"
    assert markers == ["own-error"] * (retries + 1)
    assert sum(e["event"] == "agent_exception" for e in events) == retries + 1
    assert all(e["event"] != "agent_timeout" for e in events)


@pytest.mark.parametrize(("name", "markers"), [
    ("next_agent", ["next-enter"]),
    ("async_retry", ["async-enter", "cleanup-done", "async-retry"]),
])
def test_success_and_async_retry(tmp_path, name, markers):
    code, results, _, actual = run_cli(tmp_path, [name], 1, 1)
    assert code == 0
    assert actual == markers
    assert results[name]["attempts"] == (2 if name == "async_retry" else 1)


def test_late_return_after_deadline(tmp_path):
    code, results, events, markers = run_cli(tmp_path, ["late_return"], 1, 1)
    assert markers == ["entered", "cancelled"]
    assert code == 2
    result = results["late_return"]
    assert result["attempts"] == 1
    assert result["ok"] is False
    assert result["error"] == "timeout after 1s"
    assert result["result_preview"] is None
    assert [e["status"] for e in events if e["event"] == "agent_timeout"] == ["failed"]
    assert all(e["event"] != "agent_done" for e in events)

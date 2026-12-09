import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest


RUNNER = Path(__file__).resolve().parents[2] / "tools/cli/run_agents.py"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX SIGTERM delivery")
@pytest.mark.parametrize("interrupt", [False, True], ids=["normal", "sigterm"])
@pytest.mark.parametrize("fail_fast", [False, True], ids=["default", "fail-fast"])
def test_cli_reports_completed_agents(tmp_path, interrupt, fail_fast):
    (tmp_path / "local_agents.py").write_text(
        """import asyncio
from pathlib import Path

def first():
    Path("first-entered").touch()
    return "first-result"

async def second():
    Path("second-entered").touch()
    while not Path("release").exists():
        await asyncio.sleep(0.01)
    return "second-result"

def third():
    Path("third-entered").touch()
    return "third-result"
"""
    )
    config = {
        "run_id": "shutdown",
        "max_concurrency": 1,
        "default_timeout_s": 30,
        "agents": [{"id": name, "callable": f"local_agents:{name}"} for name in ("first", "second", "third")],
    }
    (tmp_path / "config.json").write_text(json.dumps(config))
    flags = ["--fail-fast"] if fail_fast else []
    with subprocess.Popen(
        [sys.executable, str(RUNNER), "--config", "config.json", "--print-summary", *flags],
        cwd=tmp_path,
        env={"PYTHONPATH": str(tmp_path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as child:
        try:
            deadline = time.monotonic() + 10
            while not (tmp_path / "second-entered").exists():
                assert child.poll() is None and time.monotonic() < deadline, "second agent did not start"
                time.sleep(0.01)
            if interrupt:
                child.send_signal(signal.SIGTERM)
            if not (interrupt and fail_fast):
                # Default mode drains active work after the signal.
                if interrupt:
                    time.sleep(0.3)
                (tmp_path / "release").touch()
            output, errors = child.communicate(timeout=10)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)

    summary = json.loads(output.splitlines()[-1])
    expected = {"first", "second", "third"}
    if interrupt:
        expected = {"first"} if fail_fast else {"first", "second"}
    assert (tmp_path / "first-entered").exists()
    assert (tmp_path / "third-entered").exists() == (not interrupt)
    assert (child.returncode, summary["status"]) == ((143, "interrupted") if interrupt else (0, "ok")), errors
    assert {r["agent_id"] for r in summary["results"]} == expected
    assert all(r["ok"] and json.loads(r["result_preview"]) == r["agent_id"] + "-result" for r in summary["results"])
    assert summary["counts"] == {"ok": len(expected), "failed": 0, "total": len(expected)}

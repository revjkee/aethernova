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
def test_cli_drains_active_agent(tmp_path, interrupt):
    (tmp_path / "local_agents.py").write_text(
        """import asyncio
from pathlib import Path

async def first():
    Path("started").touch()
    while not Path("release").exists():
        await asyncio.sleep(0.01)
    # Yield to pending signal callbacks before releasing the concurrency slot.
    for _ in range(3):
        await asyncio.sleep(0)
    return "finished"

def second():
    Path("second-entered").touch()
    return "finished"
"""
    )
    config = {
        "run_id": "shutdown",
        "max_concurrency": 1,
        "default_timeout_s": 30,
        "agents": [{"id": name, "callable": f"local_agents:{name}"} for name in ("first", "second")],
    }
    (tmp_path / "config.json").write_text(json.dumps(config))
    with subprocess.Popen(
        [sys.executable, str(RUNNER), "--config", "config.json", "--print-summary"],
        cwd=tmp_path,
        env={"PYTHONPATH": str(tmp_path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as child:
        try:
            deadline = time.monotonic() + 10
            while not (tmp_path / "started").exists():
                assert child.poll() is None and time.monotonic() < deadline, "first agent did not start"
                time.sleep(0.01)
            if interrupt:
                child.send_signal(signal.SIGTERM)
            (tmp_path / "release").touch()
            output, errors = child.communicate(timeout=10)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)

    summary = json.loads(output.splitlines()[-1])
    expected = {"first"} if interrupt else {"first", "second"}
    assert (tmp_path / "second-entered").exists() == (not interrupt)
    assert {r["agent_id"] for r in summary["results"]} == expected
    assert all(r["ok"] and json.loads(r["result_preview"]) == "finished" for r in summary["results"])
    assert summary["counts"] == {"ok": len(expected), "failed": 0, "total": len(expected)}
    assert (child.returncode, summary["status"]) == ((143, "interrupted") if interrupt else (0, "ok")), errors

import json
import os
from pathlib import Path
import subprocess
import sys


def test_local_agent_summary(tmp_path):
    runner = Path(__file__).resolve().parents[2] / "tools/cli/run_agents.py"
    (tmp_path / "local_agent.py").write_text("def echo(value):\n    return value\n")
    config = {
        "run_id": "local-echo",
        "agents": [{"id": "echo", "callable": "local_agent:echo", "kwargs": {"value": "hello"}}],
    }
    (tmp_path / "request.json").write_text(json.dumps(config))

    reply = subprocess.run(
        [sys.executable, str(runner), "--config", "request.json", "--print-summary"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    summary = json.loads(reply.stdout.splitlines()[-1])
    assert summary["run_id"] == "local-echo"
    assert summary["status"] == "ok"
    result, = summary["results"]
    assert result["agent_id"] == "echo"
    assert result["ok"] is True
    assert json.loads(result["result_preview"]) == "hello"

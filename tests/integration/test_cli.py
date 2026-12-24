import os
import subprocess
import sys


def run_cli(*args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "phantomtrace", *args],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
        timeout=30,
        check=False,
    )


def test_info_succeeds() -> None:
    result = run_cli("info")

    assert result.returncode == 0
    assert "PHANTOMTRACE 0.1.0" in result.stdout
    assert "queue_max_size = 10000" in result.stdout


def test_bad_configuration_exits_cleanly() -> None:
    result = run_cli("info", PHANTOMTRACE_QUEUE_MAX_SIZE="-1")

    assert result.returncode == 2
    assert "configuration error: queue_max_size" in result.stderr
    assert "Traceback" not in result.stderr


def test_missing_command_shows_usage() -> None:
    result = run_cli()

    assert result.returncode == 2
    assert "usage:" in result.stderr

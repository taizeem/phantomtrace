import subprocess
import sys
from pathlib import Path

from scapy.layers.l2 import Ether
from scapy.utils import wrpcap


def run_capture(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "phantomtrace", "capture", *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_replay_a_file(tmp_path: Path) -> None:
    path = tmp_path / "three.pcap"
    frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    wrpcap(str(path), [frame] * 3)

    result = run_capture("-r", str(path))

    assert result.returncode == 0
    assert result.stdout.count("ethertype=0x9000") == 3
    assert "received=3 delivered=3 dropped=0" in result.stdout


def test_missing_file_exits_cleanly(tmp_path: Path) -> None:
    result = run_capture("-r", str(tmp_path / "absent.pcap"))

    assert result.returncode == 1
    assert "error: cannot read" in result.stderr
    assert "Traceback" not in result.stderr


def test_filter_is_rejected_for_files() -> None:
    result = run_capture("-r", "x.pcap", "-f", "tcp")

    assert result.returncode == 2
    assert "--filter works only with --interface" in result.stderr

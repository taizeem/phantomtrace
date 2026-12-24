import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_sample_conversations(tmp_path: Path) -> None:
    path = tmp_path / "tcp.pcap"
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/generate_tcp_sample.py"), str(path)],
        check=True,
        capture_output=True,
        timeout=60,
    )

    result = subprocess.run(
        [sys.executable, "-m", "phantomtrace", "capture", "-r", str(path), "-q", "-C"],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )

    assert "reason=fin sent=5 got=6" in result.stdout
    assert "reason=reset" in result.stdout
    assert "reason=shutdown" in result.stdout
    assert "established=1 fin=1 opened=3 reset=1 shutdown=1" in result.stdout

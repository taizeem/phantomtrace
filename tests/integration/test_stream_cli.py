import hashlib
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_messy_conversation_is_rebuilt_and_extracted(tmp_path: Path) -> None:
    pcap, out = tmp_path / "stream.pcap", tmp_path / "streams"
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/generate_stream_sample.py"), str(pcap)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    command = [sys.executable, "-m", "phantomtrace", "capture", "-r", str(pcap)]
    command += ["-q", "-S", "--extract", str(out)]

    result = subprocess.run(
        command, capture_output=True, text=True, check=True, timeout=60
    )

    request = b"GET /index HTTP/1.0\r\n\r\n"
    assert hashlib.sha256(request).hexdigest() in result.stdout
    assert "bytes=23 gaps=0 conflicts=1" in result.stdout
    saved = out / "00001_client.bin"
    assert saved.read_bytes() == request
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600

    again = subprocess.run(
        command, capture_output=True, text=True, check=False, timeout=60
    )
    assert again.returncode == 1  # refuses to overwrite earlier evidence

import json
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_flows_are_reported_and_saved(tmp_path: Path) -> None:
    pcap, out = tmp_path / "sample.pcap", tmp_path / "flows.jsonl"
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/generate_sample_pcap.py"), str(pcap)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    command = [sys.executable, "-m", "phantomtrace", "capture", "-r", str(pcap)]
    command += ["-q", "-F", "--top", "3", "--flows-out", str(out)]

    result = subprocess.run(
        command, capture_output=True, text=True, check=True, timeout=60
    )

    records = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(records) == 3
    assert sum(r["packets_out"] + r["packets_in"] for r in records) == 75
    assert any(r["dns_names"] == ["example.com"] for r in records)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert "top services (bytes):" in result.stdout

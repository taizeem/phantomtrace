import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_anomaly_sample_raises_the_four_expected_alerts(tmp_path: Path) -> None:
    pcap, out = tmp_path / "anomaly.pcap", tmp_path / "alerts.jsonl"
    script = str(ROOT / "scripts/generate_anomaly_sample.py")
    subprocess.run(
        [sys.executable, script, str(pcap)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    command = [sys.executable, "-m", "phantomtrace", "capture", "-r", str(pcap)]
    command += ["-q", "--alerts-out", str(out)]

    subprocess.run(command, check=True, capture_output=True, timeout=60)

    alerts = [json.loads(line) for line in out.read_text().splitlines()]
    assert sorted((a["rule_id"], a["source"]) for a in alerts) == [
        ("anomaly-beacon", "192.0.2.66"),
        ("anomaly-bytes-sent", "192.0.2.10"),
        ("anomaly-dns-tunnel", "192.0.2.77"),
        ("anomaly-peers", "192.0.2.10"),
    ]

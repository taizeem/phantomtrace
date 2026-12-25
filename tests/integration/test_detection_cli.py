import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args], capture_output=True, text=True, timeout=60
    )


def capture(script: str, tmp_path: Path, *args: str) -> list[dict[str, object]]:
    pcap, out = tmp_path / "in.pcap", tmp_path / "alerts.jsonl"
    assert run(str(ROOT / "scripts" / script), str(pcap)).returncode == 0
    command = ["-m", "phantomtrace", "capture", "-r", str(pcap), "-q"]
    result = run(*command, "--alerts-out", str(out), *args)
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in out.read_text().splitlines()]


def test_threat_sample_raises_each_alert_once(tmp_path: Path) -> None:
    alerts = capture("generate_threat_sample.py", tmp_path)

    assert sorted(str(a["rule_id"]) for a in alerts) == [
        "arp-address-change",
        "dns-long-name",
        "tcp-port-scan",
        "telnet-session",
    ]


def test_custom_stream_rule_does_not_copy_payload(tmp_path: Path) -> None:
    rules = str(ROOT / "rules/example.toml")

    alerts = capture("generate_stream_sample.py", tmp_path, "--rules", rules)

    ids = {a["rule_id"] for a in alerts}
    assert ids == {"local-watched-path", "tcp-overlap-conflict"}
    assert "GET /index" not in json.dumps(alerts)


def test_invalid_rule_file_exits_cleanly(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("[[rule]]\nid = 1\n")

    result = run("-m", "phantomtrace", "capture", "-r", "x", "--rules", str(bad))

    assert result.returncode == 2
    assert "rule error:" in result.stderr
    assert "Traceback" not in result.stderr

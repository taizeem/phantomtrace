from pathlib import Path

import pytest

from phantomtrace.detection.rules import RuleError, load_rules, parse_rules


def rule(match: str, on: str = "flow", extra: str = "") -> str:
    return f"""
[[rule]]
id = "test"
title = "Test"
severity = "low"
on = "{on}"
match = [{match}]
{extra}
"""


def test_builtin_and_example_rules_load() -> None:
    example = Path(__file__).resolve().parents[2] / "rules/example.toml"

    ids = {r.id for r in load_rules([example])}

    assert {"tcp-port-scan", "local-watched-path"} <= ids


@pytest.mark.parametrize(
    ("field", "op", "value", "actual", "expected"),
    [
        ("dst_port", "eq", "23", 23, True),
        ("dst_port", "in", "[22, 23]", 80, False),
        ("bytes_out", "gt", "10", 11, True),
        ("dst_ip", "in_cidr", '"192.0.2.0/24"', "192.0.2.9", True),
        ("dst_ip", "in_cidr", '"192.0.2.0/24"', "2001:db8::1", False),
    ],
)
def test_operators(
    field: str, op: str, value: str, actual: object, expected: bool
) -> None:
    text = rule(f'{{ field = "{field}", op = "{op}", value = {value} }}')

    [condition] = parse_rules(text, "test")[0].match

    assert condition.matches({field: actual}) is expected


@pytest.mark.parametrize(
    "text",
    [
        "not toml [",
        rule('{ field = "nope", op = "eq", value = 1 }'),
        rule('{ field = "dst_port", op = "eq", value = "23" }'),
        rule('{ field = "dst_port", op = "exec", value = 1 }'),
        rule('{ field = "dst_ip", op = "in_cidr", value = "banana" }'),
        rule('{ field = "dst_port", op = "contains", value = "2" }'),
        rule('{ field = "dst_port", op = "eq", value = 1 }', extra="typo = 1"),
        rule(
            '{ field = "dst_port", op = "eq", value = 1 }',
            extra="threshold = { count = 100000, window_seconds = 1 }",
        ),
    ],
)
def test_bad_rules_are_rejected(text: str) -> None:
    with pytest.raises(RuleError):
        parse_rules(text, "test")


def test_duplicate_ids_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "dup.toml"
    path.write_text(rule('{ field = "dst_port", op = "eq", value = 1 }'))

    with pytest.raises(RuleError, match="duplicate"):
        load_rules([path, path])

"""Rule format, validation and loading. Rules are data, never code."""

import ipaddress
import tomllib
from collections.abc import Mapping, Sequence
from importlib import resources
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

EventType = Literal["packet", "dns", "flow", "stream"]
Operator = Literal[
    "eq", "ne", "gt", "ge", "lt", "le", "in",
    "contains", "not_contains", "startswith", "endswith", "in_cidr",
]  # fmt: skip
Scalar = int | float | str | bool

_MAX_FILE_BYTES = 1_000_000
_ADDRESSES = {"src_ip": str, "src_port": int, "dst_ip": str, "dst_port": int}

# The fields each event type offers, with their Python types.
FIELDS: dict[str, dict[str, type]] = {
    "packet": {**_ADDRESSES, "protocol": int, "tcp_flags": str},
    "dns": {
        **_ADDRESSES,
        "query_name": str,
        "query_length": int,
        "query_type": int,
        "is_response": bool,
    },
    "flow": {
        **_ADDRESSES,
        "protocol": int,
        "bytes_out": int,
        "bytes_in": int,
        "packets_out": int,
        "packets_in": int,
        "duration_seconds": float,
    },
    "stream": {
        **_ADDRESSES,
        "bytes": int,
        "conflicts": int,
        "gaps": int,
        "data": bytes,
    },
}


class RuleError(Exception):
    """A rule file could not be read or is invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Condition(_Strict):
    field: str
    op: Operator
    value: Scalar | list[Scalar]

    def check_type(self, kind: type) -> None:
        """Reject combinations that could never work, at load time."""
        value = self.value
        if self.op in ("gt", "ge", "lt", "le"):
            valid = kind in (int, float) and type(value) in (int, float)
        elif self.op in ("contains", "not_contains", "startswith", "endswith"):
            valid = kind in (str, bytes) and isinstance(value, str) and bool(value)
        elif self.op == "in_cidr":
            valid = self.field.endswith("_ip") and isinstance(value, str)
            if valid:
                ipaddress.ip_network(str(value))  # raises ValueError if bad
        elif self.op == "in":
            valid = kind is not bytes and isinstance(value, list)
            valid = valid and all(type(item) is kind for item in value)  # type: ignore[union-attr]
        else:
            valid = kind is not bytes and type(value) is kind
        if not valid:
            raise ValueError(f"'{self.op}' cannot be used on {self.field} like this")

    def matches(self, event: Mapping[str, object]) -> bool:
        actual = event[self.field]
        wanted: Scalar | list[Scalar] | bytes = self.value
        if isinstance(actual, bytes):
            wanted = str(wanted).encode()
        match self.op:
            case "eq":
                return actual == wanted
            case "ne":
                return actual != wanted
            case "gt":
                return actual > wanted  # type: ignore[operator]
            case "ge":
                return actual >= wanted  # type: ignore[operator]
            case "lt":
                return actual < wanted  # type: ignore[operator]
            case "le":
                return actual <= wanted  # type: ignore[operator]
            case "in":
                return actual in wanted  # type: ignore[operator]
            case "contains":
                return wanted in actual  # type: ignore[operator]
            case "not_contains":
                return wanted not in actual  # type: ignore[operator]
            case "startswith":
                return actual.startswith(wanted)  # type: ignore[attr-defined, no-any-return]
            case "endswith":
                return actual.endswith(wanted)  # type: ignore[attr-defined, no-any-return]
            case "in_cidr":
                network = ipaddress.ip_network(str(wanted))
                return ipaddress.ip_address(str(actual)) in network


class Threshold(_Strict):
    count: int = Field(ge=2, le=1000)
    window_seconds: int = Field(ge=1, le=86_400)
    distinct: str | None = None  # count different values of this field


class Rule(_Strict):
    id: str = Field(pattern=r"^[a-z0-9-]{1,64}$")
    title: str = Field(min_length=1, max_length=120)
    severity: Literal["low", "medium", "high", "critical"]
    on: EventType
    match: list[Condition] = Field(min_length=1, max_length=16)
    group_by: list[str] = ["src_ip", "dst_ip"]
    threshold: Threshold | None = None
    cooldown_seconds: int = Field(default=60, ge=0)

    @model_validator(mode="after")
    def check_fields(self) -> "Rule":
        fields = FIELDS[self.on]
        used = [c.field for c in self.match] + self.group_by
        if self.threshold and self.threshold.distinct:
            used.append(self.threshold.distinct)
        for name in used:
            if name not in fields:
                raise ValueError(f"unknown field '{name}' for '{self.on}' events")
        if "data" in self.group_by or (
            self.threshold and self.threshold.distinct == "data"
        ):
            raise ValueError("'data' can only be used in match conditions")
        for condition in self.match:
            condition.check_type(fields[condition.field])
        return self


class RuleFile(_Strict):
    rule: list[Rule] = Field(max_length=500)


def parse_rules(text: str, source: str) -> list[Rule]:
    try:
        return RuleFile.model_validate(tomllib.loads(text)).rule
    except (tomllib.TOMLDecodeError, ValidationError, ValueError) as error:
        raise RuleError(f"{source}: {error}") from error


def load_rules(extra_files: Sequence[Path] = ()) -> list[Rule]:
    """Built-in rules followed by the user's files. IDs must be unique."""
    builtin = resources.files("phantomtrace.detection") / "default_rules.toml"
    rules = parse_rules(builtin.read_text(encoding="utf-8"), "built-in rules")
    for path in extra_files:
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                raise RuleError(f"{path}: rule file is too large")
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise RuleError(f"{path}: {error}") from error
        rules += parse_rules(text, str(path))

    ids = [rule.id for rule in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise RuleError(f"duplicate rule ids: {', '.join(duplicates)}")
    return rules

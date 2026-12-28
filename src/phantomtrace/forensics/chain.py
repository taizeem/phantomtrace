"""Hash chaining: every record's hash covers the one before it."""

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

GENESIS = "0" * 64  # the "previous hash" of the first record


@dataclass(frozen=True, slots=True)
class Record:
    seq: int
    kind: str
    occurred_ns: int
    payload: str  # canonical JSON, stored exactly as hashed
    hash: str


def canonical(value: object) -> str:
    """One exact text form for a value, so its hash is reproducible."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def make_record(
    case: str,
    previous: str,
    seq: int,
    kind: str,
    occurred_ns: int,
    payload: Mapping[str, object],
) -> Record:
    text = canonical(dict(payload))
    digest = _digest(case, previous, seq, kind, occurred_ns, text)
    return Record(seq, kind, occurred_ns, text, digest)


def _digest(
    case: str, previous: str, seq: int, kind: str, occurred_ns: int, payload: str
) -> str:
    material = canonical([previous, case, seq, kind, occurred_ns, payload])
    return hashlib.sha256(material.encode()).hexdigest()


def verify_chain(
    case: str, records: Iterable[Record], expected_count: int, expected_head: str
) -> list[str]:
    """Return a description of the first problem, or an empty list."""
    previous, count = GENESIS, 0
    for record in records:
        count += 1
        if record.seq != count:
            return [f"record {count} is missing or out of order"]
        digest = _digest(
            case,
            previous,
            record.seq,
            record.kind,
            record.occurred_ns,
            record.payload,
        )
        if digest != record.hash:
            return [f"record {record.seq} has been altered"]
        previous = record.hash

    if count != expected_count:
        return [f"expected {expected_count} records but found {count}"]
    if previous != expected_head:
        return ["the final hash does not match"]
    return []

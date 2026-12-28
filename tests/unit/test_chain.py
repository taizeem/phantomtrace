from dataclasses import replace

from phantomtrace.forensics.chain import GENESIS, Record, make_record, verify_chain


def chain(size: int = 5) -> list[Record]:
    records, previous = [], GENESIS
    for seq in range(1, size + 1):
        record = make_record("case", previous, seq, "alert", seq, {"n": seq})
        records.append(record)
        previous = record.hash
    return records


def test_untouched_chain_verifies() -> None:
    records = chain()

    assert verify_chain("case", records, 5, records[-1].hash) == []


def test_tampering_is_detected() -> None:
    records = chain()
    head = records[-1].hash
    edited = records.copy()
    edited[2] = replace(edited[2], payload='{"n":99}')

    assert "altered" in verify_chain("case", edited, 5, head)[0]
    assert verify_chain("case", records[:2] + records[3:], 5, head)
    assert verify_chain("case", records[:-1], 5, head)
    assert verify_chain("other-case", records, 5, head)


def test_key_order_does_not_change_the_hash() -> None:
    first = make_record("c", GENESIS, 1, "k", 0, {"a": 1, "b": 2})
    second = make_record("c", GENESIS, 1, "k", 0, {"b": 2, "a": 1})

    assert first.hash == second.hash

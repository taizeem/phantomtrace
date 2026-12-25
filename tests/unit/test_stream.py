import hashlib
import random

from phantomtrace.reassembly.stream import StreamBuffer, StreamResult


def rebuild(
    *segments: tuple[int, bytes], max_bytes: int = 10_000, max_pending: int = 10_000
) -> StreamResult:
    stream = StreamBuffer(max_bytes, max_pending)
    stream.set_origin(100)
    for seq, data in segments:
        stream.add(seq, data)
    return stream.finish()


def test_out_of_order_and_retransmitted() -> None:
    result = rebuild((106, b"world"), (100, b"hello "), (100, b"hello "))

    assert result.data == b"hello world"
    assert result.sha256 == hashlib.sha256(b"hello world").hexdigest()
    assert (result.gaps, result.conflicts) == ((), 0)


def test_first_copy_wins_and_conflict_is_counted() -> None:
    delivered = rebuild((100, b"abc"), (100, b"XYZ"))
    pending = rebuild((103, b"def"), (103, b"XYZ"), (100, b"abc"))

    assert (delivered.data, delivered.conflicts) == (b"abc", 1)
    assert (pending.data, pending.conflicts) == (b"abcdef", 1)


def test_partial_overlap_keeps_only_new_bytes() -> None:
    result = rebuild((104, b"ef"), (102, b"cdefgh"), (100, b"abcd"))

    assert result.data == b"abcdefgh"
    assert result.conflicts == 0


def test_sequence_wrap() -> None:
    stream = StreamBuffer(100, 100)
    stream.set_origin(2**32 - 2)

    stream.add(1, b"def")
    stream.add(2**32 - 2, b"abc")

    assert stream.finish().data == b"abcdef"


def test_missing_bytes_are_reported_as_a_gap() -> None:
    result = rebuild((100, b"ab"), (105, b"fg"))

    assert result.data == b"abfg"
    assert result.gaps == ((2, 3),)


def test_pending_limit_forces_progress() -> None:
    stream = StreamBuffer(100, max_pending=4)
    stream.set_origin(100)

    stream.add(110, b"12345")

    assert stream.buffered == 5  # moved from pending to delivered
    assert stream.finish().gaps == ((0, 10),)


def test_storage_cap_still_hashes_everything() -> None:
    result = rebuild((100, b"abcd"), (104, b"efgh"), max_bytes=3)

    assert result.data == b"abc"
    assert result.truncated
    assert result.total_bytes == 8
    assert result.sha256 == hashlib.sha256(b"abcdefgh").hexdigest()


def test_wildly_distant_segment_is_rejected() -> None:
    result = rebuild((100, b"ok"), (2_000_000_000, b"junk"))

    assert result.data == b"ok"
    assert result.rejected == 1


def test_random_order_and_overlap_rebuilds_the_original() -> None:
    rng = random.Random(7)  # fixed seed for reproducible failures

    for _ in range(300):
        original = rng.randbytes(rng.randint(1, 400))
        segments = []
        start = 0
        while start < len(original):
            size = rng.randint(1, 40)
            segments.append((100 + start, original[start : start + size]))
            start += size
        for _ in range(10):  # extra overlapping retransmissions
            offset = rng.randrange(len(original))
            segments.append((100 + offset, original[offset : offset + 50]))
        rng.shuffle(segments)

        result = rebuild(*segments)

        assert result.data == original
        assert (result.gaps, result.conflicts) == ((), 0)

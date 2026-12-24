"""DNS header and first question."""

import struct

from phantomtrace.parsing.models import DNSInfo, ParseError

_MAX_NAME_LENGTH = 255


def _safe_label(label: bytes) -> str:
    """Escape anything that could mislead a terminal or blur label borders."""
    return "".join(
        chr(byte) if 33 <= byte <= 126 and byte not in b".\\" else f"\\{byte:03d}"
        for byte in label
    )


def read_name(message: bytes, offset: int) -> tuple[str, int]:
    """Return the name at offset and the position just after it."""
    labels: list[str] = []
    end: int | None = None
    lowest = offset  # every pointer must go further back than this
    size = 0

    while True:
        if offset >= len(message):
            raise ParseError("DNS name runs past the message")
        length = message[offset]
        if length & 0xC0 == 0xC0:  # compression pointer
            if offset + 1 >= len(message):
                raise ParseError("short DNS pointer")
            target = ((length & 0x3F) << 8) | message[offset + 1]
            if target >= lowest:
                raise ParseError("DNS pointer loop")
            end = offset + 2 if end is None else end
            offset = lowest = target
        elif length & 0xC0:
            raise ParseError("unsupported DNS label type")
        elif length == 0:
            end = offset + 1 if end is None else end
            return ".".join(labels) or ".", end
        else:
            label = message[offset + 1 : offset + 1 + length]
            size += length + 1
            if len(label) != length or size >= _MAX_NAME_LENGTH:
                raise ParseError("invalid DNS label")
            labels.append(_safe_label(label))
            offset += 1 + length


def parse_dns(message: bytes) -> DNSInfo:
    if len(message) < 12:
        raise ParseError("short DNS header")
    transaction_id, flags, questions = struct.unpack_from("!HHH", message)

    name, query_type = None, None
    if questions:
        name, position = read_name(message, 12)
        if position + 4 > len(message):
            raise ParseError("short DNS question")
        (query_type,) = struct.unpack_from("!H", message, position)

    return DNSInfo(
        transaction_id=transaction_id,
        is_response=bool(flags & 0x8000),
        response_code=flags & 0x000F,
        query_name=name,
        query_type=query_type,
    )

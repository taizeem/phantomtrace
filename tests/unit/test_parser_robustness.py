"""Hostile input must never crash the parser."""

import random

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from phantomtrace.capture.models import RawPacket
from phantomtrace.parsing.parser import parse_packet
from phantomtrace.parsing.summary import format_summary


def _samples() -> list[bytes]:
    ether = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    ip4 = IP(src="192.0.2.1", dst="192.0.2.2")
    return [
        bytes(ether / ip4 / TCP()),
        bytes(ether / ip4 / UDP(dport=53) / DNS(qd=DNSQR(qname="example.com"))),
        bytes(ether / IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP()),
    ]


def _check(data: bytes, link_type: int) -> None:
    packet = parse_packet(RawPacket(0, data, link_type, len(data)))
    assert format_summary(packet).isprintable()


def test_every_truncation() -> None:
    for sample in _samples():
        for length in range(len(sample)):
            _check(sample[:length], 1)


def test_random_mutations() -> None:
    rng = random.Random(1234)  # fixed seed, so failures can be reproduced
    samples = _samples()

    for _ in range(20_000):
        data = bytearray(rng.choice(samples))
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        _check(bytes(data), rng.choice([1, 101, 113]))


def test_random_noise() -> None:
    rng = random.Random(99)

    for _ in range(5_000):
        _check(rng.randbytes(rng.randint(0, 120)), rng.choice([1, 101, 113, 999]))

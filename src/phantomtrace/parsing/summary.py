"""Human-readable, payload-free descriptions of parsed packets."""

from datetime import UTC, datetime

from phantomtrace.parsing.models import ParsedPacket


def protocol_name(packet: ParsedPacket) -> str:
    """The highest layer that was understood."""
    for name in ("dns", "tcp", "udp", "icmp", "arp"):
        if getattr(packet, name) is not None:
            return name
    return "ip" if packet.ip else "other"


def _endpoint(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _describe(packet: ParsedPacket) -> str:
    if packet.arp:
        verb = {1: "who-has", 2: "reply"}.get(packet.arp.operation, "op")
        return f"ARP {verb} {packet.arp.target_ip} from {packet.arp.sender_ip}"
    ip = packet.ip
    if ip is None:
        kind = "?" if packet.ethertype is None else f"0x{packet.ethertype:04x}"
        return f"ethertype={kind}"

    ports = packet.tcp or packet.udp
    if ports:
        route = (
            f"{_endpoint(ip.src, ports.src_port)} > {_endpoint(ip.dst, ports.dst_port)}"
        )
    else:
        route = f"{ip.src} > {ip.dst}"

    if packet.dns:
        kind = "response" if packet.dns.is_response else "query"
        return f"DNS {route} {kind} {packet.dns.query_name}"
    if packet.tcp:
        return f"TCP {route} flags={packet.tcp.flags} data={len(packet.payload)}"
    if packet.udp:
        return f"UDP {route} data={len(packet.payload)}"
    if packet.icmp:
        return f"ICMP {route} type={packet.icmp.type} code={packet.icmp.code}"
    return f"IP {route} protocol={ip.protocol}"


def format_summary(packet: ParsedPacket) -> str:
    when = datetime.fromtimestamp(packet.timestamp_ns / 1e9, tz=UTC)
    text = f"{when.isoformat(timespec='microseconds')}  {_describe(packet)}"
    if packet.truncated:
        text += " [truncated]"
    if packet.error:
        text += f" [error: {packet.error}]"
    return text

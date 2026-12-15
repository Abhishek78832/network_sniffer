"""Packet inspection helpers used by the dashboard and Packet Details screen."""
from datetime import datetime

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, Raw, DNS, DNSQR

from main import extract_packet_info

MAX_PAYLOAD_BYTES = 2048


def table_row(packet, number):
    """Values for one row of the live packet table (same fields as the CSV)."""
    info = extract_packet_info(packet)
    return (
        number,
        info["timestamp"],
        info["source_ip"],
        info["destination_ip"],
        info["protocol"],
        info["source_port"],
        info["destination_port"],
        info["packet_size"],
        info["tcp_flags"],
    )


def _protocol_name(packet):
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(ARP):
        return "ARP"
    if packet.haslayer(IPv6):
        return "IPv6"
    return "Other"


def _hexdump(data, width=16):
    lines = []
    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        text_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part}  {text_part}")
    return "\n".join(lines)


def build_details(packet, number):
    """Collect every field the Packet Details screen shows."""
    fields = []

    def add(section, label, value):
        fields.append((section, label, value))

    timestamp = datetime.fromtimestamp(float(packet.time)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    add("General", "Packet number", number)
    add("General", "Timestamp", timestamp)
    add("General", "Packet size", f"{len(packet)} bytes")
    add("General", "Protocol", _protocol_name(packet))

    source_ip = destination_ip = "N/A"

    if packet.haslayer(IP):
        ip = packet[IP]
        source_ip, destination_ip = ip.src, ip.dst
        add("IP", "IP version", ip.version)
        add("IP", "Source IP", ip.src)
        add("IP", "Destination IP", ip.dst)
        add("IP", "TTL", ip.ttl)
        add("IP", "IP protocol", ip.proto)

    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        source_ip, destination_ip = ip6.src, ip6.dst
        add("IP", "IP version", 6)
        add("IP", "Source IP", ip6.src)
        add("IP", "Destination IP", ip6.dst)
        add("IP", "Hop limit (TTL)", ip6.hlim)
        add("IP", "Next header", ip6.nh)

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        add("TCP", "Source port", tcp.sport)
        add("TCP", "Destination port", tcp.dport)
        add("TCP", "TCP flags", str(tcp.flags))
        add("TCP", "Sequence number", tcp.seq)
        add("TCP", "Acknowledgment number", tcp.ack)

    if packet.haslayer(UDP):
        udp = packet[UDP]
        add("UDP", "Source port", udp.sport)
        add("UDP", "Destination port", udp.dport)
        add("UDP", "UDP length", udp.len)

    if packet.haslayer(ICMP):
        add("ICMP", "ICMP type", packet[ICMP].type)
        add("ICMP", "ICMP code", packet[ICMP].code)

    if packet.haslayer(ARP):
        arp = packet[ARP]
        source_ip, destination_ip = arp.psrc, arp.pdst
        add("ARP", "Sender IP", arp.psrc)
        add("ARP", "Target IP", arp.pdst)
        add("ARP", "Sender MAC", arp.hwsrc)
        add("ARP", "Target MAC", arp.hwdst)

    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        qname = packet[DNSQR].qname.decode(errors="ignore").rstrip(".")
        add("DNS", "Query name", qname)

    raw = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""
    shown = raw[:MAX_PAYLOAD_BYTES]
    payload_hex = _hexdump(shown) if shown else "No payload"
    if len(raw) > MAX_PAYLOAD_BYTES:
        payload_hex += f"\n... truncated ({len(raw)} bytes total)"

    payload_text = "".join(
        chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "."
        for b in shown
    )

    return {
        "fields": fields,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "payload_bytes": len(raw),
        "payload_hex": payload_hex,
        "payload_text": payload_text,
    }


def format_details(details):
    """Plain-text version used by Copy Packet Data and Export Packet."""
    lines = []
    current = None

    for section, label, value in details["fields"]:
        if section != current:
            lines += ["", f"[{section}]"]
            current = section
        lines.append(f"  {label:<24}: {value}")

    lines += [
        "",
        "[Payload]",
        f"  Size: {details['payload_bytes']} bytes",
        "",
        "Hexadecimal:",
        details["payload_hex"],
        "",
        "Readable text:",
        details["payload_text"] or "(none)",
    ]
    return "\n".join(lines).lstrip("\n")
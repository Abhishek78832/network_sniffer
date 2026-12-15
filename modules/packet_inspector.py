"""Full packet inspection: protocol fields, organization and DNS lookups."""

from datetime import datetime

from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ARP, Raw
from scapy.layers.dns import DNS, DNSQR

from main import extract_packet_info
from modules.ip_lookup import _mac_vendor

MAX_HEX_BYTES = 8192

IP_PROTOCOLS = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6",
    47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF",
}

TCP_FLAGS = [
    ("F", "FIN"), ("S", "SYN"), ("R", "RST"), ("P", "PSH"),
    ("A", "ACK"), ("U", "URG"), ("E", "ECE"), ("C", "CWR")
]

ICMP_TYPES = {
    0: "Echo reply",
    3: "Destination unreachable",
    5: "Redirect",
    8: "Echo request",
    11: "Time exceeded"
}

ARP_OPERATIONS = {
    1: "Request (who-has)",
    2: "Reply (is-at)"
}

DNS_OPCODES = {
    0: "QUERY",
    1: "IQUERY",
    2: "STATUS"
}

DNS_RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    5: "REFUSED"
}

DNS_TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV"
}


# ---------- SMALL HELPERS ----------

def _text(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    return str(value).rstrip(".")


def _hex(value):
    return f"0x{value:04x}" if isinstance(value, int) else str(value)


def _tcp_flags(flags):
    text = str(flags)
    names = [name for code, name in TCP_FLAGS if code in text]
    return f"{text or '-'}  ({', '.join(names) or 'none'})"


def _tcp_options(tcp):
    if not tcp.options:
        return "none"

    parts = []

    for name, value in tcp.options:
        parts.append(
            name if value in (None, b"", "") else f"{name}={value}"
        )

    return ", ".join(parts)


def hexdump(data, width=16):
    lines = []

    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]

        hex_part = " ".join(
            f"{b:02x}" for b in chunk
        ).ljust(width * 3 - 1)

        text_part = "".join(
            chr(b) if 32 <= b < 127 else "."
            for b in chunk
        )

        lines.append(
            f"{offset:04x}  {hex_part}  {text_part}"
        )

    return "\n".join(lines)


# ---------- LAYER SECTIONS ----------

def _ethernet(eth):
    return ("Ethernet (Layer 2)", [
        ("Source MAC", eth.src),
        ("Source device maker", _mac_vendor(eth.src)),
        ("Destination MAC", eth.dst),
        ("Destination device maker", _mac_vendor(eth.dst)),
        ("EtherType", f"0x{eth.type:04x}"),
    ])


def _ipv4(ip):
    flags = [
        name for name in ("DF", "MF")
        if name in ip.flags
    ]

    return ("IPv4 (Layer 3)", [
        ("Version", ip.version),
        ("Header length", f"{(ip.ihl or 5) * 4} bytes"),
        ("Type of service", ip.tos),
        ("Total length", f"{ip.len} bytes"),
        ("Identification", ip.id),
        ("Flags", ", ".join(flags) or "none"),
        ("Fragment offset", ip.frag),
        ("Time to live (TTL)", ip.ttl),
        ("Protocol", f"{ip.proto} ({IP_PROTOCOLS.get(ip.proto, 'Other')})"),
        ("Header checksum", _hex(ip.chksum)),
        ("Source IP", ip.src),
        ("Destination IP", ip.dst),
    ])


def _ipv6(ip6):
    return ("IPv6 (Layer 3)", [
        ("Version", 6),
        ("Traffic class", ip6.tc),
        ("Flow label", ip6.fl),
        ("Payload length", f"{ip6.plen} bytes"),
        ("Next header", ip6.nh),
        ("Hop limit", ip6.hlim),
        ("Source IP", ip6.src),
        ("Destination IP", ip6.dst),
    ])


def _tcp(tcp):
    return ("TCP (Layer 4)", [
        ("Source port", tcp.sport),
        ("Destination port", tcp.dport),
        ("Sequence number", tcp.seq),
        ("Acknowledgment number", tcp.ack),
        (
            "Data offset",
            f"{tcp.dataofs * 4} bytes" if tcp.dataofs else "N/A"
        ),
        ("Flags", _tcp_flags(tcp.flags)),
        ("Window size", tcp.window),
        ("Checksum", _hex(tcp.chksum)),
        ("Urgent pointer", tcp.urgptr),
        ("Options", _tcp_options(tcp)),
    ])


def _udp(udp):
    return ("UDP (Layer 4)", [
        ("Source port", udp.sport),
        ("Destination port", udp.dport),
        ("Length", f"{udp.len} bytes"),
        ("Checksum", _hex(udp.chksum)),
    ])


def _icmp(icmp):
    rows = [
        ("Type", f"{icmp.type} ({ICMP_TYPES.get(icmp.type, 'Other')})"),
        ("Code", icmp.code),
        ("Checksum", _hex(icmp.chksum)),
    ]

    if getattr(icmp, "id", None) is not None:
        rows.append(("Identifier", icmp.id))

    if getattr(icmp, "seq", None) is not None:
        rows.append(("Sequence number", icmp.seq))

    return ("ICMP", rows)


def _arp(arp):
    return ("ARP", [
        ("Operation", f"{arp.op} ({ARP_OPERATIONS.get(arp.op, 'Other')})"),
        ("Sender MAC", arp.hwsrc),
        ("Sender device maker", _mac_vendor(arp.hwsrc)),
        ("Sender IP", arp.psrc),
        ("Target MAC", arp.hwdst),
        ("Target IP", arp.pdst),
    ])


# ---------- DNS DETAILS ----------

def _dns_answers(dns):
    answers = []
    record = dns.an

    for _ in range(int(dns.ancount or 0)):
        if record is None or not hasattr(record, "rrname"):
            break

        rdata = record.rdata

        if isinstance(rdata, bytes):
            rdata = rdata.decode("utf-8", errors="ignore")

        answers.append((
            _text(record.rrname),
            DNS_TYPES.get(int(record.type), str(record.type)),
            str(rdata),
        ))

        record = record.payload

    return answers


def _dns(packet):
    dns = packet[DNS]

    rows = [
        ("Transaction ID", dns.id),
        ("Message type", "Response" if dns.qr else "Query"),
        ("Opcode", DNS_OPCODES.get(dns.opcode, dns.opcode)),
        ("Response code", DNS_RCODES.get(dns.rcode, dns.rcode)),
        ("Questions", dns.qdcount),
        ("Answers", dns.ancount),
    ]

    if packet.haslayer(DNSQR):
        query = packet[DNSQR]
        rows.append(("Query name", _text(query.qname)))
        rows.append((
            "Query type",
            DNS_TYPES.get(query.qtype, query.qtype)
        ))

    for number, (name, rtype, data) in enumerate(
        _dns_answers(dns), start=1
    ):
        rows.append((
            f"Answer {number}",
            f"{name}   {rtype}   {data}"
        ))

    return ("DNS (Application)", rows)


# ---------- BUILD PACKET DETAILS ----------

def build_details(packet, number):
    """Everything about one packet that needs no network lookup."""

    info = extract_packet_info(packet)

    timestamp = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    sections = [("Packet Summary", [
        ("Packet number", number),
        ("Timestamp", timestamp),
        ("Captured size", f"{len(packet)} bytes"),
        ("Protocol", info["protocol"]),
        ("Application", info["application"]),
        ("Source IP", info["source_ip"]),
        ("Destination IP", info["destination_ip"]),
        ("Source MAC", info["source_mac"]),
        ("Destination MAC", info["destination_mac"]),
        ("Source port", info["source_port"]),
        ("Destination port", info["destination_port"]),
        ("TCP flags", info["tcp_flags"]),
    ])]

    if packet.haslayer(Ether):
        sections.append(_ethernet(packet[Ether]))

    if packet.haslayer(IP):
        sections.append(_ipv4(packet[IP]))

    elif packet.haslayer(IPv6):
        sections.append(_ipv6(packet[IPv6]))

    if packet.haslayer(TCP):
        sections.append(_tcp(packet[TCP]))

    elif packet.haslayer(UDP):
        sections.append(_udp(packet[UDP]))

    if packet.haslayer(ICMP):
        sections.append(_icmp(packet[ICMP]))

    if packet.haslayer(ARP):
        sections.append(_arp(packet[ARP]))

    if packet.haslayer(DNS):
        sections.append(_dns(packet))

    raw = (
        bytes(packet[Raw].load)
        if packet.haslayer(Raw)
        else b""
    )

    shown = raw[:MAX_HEX_BYTES]

    payload_text = "".join(
        chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "."
        for b in shown
    )

    frame = bytes(packet)
    hex_view = hexdump(frame[:MAX_HEX_BYTES])

    if len(frame) > MAX_HEX_BYTES:
        hex_view += (
            f"\n... showing first {MAX_HEX_BYTES} "
            f"of {len(frame)} bytes"
        )

    return {
        "number": number,
        "sections": sections,
        "source_ip": info["source_ip"],
        "destination_ip": info["destination_ip"],
        "payload_bytes": len(raw),
        "payload_text": payload_text or "(no readable payload)",
        "hex_view": hex_view,
    }


# ---------- HOST INFORMATION ----------

def _packet_hosts(packet):

    if packet.haslayer(IP):
        return [
            ("Source host", packet[IP].src),
            ("Destination host", packet[IP].dst)
        ]

    if packet.haslayer(IPv6):
        return [
            ("Source host", packet[IPv6].src),
            ("Destination host", packet[IPv6].dst)
        ]

    if packet.haslayer(ARP):
        return [
            ("Source host", packet[ARP].psrc),
            ("Destination host", packet[ARP].pdst)
        ]

    return []


def lookup_hosts(packet, ip_lookup, dns_tracker):
    """
    Retrieves IP type, DNS/hostname, organization, ISP, country and
    MAC vendor for the source and destination hosts.
    """

    # Learn MAC vendor information
    ip_lookup.learn_macs([packet])

    # Process DNS information from this packet.
    # Note: the live capture callback must also process every packet.
    try:
        dns_tracker.process_packet(packet)
    except Exception:
        pass

    sections = []

    for title, ip in _packet_hosts(packet):

        try:
            info = ip_lookup.lookup_ip(ip) or {}
        except Exception:
            info = {}

        try:
            hostname = dns_tracker.get_hostname(ip)
        except Exception:
            hostname = "Not available"

        sections.append((title, [
            ("IP address", ip),
            ("IP type", info.get("ip_type", "Not available")),
            ("DNS / Hostname", info.get("dns", "Not available")),
            ("Name seen in DNS traffic", hostname or "Not available"),
            ("Organization", info.get("organization", "Not available")),
            ("ISP", info.get("isp", "Not available")),
            ("Country", info.get("country", "Not available")),
        ]))

    return sections


# ---------- FORMAT PACKET DATA ----------

def format_text(details, host_sections=None):
    """Plain-text version for Copy Packet Data and Export Packet."""

    lines = []

    for title, rows in details["sections"] + (host_sections or []):
        lines += ["", f"[{title}]"]

        for name, value in rows:
            lines.append(f"  {name:<28}: {value}")

    lines += [
        "",
        "[Payload]",
        f"  Size: {details['payload_bytes']} bytes",
        details["payload_text"],
        "",
        "[Hex view]",
        details["hex_view"],
    ]

    return "\n".join(lines).lstrip("\n")
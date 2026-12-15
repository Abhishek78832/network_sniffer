import re

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP


# BPF FILTERS (applied by the capture driver, very fast)
BPF_FILTERS = {
    "all": "",
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
    "arp": "arp",
    "dns": "port 53",
    "https": "tcp port 443",
    "http": "tcp port 80"
}

_HOST_PATTERN = re.compile(r"^[A-Za-z0-9.\-:]+$")


def build_bpf_filter(protocol="all", host=None, port=None):

    protocol = protocol.lower()

    if protocol not in BPF_FILTERS:
        raise ValueError(
            f"Invalid protocol filter '{protocol}'. "
            f"Choose from: {', '.join(BPF_FILTERS)}"
        )

    conditions = []

    if BPF_FILTERS[protocol]:
        conditions.append(BPF_FILTERS[protocol])

    if host:
        if not _HOST_PATTERN.match(str(host)):
            raise ValueError("Invalid host value")
        conditions.append(f"host {host}")

    if port:
        conditions.append(f"port {int(port)}")

    return " and ".join(conditions)


# PYTHON FILTERS (applied to already captured packets)
def _packet_protocol(packet):

    if packet.haslayer(TCP):
        return "tcp"

    if packet.haslayer(UDP):
        return "udp"

    if packet.haslayer(ICMP):
        return "icmp"

    if packet.haslayer(ARP):
        return "arp"

    return "other"


def _packet_ports(packet):

    if packet.haslayer(TCP):
        return packet[TCP].sport, packet[TCP].dport

    if packet.haslayer(UDP):
        return packet[UDP].sport, packet[UDP].dport

    return None


def filter_packets(
    packets,
    protocol="all",
    src_ip=None,
    dst_ip=None,
    port=None
):

    filtered_packets = []

    protocol = protocol.lower()

    # Protocols that are really "transport + port"
    port_protocols = {
        "http": ("tcp", 80),
        "https": ("tcp", 443),
        "dns": (None, 53)
    }

    for packet in packets:

        packet_protocol = _packet_protocol(packet)
        ports = _packet_ports(packet)

        # Protocol filter
        if protocol in port_protocols:

            transport, required_port = port_protocols[protocol]

            if ports is None or required_port not in ports:
                continue

            if transport and packet_protocol != transport:
                continue

        elif protocol != "all" and packet_protocol != protocol:
            continue

        # IP address filter (IPv4 and IPv6)
        if packet.haslayer(IP):
            source, destination = packet[IP].src, packet[IP].dst

        elif packet.haslayer(IPv6):
            source, destination = packet[IPv6].src, packet[IPv6].dst

        else:
            source = destination = None

        if src_ip and source != src_ip:
            continue

        if dst_ip and destination != dst_ip:
            continue

        # Port filter
        if port:

            if ports is None or int(port) not in ports:
                continue

        filtered_packets.append(packet)

    return filtered_packets
from collections import Counter
from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP


def calculate_statistics(packets):

    protocol_count = Counter()
    source_ips = Counter()
    destination_ips = Counter()

    total_size = 0

    for packet in packets:

        total_size += len(packet)

        if packet.haslayer(TCP):
            protocol_count["TCP"] += 1

        elif packet.haslayer(UDP):
            protocol_count["UDP"] += 1

        elif packet.haslayer(ICMP):
            protocol_count["ICMP"] += 1

        elif packet.haslayer(ARP):
            protocol_count["ARP"] += 1

        elif packet.haslayer(IPv6) and packet[IPv6].nh == 58:
            protocol_count["ICMPv6"] += 1

        else:
            protocol_count["Other"] += 1

        # Count source and destination IPs (IPv4 and IPv6)
        if packet.haslayer(IP):
            source_ips[packet[IP].src] += 1
            destination_ips[packet[IP].dst] += 1

        elif packet.haslayer(IPv6):
            source_ips[packet[IPv6].src] += 1
            destination_ips[packet[IPv6].dst] += 1

    total_packets = len(packets)

    average_size = (
        total_size / total_packets if total_packets > 0 else 0
    )

    return {
        "total_packets": total_packets,
        "total_size": total_size,
        "average_size": round(average_size, 2),
        "protocol_count": protocol_count,
        "top_source_ips": source_ips.most_common(5),
        "top_destination_ips": destination_ips.most_common(5)
    }


def display_statistics(stats):

    print("\n========== PACKET STATISTICS ==========")

    print("\nTotal Packets:", stats["total_packets"])
    print("Total Data Size:", stats["total_size"], "bytes")
    print("Average Packet Size:", stats["average_size"], "bytes")

    print("\nProtocol Distribution:")

    for protocol, count in stats["protocol_count"].most_common():
        print(f"{protocol}: {count} packets")

    print("\nTop 5 Source IP Addresses:")

    for ip, count in stats["top_source_ips"]:
        print(f"{ip}: {count} packets")

    print("\nTop 5 Destination IP Addresses:")

    for ip, count in stats["top_destination_ips"]:
        print(f"{ip}: {count} packets")

    print("\n=======================================")
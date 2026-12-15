from datetime import datetime

from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ARP
from scapy.layers.dns import DNS, DNSQR

from interface_picker import select_interface
from packet_capture import capture_packets, CAPTURE_DURATION, MAX_PACKETS
from modules.packet_filter import build_bpf_filter, filter_packets
from modules.packet_statistics import calculate_statistics, display_statistics
from modules.packet_storage import PacketStorage
from modules.ip_lookup import IPLookup
from modules.dns_tracker import DNSTracker
import os



# ==========================================
# 1. EXTRACT PACKET INFORMATION
# ==========================================

def extract_packet_info(packet):

    source_ip = "N/A"
    destination_ip = "N/A"
    source_mac = "N/A"
    destination_mac = "N/A"
    source_port = "N/A"
    destination_port = "N/A"
    protocol = "OTHER"
    application = "Other"
    tcp_flags = "N/A"
    dns_query_name = "N/A"

    if Ether in packet:
        source_mac = packet[Ether].src
        destination_mac = packet[Ether].dst

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    elif ARP in packet:
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst

    if TCP in packet:

        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        tcp_flags = str(packet[TCP].flags)
        ports = (source_port, destination_port)

        if 80 in ports:
            application = "HTTP"
        elif 443 in ports:
            application = "HTTPS"
        elif 853 in ports:
            application = "DNS over TLS"
        elif 53 in ports:
            application = "DNS"

    elif UDP in packet:

        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
        ports = (source_port, destination_port)

        if 53 in ports:
            application = "DNS"
        elif 5353 in ports:
            application = "mDNS"
        elif 443 in ports:
            application = "QUIC / UDP 443"

    elif ICMP in packet:
        protocol = "ICMP"
        application = "ICMP"

    elif ARP in packet:
        protocol = "ARP"
        application = "ARP"

    elif IPv6 in packet and packet[IPv6].nh == 58:
        protocol = "ICMPv6"
        application = "ICMPv6"

    if DNSQR in packet:
        try:
            dns_query_name = packet[DNSQR].qname.decode(
                "utf-8", errors="ignore"
            ).rstrip(".")
        except (AttributeError, UnicodeDecodeError):
            dns_query_name = "Unknown"

    if DNS in packet and application == "Other":
        application = "DNS"

    return {
        "timestamp": datetime.fromtimestamp(
            float(packet.time)
        ).strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_mac": source_mac,
        "destination_mac": destination_mac,
        "protocol": protocol,
        "application": application,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": len(packet),
        "tcp_flags": tcp_flags,
        "dns_query_name": dns_query_name
    }


# ==========================================
# 2. SAVE CSV AND PCAP
# ==========================================

def save_captured_packets(packets, storage, ip_lookup, dns_tracker):

    print("\n========== PACKET STORAGE ==========")
    print("Looking up IP information (this can take a little while)...")

    dns_tracker.build_mapping(packets)

    for index, packet in enumerate(packets, start=1):

        info = extract_packet_info(packet)

        src_lookup = ip_lookup.lookup_ip(info["source_ip"])
        dst_lookup = ip_lookup.lookup_ip(info["destination_ip"])

        src_host = dns_tracker.get_hostname(info["source_ip"])
        dst_host = dns_tracker.get_hostname(info["destination_ip"])

        # Fall back to reverse DNS if no DNS-capture mapping exists
        if src_host == "Not mapped":
            src_host = src_lookup["dns"]

        if dst_host == "Not mapped":
            dst_host = dst_lookup["dns"]

        info["source_hostname"] = src_host
        info["source_dns"] = src_lookup["dns"]
        info["source_organization"] = src_lookup["organization"]
        info["source_isp"] = src_lookup["isp"]
        info["source_country"] = src_lookup["country"]

        info["destination_hostname"] = dst_host
        info["destination_dns"] = dst_lookup["dns"]
        info["destination_organization"] = dst_lookup["organization"]
        info["destination_isp"] = dst_lookup["isp"]
        info["destination_country"] = dst_lookup["country"]

        storage.log_packet(info)
        storage.save_packet(packet)

        if index % 50 == 0:
            print(f"Processed {index}/{len(packets)} packets...")

    storage.flush_csv()

    print("\nCSV Logging Completed!")
    print("PCAP Saving Completed!")
    print("Unique IP Addresses Looked Up:", len(ip_lookup.cache))
    print("DNS IP Mappings:", len(dns_tracker.ip_to_domains))


# ==========================================
# 3. PYTHON PACKET FILTERING
# ==========================================

def apply_python_filters(packets):

    print("\n========== PYTHON FILTERING ==========")

    tcp_packets = filter_packets(packets, protocol="tcp")
    udp_packets = filter_packets(packets, protocol="udp")
    icmp_packets = filter_packets(packets, protocol="icmp")
    arp_packets = filter_packets(packets, protocol="arp")

    print("TCP Packets:", len(tcp_packets))
    print("UDP Packets:", len(udp_packets))
    print("ICMP Packets:", len(icmp_packets))
    print("ARP Packets:", len(arp_packets))

    return tcp_packets, udp_packets


# ==========================================
# 4. MAIN APPLICATION
# ==========================================

def main():

    print("\n====================================")
    print("       PYTHON NETWORK SNIFFER")
    print("====================================")

    storage = None

    try:

        # Interface selection menu
        interface = select_interface()

        if interface is None:
            print("No interface selected. Exiting.")
            return

        # Capture: stops after 60 seconds OR 1000 packets
        bpf = build_bpf_filter(protocol="all")

        print("\nGenerate network traffic now (browse websites, etc.).")

        packets = capture_packets(
            interface,
            duration=CAPTURE_DURATION,
            max_packets=MAX_PACKETS,
            bpf_filter=bpf
        )

        if not packets:
            print("\nNo packets captured! Try another interface.")
            return

        # Create output files only AFTER a successful capture,
        # with unique names so earlier runs are never overwritten
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        documents_folder = r"C:\Users\abhim\OneDrive\Documents"

        storage = PacketStorage(
            csv_path=os.path.join(documents_folder, f"packets_{stamp}.csv"),
            pcap_path=f"captures/capture_{stamp}.pcap",
            batch_size=50
        )

        save_captured_packets(
            packets, storage, IPLookup(), DNSTracker()
        )

        tcp_packets, udp_packets = apply_python_filters(packets)

        print("\n========== TCP PACKET DETAILS ==========")
        for packet in tcp_packets[:10]:
            print(packet.summary())

        print("\n========== UDP PACKET DETAILS ==========")
        for packet in udp_packets[:10]:
            print(packet.summary())

        display_statistics(calculate_statistics(packets))

        print("\n====================================")
        print("       ANALYSIS COMPLETED")
        print("====================================")

        print("\nCSV Location :", storage.csv_path)
        print("PCAP Location:", storage.pcap_path)

    except KeyboardInterrupt:
        print("\nInterrupted by user.")

    except Exception as error:
        print("\nAn error occurred:")
        print(error)

    finally:

        if storage is not None:
            storage.close()
            print("\nCSV and PCAP files closed successfully.")


if __name__ == "__main__":
    main()
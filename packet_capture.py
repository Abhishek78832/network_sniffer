import time
from datetime import datetime

from scapy.all import (
    sniff,
    IP,
    IPv6,
    ARP,
    TCP,
    UDP,
    ICMP
)

from interface_picker import select_interface

# Capture stops when EITHER limit is reached
CAPTURE_DURATION = 60     # seconds
MAX_PACKETS = 1000        # packets


def analyze_packet(packet):
    """Print detailed information about one packet."""

    source_ip = "N/A"
    destination_ip = "N/A"
    protocol = "OTHER"
    source_port = "-"
    destination_port = "-"
    tcp_flags = "-"

    if packet.haslayer(IP):
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    elif packet.haslayer(IPv6):
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    elif packet.haslayer(ARP):
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst
        protocol = "ARP"

    if packet.haslayer(TCP):
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        tcp_flags = str(packet[TCP].flags)

    elif packet.haslayer(UDP):
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    elif packet.haslayer(IPv6) and packet[IPv6].nh == 58:
        protocol = "ICMPv6"

    timestamp = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%Y-%m-%d %H:%M:%S")

    print("\n" + "=" * 55)
    print("              PACKET INFORMATION")
    print("=" * 55)
    print(f"Timestamp       : {timestamp}")
    print(f"Source IP       : {source_ip}")
    print(f"Destination IP  : {destination_ip}")
    print(f"Protocol        : {protocol}")
    print(f"Source Port     : {source_port}")
    print(f"Destination Port: {destination_port}")
    print(f"TCP Flags       : {tcp_flags}")
    print(f"Packet Size     : {len(packet)} bytes")
    print("=" * 55)


def capture_packets(
    interface,
    duration=CAPTURE_DURATION,
    max_packets=MAX_PACKETS,
    bpf_filter=None,
    show_packets=False,
    stop_event=None,
    on_packet=None,
    quiet=False
):
    """
    Capture packets from `interface` until `duration` seconds pass
    or `max_packets` packets are captured, whichever comes first.

    stop_event: threading.Event. When it is set, capture stops at the next packet.
    on_packet:  optional function called with each packet (used by the GUI).
    quiet:      suppress console output (used by the GUI).

    Packets are kept even if the user presses Ctrl+C.
    """

    packets = []
    start_time = time.time()

    if not quiet:
        print("\n========== PACKET CAPTURE ==========")
        print(f"Interface      : {interface.name}")
        print(f"Duration limit : {duration} seconds")
        print(f"Packet limit   : {max_packets} packets")
        print(f"BPF filter     : {bpf_filter or 'All packets'}")
        print("Press Ctrl+C to stop early.\n")

    def handle_packet(packet):

        packets.append(packet)

        if on_packet is not None:
            on_packet(packet)

        if show_packets:
            analyze_packet(packet)

        elif not quiet and len(packets) % 50 == 0:
            elapsed = int(time.time() - start_time)
            print(
                f"  Captured {len(packets)}/{max_packets} packets "
                f"({elapsed}s / {duration}s)"
            )

    def should_stop(_packet):
        return stop_event is not None and stop_event.is_set()

    try:

        sniff(
            iface=interface,
            filter=bpf_filter or None,
            prn=handle_packet,
            store=False,
            count=max_packets,
            timeout=duration,
            stop_filter=should_stop
        )

    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    except PermissionError:
        raise RuntimeError(
            "Permission denied. Run the terminal as Administrator "
            "(Windows) or with sudo (Linux/macOS)."
        )

    except OSError as error:
        raise RuntimeError(
            f"Could not capture on this interface: {error}\n"
            "Check that Npcap (Windows) / libpcap (Linux/macOS) is "
            "installed and that you picked an active interface."
        )

    elapsed = time.time() - start_time

    if not quiet:
        if len(packets) >= max_packets:
            reason = "packet limit reached"
        elif elapsed >= duration - 1:
            reason = "time limit reached"
        else:
            reason = "stopped early"

        print(
            f"\nCapture finished ({reason}): "
            f"{len(packets)} packets in {elapsed:.1f} seconds."
        )

    return packets


def main():

    interface = select_interface()

    if interface is None:
        print("No interface selected. Exiting.")
        return

    try:
        capture_packets(interface, show_packets=True)

    except RuntimeError as error:
        print(f"\nCapture error: {error}")


if __name__ == "__main__":
    main()
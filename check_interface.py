from collections import Counter

from scapy.all import TCP, UDP, ICMP, ARP

from interface_picker import select_interface
from packet_capture import capture_packets, CAPTURE_DURATION, MAX_PACKETS


def main():

    interface = select_interface()

    if interface is None:
        print("No interface selected. Exiting.")
        return

    print("\nChecking interface:")
    print(interface)

    try:
        packets = capture_packets(
            interface,
            duration=CAPTURE_DURATION,
            max_packets=MAX_PACKETS
        )

    except RuntimeError as error:
        print(f"\nCapture error: {error}")
        return

    print("\nTotal packets captured:", len(packets))

    if not packets:
        print(
            "No traffic seen. This interface may be inactive - "
            "run again and pick another one."
        )
        return

    counts = Counter()

    for packet in packets:
        if packet.haslayer(TCP):
            counts["TCP"] += 1
        elif packet.haslayer(UDP):
            counts["UDP"] += 1
        elif packet.haslayer(ICMP):
            counts["ICMP"] += 1
        elif packet.haslayer(ARP):
            counts["ARP"] += 1
        else:
            counts["Other"] += 1

    print("\nProtocol breakdown:")
    for name, count in counts.most_common():
        print(f"  {name}: {count}")


if __name__ == "__main__":
    main()
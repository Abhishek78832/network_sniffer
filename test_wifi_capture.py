from interface_picker import select_interface
from packet_capture import capture_packets, CAPTURE_DURATION, MAX_PACKETS


def main():

    interface = select_interface()

    if interface is None:
        print("No interface selected. Exiting.")
        return

    print("\nStarting live capture "
          f"({CAPTURE_DURATION} seconds or {MAX_PACKETS} packets)...")

    try:
        packets = capture_packets(
            interface,
            duration=CAPTURE_DURATION,
            max_packets=MAX_PACKETS
        )

    except RuntimeError as error:
        print(f"\nCapture error: {error}")
        return

    print("\nTotal Packets Captured:", len(packets))

    print("\nFirst 20 packets:")
    for packet in packets[:20]:
        print(packet.summary())


if __name__ == "__main__":
    main()
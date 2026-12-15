import csv
import os

from scapy.utils import PcapWriter, PcapReader


class PacketStorage:

    FIELDS = [
        "Timestamp",
        "Source IP",
        "Source IP Type",
        "Destination IP",
        "Destination IP Type",
        "Source MAC",
        "Destination MAC",
        "Source DNS (Reverse Lookup)",
        "Destination DNS (Reverse Lookup)",
        "Source DNS (Observed Domain)",
        "Destination DNS (Observed Domain)",
        "Source Organization",
        "Destination Organization",
        "Source ISP",
        "Destination ISP",
        "Source Country",
        "Destination Country",
        "Protocol",
        "Application",
        "DNS Query Name",
        "Source Port",
        "Destination Port",
        "Packet Size (Bytes)",
        "TCP Flags"
    ]

    # CSV column -> (packet_info key, default value)
    COLUMN_MAP = {
        "Timestamp": ("timestamp", ""),
        "Source IP": ("source_ip", ""),
        "Source IP Type": ("source_ip_type", "Not available"),
        "Destination IP": ("destination_ip", ""),
        "Destination IP Type": ("destination_ip_type", "Not available"),
        "Source MAC": ("source_mac", "N/A"),
        "Destination MAC": ("destination_mac", "N/A"),
        "Source DNS (Reverse Lookup)": ("source_dns", "Not available"),
        "Destination DNS (Reverse Lookup)": ("destination_dns", "Not available"),
        "Source DNS (Observed Domain)": ("source_hostname", "Not mapped"),
        "Destination DNS (Observed Domain)": ("destination_hostname", "Not mapped"),
        "Source Organization": ("source_organization", "Not available"),
        "Destination Organization": (
            "destination_organization", "Not available"
        ),
        "Source ISP": ("source_isp", "Not available"),
        "Destination ISP": ("destination_isp", "Not available"),
        "Source Country": ("source_country", "Not available"),
        "Destination Country": ("destination_country", "Not available"),
        "Protocol": ("protocol", "OTHER"),
        "Application": ("application", "Other"),
        "DNS Query Name": ("dns_query_name", "N/A"),
        "Source Port": ("source_port", "N/A"),
        "Destination Port": ("destination_port", "N/A"),
        "Packet Size (Bytes)": ("packet_size", 0),
        "TCP Flags": ("tcp_flags", "N/A")
    }

    def __init__(
        self,
        csv_path="exports/packets.csv",
        pcap_path="captures/capture.pcap",
        batch_size=50
    ):
        self.csv_path = csv_path
        self.pcap_path = pcap_path
        self.batch_size = batch_size

        self.csv_buffer = []
        self.csv_file = None
        self.pcap_writer = None

        for path in (csv_path, pcap_path):
            os.makedirs(
                os.path.dirname(os.path.abspath(path)),
                exist_ok=True
            )

        self.csv_file = open(
            self.csv_path, "w", newline="", encoding="utf-8-sig"
        )

        try:
            self.csv_writer = csv.DictWriter(
                self.csv_file, fieldnames=self.FIELDS
            )
            self.csv_writer.writeheader()

            self.pcap_writer = PcapWriter(
                self.pcap_path, append=False, sync=False
            )

        except Exception:
            self.csv_file.close()
            raise

    def log_packet(self, packet_info):
        row = {
            column: packet_info.get(key, default)
            for column, (key, default) in self.COLUMN_MAP.items()
        }

        self.csv_buffer.append(row)

        if len(self.csv_buffer) >= self.batch_size:
            self.flush_csv()

    def flush_csv(self):
        if self.csv_buffer and not self.csv_file.closed:
            self.csv_writer.writerows(self.csv_buffer)
            self.csv_file.flush()
            self.csv_buffer.clear()

    def save_packet(self, packet):
        self.pcap_writer.write(packet)

    def close(self):
        try:
            if self.csv_file and not self.csv_file.closed:
                self.flush_csv()
                self.csv_file.close()
        finally:
            if self.pcap_writer is not None:
                self.pcap_writer.close()
                self.pcap_writer = None

    @staticmethod
    def load_pcap(file_path):
        with PcapReader(file_path) as reader:
            return list(reader)
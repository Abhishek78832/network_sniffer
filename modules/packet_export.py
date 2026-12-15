"""Saving and loading captures: CSV, PCAP and the history file list."""

import csv
import os
from datetime import datetime

from scapy.utils import wrpcap

from main import extract_packet_info
from modules.packet_storage import PacketStorage


# Always use the project directory, regardless of where the program is launched.
PROJECT_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

CSV_DIR = os.path.join(PROJECT_DIR, "exports")
PCAP_DIR = os.path.join(PROJECT_DIR, "captures")


def _stamp():
    return datetime.now().strftime("%Y%m%d_%H%M%S_%f")


def format_size(num):
    size = float(num)

    for unit in ("bytes", "KB", "MB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024

    return f"{size:.1f} GB"


def _enrich(info, ip_lookup, dns_tracker, cache):
    """
    Add IP type, DNS, organization, ISP, country and MAC vendor
    for the source and destination IP of one packet.
    `cache` holds one lookup per unique IP for the whole export.
    """
    for side in ("source", "destination"):
        ip = info.get(f"{side}_ip")

        if not ip or ip in ("N/A", ""):
            continue

        if ip not in cache:
            try:
                cache[ip] = ip_lookup.lookup_ip(ip) or {}
            except Exception:
                cache[ip] = {}

        data = cache[ip]

        info[f"{side}_ip_type"] = data.get("ip_type", "Not available")
        info[f"{side}_dns"] = data.get("dns", "Not available")
        info[f"{side}_organization"] = data.get("organization", "Not available")
        info[f"{side}_isp"] = data.get("isp", "Not available")
        info[f"{side}_country"] = data.get("country", "Not available")


        if dns_tracker is not None:
            try:
                info[f"{side}_hostname"] = (
                    dns_tracker.get_hostname(ip) or "Not mapped"
                )
            except Exception:
                pass


def write_csv(packets, folder=None, ip_lookup=None, dns_tracker=None):
    """Export packet information to an Excel-compatible CSV."""

    if folder is None:
        folder = CSV_DIR

    os.makedirs(folder, exist_ok=True)

    path = os.path.join(
        folder,
        f"packets_{_stamp()}.csv"
    )

    # Learn every MAC first so private IPs get a device maker.
    if ip_lookup is not None:
        ip_lookup.learn_macs(packets)

    lookup_cache = {}

    with open(path, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=PacketStorage.FIELDS
        )

        writer.writeheader()

        for packet in packets:
            info = extract_packet_info(packet)

            if ip_lookup is not None:
                _enrich(info, ip_lookup, dns_tracker, lookup_cache)

            row = {
                column: info.get(key, default)
                for column, (key, default)
                in PacketStorage.COLUMN_MAP.items()
            }

            writer.writerow(row)

    return os.path.abspath(path)


def write_pcap(packets, folder=None):
    """Save raw packets to a PCAP file."""

    if folder is None:
        folder = PCAP_DIR

    os.makedirs(folder, exist_ok=True)

    path = os.path.join(
        folder,
        f"capture_{_stamp()}.pcap"
    )

    wrpcap(path, packets)

    return os.path.abspath(path)


def load_pcap(path):
    return PacketStorage.load_pcap(path)


def _csv_row_count(path):
    try:
        with open(
            path,
            encoding="utf-8-sig",
            newline=""
        ) as file:
            return max(sum(1 for _ in file) - 1, 0)

    except OSError:
        return "?"


def list_saved_files():
    """Find all CSV and PCAP files inside the project's save folders."""

    rows = []

    folders = [
        (CSV_DIR, "CSV"),
        (PCAP_DIR, "PCAP")
    ]

    for folder, kind in folders:

        os.makedirs(folder, exist_ok=True)

        try:
            filenames = os.listdir(folder)
        except OSError:
            continue

        for name in filenames:

            path = os.path.join(folder, name)

            if not os.path.isfile(path):
                continue

            if not name.lower().endswith((".csv", ".pcap")):
                continue

            try:
                stat = os.stat(path)

                rows.append({
                    "name": name,
                    "type": kind,
                    "path": os.path.abspath(path),
                    "date": datetime.fromtimestamp(
                        stat.st_mtime
                    ).strftime("%Y-%m-%d %H:%M:%S"),
                    "size": format_size(stat.st_size),
                    "count": (
                        _csv_row_count(path)
                        if kind == "CSV"
                        else "Open to view"
                    )
                })

            except OSError:
                continue

    rows.sort(
        key=lambda row: row["date"],
        reverse=True
    )

    return rows


def delete_file(path):
    os.remove(path)
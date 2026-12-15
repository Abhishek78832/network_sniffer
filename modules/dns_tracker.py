
import ipaddress
from scapy.layers.dns import DNS


class DNSTracker:

    def __init__(self):
        # IP address -> set of domain names
        self.ip_to_domains = {}

    @staticmethod
    def decode_name(name):
        if not name:
            return ""

        if isinstance(name, bytes):
            name = name.decode("utf-8", errors="ignore")

        return str(name).rstrip(".").lower()

    @staticmethod
    def _answers(dns):
        """Safely walk the DNS answer-record chain."""
        record = dns.an
        seen = set()

        for _ in range(int(dns.ancount or 0)):
            if record is None or not hasattr(record, "rrname"):
                break

            if id(record) in seen:
                break

            seen.add(id(record))
            yield record
            record = record.payload

    def process_packet(self, packet):
        if DNS not in packet:
            return

        dns = packet[DNS]

        # Only DNS responses contain resolved answers.
        if dns.qr != 1 or not dns.ancount:
            return

        query_name = ""
        if dns.qd is not None and hasattr(dns.qd, "qname"):
            query_name = self.decode_name(dns.qd.qname)

        ip_records = {}
        cname_records = {}

        for record in self._answers(dns):
            record_type = int(record.type)
            owner = self.decode_name(record.rrname)
            value = record.rdata

            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="ignore")

            value = str(value).rstrip(".")

            if record_type in (1, 28):
                try:
                    resolved_ip = str(ipaddress.ip_address(value))
                except ValueError:
                    continue

                ip_records.setdefault(owner, set()).add(resolved_ip)

            elif record_type == 5:
                target = self.decode_name(value)
                if owner and target:
                    cname_records[owner] = target

        # Resolve CNAME chains, for example:
        # alias.example.com -> real.example.com -> 1.2.3.4
        for owner, addresses in ip_records.items():
            names = {owner}

            if query_name:
                names.add(query_name)

            for alias, target in cname_records.items():
                current = target
                visited = set()

                while current and current not in visited:
                    visited.add(current)

                    if current == owner:
                        names.add(alias)
                        break

                    current = cname_records.get(current)

            for resolved_ip in addresses:
                self.ip_to_domains.setdefault(
                    resolved_ip, set()
                ).update(name for name in names if name)

        # Also map a query name directly when its answer owner
        # is the query name.
        if query_name:
            for owner, addresses in ip_records.items():
                if owner == query_name:
                    for resolved_ip in addresses:
                        self.ip_to_domains.setdefault(
                            resolved_ip, set()
                        ).add(query_name)

    def build_mapping(self, packets):
        print("\n========== DNS TRACKING ==========")

        dns_count = 0

        for packet in packets:
            if DNS in packet:
                dns_count += 1
                self.process_packet(packet)

        print("DNS Packets Found:", dns_count)
        print("Mapped IP Addresses:", len(self.ip_to_domains))

    def get_hostname(self, ip):
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return "Invalid IP"

        domains = self.ip_to_domains.get(ip)

        if not domains:
            return "Not mapped (DNS response not captured)"

        return " | ".join(sorted(domains)[:3])

    def display_mappings(self):
        print("\n========== DNS IP MAPPINGS ==========")

        for ip, domains in self.ip_to_domains.items():
            print("\nIP Address:", ip)
            print("Domain Names:", ", ".join(sorted(domains)))
    
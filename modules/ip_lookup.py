import socket
import ipaddress
import json
import threading
from urllib.request import urlopen
from urllib.error import URLError

from scapy.all import conf, Ether, ARP, IP, IPv6


def _reverse_dns(ip, timeout=2.0):
    """
    socket.gethostbyaddr() has no timeout and can block for many
    seconds. Run it in a daemon thread and give up after `timeout`.
    """
    result = []

    def worker():
        try:
            result.append(socket.gethostbyaddr(ip)[0])
        except (socket.herror, socket.gaierror, OSError):
            pass

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout)

    return result[0] if result else None


def _mac_vendor(mac):
    """Return the device maker for a MAC address (e.g. 'Intel Corporate')."""
    if not mac:
        return "MAC not captured"

    mac = str(mac).lower()

    try:
        first_byte = int(mac.split(":")[0], 16)
    except ValueError:
        return "Unknown vendor"

    if first_byte & 0x02:
        return "Randomized MAC (maker hidden)"

    try:
        vendor = conf.manufdb._get_manuf(mac)
    except Exception:
        return f"Unknown vendor ({mac[:8]})"

    if not vendor or vendor.lower() == mac:
        return f"Unknown vendor ({mac[:8]})"

    return vendor


class IPLookup:
    """
    Describes an IP address.

    Private IP (e.g. 192.168.1.5):
        IP type = Private IP, ISP = Local Network,
        Country = Not applicable, Organization = Private Network,
        DNS = hostname if available, MAC vendor = Intel / Realtek ...

    Public IP (e.g. 8.8.8.8):
        IP type = Public IP, ISP / Country / Organization from ip-api,
        DNS = reverse DNS hostname,
        MAC vendor = usually not available remotely.
    """

    def __init__(self, my_ip=None, my_mac=None):
        self.cache = {}
        self.private_dns_cache = {}
        self.public_lookup_count = 0
        self.max_public_lookups = 40

        self.my_ip = my_ip
        self.my_mac = my_mac
        self.my_hostname = socket.gethostname()
        self.mac_map = {}

        self.local_macs = {}
        for iface in conf.ifaces.values():
            if getattr(iface, "ip", None) and getattr(iface, "mac", None):
                self.local_macs[iface.ip] = iface.mac

        if my_ip and my_mac:
            self.local_macs[my_ip] = my_mac

        try:
            self.gateway = conf.route.route("0.0.0.0")[2]
        except Exception:
            self.gateway = None

    # ---------- MAC learning ----------

    def learn_macs(self, packets):
        """Remember which MAC address each IP used (for device maker)."""
        for packet in packets:
            if Ether not in packet:
                continue

            if IP in packet:
                self.mac_map.setdefault(packet[IP].src, packet[Ether].src)
            elif IPv6 in packet:
                self.mac_map.setdefault(packet[IPv6].src, packet[Ether].src)
            elif ARP in packet:
                self.mac_map.setdefault(packet[ARP].psrc, packet[ARP].hwsrc)

    # ---------- helpers ----------

    @staticmethod
    def _fill(result, ip_type, dns, org, isp, country, mac_vendor):
        result.update({
            "ip_type": ip_type,
            "dns": dns,
            "organization": org,
            "isp": isp,
            "country": country,
            "mac_vendor": mac_vendor,
        })

    # ---------- private IP ----------

    def _lookup_private(self, ip, result):
        """Fill a private IP. Returns True if the result is safe to cache."""
        mac = self.local_macs.get(ip) or self.mac_map.get(ip)
        vendor = _mac_vendor(mac)

        if ip == self.my_ip or ip in self.local_macs:
            hostname = self.my_hostname
        else:
            if ip not in self.private_dns_cache:
                self.private_dns_cache[ip] = _reverse_dns(ip)
            hostname = self.private_dns_cache[ip] or "Not available"

        self._fill(
            result,
            ip_type="Private IP",
            dns=hostname,
            org="Private Network",
            isp="Local Network",
            country="Not applicable",
            mac_vendor=vendor,
        )

        # Do not cache until the MAC is known, otherwise the vendor
        # would stay "MAC not captured" for the whole session.
        return mac is not None

    # ---------- public IP ----------

    def _lookup_public(self, ip, result):
        """Fill a public IP. Returns True if the result is safe to cache."""
        hostname = _reverse_dns(ip) or "Not available"

        self._fill(
            result,
            ip_type="Public IP",
            dns=hostname,
            org="Not available",
            isp="Not available",
            country="Not available",
            mac_vendor="Usually not available remotely",
        )

        if self.public_lookup_count >= self.max_public_lookups:
            for key in ("organization", "isp", "country"):
                result[key] = "Lookup Limit Reached"
            return False

        url = (
            f"http://ip-api.com/json/{ip}"
            "?fields=status,message,country,org,isp"
        )

        try:
            self.public_lookup_count += 1

            with urlopen(url, timeout=3) as response:
                data = json.loads(response.read().decode("utf-8"))

            if data.get("status") == "success":
                isp = data.get("isp") or "Unknown"
                result["isp"] = isp
                result["organization"] = data.get("org") or isp
                result["country"] = data.get("country") or "Unknown"
                return True

            for key in ("organization", "isp", "country"):
                result[key] = "Lookup Failed"
            return True

        except (URLError, TimeoutError, OSError, ValueError):
            for key in ("organization", "isp", "country"):
                result[key] = "Lookup Unavailable"
            return False  # network problem: allow a retry later

    # ---------- main entry ----------

    def lookup_ip(self, ip):
        if ip in self.cache:
            return self.cache[ip]

        result = {
            "ip_type": "Not available",
            "dns": "Not available",
            "organization": "Not available",
            "isp": "Not available",
            "country": "Not available",
            "mac_vendor": "Not available",
        }

        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            result["dns"] = "Not applicable"
            self.cache[ip] = result
            return result

        cacheable = True

        if address.is_loopback:
            self._fill(result, "Loopback", "localhost", "Localhost",
                       "Localhost", "Local", "Not applicable")
        elif address.is_multicast:
            self._fill(result, "Multicast", "Multicast", "Multicast",
                       "Multicast", "N/A", "Not applicable")
        elif address.is_private:
            cacheable = self._lookup_private(ip, result)
        elif not address.is_global:
            self._fill(result, "Reserved IP", "Reserved", "Reserved",
                       "Reserved", "N/A", "Not applicable")
        else:
            cacheable = self._lookup_public(ip, result)

        if cacheable:
            self.cache[ip] = result

        return result
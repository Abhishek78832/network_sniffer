from scapy.all import conf


def _has_ipv4(iface):
    ip = getattr(iface, "ip", None)
    return bool(ip) and ip not in ("0.0.0.0", "N/A")


def get_interfaces():
    """Return all interfaces, those with an IPv4 address first."""
    interfaces = list(conf.ifaces.values())

    interfaces.sort(
        key=lambda i: (
            not _has_ipv4(i),
            str(getattr(i, "description", "") or i.name).lower()
        )
    )

    return interfaces


def list_interfaces():

    interfaces = get_interfaces()

    if not interfaces:
        print("No network interfaces found.")
        return []

    print("\n========== AVAILABLE NETWORK INTERFACES ==========\n")

    for index, iface in enumerate(interfaces, start=1):

        status = "ACTIVE (has IPv4)" if _has_ipv4(iface) else "no IPv4 address"

        print(f"[{index}] {iface.name}   <{status}>")
        print(f"    Description : {getattr(iface, 'description', 'N/A')}")
        print(f"    IP Address  : {getattr(iface, 'ip', None) or 'N/A'}")
        print(f"    MAC Address : {getattr(iface, 'mac', None) or 'N/A'}")
        print("-" * 55)

    return interfaces


def choose_interface(interfaces):

    if not interfaces:
        return None

    while True:

        try:
            raw = input(
                f"\nSelect interface number (1-{len(interfaces)}), "
                "or 'q' to quit: "
            ).strip()

        except (EOFError, KeyboardInterrupt):
            print("\nSelection cancelled.")
            return None

        if raw.lower() in ("q", "quit", "exit"):
            return None

        if not raw.isdigit():
            print("Please enter a valid number.")
            continue

        choice = int(raw)

        if 1 <= choice <= len(interfaces):

            selected = interfaces[choice - 1]

            print("\nSelected Interface:")
            print(f"Name        : {selected.name}")
            print(
                f"Description : "
                f"{getattr(selected, 'description', 'N/A')}"
            )
            print(f"IP Address  : {getattr(selected, 'ip', None) or 'N/A'}")

            return selected

        print("Invalid selection. Try again.")


def select_interface():
    """List interfaces and let the user choose one. Returns None if cancelled."""
    return choose_interface(list_interfaces())


def main():

    selected_interface = select_interface()

    if selected_interface:
        print("\nInterface selection successful!")


if __name__ == "__main__":
    main()
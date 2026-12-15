"""Runs live capture in a background thread so the GUI never freezes."""
import queue
import threading

from scapy.all import AsyncSniffer


class CaptureService:

    def __init__(self):
        # items: ("packet", pkt) | ("error", msg) | ("stopped", None)
        self.events = queue.Queue()
        self._thread = None
        self._stop = threading.Event()

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def start(self, interface, bpf_filter=None):
        if self.running:
            raise RuntimeError("Capture is already running.")
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, args=(interface, bpf_filter), daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop.set()

    def drain(self, limit=500):
        """Return queued events without blocking. Called from the GUI thread."""
        items = []
        try:
            while len(items) < limit:
                items.append(self.events.get_nowait())
        except queue.Empty:
            pass
        return items

    # ----- runs in the background thread -----

    def _run(self, interface, bpf_filter):
        sniffer = None
        try:
            # AsyncSniffer runs in its own thread and can be stopped at any time,
            # even when no packets are arriving.
            sniffer = AsyncSniffer(
                iface=interface,
                filter=bpf_filter or None,
                prn=lambda pkt: self.events.put(("packet", pkt)),
                store=False,
            )
            sniffer.start()

            # Wait until Stop is pressed or the sniffer stops on its own
            while not self._stop.is_set() and sniffer.running:
                self._stop.wait(0.2)

            if not self._stop.is_set():
                self.events.put((
                    "error",
                    "Capture stopped unexpectedly. Check that the interface is "
                    "active, Npcap is installed, and the terminal is running as Administrator.",
                ))

        except PermissionError:
            self.events.put((
                "error",
                "Permission denied. Run the program as Administrator (Windows) "
                "or with sudo (Linux/macOS).",
            ))
        except OSError as error:
            self.events.put((
                "error",
                f"Could not capture on this interface: {error}\n"
                "Check that Npcap (Windows) / libpcap (Linux/macOS) is installed.",
            ))
        except Exception as error:
            self.events.put(("error", f"Capture failed: {error}"))
        finally:
            if sniffer is not None and sniffer.running:
                sniffer.stop()
            self.events.put(("stopped", None))
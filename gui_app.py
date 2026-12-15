"""
Network Sniffer - customtkinter + matplotlib + scapy.
Run from the project root: python gui_app.py
"""
import ipaddress
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

import customtkinter as ctk
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

from interface_picker import get_interfaces
from modules.capture_service import CaptureService
from modules.dns_tracker import DNSTracker
from modules.ip_lookup import IPLookup
from modules.packet_details import table_row
from modules.packet_export import (
    write_csv, write_pcap, load_pcap, list_saved_files, delete_file,
    format_size, PCAP_DIR,
)
from modules.packet_filter import filter_packets
from modules.packet_statistics import calculate_statistics
from modules.packet_inspector import build_details, lookup_hosts, format_text

PACKETS_PER_PAGE = 100
STATS_INTERVAL = 1.0
POLL_MS = 200
TRANSITION_MS = 180
SLIDE_MS = 16
INDICATOR_STEPS = 10

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ---------- theme ----------
BG = "#0a1020"
SIDEBAR = "#0c1428"
PANEL = "#121c33"
PANEL_ALT = "#18243f"
BORDER = "#1f2d4d"
NAV_ACTIVE = "#17294d"
HOVER = "#243457"
TEXT = "#e6edf7"
MUTED = "#8593ad"
ACCENT = "#2f7cf6"
ACCENT_HOVER = "#1f63d6"
GREEN = "#22c55e"
GREEN_DIM = "#14532d"
RED = "#dc2626"
RED_HOVER = "#b91c1c"
PURPLE = "#8b5cf6"
ORANGE = "#f97316"
GREY = "#64748b"
SLATE = "#334155"
FONT = "Segoe UI"
MONO = "Consolas"

PROTO_COLORS = {
    "TCP": ACCENT,
    "UDP": PURPLE,
    "ICMP": ORANGE,
    "ARP": GREEN,
    "Other": GREY,
}
SCREEN_ORDER = ["dashboard", "details", "history"]


def font(size=12, bold=False):
    return ctk.CTkFont(
        family=FONT,
        size=size,
        weight="bold" if bold else "normal"
    )


def short_number(n):
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(n)


def ease_out(t):
    return 1 - (1 - t) ** 3


def open_path(path):
    if sys.platform.startswith("win"):
        os.startfile(path)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])


def button(parent, text, command, color=PANEL_ALT, hover=HOVER, width=None):
    kwargs = {}
    if width:
        kwargs["width"] = width

    return ctk.CTkButton(
        parent,
        text=text,
        command=command,
        fg_color=color,
        hover_color=hover,
        text_color=TEXT,
        font=font(12, True),
        corner_radius=8,
        height=36,
        **kwargs
    )


def label(parent, text, size=12, color=TEXT, bold=False):
    return ctk.CTkLabel(
        parent,
        text=text,
        font=font(size, bold),
        text_color=color
    )


# =====================================================
# REUSABLE WIDGETS
# =====================================================

class StatCard(ctk.CTkFrame):
    """Card with a title, a count-up number and a subtitle."""

    def __init__(self, parent, title, color):
        super().__init__(
            parent,
            fg_color=PANEL,
            corner_radius=14,
            border_width=1,
            border_color=color
        )

        label(self, title, size=12, color=MUTED).pack(
            anchor="w", padx=18, pady=(14, 0)
        )

        self.value = label(self, "0", size=30, color=color, bold=True)
        self.value.pack(anchor="w", padx=18)

        self.sub = label(self, "", size=11, color=MUTED)
        self.sub.pack(anchor="w", padx=18, pady=(0, 14))

        self._shown = 0
        self._job = None

    def set(self, number, sub):
        self.sub.configure(text=sub)

        if self._job is not None:
            self.after_cancel(self._job)
            self._job = None

        if number == self._shown:
            self.value.configure(text=f"{number:,}")
            return

        self._tween(self._shown, number, 0)

    def _tween(self, start, end, step, steps=8):
        t = (step + 1) / steps
        value = round(start + (end - start) * ease_out(t))

        self._shown = value
        self.value.configure(text=f"{value:,}")

        if step + 1 < steps:
            self._job = self.after(
                22,
                lambda: self._tween(start, end, step + 1, steps)
            )
        else:
            self._job = None


class ProtocolChart(ctk.CTkFrame):
    """Matplotlib donut with a legend of protocol percentages."""

    ORDER = ("TCP", "UDP", "ICMP", "ARP", "Other")

    def __init__(self, parent):
        super().__init__(
            parent,
            fg_color=PANEL,
            corner_radius=14,
            border_width=1,
            border_color=BORDER
        )

        label(self, "Protocol Distribution", size=15, bold=True).pack(
            anchor="w", padx=18, pady=(14, 6)
        )

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self.figure = Figure(
            figsize=(2.8, 2.8),
            dpi=100,
            facecolor=PANEL
        )

        self.axes = self.figure.add_subplot(111)
        self.canvas = FigureCanvasTkAgg(self.figure, master=body)

        self.canvas.get_tk_widget().configure(
            bg=PANEL,
            highlightthickness=0
        )
        self.canvas.get_tk_widget().pack(side="left")

        legend = ctk.CTkFrame(body, fg_color="transparent")
        legend.pack(side="left", padx=(18, 0))

        self.pct = {}

        for name in self.ORDER:
            row = ctk.CTkFrame(legend, fg_color="transparent")
            row.pack(fill="x", pady=5)

            ctk.CTkLabel(
                row,
                text="\u25CF",
                text_color=PROTO_COLORS[name],
                font=font(14)
            ).pack(side="left")

            ctk.CTkLabel(
                row,
                text=name,
                text_color=TEXT,
                font=font(12),
                width=70,
                anchor="w"
            ).pack(side="left", padx=(6, 0))

            value = ctk.CTkLabel(
                row,
                text="0.0%",
                text_color=MUTED,
                font=font(12, True)
            )
            value.pack(side="right")

            self.pct[name] = value

        self.refresh_data({})

    def refresh_data(self, counts):
        total = sum(counts.get(name, 0) for name in self.ORDER)

        ax = self.axes
        ax.clear()
        ax.set_facecolor(PANEL)

        wedge = {
            "width": 0.32,
            "edgecolor": PANEL,
            "linewidth": 2
        }

        if total:
            values = [
                (counts.get(n, 0), PROTO_COLORS[n])
                for n in self.ORDER
            ]
            values = [(v, c) for v, c in values if v]

            ax.pie(
                [v for v, _ in values],
                colors=[c for _, c in values],
                startangle=90,
                counterclock=False,
                wedgeprops=wedge
            )
        else:
            ax.pie(
                [1],
                colors=[PANEL_ALT],
                startangle=90,
                counterclock=False,
                wedgeprops=wedge
            )

        ax.text(
            0, 0.08,
            short_number(total),
            ha="center",
            va="center",
            color=TEXT,
            fontsize=16,
            fontweight="bold"
        )

        ax.text(
            0, -0.2,
            "Total",
            ha="center",
            va="center",
            color=MUTED,
            fontsize=9
        )

        ax.set_aspect("equal")
        self.canvas.draw_idle()

        for name in self.ORDER:
            pct = counts.get(name, 0) / total * 100 if total else 0.0
            self.pct[name].configure(text=f"{pct:.1f}%")


# =====================================================
# SCREEN 1: DASHBOARD
# =====================================================

class DashboardScreen(ctk.CTkFrame):

    PROTOCOLS = ["All", "TCP", "UDP", "ICMP", "ARP"]

    COLUMNS = [
        ("no", "#", 70),
        ("time", "Time", 160),
        ("src", "Source IP", 160),
        ("dst", "Destination IP", 160),
        ("proto", "Protocol", 90),
        ("sport", "Source Port", 100),
        ("dport", "Destination Port", 130),
        ("size", "Size", 90),
        ("flags", "TCP Flags", 120),
    ]

    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG, corner_radius=0)

        self.app = app
        self.paused = False
        self.current_page = 0
        self.matching_indices = []
        self.started_at = None
        self._live = False
        self.iface_map = {}

        self._build()
        self.refresh_interfaces()
        self.update_stats()

    # ---------- layout ----------

    def _build(self):
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, minsize=380)
        self.rowconfigure(4, weight=1)

        bar = ctk.CTkFrame(
            self,
            fg_color=PANEL,
            corner_radius=12,
            border_width=1,
            border_color=BORDER
        )
        bar.grid(row=0, column=0, columnspan=2, sticky="ew")

        label(bar, "Network Interface:", color=MUTED).pack(
            side="left", padx=(16, 8), pady=12
        )

        self.iface_menu = ctk.CTkOptionMenu(
            bar,
            values=["Loading..."],
            width=440,
            height=34,
            command=lambda _choice: self._show_iface_info(),
            fg_color=PANEL_ALT,
            button_color=ACCENT,
            button_hover_color=ACCENT_HOVER,
            dropdown_fg_color=PANEL_ALT,
            dropdown_hover_color=HOVER,
            text_color=TEXT,
            font=font(12),
            dropdown_font=font(12)
        )
        self.iface_menu.pack(side="left", padx=(0, 18))

        self.ip_label = label(bar, "IP Address: N/A")
        self.ip_label.pack(side="left", padx=(0, 22))

        self.status_dot = ctk.CTkLabel(
            bar,
            text="\u25CF",
            text_color=GREY,
            font=font(14)
        )
        self.status_dot.pack(side="left")

        self.status_label = label(bar, "Stopped", bold=True)
        self.status_label.pack(side="left", padx=(4, 10))

        self.timer_label = label(bar, "00:00:00", color=MUTED)
        self.timer_label.pack(side="left")

        button(
            bar,
            "Capture History",
            lambda: self.app.show("history"),
            color=ACCENT,
            hover=ACCENT_HOVER
        ).pack(side="right", padx=14)

        controls = ctk.CTkFrame(self, fg_color="transparent")
        controls.grid(
            row=1,
            column=0,
            columnspan=2,
            sticky="w",
            pady=12
        )

        self.start_btn = button(
            controls,
            "\u25B6  Start Capture",
            self.start_capture,
            color=ACCENT,
            hover=ACCENT_HOVER,
            width=170
        )

        self.stop_btn = button(
            controls,
            "\u25A0  Stop Capture",
            self.stop_capture,
            color=RED,
            hover=RED_HOVER,
            width=160
        )

        self.pause_btn = button(
            controls,
            "\u275A\u275A  Pause Display",
            self.toggle_pause,
            width=170
        )

        self.clear_btn = button(
            controls,
            "Clear",
            self.clear_all,
            color=SLATE,
            width=110
        )

        self.refresh_btn = button(
            controls,
            "Refresh Interfaces",
            self.refresh_interfaces,
            width=170
        )

        for btn in (
            self.start_btn,
            self.stop_btn,
            self.pause_btn,
            self.clear_btn,
            self.refresh_btn
        ):
            btn.pack(side="left", padx=(0, 8))

        self.stop_btn.configure(state="disabled")

        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.grid(row=2, column=0, sticky="ew")

        for col in range(4):
            cards.columnconfigure(col, weight=1)

        self.cards = {
            "total": StatCard(cards, "Total Packets", GREEN),
            "tcp": StatCard(cards, "TCP Packets", ACCENT),
            "udp": StatCard(cards, "UDP Packets", PURPLE),
            "icmp": StatCard(cards, "ICMP Packets", ORANGE),
        }

        for col, card in enumerate(self.cards.values()):
            card.grid(
                row=0,
                column=col,
                sticky="nsew",
                padx=6
            )

        self.chart = ProtocolChart(self)
        self.chart.grid(
            row=2,
            column=1,
            rowspan=2,
            sticky="nsew",
            padx=(16, 0),
            pady=(0, 12)
        )

        filt = ctk.CTkFrame(
            self,
            fg_color=PANEL,
            corner_radius=14,
            border_width=1,
            border_color=BORDER
        )
        filt.grid(row=3, column=0, sticky="ew")

        for col in range(1, 5):
            filt.columnconfigure(col, weight=1)

        label(filt, "Filters", size=14, bold=True).grid(
            row=0,
            column=0,
            columnspan=6,
            sticky="w",
            padx=16,
            pady=(12, 6)
        )

        headers = [
            "Protocol",
            "Source IP",
            "Destination IP",
            "Port",
            "BPF Filter"
        ]

        for col, text in enumerate(headers):
            label(filt, text, size=11, color=MUTED).grid(
                row=1,
                column=col,
                sticky="w",
                padx=(16 if col == 0 else 10, 0)
            )

        self.proto_menu = ctk.CTkOptionMenu(
            filt,
            values=self.PROTOCOLS,
            width=110,
            height=34,
            fg_color=PANEL_ALT,
            button_color=ACCENT,
            button_hover_color=ACCENT_HOVER,
            dropdown_fg_color=PANEL_ALT,
            dropdown_hover_color=HOVER,
            text_color=TEXT,
            font=font(12),
            dropdown_font=font(12)
        )
        self.proto_menu.set("All")
        self.proto_menu.grid(
            row=2,
            column=0,
            sticky="w",
            padx=(16, 0),
            pady=(0, 12)
        )

        self.src_entry = self._entry(filt, "e.g. 192.168.1.1")
        self.src_entry.grid(
            row=2, column=1, sticky="ew",
            padx=10, pady=(0, 12)
        )

        self.dst_entry = self._entry(filt, "e.g. 8.8.8.8")
        self.dst_entry.grid(
            row=2, column=2, sticky="ew",
            padx=10, pady=(0, 12)
        )

        self.port_entry = self._entry(filt, "e.g. 443")
        self.port_entry.grid(
            row=2, column=3, sticky="ew",
            padx=10, pady=(0, 12)
        )

        self.bpf_entry = self._entry(filt, "e.g. tcp port 443")
        self.bpf_entry.grid(
            row=2, column=4, sticky="ew",
            padx=10, pady=(0, 12)
        )

        filter_buttons = ctk.CTkFrame(
            filt,
            fg_color="transparent"
        )
        filter_buttons.grid(
            row=2,
            column=5,
            sticky="e",
            padx=(0, 16),
            pady=(0, 12)
        )

        button(
            filter_buttons,
            "Apply Filter",
            self.apply_filter,
            color=ACCENT,
            hover=ACCENT_HOVER
        ).pack(side="left", padx=(0, 6))

        button(
            filter_buttons,
            "Clear Filter",
            self.clear_filter
        ).pack(side="left")

        table_frame = tk.Frame(self, bg=BG)
        table_frame.grid(
            row=4,
            column=0,
            columnspan=2,
            sticky="nsew",
            pady=(12, 0)
        )

        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.tree = ttk.Treeview(
            table_frame,
            columns=[c[0] for c in self.COLUMNS],
            show="headings",
            selectmode="browse",
            style="Dark.Treeview"
        )

        for key, heading, width in self.COLUMNS:
            self.tree.heading(key, text=heading)
            self.tree.column(key, width=width, anchor="w")

        for proto, color in PROTO_COLORS.items():
            self.tree.tag_configure(proto, foreground=color)

        self.tree.grid(row=0, column=0, sticky="nsew")
        self.tree.bind("<Double-1>", self._on_double_click)

        vsb = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.tree.yview
        )

        hsb = ttk.Scrollbar(
            table_frame,
            orient="horizontal",
            command=self.tree.xview
        )

        self.tree.configure(
            yscrollcommand=vsb.set,
            xscrollcommand=hsb.set
        )

        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        # Horizontal page selector
        self.page_bar = ctk.CTkScrollableFrame(
            self,
            orientation="horizontal",
            height=48,
            fg_color=PANEL,
            corner_radius=10,
            scrollbar_button_color=PANEL_ALT,
            scrollbar_button_hover_color=HOVER
        )

        self.page_bar.grid(
            row=5,
            column=0,
            columnspan=2,
            sticky="ew",
            pady=(10, 0)
        )

        export = ctk.CTkFrame(self, fg_color="transparent")
        export.grid(
            row=6,
            column=0,
            columnspan=2,
            sticky="ew",
            pady=(10, 0)
        )

        label(export, "Export:", color=MUTED).pack(
            side="left", padx=(0, 10)
        )

        button(
            export,
            "Export CSV",
            self.export_csv,
            color="#166534",
            hover="#14532d"
        ).pack(side="left", padx=(0, 8))

        button(
            export,
            "Save PCAP",
            self.save_pcap,
            color="#4c1d95",
            hover="#3b1575"
        ).pack(side="left")

        self.showing_label = label(
            export,
            "",
            size=11,
            color=MUTED
        )
        self.showing_label.pack(side="right")

    def _entry(self, parent, placeholder):
        return ctk.CTkEntry(
            parent,
            placeholder_text=placeholder,
            height=34,
            fg_color=PANEL_ALT,
            border_color=BORDER,
            text_color=TEXT,
            placeholder_text_color=GREY,
            font=font(12),
            corner_radius=8
        )

    # ---------- status and timer ----------

    def set_status(self, text, color):
        self.status_label.configure(text=text)
        self.status_dot.configure(text_color=color)

    def restore_status(self):
        if self.app.service.running:
            self.set_status("Capturing", GREEN)
        else:
            self.set_status("Stopped", GREY)

    def tick(self):
        """Runs every poll cycle: keeps the timer going and pulses the live dot."""
        if self.started_at and self.app.service.running:
            elapsed = int(time.time() - self.started_at)

            hours, rest = divmod(elapsed, 3600)
            minutes, seconds = divmod(rest, 60)

            self.timer_label.configure(
                text=f"{hours:02d}:{minutes:02d}:{seconds:02d}"
            )

        if self._live:
            on = int(time.time() * 2) % 2 == 0
            self.status_dot.configure(
                text_color=GREEN if on else GREEN_DIM
            )

    # ---------- interfaces ----------

    def refresh_interfaces(self):
        if self.app.service.running:
            return

        self.iface_map = {}

        for number, iface in enumerate(get_interfaces(), start=1):
            ip = getattr(iface, "ip", None) or "no IP"
            desc = getattr(iface, "description", None) or iface.name

            self.iface_map[
                f"{number}. {desc} ({ip})"
            ] = iface

        values = list(self.iface_map) or ["No interfaces found"]

        self.iface_menu.configure(values=values)
        self.iface_menu.set(values[0])

        self._show_iface_info()

    def _selected_interface(self):
        return self.iface_map.get(self.iface_menu.get())

    def _show_iface_info(self):
        iface = self._selected_interface()
        ip = getattr(iface, "ip", None) if iface else None

        self.ip_label.configure(
            text=f"IP Address: {ip or 'N/A'}"
        )

    # ---------- capture controls ----------

    def set_capture_state(self, running):
        self.start_btn.configure(
            state="disabled" if running else "normal"
        )

        self.stop_btn.configure(
            state="normal" if running else "disabled"
        )

        self.refresh_btn.configure(
            state="disabled" if running else "normal"
        )

    def start_capture(self):
        iface = self._selected_interface()

        if iface is None:
            messagebox.showwarning(
                "No interface",
                "Select a network interface first."
            )
            return

        if self.app.loaded_file:
            if not messagebox.askyesno(
                "Replace loaded capture",
                "A PCAP file is loaded. Starting a live capture will remove it "
                "from view (the file on disk is not changed). Continue?",
            ):
                return

            self.app.reset_packets()

        bpf = self.bpf_entry.get().strip() or None

        try:
            self.app.service.start(iface, bpf)
        except RuntimeError as error:
            messagebox.showerror("Capture", str(error))
            return

        self.started_at = time.time()
        self._live = True

        self.timer_label.configure(text="00:00:00")
        self.set_capture_state(True)
        self.set_status("Capturing", GREEN)

    def stop_capture(self):
        self.app.service.stop()
        self._live = False

        self.stop_btn.configure(state="disabled")
        self.set_status("Stopping", ORANGE)

    def capture_finished(self):
        self.started_at = None
        self._live = False

        self.set_capture_state(False)
        self.set_status("Stopped", GREY)

    def toggle_pause(self):
        self.paused = not self.paused

        self.pause_btn.configure(
            text="\u25B6  Resume Display"
            if self.paused
            else "\u275A\u275A  Pause Display"
        )

        if not self.paused:
            self.rebuild_table()

    def clear_all(self):
        """Clear the table and reset the packet count to 0. Saved files are not touched."""
        if self.app.packets and not messagebox.askyesno(
            "Clear",
            "Clear the display and reset the packet count to 0?\n\n"
            "Saved CSV and PCAP files are not deleted. A running capture "
            "keeps going and counts from 0.",
        ):
            return

        self.app.reset_packets()

    # ---------- filters ----------

    def apply_filter(self):
        src = self.src_entry.get().strip() or None
        dst = self.dst_entry.get().strip() or None
        port_text = self.port_entry.get().strip()

        try:
            for address in (src, dst):
                if address:
                    ipaddress.ip_address(address)
        except ValueError:
            messagebox.showwarning(
                "Invalid IP",
                "Enter a valid IPv4 or IPv6 address."
            )
            return

        if port_text and not (
            port_text.isdigit() and 0 < int(port_text) <= 65535
        ):
            messagebox.showwarning(
                "Invalid port",
                "Port must be a number from 1 to 65535."
            )
            return

        self.app.filters = {
            "protocol": self.proto_menu.get().lower(),
            "src_ip": src,
            "dst_ip": dst,
            "port": int(port_text) if port_text else None,
        }

        self.rebuild_table()

    def clear_filter(self):
        self.proto_menu.set("All")

        for entry in (
            self.src_entry,
            self.dst_entry,
            self.port_entry,
            self.bpf_entry
        ):
            entry.delete(0, "end")

        self.app.filters = {
            "protocol": "all",
            "src_ip": None,
            "dst_ip": None,
            "port": None
        }

        self.rebuild_table()

    # ---------- table and 100-packet pagination ----------

    def _matches(self, packet):
        return bool(
            filter_packets([packet], **self.app.filters)
        )

    def _refresh_page_buttons(self):
        for child in self.page_bar.winfo_children():
            child.destroy()

        total = len(self.matching_indices)

        page_count = (
            total + PACKETS_PER_PAGE - 1
        ) // PACKETS_PER_PAGE

        if page_count == 0:
            label(
                self.page_bar,
                "No packet pages yet",
                size=11,
                color=MUTED
            ).pack(side="left", padx=12, pady=8)
            return

        for page in range(page_count):
            first = page * PACKETS_PER_PAGE + 1
            last = min((page + 1) * PACKETS_PER_PAGE, total)

            text = f"{first}–{last}"

            button(
                self.page_bar,
                text,
                lambda selected=page: self.select_page(selected),
                color=ACCENT if page == self.current_page else PANEL_ALT,
                hover=ACCENT_HOVER if page == self.current_page else HOVER,
                width=92
            ).pack(side="left", padx=4, pady=5)

    def select_page(self, page):
        page_count = max(
            1,
            (
                len(self.matching_indices) + PACKETS_PER_PAGE - 1
            ) // PACKETS_PER_PAGE
        )

        self.current_page = max(
            0,
            min(int(page), page_count - 1)
        )

        self._render_page()

    def _render_page(self):
        children = self.tree.get_children()

        if children:
            self.tree.delete(*children)

        start = self.current_page * PACKETS_PER_PAGE

        page_indices = self.matching_indices[
            start:start + PACKETS_PER_PAGE
        ]

        for index in page_indices:
            values = table_row(
                self.app.packets[index],
                index + 1
            )

            protocol = values[4]
            tag = (
                protocol
                if protocol in PROTO_COLORS
                else "Other"
            )

            self.tree.insert(
                "",
                "end",
                iid=str(index),
                values=values,
                tags=(tag,)
            )

        self._refresh_page_buttons()
        self._update_showing()

    def clear_table(self):
        self.matching_indices = []
        self.current_page = 0

        children = self.tree.get_children()

        if children:
            self.tree.delete(*children)

        self._refresh_page_buttons()
        self._update_showing()

    def rebuild_table(self):
        self.matching_indices = [
            i
            for i, packet in enumerate(self.app.packets)
            if self._matches(packet)
        ]

        page_count = max(
            1,
            (
                len(self.matching_indices) + PACKETS_PER_PAGE - 1
            ) // PACKETS_PER_PAGE
        )

        self.current_page = min(
            self.current_page,
            page_count - 1
        )

        self._render_page()

    def on_new_packets(self, start):
        if self.paused:
            return

        # Keep following the newest page while live capture is running.
        # If the user has navigated to an older page, leave that page in place.
        old_page_count = max(
            1,
            (
                len(self.matching_indices) + PACKETS_PER_PAGE - 1
            ) // PACKETS_PER_PAGE
        )

        was_on_last_page = (
            self.current_page == old_page_count - 1
        )

        for index in range(start, len(self.app.packets)):
            if self._matches(self.app.packets[index]):
                self.matching_indices.append(index)

        new_page_count = max(
            1,
            (
                len(self.matching_indices) + PACKETS_PER_PAGE - 1
            ) // PACKETS_PER_PAGE
        )

        if was_on_last_page:
            self.current_page = new_page_count - 1

        self._render_page()

    def _on_double_click(self, event):
        row = self.tree.identify_row(event.y)

        if row:
            self.app.show_details(int(row))

    def _update_showing(self):
        total = len(self.matching_indices)

        if total:
            first = self.current_page * PACKETS_PER_PAGE + 1
            last = min(
                first + PACKETS_PER_PAGE - 1,
                total
            )

            text = (
                f"Showing packets {first:,}–{last:,} "
                f"of {total:,} matching "
                f"({len(self.app.packets):,} captured)"
            )
        else:
            text = (
                f"Showing 0 packets "
                f"({len(self.app.packets):,} captured)"
            )

        self.showing_label.configure(text=text)

    # ---------- statistics ----------

    def update_stats(self):
        stats = calculate_statistics(self.app.packets)

        counts = stats["protocol_count"]
        total = stats["total_packets"]

        tcp = counts.get("TCP", 0)
        udp = counts.get("UDP", 0)
        icmp = counts.get("ICMP", 0)
        arp = counts.get("ARP", 0)
        other = counts.get("Other", 0) + counts.get("ICMPv6", 0)

        def share(n):
            return (
                f"{n / total * 100:.1f}% of traffic"
                if total else "0% of traffic"
            )

        self.cards["total"].set(
            total,
            f"{format_size(stats['total_size'])} captured"
        )

        self.cards["tcp"].set(tcp, share(tcp))
        self.cards["udp"].set(udp, share(udp))
        self.cards["icmp"].set(icmp, share(icmp))

        self.chart.refresh_data({
            "TCP": tcp,
            "UDP": udp,
            "ICMP": icmp,
            "ARP": arp,
            "Other": other,
        })

    # ---------- export ----------

    def export_csv(self):
        if not self.app.packets:
            messagebox.showinfo(
                "Nothing to export",
                "No packets captured yet."
            )
            return

        path = write_csv(
            self.app.packets,
            ip_lookup=self.app.ip_lookup,
            dns_tracker=self.app.dns_tracker
        )

        messagebox.showinfo(
            "CSV saved",
            f"Saved {len(self.app.packets):,} packets to:\n"
            f"{os.path.abspath(path)}"
        )

    def save_pcap(self):
        if not self.app.packets:
            messagebox.showinfo(
                "Nothing to save",
                "No packets captured yet."
            )
            return

        path = write_pcap(self.app.packets)

        messagebox.showinfo(
            "PCAP saved",
            f"Saved to:\n{os.path.abspath(path)}"
        )


# =====================================================
# SCREEN 2: PACKET DETAILS
# =====================================================

class PacketDetailsScreen(ctk.CTkFrame):

    TABS = ["Overview"]

    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG, corner_radius=0)

        self.app = app
        self.packet = None
        self.details = None
        self.host_sections = None
        self.request_id = 0
        self.tab = "Overview"

        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        head = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )
        head.grid(
            row=0,
            column=0,
            sticky="ew",
            pady=(0, 12)
        )

        self.title_label = label(
            head,
            "Packet Details",
            size=22,
            bold=True
        )
        self.title_label.pack(side="left")

        button(
            head,
            "\u2190  Back to Dashboard",
            lambda: app.show("dashboard"),
            color=ACCENT,
            hover=ACCENT_HOVER
        ).pack(side="right")

        self.tabs = ctk.CTkSegmentedButton(
            self,
            values=self.TABS,
            command=self.show_tab,
            font=font(12, True),
            selected_color=ACCENT,
            selected_hover_color=ACCENT_HOVER,
            unselected_color=PANEL_ALT,
            unselected_hover_color=HOVER,
            text_color=TEXT,
            height=36
        )

        self.tabs.grid(
            row=1,
            column=0,
            sticky="w",
            pady=(0, 12)
        )
        self.tabs.set("Overview")

        body = ctk.CTkFrame(
            self,
            fg_color=PANEL,
            corner_radius=14,
            border_width=1,
            border_color=BORDER
        )

        body.grid(
            row=2,
            column=0,
            sticky="nsew"
        )

        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)

        # Two pages share one grid cell.
        self.overview_page = ctk.CTkFrame(
            body,
            fg_color="transparent"
        )

        self.overview_page.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        self.overview_page.rowconfigure(0, weight=1)
        self.overview_page.columnconfigure(0, weight=1)

        self.overview = ctk.CTkScrollableFrame(
            self.overview_page,
            fg_color="transparent"
        )

        self.overview.grid(
            row=0,
            column=0,
            sticky="nsew",
            padx=6,
            pady=6
        )

        self.cards_host = ctk.CTkFrame(
            self.overview,
            fg_color="transparent"
        )

        self.cards_host.pack(fill="x")

        self.text_page = ctk.CTkFrame(
            body,
            fg_color="transparent"
        )

        self.text_page.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        self.text_page.rowconfigure(0, weight=1)
        self.text_page.columnconfigure(0, weight=1)

        self.text = ctk.CTkTextbox(
            self.text_page,
            font=ctk.CTkFont(family=MONO, size=13),
            fg_color=PANEL,
            text_color=TEXT,
            wrap="none",
            corner_radius=10
        )

        self.text.grid(
            row=0,
            column=0,
            sticky="nsew",
            padx=6,
            pady=6
        )

        self.text.configure(state="disabled")
        self.overview_page.tkraise()

        bottom = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )

        bottom.grid(
            row=3,
            column=0,
            sticky="w",
            pady=(14, 0)
        )

        button(
            bottom,
            "Copy Source IP",
            lambda: self._copy_ip("source_ip"),
            color=ACCENT,
            hover=ACCENT_HOVER
        ).pack(side="left", padx=(0, 8))

        button(
            bottom,
            "Copy Destination IP",
            lambda: self._copy_ip("destination_ip"),
            color=ACCENT,
            hover=ACCENT_HOVER
        ).pack(side="left", padx=(0, 8))

        button(
            bottom,
            "Copy Packet Data",
            self._copy_packet,
            color="#4338ca",
            hover="#3730a3"
        ).pack(side="left", padx=(0, 8))

        button(
            bottom,
            "Export Packet",
            self.export,
            color="#166534",
            hover="#14532d"
        ).pack(side="left")

    # ---------- loading ----------

    def show_packet(self, packet, number):
        self.packet = packet
        self.host_sections = None
        self.request_id += 1

        self.title_label.configure(
            text=f"Packet Details  -  #{number}"
        )

        self.tabs.set("Overview")
        self.tab = "Overview"

        try:
            self.details = build_details(packet, number)
        except Exception as error:
            self.details = None
            self._show_message(
                f"Could not decode this packet: {error}"
            )
            self.show_tab("Overview")
            return

        self.render()
        self.show_tab("Overview")

        self.app.start_host_lookup(
            packet,
            self.request_id
        )

    def on_host_result(self, request_id, sections):
        if request_id != self.request_id or self.details is None:
            return

        if self.app._pending is not None:
            self.after(
                60,
                lambda: self.on_host_result(request_id, sections)
            )
            return

        self.host_sections = sections
        self.render()

    # ---------- rendering ----------

    def _clear_cards(self):
        for child in self.cards_host.winfo_children():
            child.destroy()

    def _show_message(self, text):
        self._clear_cards()
        self._card(
            "Packet Details",
            [("Status", text)]
        )

    def render(self):
        if self.details is None:
            return

        self._clear_cards()

        sections = list(self.details["sections"])

        if self.host_sections is None:
            sections.append((
                "Organization, ISP and DNS",
                [(
                    "Status",
                    "Looking up... (may take a few seconds)"
                )]
            ))
        else:
            sections.extend(self.host_sections)

        for title, rows in sections:
            self._card(title, rows)

        if self.tab == "Overview":
            self.overview_page.tkraise()

    def _card(self, title, rows):
        card = ctk.CTkFrame(
            self.cards_host,
            fg_color=PANEL_ALT,
            corner_radius=12
        )

        card.pack(
            fill="x",
            padx=4,
            pady=(0, 12)
        )

        label(
            card,
            title,
            size=17,
            color=ACCENT,
            bold=True
        ).pack(
            anchor="w",
            padx=18,
            pady=(14, 8)
        )

        grid = ctk.CTkFrame(
            card,
            fg_color="transparent"
        )

        grid.pack(
            fill="x",
            padx=18,
            pady=(0, 14)
        )

        grid.columnconfigure(1, weight=1)

        for row, (name, value) in enumerate(rows):
            ctk.CTkLabel(
                grid,
                text=name,
                font=font(13),
                text_color=MUTED,
                anchor="w",
                width=260
            ).grid(
                row=row,
                column=0,
                sticky="nw",
                pady=3
            )

            ctk.CTkLabel(
                grid,
                text=str(value),
                font=font(13),
                text_color=TEXT,
                anchor="w",
                justify="left",
                wraplength=780
            ).grid(
                row=row,
                column=1,
                sticky="w",
                padx=(12, 0),
                pady=3
            )

    def show_tab(self, name):
        self.tab = name

        if name == "Overview":
            self.overview_page.tkraise()
            return

        if self.details is None:
            return

        if name == "Payload":
            content = (
                f"Payload size: {self.details['payload_bytes']} bytes\n\n"
                f"{self.details['payload_text']}"
            )
        else:
            content = self.details["hex_view"]

        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", content)
        self.text.configure(state="disabled")

        self.text_page.tkraise()

    # ---------- buttons ----------

    def _require_packet(self):
        if self.details is None:
            messagebox.showinfo(
                "No packet",
                "Double-click a packet on the Dashboard first."
            )
            return False

        return True

    def _copy(self, value):
        self.clipboard_clear()
        self.clipboard_append(str(value))

    def _copy_ip(self, key):
        if self._require_packet():
            self._copy(self.details[key])

    def _copy_packet(self):
        if self._require_packet():
            self._copy(
                format_text(
                    self.details,
                    self.host_sections
                )
            )

    def export(self):
        if not self._require_packet():
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=f"packet_{self.details['number']}.txt",
            filetypes=[("Text file", "*.txt")],
        )

        if not path:
            return

        with open(path, "w", encoding="utf-8") as f:
            f.write(
                format_text(
                    self.details,
                    self.host_sections
                )
            )

        messagebox.showinfo(
            "Saved",
            f"Packet details saved to:\n{path}"
        )


# =====================================================
# SCREEN 3: CAPTURE HISTORY
# =====================================================

class HistoryScreen(ctk.CTkFrame):

    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG, corner_radius=0)

        self.app = app

        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        head = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )

        head.grid(
            row=0,
            column=0,
            sticky="ew",
            pady=(0, 12)
        )

        titles = ctk.CTkFrame(
            head,
            fg_color="transparent"
        )
        titles.pack(side="left")

        label(
            titles,
            "Capture History",
            size=22,
            bold=True
        ).pack(anchor="w")

        label(
            titles,
            "Manage your saved captures (CSV / PCAP files)",
            size=12,
            color=MUTED
        ).pack(anchor="w")

        button(
            head,
            "\u2190  Back to Dashboard",
            lambda: app.show("dashboard"),
            color=ACCENT,
            hover=ACCENT_HOVER
        ).pack(side="right")

        table_frame = tk.Frame(self, bg=BG)

        table_frame.grid(
            row=1,
            column=0,
            sticky="nsew"
        )

        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.tree = ttk.Treeview(
            table_frame,
            columns=("name", "type", "date", "size", "count"),
            show="headings",
            selectmode="extended",
            style="Dark.Treeview"
        )

        for key, heading, width in [
            ("name", "File Name", 420),
            ("type", "Type", 90),
            ("date", "Capture Date", 180),
            ("size", "File Size", 120),
            ("count", "Packets", 160),
        ]:
            self.tree.heading(key, text=heading)
            self.tree.column(key, width=width, anchor="w")

        self.tree.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        self.tree.bind(
            "<<TreeviewSelect>>",
            lambda e: self._update_selected()
        )

        vsb = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.tree.yview
        )

        self.tree.configure(yscrollcommand=vsb.set)
        vsb.grid(row=0, column=1, sticky="ns")

        self.selected_label = label(
            self,
            "0 files selected",
            size=12,
            color=MUTED
        )

        self.selected_label.grid(
            row=2,
            column=0,
            sticky="w",
            pady=(10, 0)
        )

        buttons = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )

        buttons.grid(
            row=3,
            column=0,
            sticky="w",
            pady=(10, 0)
        )

        button(
            buttons,
            "Select All",
            self.select_all,
            color=ACCENT,
            hover=ACCENT_HOVER
        ).pack(side="left", padx=(0, 8))

        button(
            buttons,
            "Deselect All",
            self.deselect_all
        ).pack(side="left", padx=(0, 8))

        button(
            buttons,
            "Delete Selected",
            self.delete_selected,
            color=RED,
            hover=RED_HOVER
        ).pack(side="left", padx=(0, 8))

        button(
            buttons,
            "Open CSV",
            self.open_csv,
            color="#166534",
            hover="#14532d"
        ).pack(side="left", padx=(0, 8))

        button(
            buttons,
            "Open PCAP",
            self.open_pcap,
            color="#4c1d95",
            hover="#3b1575"
        ).pack(side="left", padx=(0, 8))

        button(
            buttons,
            "Open Folder",
            self.open_folder,
            color="#92400e",
            hover="#78350f"
        ).pack(side="left", padx=(0, 8))

        button(
            buttons,
            "Refresh",
            self.refresh
        ).pack(side="left")

        self.refresh()

    def refresh(self):
        children = self.tree.get_children()

        if children:
            self.tree.delete(*children)

        for row in list_saved_files():
            self.tree.insert(
                "",
                "end",
                iid=row["path"],
                values=(
                    row["name"],
                    row["type"],
                    row["date"],
                    row["size"],
                    row["count"]
                )
            )

        self._update_selected()

    def _update_selected(self):
        count = len(self.tree.selection())

        self.selected_label.configure(
            text=f"{count} file{'s' if count != 1 else ''} selected"
        )

    def select_all(self):
        self.tree.selection_set(
            self.tree.get_children()
        )
        self._update_selected()

    def deselect_all(self):
        self.tree.selection_remove(
            self.tree.get_children()
        )
        self._update_selected()

    def delete_selected(self):
        paths = list(self.tree.selection())

        if not paths:
            messagebox.showinfo(
                "Nothing selected",
                "Select one or more files first (Select All, "
                "or Ctrl/Shift + click)."
            )
            return

        names = [
            os.path.basename(p)
            for p in paths
        ]

        preview = "\n".join(names[:8])

        if len(names) > 8:
            preview += "\n..."

        if not messagebox.askyesno(
            "Delete files",
            f"Delete {len(paths)} file(s)? This cannot be undone.\n\n"
            f"{preview}",
        ):
            return

        failed = []

        for path in paths:
            try:
                delete_file(path)
            except OSError as error:
                failed.append(
                    f"{os.path.basename(path)}: {error}"
                )

        self.refresh()

        if failed:
            messagebox.showerror(
                "Some files were not deleted",
                "\n".join(failed)
            )
        else:
            messagebox.showinfo(
                "Deleted",
                f"Deleted {len(paths)} file(s)."
            )

    def _first_selected(self):
        selection = self.tree.selection()

        if not selection:
            messagebox.showinfo(
                "Select a file",
                "Select a file in the list first."
            )
            return None

        return selection[0]

    def open_csv(self):
        path = self._first_selected()

        if not path:
            return

        if not path.lower().endswith(".csv"):
            messagebox.showwarning(
                "Wrong file type",
                "Select a CSV file."
            )
            return

        open_path(path)

    def open_pcap(self):
        path = self._first_selected()

        if not path:
            return

        if not path.lower().endswith(".pcap"):
            messagebox.showwarning(
                "Wrong file type",
                "Select a PCAP file."
            )
            return

        self.app.load_offline(path)

    def open_folder(self):
        selection = self.tree.selection()

        if selection:
            folder = os.path.dirname(
                os.path.abspath(selection[0])
            )
        else:
            folder = os.path.abspath(PCAP_DIR)
            os.makedirs(folder, exist_ok=True)

        open_path(folder)


# =====================================================
# MAIN WINDOW
# =====================================================

class NetworkSnifferApp(ctk.CTk):

    NAV = [
        ("dashboard", "Dashboard"),
        ("details", "Packet Details"),
        ("history", "Capture History"),
    ]

    INDICATOR_HEIGHT = 26

    def __init__(self):
        super().__init__()

        self.title("Network Sniffer")
        self.geometry("1400x900")
        self.minsize(1180, 760)
        self.configure(fg_color=BG)

        self._apply_treeview_style()

        self.service = CaptureService()
        self.ip_lookup = IPLookup()
        self.dns_tracker = DNSTracker()
        self.lookup_queue = queue.Queue()

        self.packets = []
        self.loaded_file = None

        self.filters = {
            "protocol": "all",
            "src_ip": None,
            "dst_ip": None,
            "port": None
        }

        self._stats_dirty = False
        self._last_stats = 0.0

        # transition state
        self._current = "dashboard"
        self._slide_job = None
        self._pending = None
        self._indicator_job = None
        self._indicator_y = 0

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Sidebar
        sidebar = ctk.CTkFrame(
            self,
            fg_color=SIDEBAR,
            corner_radius=0,
            width=230
        )

        sidebar.grid(
            row=0,
            column=0,
            sticky="ns"
        )

        sidebar.grid_propagate(False)
        self.sidebar = sidebar

        brand = ctk.CTkFrame(
            sidebar,
            fg_color="transparent"
        )

        brand.pack(
            fill="x",
            padx=20,
            pady=(24, 18)
        )

        label(
            brand,
            "Network Sniffer",
            size=16,
            bold=True
        ).pack(anchor="w")

        label(
            brand,
            "Monitor \u2022 Capture \u2022 Analyze",
            size=10,
            color=MUTED
        ).pack(anchor="w")

        self.nav_buttons = {}

        for key, text in self.NAV:
            btn = ctk.CTkButton(
                sidebar,
                text=text,
                anchor="w",
                height=44,
                corner_radius=8,
                font=font(13, True),
                fg_color=SIDEBAR,
                hover_color=HOVER,
                text_color=MUTED,
                command=lambda k=key: self.navigate(k)
            )

            btn.pack(
                fill="x",
                padx=(18, 12),
                pady=3
            )

            self.nav_buttons[key] = btn

        # Sliding accent bar that marks the active page
        self.indicator = ctk.CTkFrame(
            sidebar,
            width=4,
            height=self.INDICATOR_HEIGHT,
            fg_color=ACCENT,
            corner_radius=2
        )

        label(
            sidebar,
            "Network Sniffer v1.0",
            size=10,
            color=MUTED
        ).pack(
            side="bottom",
            anchor="w",
            padx=22,
            pady=18
        )

        # Screens: placed (not gridded) so they can slide
        self.container = ctk.CTkFrame(
            self,
            fg_color=BG,
            corner_radius=0
        )

        self.container.grid(
            row=0,
            column=1,
            sticky="nsew"
        )

        self.screens = {
            "dashboard": DashboardScreen(self.container, self),
            "details": PacketDetailsScreen(self.container, self),
            "history": HistoryScreen(self.container, self),
        }

        self.screens["dashboard"].place(
            relx=0,
            rely=0,
            relwidth=1,
            relheight=1
        )

        self._set_nav_colors("dashboard")

        self.after(
            150,
            lambda: self._place_indicator(
                "dashboard",
                animate=False
            )
        )

        self.protocol(
            "WM_DELETE_WINDOW",
            self.on_close
        )

        self.after(POLL_MS, self._poll)

    # ---------- styling ----------

    def _apply_treeview_style(self):
        style = ttk.Style(self)

        style.theme_use("clam")

        style.configure(
            "Dark.Treeview",
            background=PANEL,
            fieldbackground=PANEL,
            foreground=TEXT,
            rowheight=30,
            bordercolor=BORDER,
            font=(FONT, 11)
        )

        style.configure(
            "Dark.Treeview.Heading",
            background=PANEL_ALT,
            foreground=MUTED,
            relief="flat",
            font=(FONT, 11, "bold"),
            padding=8
        )

        style.map(
            "Dark.Treeview.Heading",
            background=[("active", BORDER)]
        )

        style.map(
            "Dark.Treeview",
            background=[("selected", ACCENT)],
            foreground=[("selected", "#ffffff")]
        )

        for orient in ("Vertical", "Horizontal"):
            style.configure(
                f"{orient}.TScrollbar",
                background=PANEL_ALT,
                troughcolor=PANEL,
                bordercolor=PANEL,
                arrowcolor=MUTED
            )

    # ---------- navigation and transitions ----------

    def _set_nav_colors(self, name):
        for key, btn in self.nav_buttons.items():
            active = key == name

            btn.configure(
                fg_color=NAV_ACTIVE if active else SIDEBAR,
                text_color=TEXT if active else MUTED
            )

    def _place_indicator(self, name, animate=True):
        btn = self.nav_buttons[name]

        target = (
            btn.winfo_y()
            + (btn.winfo_height() - self.INDICATOR_HEIGHT) // 2
        )

        if target <= 0:
            target = self._indicator_y

        if self._indicator_job is not None:
            self.after_cancel(self._indicator_job)
            self._indicator_job = None

        if not animate:
            self._indicator_y = target
            self.indicator.place(x=0, y=target)
            return

        self._indicator_step(
            self._indicator_y,
            target,
            0
        )

    def _indicator_step(self, start, end, step):
        t = (step + 1) / INDICATOR_STEPS
        y = round(start + (end - start) * ease_out(t))

        self._indicator_y = y
        self.indicator.place(x=0, y=y)

        if step + 1 < INDICATOR_STEPS:
            self._indicator_job = self.after(
                SLIDE_MS,
                lambda: self._indicator_step(
                    start,
                    end,
                    step + 1
                )
            )
        else:
            self._indicator_job = None

    def show(self, name, animate=True):
        if self._slide_job is not None:
            self._finish_transition()

        if name == self._current:
            return

        animate = animate and TRANSITION_MS > 0

        outgoing = self.screens[self._current]
        incoming = self.screens[name]

        direction = (
            1
            if SCREEN_ORDER.index(name) > SCREEN_ORDER.index(self._current)
            else -1
        )

        self._set_nav_colors(name)
        self._place_indicator(name, animate=animate)

        if not animate:
            outgoing.place_forget()

            incoming.place(
                relx=0,
                rely=0,
                relwidth=1,
                relheight=1
            )

            self._current = name
            self._on_screen_shown(name)
            return

        # Only the new page moves.
        incoming.place(
            relx=direction,
            rely=0,
            relwidth=1,
            relheight=1
        )

        incoming.lift()

        self._pending = (
            outgoing,
            incoming,
            name
        )

        self._slide_start = time.perf_counter()
        self._slide_step(incoming, direction)

    def _slide_step(self, incoming, direction):
        elapsed_ms = (
            time.perf_counter() - self._slide_start
        ) * 1000

        t = min(
            elapsed_ms / TRANSITION_MS,
            1.0
        )

        incoming.place_configure(
            relx=direction * (1 - ease_out(t))
        )

        if t >= 1.0:
            self._finish_transition()
            return

        self._slide_job = self.after(
            SLIDE_MS,
            lambda: self._slide_step(incoming, direction)
        )

    def _finish_transition(self):
        if self._slide_job is not None:
            self.after_cancel(self._slide_job)
            self._slide_job = None

        if self._pending is None:
            return

        outgoing, incoming, name = self._pending
        self._pending = None

        outgoing.place_forget()

        incoming.place_configure(
            relx=0,
            rely=0,
            relwidth=1,
            relheight=1
        )

        self._current = name
        self._on_screen_shown(name)

    def _on_screen_shown(self, name):
        if name == "history":
            self.screens["history"].refresh()

    def navigate(self, name):
        if (
            name == "details"
            and self.screens["details"].details is None
        ):
            messagebox.showinfo(
                "No packet",
                "Double-click a packet on the Dashboard first."
            )
            return

        self.show(name)

    def show_details(self, index):
        if index >= len(self.packets):
            return

        self.screens["details"].show_packet(
            self.packets[index],
            index + 1
        )

        self.show("details")

    def start_host_lookup(self, packet, request_id):
        """Runs the slow organization/DNS lookup in a background thread."""

        def work():
            try:
                sections = lookup_hosts(
                    packet,
                    self.ip_lookup,
                    self.dns_tracker
                )
            except Exception as error:
                sections = [
                    (
                        "Organization, ISP and DNS",
                        [("Error", f"Lookup failed: {error}")]
                    )
                ]

            self.lookup_queue.put(
                (request_id, sections)
            )

        threading.Thread(
            target=work,
            daemon=True
        ).start()

    # ---------- packet data ----------

    def reset_packets(self):
        """Clears in-memory packets, DNS mapping and the table. Files on disk are untouched."""
        self.packets = []
        self.loaded_file = None
        self.dns_tracker = DNSTracker()

        dash = self.screens["dashboard"]
        dash.clear_table()
        dash.restore_status()

        self._stats_dirty = True
        self._refresh_stats(force=True)

    def load_offline(self, path):
        if self.service.running:
            messagebox.showwarning(
                "Capture running",
                "Stop the live capture before opening a PCAP."
            )
            return

        try:
            packets = load_pcap(path)
        except Exception as error:
            messagebox.showerror(
                "Could not open PCAP",
                str(error)
            )
            return

        self.packets = packets
        self.loaded_file = path
        self.dns_tracker = DNSTracker()

        for packet in packets:
            self.dns_tracker.process_packet(packet)

        dash = self.screens["dashboard"]
        dash.rebuild_table()

        dash.set_status(
            f"Viewing {os.path.basename(path)}",
            PURPLE
        )

        self._stats_dirty = True
        self._refresh_stats(force=True)
        self.show("dashboard")

    # ---------- background updates ----------

    def _poll(self):
        dash = self.screens["dashboard"]
        new_packets = []

        for kind, payload in self.service.drain():
            if kind == "packet":
                new_packets.append(payload)

            elif kind == "error":
                messagebox.showerror(
                    "Capture error",
                    payload
                )

            elif kind == "stopped":
                dash.capture_finished()

        if new_packets:
            start = len(self.packets)
            self.packets.extend(new_packets)

            for packet in new_packets:
                self.dns_tracker.process_packet(packet)

            self._stats_dirty = True
            dash.on_new_packets(start)

        while True:
            try:
                request_id, sections = self.lookup_queue.get_nowait()
            except queue.Empty:
                break

            self.screens["details"].on_host_result(
                request_id,
                sections
            )

        dash.tick()
        self._refresh_stats()

        self.after(POLL_MS, self._poll)

    def _refresh_stats(self, force=False):
        if self._pending is not None and not force:
            return

        now = time.time()

        if (
            self._stats_dirty
            and (
                force
                or now - self._last_stats >= STATS_INTERVAL
            )
        ):
            self.screens["dashboard"].update_stats()

            self._stats_dirty = False
            self._last_stats = now

    def on_close(self):
        if self.service.running:
            self.service.stop()

        self.destroy()


if __name__ == "__main__":
    NetworkSnifferApp().mainloop()
"""
Network Sniffer - Streamlit edition (scapy + pandas + altair).

Run from the project root, as Administrator (Windows) or with sudo (Linux/macOS)
so scapy is allowed to capture packets:

    streamlit run streamlit_app.py
"""
import html
import ipaddress
import math
import os
import subprocess
import sys
import threading
import time
from bisect import bisect_left
from collections import Counter, deque

import altair as alt
import pandas as pd
import streamlit as st
from scapy.all import ARP, ICMP, TCP, UDP, conf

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
from modules.packet_inspector import build_details, lookup_hosts, format_text

st.set_page_config(
    page_title="Network Sniffer",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="expanded",
)

PACKETS_PER_PAGE = 100
LIVE_REFRESH = 1.0          # seconds between live updates while capturing
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024

# ---------- theme (same palette as the desktop app) ----------
ACCENT = "#2f7cf6"
GREEN = "#22c55e"
RED = "#dc2626"
PURPLE = "#8b5cf6"
ORANGE = "#f97316"
GREY = "#64748b"
PANEL = "#121c33"
TEXT = "#e6edf7"

PROTO_COLORS = {
    "TCP": ACCENT, "UDP": PURPLE, "ICMP": ORANGE, "ARP": GREEN, "Other": GREY,
}
PROTO_ORDER = ("TCP", "UDP", "ICMP", "ARP", "Other")
PROTOCOLS = ["All", "TCP", "UDP", "ICMP", "ARP"]
DEFAULT_FILTERS = {"protocol": "all", "src_ip": None, "dst_ip": None, "port": None}

NAV = {
    "dashboard": "📊  Dashboard",
    "details": "🔍  Packet Details",
    "history": "🗂️  Capture History",
}

# Streamlit >= 1.50 uses width="stretch"; older versions use use_container_width.
_NEW_API = tuple(
    int(p) for p in st.__version__.split(".")[:2] if p.isdigit()
) >= (1, 50)


def fit():
    return {"width": "stretch"} if _NEW_API else {"use_container_width": True}


# =====================================================
# STYLE (smooth transitions, cards, sidebar navigation)
# =====================================================

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
:root{--bg:#0a1020;--sidebar:#0c1428;--panel:#121c33;--panel2:#18243f;--border:#1f2d4d;
--text:#e6edf7;--muted:#8593ad;--accent:#2f7cf6;--green:#22c55e;--red:#dc2626;
--purple:#8b5cf6;--orange:#f97316;--grey:#64748b;}
html, body, .stApp, button, input, textarea {font-family:'Inter','Segoe UI',system-ui,sans-serif !important;}
#MainMenu, footer {visibility:hidden;}
header[data-testid="stHeader"]{background:transparent;}
.block-container, .stMainBlockContainer{padding-top:1.6rem !important;max-width:1550px;}

/* ---- page transition: only plays when the page container is (re)mounted ---- */
@keyframes pageIn{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:none}}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(34,197,94,.55)}70%{box-shadow:0 0 0 9px rgba(34,197,94,0)}100%{box-shadow:0 0 0 0 rgba(34,197,94,0)}}
@keyframes shimmer{0%{background-position:-300px 0}100%{background-position:300px 0}}
[class*="st-key-page-"]{animation:pageIn .4s cubic-bezier(.22,.8,.3,1) both;}

/* ---- headings ---- */
.hero h1{margin:0;font-size:1.9rem;font-weight:700;letter-spacing:-.02em;}
.hero p{margin:2px 0 14px;color:var(--muted);font-size:.95rem;}
.section-title{font-size:1.05rem;font-weight:600;margin:18px 0 8px;}

/* ---- stat cards ---- */
.stat{background:var(--panel);border:1px solid var(--border);border-top:3px solid var(--c);
border-radius:14px;padding:14px 18px;transition:transform .22s ease,box-shadow .22s ease;}
.stat:hover{transform:translateY(-3px);box-shadow:0 12px 26px rgba(0,0,0,.35);}
.stat .t{color:var(--muted);font-size:.8rem;font-weight:500;}
.stat .v{color:var(--c);font-size:2.05rem;font-weight:700;line-height:1.25;}
.stat .s{color:var(--muted);font-size:.76rem;}

/* ---- status bar ---- */
.bar{display:flex;flex-wrap:wrap;align-items:center;gap:14px;margin:4px 0 14px;}
.pill{display:inline-flex;align-items:center;gap:9px;padding:7px 16px;border-radius:999px;
background:var(--panel);border:1px solid var(--border);font-weight:600;font-size:.9rem;
transition:border-color .3s;}
.dot{width:10px;height:10px;border-radius:50%;background:var(--c);flex:none;}
.dot.live{animation:pulse 1.6s infinite;}
.chip{color:var(--muted);font-size:.88rem;}
.chip b{color:var(--text);font-weight:600;}

/* ---- legend ---- */
.legend div{display:flex;align-items:center;gap:8px;padding:5px 0;font-size:.9rem;}
.legend span.n{flex:1;}
.legend span.p{color:var(--muted);font-weight:600;}

/* ---- empty / info states ---- */
.empty{background:var(--panel);border:1px dashed var(--border);border-radius:14px;
padding:34px 20px;text-align:center;color:var(--muted);}
.empty b{display:block;color:var(--text);font-size:1.05rem;margin-bottom:4px;}

/* ---- packet detail cards ---- */
.dcard{background:var(--panel2);border:1px solid var(--border);border-radius:12px;
padding:14px 18px;margin-bottom:14px;transition:border-color .2s,transform .2s;}
.dcard:hover{border-color:var(--accent);transform:translateY(-2px);}
.dcard h4{color:var(--accent);margin:0 0 8px;font-size:1.02rem;font-weight:600;}
.dcard table{width:100%;border-collapse:collapse;}
.dcard td{padding:5px 0;vertical-align:top;font-size:.88rem;border-bottom:1px solid rgba(255,255,255,.05);}
.dcard tr:last-child td{border-bottom:none;}
.dcard td:first-child{color:var(--muted);width:42%;padding-right:12px;}
.dcard td:last-child{word-break:break-word;}
.loading{height:70px;border-radius:12px;margin-bottom:14px;
background:linear-gradient(90deg,var(--panel2) 25%,#223255 37%,var(--panel2) 63%);
background-size:600px 100%;animation:shimmer 1.4s infinite linear;
display:flex;align-items:center;justify-content:center;color:var(--muted);font-size:.9rem;}
.tag{display:inline-block;padding:4px 12px;border-radius:999px;font-size:.82rem;font-weight:600;
background:var(--panel2);border:1px solid var(--border);margin-right:8px;}

/* ---- buttons ---- */
.stButton>button, .stDownloadButton>button, .stFormSubmitButton>button, [data-testid="stPopover"]>button{
width:100%;border-radius:10px;font-weight:600;border:1px solid var(--border);
transition:transform .15s ease,box-shadow .15s ease,background-color .2s,border-color .2s;}
.stButton>button:hover, .stDownloadButton>button:hover, .stFormSubmitButton>button:hover{
transform:translateY(-2px);box-shadow:0 8px 18px rgba(0,0,0,.3);border-color:var(--accent);}
.stButton>button:active{transform:translateY(0);}
.st-key-btn_stop button{background:var(--red);border-color:var(--red);color:#fff;}
.st-key-btn_stop button:hover{background:#b91c1c;border-color:#b91c1c;}
.st-key-btn_stop button:disabled{background:#3a1d24;border-color:#3a1d24;color:#7c5560;}
.st-key-btn_csv button, .st-key-btn_open_csv button{background:#166534;border-color:#166534;color:#fff;}
.st-key-btn_pcap button, .st-key-btn_open_pcap button{background:#4c1d95;border-color:#4c1d95;color:#fff;}
.st-key-btn_folder button{background:#92400e;border-color:#92400e;color:#fff;}
.st-key-btn_delete button{background:var(--red);border-color:var(--red);color:#fff;}

/* ---- sidebar navigation ---- */
section[data-testid="stSidebar"]{background:var(--sidebar);border-right:1px solid var(--border);}
section[data-testid="stSidebar"] [role="radiogroup"]{gap:6px;}
section[data-testid="stSidebar"] [role="radiogroup"] label{
padding:11px 14px;border-radius:10px;border-left:3px solid transparent;width:100%;cursor:pointer;
transition:background .22s ease,border-color .22s ease,transform .22s ease;}
section[data-testid="stSidebar"] [role="radiogroup"] label:hover{background:var(--panel2);transform:translateX(4px);}
section[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked){background:#17294d;border-left-color:var(--accent);}
section[data-testid="stSidebar"] [role="radiogroup"] label>div:first-child{display:none;}
.brand h2{margin:0;font-size:1.3rem;font-weight:700;}
.brand p{margin:0 0 16px;color:var(--muted);font-size:.8rem;}
.sidestat{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:12px 14px;margin-top:14px;}

/* ---- containers / inputs ---- */
[data-testid="stVerticalBlockBorderWrapper"]{border-radius:14px;}
[data-testid="stExpander"]{border-radius:12px;border-color:var(--border);}
[data-testid="stDataFrame"]{border-radius:12px;overflow:hidden;border:1px solid var(--border);}
div[data-baseweb="select"]>div, .stTextInput input{border-radius:10px;transition:border-color .2s,box-shadow .2s;}
</style>
"""


# =====================================================
# SHARED STATE (one capture engine for the whole app)
# =====================================================

def classify(packet):
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(ARP):
        return "ARP"
    return "Other"


class Core:
    """Holds the packets and capture thread. Survives page reloads and reruns."""

    def __init__(self):
        self.lock = threading.RLock()
        self.service = CaptureService()
        self.ip_lookup = IPLookup()
        self.dns = DNSTracker()
        self.packets = []
        self.loaded_file = None
        self.started_at = None
        self.stopping = False
        self.last_error = None
        self.generation = 0
        self.rates = deque(maxlen=120)
        self._sample = (time.time(), 0)
        self._clear_stats()

    def _clear_stats(self):
        self.counts = Counter()
        self.total_bytes = 0
        self._counted = 0

    def reset(self):
        """Clear packets, DNS mapping and counters. Files on disk are untouched."""
        with self.lock:
            self.packets = []
            self.dns = DNSTracker()
            self.loaded_file = None
            self.generation += 1
            self.rates.clear()
            self._sample = (time.time(), 0)
            self._clear_stats()

    def load(self, packets, path):
        with self.lock:
            self.reset()
            self.packets = packets
            self.loaded_file = path
            for packet in packets:
                try:
                    self.dns.process_packet(packet)
                except Exception:
                    pass
            self._count()

    def _count(self):
        packets = self.packets
        for i in range(self._counted, len(packets)):
            self.counts[classify(packets[i])] += 1
            self.total_bytes += len(packets[i])
        self._counted = len(packets)

    def pump(self):
        """Move queued capture events into the packet list.
        Returns True when the page needs a full refresh (error or capture stopped)."""
        new, errors, stopped = [], [], False

        with self.lock:
            for kind, payload in self.service.drain(5000):
                if kind == "packet":
                    new.append(payload)
                elif kind == "error":
                    errors.append(payload)
                elif kind == "stopped":
                    stopped = True

            if new:
                self.packets.extend(new)
                for packet in new:
                    try:
                        self.dns.process_packet(packet)
                    except Exception:
                        pass

            if errors:
                self.last_error = errors[-1]
            if stopped:
                self.started_at = None
                self.stopping = False

            self._count()

        return bool(errors) or stopped

    def sample(self):
        now = time.time()
        t0, n0 = self._sample
        if now - t0 >= 1.0:
            n = len(self.packets)
            self.rates.append(max(n - n0, 0) / (now - t0))
            self._sample = (now, n)


@st.cache_resource
def get_core():
    return Core()


core = get_core()
core.pump()
ss = st.session_state


# =====================================================
# SMALL HELPERS
# =====================================================

def esc(value):
    return html.escape(str(value)).replace("$", "&#36;")


def short_number(n):
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(n)


def open_path(path):
    if sys.platform.startswith("win"):
        os.startfile(path)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])


def tick():
    """Called at the start of every live fragment."""
    if core.pump():
        st.rerun()


def status_info():
    if core.service.running:
        if core.stopping:
            return "Stopping…", ORANGE, False
        label = "Capturing"
        if ss.get("paused_at") is not None:
            label += " · display paused"
        return label, GREEN, True
    if core.loaded_file:
        return f"Viewing {os.path.basename(core.loaded_file)}", PURPLE, False
    return "Stopped", GREY, False


def pill_html():
    text, color, live = status_info()
    return (
        f'<span class="pill" style="--c:{color}">'
        f'<span class="dot{" live" if live else ""}" style="--c:{color}"></span>{esc(text)}</span>'
    )


def stat_card(title, number, sub, color):
    return (
        f'<div class="stat" style="--c:{color}"><div class="t">{esc(title)}</div>'
        f'<div class="v">{number:,}</div><div class="s">{esc(sub)}</div></div>'
    )


def card_html(title, rows):
    body = "".join(
        f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k, v in rows
    )
    return f'<div class="dcard"><h4>{esc(title)}</h4><table>{body}</table></div>'


def empty_state(title, text):
    st.markdown(
        f'<div class="empty"><b>{esc(title)}</b>{esc(text)}</div>',
        unsafe_allow_html=True,
    )


def goto(page):
    ss.goto = page
    st.rerun()


# =====================================================
# FILTER LOGIC
# =====================================================

def apply_filters():
    src = ss.f_src.strip() or None
    dst = ss.f_dst.strip() or None
    port_text = ss.f_port.strip()

    try:
        for address in (src, dst):
            if address:
                ipaddress.ip_address(address)
    except ValueError:
        ss.filter_error = "Enter a valid IPv4 or IPv6 address."
        return

    if port_text and not (port_text.isdigit() and 0 < int(port_text) <= 65535):
        ss.filter_error = "Port must be a number from 1 to 65535."
        return

    ss.filter_error = None
    ss.filters = {
        "protocol": ss.f_proto.lower(),
        "src_ip": src,
        "dst_ip": dst,
        "port": int(port_text) if port_text else None,
    }


def clear_filters():
    ss.f_proto = "All"
    ss.f_src = ""
    ss.f_dst = ""
    ss.f_port = ""
    ss.bpf = ""
    ss.filter_error = None
    ss.filters = dict(DEFAULT_FILTERS)


def matching_indices():
    """Indices of packets matching the filters (updated incrementally)."""
    filters = ss.filters
    key = (core.generation, tuple(sorted(filters.items(), key=lambda kv: kv[0])))
    cache = ss.get("match")
    packets = core.packets
    n = len(packets)

    if not cache or cache["key"] != key or cache["upto"] > n:
        cache = {"key": key, "upto": 0, "idx": []}

    if cache["upto"] < n:
        if filters == DEFAULT_FILTERS:
            cache["idx"].extend(range(cache["upto"], n))
        else:
            for i in range(cache["upto"], n):
                if filter_packets([packets[i]], **filters):
                    cache["idx"].append(i)
        cache["upto"] = n

    ss.match = cache
    return cache["idx"]


# =====================================================
# SCREEN 1: DASHBOARD
# =====================================================

def interface_map():
    if "iface_map" not in ss:
        ss.iface_map = {}
        for number, iface in enumerate(get_interfaces(), start=1):
            ip = getattr(iface, "ip", None) or "no IP"
            desc = getattr(iface, "description", None) or iface.name
            ss.iface_map[f"{number}. {desc} ({ip})"] = iface
    return ss.iface_map


def refresh_interfaces():
    try:
        conf.ifaces.reload()
    except Exception:
        pass
    ss.pop("iface_map", None)
    ss.pop("iface_choice", None)
    st.toast("Interface list refreshed.", icon="🔄")


def live_stats():
    tick()
    core.sample()

    counts = core.counts
    total = core._counted
    tcp, udp, icmp = counts["TCP"], counts["UDP"], counts["ICMP"]
    arp, other = counts["ARP"], counts["Other"]

    running = core.service.running
    elapsed = int(time.time() - core.started_at) if core.started_at and running else 0
    hours, rest = divmod(elapsed, 3600)
    minutes, seconds = divmod(rest, 60)
    pps = core.rates[-1] if core.rates else 0

    st.markdown(
        f'<div class="bar">{pill_html()}'
        f'<span class="chip">⏱ <b>{hours:02d}:{minutes:02d}:{seconds:02d}</b></span>'
        f'<span class="chip">⚡ <b>{pps:,.0f}</b> packets/sec</span></div>',
        unsafe_allow_html=True,
    )

    def share(n):
        return f"{n / total * 100:.1f}% of traffic" if total else "0% of traffic"

    cols = st.columns(4)
    cols[0].markdown(
        stat_card("Total Packets", total, f"{format_size(core.total_bytes)} captured", GREEN),
        unsafe_allow_html=True,
    )
    cols[1].markdown(stat_card("TCP Packets", tcp, share(tcp), ACCENT), unsafe_allow_html=True)
    cols[2].markdown(stat_card("UDP Packets", udp, share(udp), PURPLE), unsafe_allow_html=True)
    cols[3].markdown(stat_card("ICMP Packets", icmp, share(icmp), ORANGE), unsafe_allow_html=True)

    left, right = st.columns([3, 2])

    with left.container(border=True):
        st.markdown("**Live traffic**  \n<span class='chip'>packets per second, last 2 minutes</span>",
                    unsafe_allow_html=True)
        data = pd.DataFrame({"Packets/sec": list(core.rates) or [0.0]})
        st.area_chart(data, color=ACCENT, height=210)

    with right.container(border=True):
        st.markdown("**Protocol distribution**")
        c1, c2 = st.columns([1.1, 1])

        values = {"TCP": tcp, "UDP": udp, "ICMP": icmp, "ARP": arp, "Other": other}
        rows = [{"Protocol": n, "Packets": v} for n, v in values.items() if v]
        palette = [PROTO_COLORS[r["Protocol"]] for r in rows]
        if not rows:
            rows = [{"Protocol": "None", "Packets": 1}]
            palette = ["#18243f"]

        domain = [r["Protocol"] for r in rows]
        base = alt.Chart(pd.DataFrame(rows)).mark_arc(
            innerRadius=58, outerRadius=92, stroke=PANEL, strokeWidth=2
        ).encode(
            theta=alt.Theta("Packets:Q"),
            color=alt.Color(
                "Protocol:N",
                scale=alt.Scale(domain=domain, range=palette),
                legend=None,
            ),
            tooltip=["Protocol", "Packets"],
        )
        centre = alt.Chart(pd.DataFrame({"t": [short_number(total)]})).mark_text(
            size=24, fontWeight="bold", color=TEXT
        ).encode(text="t:N", x=alt.value(100), y=alt.value(100))

        chart = (base + centre).properties(width=200, height=200).configure(
            background="transparent"
        ).configure_view(strokeWidth=0)
        c1.altair_chart(chart, theme=None)

        legend = "".join(
            f'<div><span class="dot" style="--c:{PROTO_COLORS[n]}"></span>'
            f'<span class="n">{n}</span>'
            f'<span class="p">{(values[n] / total * 100) if total else 0:.1f}%</span></div>'
            for n in PROTO_ORDER
        )
        c2.markdown(f'<div class="legend">{legend}</div>', unsafe_allow_html=True)


def go_page(kind, pages):
    ss.follow = False
    current = ss.page_idx
    ss.page_idx = {
        "first": 0,
        "prev": max(current - 1, 0),
        "next": min(current + 1, pages - 1),
        "last": pages - 1,
    }[kind]


def proto_style(value):
    return f"color: {PROTO_COLORS.get(value, GREY)}; font-weight: 600"


def packet_table():
    tick()

    packets = core.packets
    paused_at = ss.get("paused_at")
    limit = len(packets) if paused_at is None else min(paused_at, len(packets))

    all_idx = matching_indices()
    idx = all_idx[: bisect_left(all_idx, limit)]
    total = len(idx)
    pages = max(1, math.ceil(total / PACKETS_PER_PAGE))

    if ss.follow:
        ss.page_idx = pages - 1
    ss.page_idx = max(0, min(ss.page_idx, pages - 1))

    t1, t2, t3, t4, t5, t6 = st.columns([1.5, 0.5, 0.5, 0.5, 0.5, 3.5], vertical_alignment="center")
    t1.toggle("Follow latest", key="follow", help="Keep showing the newest packets while capturing.")
    t2.button("⏮", key="pg_first", on_click=go_page, args=("first", pages), help="First page")
    t3.button("◀", key="pg_prev", on_click=go_page, args=("prev", pages), help="Previous page")
    t4.button("▶", key="pg_next", on_click=go_page, args=("next", pages), help="Next page")
    t5.button("⏭", key="pg_last", on_click=go_page, args=("last", pages), help="Last page")

    start = ss.page_idx * PACKETS_PER_PAGE
    page_indices = idx[start:start + PACKETS_PER_PAGE]

    if total:
        first, last = start + 1, start + len(page_indices)
        info = (
            f"Page {ss.page_idx + 1} of {pages} · packets {first:,}–{last:,} of "
            f"{total:,} matching ({len(packets):,} captured)"
        )
    else:
        info = f"Showing 0 packets ({len(packets):,} captured)"
    t6.markdown(f"<span class='chip'>{info}</span>", unsafe_allow_html=True)

    if not page_indices:
        empty_state(
            "No packets to show",
            "Choose a network interface and press Start capture, or open a saved PCAP from Capture History."
            if not packets else "No captured packets match the current filters.",
        )
        return

    rows = [table_row(packets[i], i + 1) for i in page_indices]
    df = pd.DataFrame(rows, columns=[
        "#", "Time", "Source IP", "Destination IP", "Protocol",
        "Source Port", "Destination Port", "Size", "TCP Flags",
    ])
    for column in ("Source IP", "Destination IP", "Source Port", "Destination Port", "TCP Flags"):
        df[column] = df[column].astype(str)

    try:
        styled = df.style.map(proto_style, subset=["Protocol"])
    except AttributeError:
        styled = df.style.applymap(proto_style, subset=["Protocol"])

    event = st.dataframe(
        styled,
        hide_index=True,
        height=440,
        key="pkt_table",
        on_select="rerun",
        selection_mode="single-row",
        column_config={
            "#": st.column_config.NumberColumn("#", width="small"),
            "Size": st.column_config.NumberColumn("Size", format="%d B"),
        },
        **fit(),
    )

    picked = event.selection.rows
    if picked and picked[0] < len(page_indices):
        ss.sel_packet = page_indices[picked[0]] + 1

    c1, c2 = st.columns([3, 1.3], vertical_alignment="center")
    c1.caption("Tick the box at the start of a row to select a packet, then open its details.")

    selected = ss.get("sel_packet")
    if c2.button(
        f"🔍 Inspect packet #{selected}" if selected else "🔍 Inspect packet",
        key="btn_inspect", type="primary", disabled=not selected, **fit(),
    ):
        ss.detail_no = selected
        goto("details")


def side_status():
    tick()
    st.markdown(
        f'<div class="sidestat">{pill_html()}'
        f'<div class="chip" style="margin-top:10px"><b>{len(core.packets):,}</b> packets in memory</div></div>',
        unsafe_allow_html=True,
    )


def dashboard_page():
    st.markdown(
        '<div class="hero"><h1>Dashboard</h1>'
        '<p>Pick an interface, start a capture and watch your network traffic live.</p></div>',
        unsafe_allow_html=True,
    )

    running = core.service.running
    ifaces = interface_map()
    labels = list(ifaces) or ["No interfaces found"]

    if ss.get("iface_choice") not in labels:
        ss.pop("iface_choice", None)

    c1, c2 = st.columns([3, 1.2], vertical_alignment="bottom")
    choice = c1.selectbox("Network interface", labels, key="iface_choice", disabled=running)
    iface = ifaces.get(choice)
    ip = getattr(iface, "ip", None) if iface else None
    c2.markdown(
        f"<span class='chip'>IP address</span><br><b>{esc(ip or 'N/A')}</b>",
        unsafe_allow_html=True,
    )

    b = st.columns(5)

    if b[0].button("▶  Start capture", key="btn_start", type="primary", disabled=running, **fit()):
        if iface is None:
            st.toast("Select a network interface first.", icon="⚠️")
        else:
            if core.loaded_file:
                core.reset()
                st.toast("Loaded PCAP removed from view (the file on disk is unchanged).", icon="ℹ️")
            try:
                core.service.start(iface, (ss.bpf or "").strip() or None)
                core.started_at = time.time()
                core.last_error = None
                core.stopping = False
                ss.paused_at = None
            except RuntimeError as error:
                st.toast(str(error), icon="⚠️")
            st.rerun()

    if b[1].button("■  Stop capture", key="btn_stop", disabled=not running, **fit()):
        core.service.stop()
        core.stopping = True
        st.rerun()

    paused = ss.get("paused_at") is not None
    if b[2].button("▶  Resume display" if paused else "❚❚  Pause display", key="btn_pause", **fit()):
        ss.paused_at = None if paused else len(core.packets)
        st.rerun()

    with b[3].popover("🧹  Clear", **fit()):
        st.caption(
            "Clears the display and resets the packet count to 0. Saved CSV and PCAP files "
            "are not deleted. A running capture keeps going and counts from 0."
        )
        if st.button("Yes, clear", key="btn_clear_confirm", type="primary"):
            core.reset()
            ss.paused_at = None
            ss.sel_packet = None
            st.toast("Display cleared.", icon="🧹")
            st.rerun()

    b[4].button("🔄  Refresh interfaces", key="btn_refresh", disabled=running,
                on_click=refresh_interfaces, **fit())

    if core.last_error:
        st.error(core.last_error, icon="🚫")
        st.button("Dismiss", key="btn_dismiss", on_click=lambda: setattr(core, "last_error", None))

    # ----- live statistics -----
    live = st.fragment(run_every=LIVE_REFRESH if running else None)(live_stats)
    live()

    # ----- filters -----
    with st.expander("🔎  Filters", expanded=True):
        with st.form("filter_form"):
            f = st.columns([1, 1.4, 1.4, 1, 1.6])
            f[0].selectbox("Protocol", PROTOCOLS, key="f_proto")
            f[1].text_input("Source IP", key="f_src", placeholder="e.g. 192.168.1.1")
            f[2].text_input("Destination IP", key="f_dst", placeholder="e.g. 8.8.8.8")
            f[3].text_input("Port", key="f_port", placeholder="e.g. 443")
            f[4].text_input("BPF filter", key="bpf", placeholder="e.g. tcp port 443",
                            help="Applied by the capture driver when you press Start capture.")
            a, c, _ = st.columns([1, 1, 4])
            a.form_submit_button("Apply filter", type="primary", on_click=apply_filters, **fit())
            c.form_submit_button("Clear filter", on_click=clear_filters, **fit())
        if ss.filter_error:
            st.warning(ss.filter_error)

    # ----- packet table -----
    st.markdown('<div class="section-title">Captured packets</div>', unsafe_allow_html=True)
    table = st.fragment(run_every=LIVE_REFRESH if running else None)(packet_table)
    table()

    # ----- export -----
    st.markdown('<div class="section-title">Export</div>', unsafe_allow_html=True)
    e = st.columns([1, 1, 3])

    if e[0].button("📄  Export CSV", key="btn_csv", **fit()):
        if not core.packets:
            st.toast("No packets captured yet.", icon="ℹ️")
        else:
            with st.spinner("Looking up IP information and writing the CSV (this can take a moment)…"):
                path = write_csv(list(core.packets), ip_lookup=core.ip_lookup, dns_tracker=core.dns)
            ss.last_export = {"kind": "CSV", "path": path, "count": len(core.packets)}

    if e[1].button("💾  Save PCAP", key="btn_pcap", **fit()):
        if not core.packets:
            st.toast("No packets captured yet.", icon="ℹ️")
        else:
            path = write_pcap(list(core.packets))
            ss.last_export = {"kind": "PCAP", "path": path, "count": len(core.packets)}

    export = ss.last_export
    if export and os.path.isfile(export["path"]):
        st.success(
            f"Saved {export['count']:,} packets as {export['kind']}:  \n`{export['path']}`",
            icon="✅",
        )
        if os.path.getsize(export["path"]) <= MAX_DOWNLOAD_BYTES:
            with open(export["path"], "rb") as handle:
                st.download_button(
                    f"⬇️  Download {os.path.basename(export['path'])}",
                    handle.read(),
                    file_name=os.path.basename(export["path"]),
                    key="dl_export",
                )


# =====================================================
# SCREEN 2: PACKET DETAILS
# =====================================================

def start_lookup(packet, number):
    state = {"number": number, "generation": core.generation, "done": False, "sections": None}

    def work():
        try:
            state["sections"] = lookup_hosts(packet, core.ip_lookup, core.dns)
        except Exception as error:
            state["sections"] = [("Organization, ISP and DNS", [("Error", f"Lookup failed: {error}")])]
        state["done"] = True

    threading.Thread(target=work, daemon=True).start()
    return state


def host_cards(state, was_done):
    if not state["done"]:
        st.markdown(
            '<div class="loading">Looking up organization, ISP and DNS… (may take a few seconds)</div>',
            unsafe_allow_html=True,
        )
        return

    sections = state["sections"] or []
    if not sections:
        st.caption("This packet has no IP hosts to look up.")
    else:
        cols = st.columns(len(sections))
        for col, (title, rows) in zip(cols, sections):
            col.markdown(card_html(title, rows), unsafe_allow_html=True)

    if not was_done:
        st.rerun()   # refresh once so the copy / export text includes the host info


def step_packet(delta):
    ss.detail_no = ss.detail_no + delta


def details_page():
    number = ss.get("detail_no")
    packets = core.packets

    if not number or not (1 <= number <= len(packets)):
        st.markdown('<div class="hero"><h1>Packet Details</h1></div>', unsafe_allow_html=True)
        empty_state("No packet selected", "Select a packet on the Dashboard and press “Inspect packet”.")
        st.write("")
        if st.button("← Go to Dashboard", type="primary"):
            goto("dashboard")
        return

    packet = packets[number - 1]

    try:
        details = build_details(packet, number)
    except Exception as error:
        st.error(f"Could not decode this packet: {error}")
        if st.button("← Back to Dashboard"):
            goto("dashboard")
        return

    lookup = ss.get("lookup")
    if not lookup or lookup["number"] != number or lookup["generation"] != core.generation:
        lookup = ss.lookup = start_lookup(packet, number)

    h = st.columns([4, 0.8, 0.8, 1.6], vertical_alignment="center")
    h[0].markdown(f'<div class="hero"><h1>Packet Details · #{number}</h1></div>', unsafe_allow_html=True)
    h[1].button("◀ Prev", key="d_prev", disabled=number <= 1, on_click=step_packet, args=(-1,), **fit())
    h[2].button("Next ▶", key="d_next", disabled=number >= len(packets), on_click=step_packet, args=(1,), **fit())
    if h[3].button("← Back to Dashboard", key="d_back", type="primary", **fit()):
        goto("dashboard")

    summary = dict(details["sections"][0][1])
    st.markdown(
        f'<span class="tag" style="color:{PROTO_COLORS.get(summary.get("Protocol"), GREY)}">{esc(summary.get("Protocol"))}</span>'
        f'<span class="tag">{esc(details["source_ip"])} → {esc(details["destination_ip"])}</span>'
        f'<span class="tag">{esc(summary.get("Captured size"))}</span>'
        f'<span class="tag">{esc(summary.get("Timestamp"))}</span>',
        unsafe_allow_html=True,
    )
    st.write("")

    text = format_text(details, lookup["sections"] if lookup["done"] else None)

    a = st.columns(4, vertical_alignment="bottom")
    a[0].caption("Source IP (use the copy icon)")
    a[0].code(details["source_ip"], language=None)
    a[1].caption("Destination IP (use the copy icon)")
    a[1].code(details["destination_ip"], language=None)
    with a[2].popover("📋  Copy packet data", **fit()):
        st.code(text, language=None)
    a[3].download_button("💾  Export packet", text, file_name=f"packet_{number}.txt", key="dl_packet", **fit())

    tab_overview, tab_payload, tab_hex = st.tabs(["Overview", "Payload", "Hex view"])

    with tab_overview:
        st.markdown('<div class="section-title">Hosts</div>', unsafe_allow_html=True)
        fragment = st.fragment(run_every=None if lookup["done"] else 1.0)(host_cards)
        fragment(lookup, lookup["done"])

        st.markdown('<div class="section-title">Protocol layers</div>', unsafe_allow_html=True)
        sections = details["sections"]
        for i in range(0, len(sections), 2):
            cols = st.columns(2)
            for col, (title, rows) in zip(cols, sections[i:i + 2]):
                col.markdown(card_html(title, rows), unsafe_allow_html=True)

    with tab_payload:
        st.caption(f"Payload size: {details['payload_bytes']} bytes")
        st.code(details["payload_text"], language=None)

    with tab_hex:
        st.code(details["hex_view"], language=None)


# =====================================================
# SCREEN 3: CAPTURE HISTORY
# =====================================================

def select_all(value):
    ss.hist_default = value
    ss.hist_ver += 1


def load_offline(path):
    if core.service.running:
        st.toast("Stop the live capture before opening a PCAP.", icon="⚠️")
        return

    try:
        with st.spinner("Opening capture…"):
            packets = load_pcap(path)
    except Exception as error:
        st.error(f"Could not open PCAP: {error}")
        return

    core.load(packets, path)
    ss.paused_at = None
    ss.sel_packet = None
    ss.detail_no = None
    ss.follow = True
    st.toast(f"Loaded {len(packets):,} packets from {os.path.basename(path)}", icon="📂")
    goto("dashboard")


def history_page():
    h = st.columns([4, 1.6], vertical_alignment="center")
    h[0].markdown(
        '<div class="hero"><h1>Capture History</h1>'
        '<p>Manage your saved captures (CSV / PCAP files).</p></div>',
        unsafe_allow_html=True,
    )
    if h[1].button("← Back to Dashboard", type="primary", key="h_back", **fit()):
        goto("dashboard")

    files = list_saved_files()

    if not files:
        empty_state("No saved captures yet", "Export a CSV or save a PCAP from the Dashboard and it will appear here.")
        return

    df = pd.DataFrame({
        "Select": [ss.hist_default] * len(files),
        "File name": [r["name"] for r in files],
        "Type": [r["type"] for r in files],
        "Date": [r["date"] for r in files],
        "Size": [r["size"] for r in files],
        "Packets": [str(r["count"]) for r in files],
    })

    edited = st.data_editor(
        df,
        hide_index=True,
        key=f"hist_{ss.hist_ver}",
        disabled=["File name", "Type", "Date", "Size", "Packets"],
        column_config={"Select": st.column_config.CheckboxColumn("Select", width="small")},
        **fit(),
    )

    selected = [files[i] for i in edited.index[edited["Select"]]]
    st.caption(f"{len(selected)} file{'s' if len(selected) != 1 else ''} selected")

    b = st.columns(7)
    b[0].button("Select all", key="btn_sel_all", on_click=select_all, args=(True,), type="primary", **fit())
    b[1].button("Deselect all", key="btn_desel", on_click=select_all, args=(False,), **fit())

    if b[2].button("🗑  Delete selected", key="btn_delete", **fit()):
        if selected:
            ss.confirm_delete = [r["path"] for r in selected]
        else:
            st.toast("Select one or more files first.", icon="ℹ️")

    first = selected[0] if selected else None

    if b[3].button("Open CSV", key="btn_open_csv", **fit()):
        if not first:
            st.toast("Select a file in the list first.", icon="ℹ️")
        elif first["type"] != "CSV":
            st.toast("Select a CSV file.", icon="⚠️")
        else:
            try:
                open_path(first["path"])
            except Exception as error:
                st.toast(f"Could not open the file: {error}", icon="⚠️")

    if b[4].button("Open PCAP", key="btn_open_pcap", **fit()):
        if not first:
            st.toast("Select a file in the list first.", icon="ℹ️")
        elif first["type"] != "PCAP":
            st.toast("Select a PCAP file.", icon="⚠️")
        else:
            load_offline(first["path"])

    if b[5].button("Open folder", key="btn_folder", **fit()):
        folder = os.path.dirname(first["path"]) if first else os.path.abspath(PCAP_DIR)
        os.makedirs(folder, exist_ok=True)
        try:
            open_path(folder)
        except Exception as error:
            st.toast(f"Could not open the folder: {error}", icon="⚠️")

    b[6].button("Refresh", key="btn_hist_refresh", **fit())

    # ----- delete confirmation -----
    pending = ss.get("confirm_delete")
    if pending:
        names = [os.path.basename(p) for p in pending]
        preview = "\n".join(f"- {n}" for n in names[:8]) + ("\n- …" if len(names) > 8 else "")
        with st.container(border=True):
            st.warning(f"Delete {len(pending)} file(s)? This cannot be undone.\n\n{preview}", icon="⚠️")
            c1, c2, _ = st.columns([1, 1, 4])
            if c1.button("Yes, delete", key="btn_confirm_delete", type="primary", **fit()):
                failed = []
                for path in pending:
                    try:
                        delete_file(path)
                    except OSError as error:
                        failed.append(f"{os.path.basename(path)}: {error}")
                ss.confirm_delete = None
                ss.hist_default = False
                ss.hist_ver += 1
                if failed:
                    st.toast("Some files were not deleted: " + "; ".join(failed), icon="⚠️")
                else:
                    st.toast(f"Deleted {len(pending)} file(s).", icon="🗑")
                st.rerun()
            if c2.button("Cancel", key="btn_cancel_delete", **fit()):
                ss.confirm_delete = None
                st.rerun()

    # ----- preview / download of the first selected file -----
    if first:
        with st.expander(f"Preview and download: {first['name']}", expanded=False):
            if first["type"] == "CSV":
                try:
                    st.dataframe(pd.read_csv(first["path"], nrows=200, encoding="utf-8-sig"), **fit())
                    st.caption("Showing the first 200 rows.")
                except Exception as error:
                    st.warning(f"Could not preview this CSV: {error}")
            else:
                st.caption("PCAP files can be opened on the Dashboard with “Open PCAP”.")

            if os.path.getsize(first["path"]) <= MAX_DOWNLOAD_BYTES:
                with open(first["path"], "rb") as handle:
                    st.download_button("⬇️  Download", handle.read(), file_name=first["name"], key="dl_history")
            else:
                st.caption("This file is too large to download from the browser; open the folder instead.")


# =====================================================
# APP SHELL
# =====================================================

DEFAULTS = {
    "page": "dashboard",
    "filters": dict(DEFAULT_FILTERS),
    "f_proto": "All", "f_src": "", "f_dst": "", "f_port": "", "bpf": "",
    "follow": True, "page_idx": 0, "paused_at": None,
    "sel_packet": None, "detail_no": None, "lookup": None,
    "filter_error": None, "last_export": None,
    "hist_ver": 0, "hist_default": False, "confirm_delete": None,
}
for key, value in DEFAULTS.items():
    ss.setdefault(key, value)

# Streamlit forgets widget values while their page is hidden; this keeps them.
for key in ("f_proto", "f_src", "f_dst", "f_port", "bpf", "follow", "iface_choice"):
    if key in ss:
        ss[key] = ss[key]

if "goto" in ss:
    ss.page = ss.pop("goto")

st.markdown(CSS, unsafe_allow_html=True)

with st.sidebar:
    st.markdown(
        '<div class="brand"><h2>📡 Network Sniffer</h2><p>Monitor • Capture • Analyze</p></div>',
        unsafe_allow_html=True,
    )
    st.radio("Navigation", list(NAV), format_func=NAV.get, key="page", label_visibility="collapsed")
    side = st.fragment(run_every=2.0 if core.service.running else None)(side_status)
    side()
    st.caption("Network Sniffer v2.0 · Streamlit")

try:
    page_box = st.container(key=f"page-{ss.page}")
except TypeError:           # very old Streamlit without container keys
    page_box = st.container()

with page_box:
    if ss.page == "details":
        details_page()
    elif ss.page == "history":
        history_page()
    else:
        dashboard_page()

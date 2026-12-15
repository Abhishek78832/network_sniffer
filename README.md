<div align="center">

# 🛡️ Python-Based Network Sniffer

**Capture live packets. Identify hosts. Understand your network.**

A Python-based network monitoring and traffic analysis tool that captures live network packets, identifies source and destination IP addresses, maps IPs to domain names, retrieves IP ownership / ISP information, and presents everything through interactive dashboards.

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-Packet%20Capture-2E8B57?style=for-the-badge)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Purpose](https://img.shields.io/badge/Purpose-Educational-blueviolet?style=for-the-badge)

[Features](#-features) •
[Preview](#-dashboard-preview) •
[Tech Stack](#-technologies-used) •
[Installation](#-installation-and-setup) •
[How It Works](#-how-it-works) •
[Disclaimer](#-disclaimer)

</div>

---

## 🚀 Features

| | Feature | Description |
|---|---|---|
| 📡 | **Live Packet Capture** | Capture real-time network traffic using Scapy |
| 🔎 | **IP Address Detection** | Identify source and destination IP addresses |
| 🌐 | **Reverse DNS Lookup** | Map IP addresses to their associated domain names where available |
| 🏢 | **IP Ownership Lookup** | Retrieve IP ownership and ISP-related information |
| 📊 | **Interactive Dashboards** | Visualize network traffic through GUI and Streamlit interfaces |
| ⚡ | **Live Monitoring** | Packet capture runs in the background without freezing the dashboard |
| 📁 | **Exportable Reports** | Export captured network information for further analysis |

---

## 🖥️ Dashboard Preview

### 1️⃣ Dashboard
Live traffic graph, protocol distribution, and real-time packet counters.
<p align="center">
  <img src="screenshots/streamlit-dashboard.jpeg" alt="Dashboard" width="90%">
</p>

### 2️⃣ Captured Packets
Browse, select, and export captured packets (CSV / PCAP).
<p align="center">
  <img src="screenshots/captured-packets.jpeg" alt="Captured Packets" width="90%">
</p>

### 3️⃣ Packet Details & Network Analysis
Source/destination host info, DNS, organization, ISP, and Ethernet / protocol layers.
<p align="center">
  <img src="screenshots/packet-details.jpeg" alt="Packet Details" width="90%">
</p>

---

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| 🐍 **Python** | Core programming language |
| 📦 **Scapy** | Packet capture and network analysis |
| 🎈 **Streamlit** | Interactive web dashboard |
| 🔌 **Socket** | Network and reverse DNS operations |
| 🧵 **Threading** | Background packet capture |
| 🌍 **IP Address / DNS Utilities** | IP identification and domain resolution |

---

## 📂 Project Structure

```text
network_sniffer/
│
├── gui_app.py
├── streamlit_app.py
├── interface_picker.py
├── requirements.txt
├── README.md
├── .gitignore
└── screenshots/
    ├── streamlit-dashboard.jpeg
    ├── captured-packets.jpeg
    └── packet-details.jpeg
```

---

## ⚙️ Installation and Setup

**1. Clone the repository**

```bash
git clone https://github.com/Abhishek78832/network_sniffer.git
```

**2. Navigate to the project directory**

```bash
cd network_sniffer
```

**3. Create a virtual environment**

```bash
python -m venv .venv
```

**4. Activate the environment**

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

**5. Install dependencies**

```bash
pip install -r requirements.txt
```

**6. Run the Streamlit dashboard**

```bash
python -m streamlit run streamlit_app.py
```

**7. Run the GUI dashboard**

```bash
python gui_app.py
```

---

## 🔍 How It Works

```mermaid
flowchart LR
    A[Detect Interfaces] --> B[Capture Packets<br/>with Scapy]
    B --> C[Extract Source &<br/>Destination IPs]
    C --> D[Reverse DNS &<br/>IP Ownership Lookup]
    D --> E[Background<br/>Processing]
    E --> F[Interactive<br/>Dashboards]
    F --> G[Export Reports]
```

1. Detects available network interfaces.
2. Captures live network packets using Scapy.
3. Extracts relevant source and destination IP information.
4. Performs reverse DNS and IP ownership lookups.
5. Processes captured information in the background.
6. Displays network insights through interactive dashboards.
7. Allows users to export network analysis reports.

---

## 🎯 Project Objective

The objective of this project is to understand practical **network monitoring**, **packet analysis**, **IP identification**, **DNS resolution**, and **Python-based network programming** by developing a functional network traffic monitoring application.

---

## ⚠️ Disclaimer

> **This tool is intended for educational purposes and authorized network monitoring only.**
> Use it only on networks and devices for which you have permission to capture and analyze traffic.

---

## 👨‍💻 Author

**Abhishek Maurya**

[![GitHub](https://img.shields.io/badge/GitHub-Abhishek78832-181717?style=for-the-badge&logo=github)](https://github.com/Abhishek78832)
[![Portfolio](https://img.shields.io/badge/Portfolio-abhisec.vercel.app-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://abhimaur832-portfolio.vercel.app)

<div align="center">

⭐ If you found this project useful, consider giving it a star!

</div>

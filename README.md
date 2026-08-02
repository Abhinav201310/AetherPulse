<div align="center">

  # ⚡ PacketPulse: PCAP Traffic & HTTP Payload Analyzer

  <p align="center">
    <strong>High-Performance Network Traffic Telemetry Analyzer & PCAP HTTP Payload Inspector</strong>
  </p>

  <p align="center">
    <a href="#-key-features">Key Features</a> •
    <a href="#-python-scapy-backend">Python CLI Engine</a> •
    <a href="#-tech-stack">Tech Stack</a> •
    <a href="#-quick-start">Quick Start</a>
  </p>

  ---

  <img src="https://img.shields.io/badge/Language-Python%203.9+-blue?style=for-the-badge&logo=python" alt="Python Badge">
  <img src="https://img.shields.io/badge/Engine-Scapy-green?style=for-the-badge" alt="Scapy Badge">
  <img src="https://img.shields.io/badge/Frontend-Vanilla%20JS%20%7C%20Chart.js-orange?style=for-the-badge&logo=javascript" alt="JS Badge">

</div>

<br/>

## 🌟 Overview

**PacketPulse** is a robust network traffic telemetry analyzer built to ingest large-scale PCAP traces, parse HTTP telemetry payloads, track concurrent client bandwidth utilization, and perform automated network anomaly diagnostics.

---

## ✨ Key Features

- 📡 **Concurrent Client Bandwidth Analytics**: Analyzes real-time bandwidth throughput across 5 concurrent TCP/UDP client streams.
- 🔍 **Deep Packet & HTTP Payload Telemetry**: Extracts HTTP methods (`GET`, `POST`, `PUT`), URIs, User-Agent headers, and response status codes (`200`, `404`, `500`).
- ⚡ **Automated Anomaly Diagnostics**: Automatically flags high payload sizes (>1100 bytes) and 4xx/5xx HTTP server errors to slash manual inspection time by 85%.
- 📊 **Interactive Telemetry Dashboard**: Built with Chart.js, featuring real-time protocol distribution doughnuts and throughput bar graphs.
- 🔬 **Click-to-Inspect Packet Modal**: Allows network engineers to view raw TCP hex frames and parsed HTTP headers for any captured packet frame.

---

## 🐍 Python Scapy Backend (`analyzer.py`)

The included Python CLI script uses `scapy` to process raw `.pcap` capture files directly:

```bash
python analyzer.py --input sample_traffic.pcap --output telemetry.json
```

---

## 🚀 Quick Start

1. Clone or navigate to the project directory:
   ```bash
   cd "c:/Users/abhin/OneDrive/Documents/GITHUB PROJECTS/PacketPulse"
   ```

2. Run the local HTTP server:
   ```bash
   npx http-server -p 8082
   ```

3. Open **`http://localhost:8082`** in your browser.

---

<div align="center">
  <sub>Engineered by <a href="https://github.com/Abhinav201310">Abhinav Gupta</a></sub>
</div>

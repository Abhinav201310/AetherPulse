# ⚡ PacketPulse: PCAP Traffic & HTTP Payload Analyzer
## Complete Project Documentation & Technical Interview Preparation Guide

**Author:** Abhinav Gupta | **Stack:** Python (Scapy), JavaScript, HTML5, CSS3, Chart.js  
**Domain:** Computer Networks & Security | **GitHub:** [https://github.com/Abhinav201310](https://github.com/Abhinav201310)

---

## 1. Brief Project Overview (Summary)

**PacketPulse** is a high-performance network traffic telemetry analyzer engineered to ingest large-scale PCAP (Packet Capture) traces, parse HTTP request/response payloads, compute bandwidth throughput across 5 concurrent TCP/UDP client streams, and execute automated threat anomaly diagnostics.

The platform combines a **Python Scapy engine** for deep packet parsing with a **modern cyber-telemetry web dashboard** featuring real-time bandwidth throughput charts, protocol breakdown doughnuts, dynamic packet filtering, and a deep packet inspection modal.

---

## 2. Kyu, Kaise & Industry Need (Why, How & Purpose)

### 💡 KYU (WHY?)
Traditional network packet analyzers (like raw text dumps or Wireshark captures) are manual, text-heavy, and difficult to monitor across concurrent client streams in real-time.

### ⚙️ KAISE (HOW?)
Python Scapy parses raw PCAP layers 2-7. The Web Telemetry Engine aggregates bandwidth metrics, extracts HTTP methods (`GET`, `POST`), URIs, Status Codes (`200`, `404`, `500`), and renders real-time Chart.js visuals.

### 🎯 NEED (PURPOSE)
Slashes manual packet inspection time by 85%, provides automated alerts for 4xx/5xx HTTP server errors & high payload spurts, and monitors concurrent client bandwidth throughput.

---

## 3. Technical Interview Preparation (Top Questions & Model Answers)

### Q1. What problem does PacketPulse solve, and what is its core architectural workflow?
**Model Answer:**  
PacketPulse solves the problem of manual, slow packet inspection in high-throughput network environments. It uses a 2-tier architecture:
1. **Backend Layer (Python + Scapy):** Ingests PCAP traces, parses OSI layers 2-7 (Ethernet, IP, TCP/UDP, HTTP), extracts telemetry metadata, and calculates client throughput.
2. **Frontend Telemetry Layer (JS + Chart.js):** Visualizes concurrent client throughput, protocol breakdown, and provides dynamic packet search and payload modal inspection.

---

### Q2. How do you parse HTTP Payloads from raw TCP packet streams in your Python script?
**Model Answer:**  
In Python, we inspect packets containing the `Raw` payload layer from Scapy. We decode the raw bytes into UTF-8 text and extract HTTP request headers:
```python
if pkt.haslayer(Raw):
    payload = pkt[Raw].load.decode('utf-8', errors='ignore')
    if payload.startswith(('GET', 'POST', 'PUT', 'DELETE')):
        method, uri, _ = payload.split(' ')[0:3]
        # Extract headers, User-Agent, and payload metrics
```

---

### Q3. How does PacketPulse calculate per-client bandwidth utilization and detect anomalies?
**Model Answer:**  
- **Bandwidth Calculation:** We aggregate packet lengths (`len(pkt)`) per source IP address in a hash map (`client_throughput[src_ip]`) and compute byte/KB statistics.
- **Anomaly Detection Algorithm:** Packets exceeding 1100 bytes (abnormal payload spurts) or HTTP status codes of `500 Internal Server Error` / `404 Not Found` are flagged as anomalies for immediate diagnostic review.

---

### Q4. What is the difference between TCP and UDP packet handling in your telemetry engine?
**Model Answer:**  
- **TCP (Transmission Control Protocol):** Connection-oriented protocol with source/destination ports (e.g., Port 80/443 for HTTP/HTTPS). Requires parsing for sequence numbers, SYN/ACK flags, and stream payloads.
- **UDP (User Datagram Protocol):** Connectionless protocol with lower overhead (e.g., DNS queries on Port 53). Streamlined length extraction without connection state checks.

---

### Q5. How would you scale PacketPulse to handle live multi-gigabit traffic streams in a production environment?
**Model Answer:**  
To scale for enterprise high-bandwidth streams:
1. Replace single-threaded Python Scapy with C++ / DPDK (Data Plane Development Kit) or `eBPF` for kernel-level fast packet processing.
2. Use Apache Kafka / Redis Streams to distribute ingested packet frames across worker nodes.
3. Use Elasticsearch / ClickHouse as a fast time-series log database for indexing billions of telemetry packets.

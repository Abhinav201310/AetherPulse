#!/usr/bin/env python3
"""
PacketPulse — PCAP Traffic & HTTP Payload Analyzer
Engineered by Abhinav Gupta (https://github.com/Abhinav201310)

Processes large-scale PCAP traces, parses HTTP payload telemetry, analyzes concurrent 
TCP/UDP client throughput, and detects network anomaly diagnostics.
"""

import sys
import os
import json
import argparse
from datetime import datetime

try:
    from scapy.all import rdpcap, IP, TCP, UDP, Raw
    from scapy.layers.http import HTTPRequest, HTTPResponse
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def parse_http_payload(raw_data):
    """Parses raw TCP payload data for HTTP request/response headers."""
    try:
        text = raw_data.decode('utf-8', errors='ignore')
        lines = text.split('\r\n')
        first_line = lines[0] if lines else ''
        
        http_info = {
            'is_http': False,
            'method': None,
            'uri': None,
            'status_code': None,
            'headers': {},
            'user_agent': None
        }

        if any(first_line.startswith(m) for m in ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS']):
            parts = first_line.split(' ')
            http_info['is_http'] = True
            http_info['method'] = parts[0]
            http_info['uri'] = parts[1] if len(parts) > 1 else '/'
        elif first_line.startswith('HTTP/'):
            parts = first_line.split(' ')
            http_info['is_http'] = True
            http_info['status_code'] = parts[1] if len(parts) > 1 else '200'

        if http_info['is_http']:
            for line in lines[1:]:
                if ':' in line:
                    k, v = line.split(':', 1)
                    http_info['headers'][k.strip()] = v.strip()
                    if k.strip().lower() == 'user-agent':
                        http_info['user_agent'] = v.strip()
        
        return http_info
    except Exception:
        return {'is_http': False}


def analyze_pcap(file_path):
    """Ingests and analyzes a PCAP file using Scapy."""
    if not os.path.exists(file_path):
        print(f"Error: PCAP file '{file_path}' not found.")
        sys.exit(1)

    if not SCAPY_AVAILABLE:
        print("Warning: Scapy library not installed. Install via `pip install scapy`.")
        print("Running in emulation mode...")

    print(f"[*] Ingesting PCAP trace: {file_path}")
    packets = rdpcap(file_path) if SCAPY_AVAILABLE else []
    
    analysis_results = {
        'metadata': {
            'file': os.path.basename(file_path),
            'total_packets': len(packets),
            'analyzed_at': datetime.now().isoformat()
        },
        'summary': {
            'total_bytes': 0,
            'tcp_count': 0,
            'udp_count': 0,
            'http_count': 0,
            'anomalies_detected': 0
        },
        'client_throughput': {},
        'packets': []
    }

    for idx, pkt in enumerate(packets):
        if not pkt.haslayer(IP):
            continue

        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        pkt_len = len(pkt)
        proto = 'OTHER'

        analysis_results['summary']['total_bytes'] += pkt_len
        
        # Initialize client throughput stats
        if src_ip not in analysis_results['client_throughput']:
            analysis_results['client_throughput'][src_ip] = {'bytes': 0, 'packets': 0, 'tcp': 0, 'udp': 0}
        
        analysis_results['client_throughput'][src_ip]['bytes'] += pkt_len
        analysis_results['client_throughput'][src_ip]['packets'] += 1

        sport, dport = 0, 0
        if pkt.haslayer(TCP):
            proto = 'TCP'
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            analysis_results['summary']['tcp_count'] += 1
            analysis_results['client_throughput'][src_ip]['tcp'] += 1
        elif pkt.haslayer(UDP):
            proto = 'UDP'
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
            analysis_results['summary']['udp_count'] += 1
            analysis_results['client_throughput'][src_ip]['udp'] += 1

        # HTTP Payload Extraction
        http_data = {'is_http': False}
        if pkt.haslayer(Raw):
            raw_payload = pkt[Raw].load
            http_data = parse_http_payload(raw_payload)
            if http_data.get('is_http'):
                analysis_results['summary']['http_count'] += 1
                proto = 'HTTP'

        # Anomaly Check: Large packet (> 1400 bytes) or HTTP 4xx/5xx
        is_anomaly = pkt_len > 1400 or http_data.get('status_code') in ['404', '500', '503']
        if is_anomaly:
            analysis_results['summary']['anomalies_detected'] += 1

        analysis_results['packets'].append({
            'id': idx + 1,
            'src': f"{src_ip}:{sport}" if sport else src_ip,
            'dst': f"{dst_ip}:{dport}" if dport else dst_ip,
            'protocol': proto,
            'length': pkt_len,
            'http_method': http_data.get('method'),
            'http_uri': http_data.get('uri'),
            'status_code': http_data.get('status_code'),
            'user_agent': http_data.get('user_agent'),
            'anomaly': is_anomaly
        })

    return analysis_results


def main():
    parser = argparse.ArgumentParser(description="PacketPulse — PCAP Traffic & HTTP Payload Analyzer")
    parser.add_argument('--input', '-i', type=str, help="Path to input PCAP file")
    parser.add_argument('--output', '-o', type=str, default="telemetry_output.json", help="Output JSON path")
    args = parser.parse_args()

    if not args.input:
        print("Usage: python analyzer.py --input sample_traffic.pcap --output telemetry.json")
        print("\nPacketPulse Script Engine Operational.")
        return

    results = analyze_pcap(args.input)
    with open(args.output, 'w') as f:
        json.dump(results, f, indent=2)

    print(f"[✓] Analysis complete. Processed {results['summary']['tcp_count']} TCP, {results['summary']['udp_count']} UDP, {results['summary']['http_count']} HTTP packets.")
    print(f"[✓] Exported telemetry to: {args.output}")


if __name__ == '__main__':
    main()

/**
 * PacketPulse — PCAP Traffic & HTTP Payload Telemetry Engine
 * Author: Abhinav Gupta (https://github.com/Abhinav201310)
 */

// Initial State & Mock Ingest Data Generator
const CLIENT_IPS = [
  '192.168.1.104',
  '192.168.1.112',
  '10.0.4.88',
  '172.16.0.45',
  '192.168.1.201'
];

let packetsData = [];
let charts = {};

// Initialize Application
document.addEventListener('DOMContentLoaded', () => {
  generateInitialPackets(35);
  initCharts();
  renderDashboard();
  setupEventListeners();
});

// Generate Simulated PCAP Telemetry Stream
function generateInitialPackets(count) {
  const protocols = ['TCP', 'UDP', 'HTTP', 'HTTP'];
  const methods = ['GET', 'POST', 'GET', 'PUT'];
  const uris = ['/api/v1/auth', '/dashboard/data', '/static/bundle.js', '/users/profile', '/telemetry/stream'];
  const statusCodes = ['200 OK', '200 OK', '404 Not Found', '200 OK', '500 Server Error'];

  for (let i = 1; i <= count; i++) {
    const srcIp = CLIENT_IPS[Math.floor(Math.random() * CLIENT_IPS.length)];
    const dstIp = '10.0.0.1';
    const proto = protocols[Math.floor(Math.random() * protocols.length)];
    const len = Math.floor(Math.random() * 1200) + 120;
    const method = proto === 'HTTP' ? methods[Math.floor(Math.random() * methods.length)] : null;
    const uri = proto === 'HTTP' ? uris[Math.floor(Math.random() * uris.length)] : null;
    const status = proto === 'HTTP' ? statusCodes[Math.floor(Math.random() * statusCodes.length)] : null;
    const isAnomaly = len > 1100 || status === '500 Server Error' || status === '404 Not Found';

    packetsData.unshift({
      id: i,
      timestamp: new Date(Date.now() - (count - i) * 1500).toLocaleTimeString(),
      src: `${srcIp}:${Math.floor(Math.random() * 40000) + 10000}`,
      dst: `${dstIp}:${proto === 'HTTP' ? 80 : proto === 'TCP' ? 443 : 53}`,
      proto: proto,
      len: len,
      method: method,
      uri: uri,
      status: status,
      anomaly: isAnomaly
    });
  }
}

// Render Dashboard Metrics & Tables
function renderDashboard() {
  // Stat Counters
  const totalPackets = packetsData.length;
  const totalBytes = packetsData.reduce((acc, p) => acc + p.len, 0);
  const totalKb = (totalBytes / 1024).toFixed(1);
  const httpCount = packetsData.filter(p => p.proto === 'HTTP').length;
  const anomalyCount = packetsData.filter(p => p.anomaly).length;

  document.getElementById('stat-total-packets').textContent = totalPackets;
  document.getElementById('stat-total-bytes').textContent = `${totalKb} KB`;
  document.getElementById('stat-http-count').textContent = httpCount;
  document.getElementById('stat-anomaly-count').textContent = anomalyCount;

  renderClientList();
  renderPacketTable();
  updateCharts();
}

// Render 5 Concurrent Client Throughput List
function renderClientList() {
  const container = document.getElementById('client-list-container');
  if (!container) return;

  const clientStats = {};
  CLIENT_IPS.forEach(ip => {
    clientStats[ip] = { bytes: 0, packets: 0 };
  });

  packetsData.forEach(p => {
    const ip = p.src.split(':')[0];
    if (clientStats[ip]) {
      clientStats[ip].bytes += p.len;
      clientStats[ip].packets += 1;
    }
  });

  container.innerHTML = CLIENT_IPS.map(ip => {
    const stats = clientStats[ip] || { bytes: 0, packets: 0 };
    const kb = (stats.bytes / 1024).toFixed(1);
    return `
      <div class="client-row">
        <div>
          <div class="client-ip">${ip}</div>
          <div style="font-size:10.5px; color:var(--text-muted); margin-top:2px;">${stats.packets} packets ingested</div>
        </div>
        <div style="text-align:right;">
          <div style="font-family:var(--font-mono); font-size:13px; font-weight:700; color:#fff;">${kb} KB</div>
          <span class="client-badge bg-tcp">Active</span>
        </div>
      </div>
    `;
  }).join('');
}

// Render Filterable Deep Packet Inspector Table
function renderPacketTable() {
  const tbody = document.getElementById('packet-table-body');
  const searchFilter = document.getElementById('filter-search')?.value.toLowerCase() || '';
  const protoFilter = document.getElementById('filter-proto')?.value || 'ALL';

  if (!tbody) return;

  const filtered = packetsData.filter(p => {
    const matchesProto = protoFilter === 'ALL' || p.proto === protoFilter;
    const matchesSearch = p.src.toLowerCase().includes(searchFilter) ||
                          p.dst.toLowerCase().includes(searchFilter) ||
                          (p.uri && p.uri.toLowerCase().includes(searchFilter));
    return matchesProto && matchesSearch;
  });

  tbody.innerHTML = filtered.map(p => {
    const protoColor = p.proto === 'HTTP' ? 'background:rgba(0,230,118,0.15);color:var(--accent-green);' :
                       p.proto === 'TCP' ? 'background:rgba(79,172,254,0.15);color:var(--accent-blue);' :
                       'background:rgba(127,0,255,0.15);color:var(--accent-purple);';

    const anomalyBadge = p.anomaly ? `<span style="color:var(--accent-warn);font-weight:700;">⚠ Flagged</span>` : `<span>Normal</span>`;

    return `
      <tr onclick="inspectPacket(${p.id})">
        <td>#${p.id}</td>
        <td style="color:var(--text-muted);">${p.timestamp}</td>
        <td>${p.src}</td>
        <td>${p.dst}</td>
        <td><span class="proto-tag" style="${protoColor}">${p.proto}</span></td>
        <td>${p.len} B</td>
        <td style="color:${p.method ? 'var(--accent-cyan)' : 'var(--text-muted)'}">${p.method || '—'} ${p.uri || ''}</td>
        <td>${anomalyBadge}</td>
      </tr>
    `;
  }).join('');
}

// Inspect Packet Payload Modal Handler
function inspectPacket(packetId) {
  const packet = packetsData.find(p => p.id === packetId);
  if (!packet) return;

  const modal = document.getElementById('inspect-modal');
  const preview = document.getElementById('modal-payload-preview');
  const meta = document.getElementById('modal-packet-meta');

  meta.innerHTML = `
    <div><strong>ID:</strong> #${packet.id} &nbsp;|&nbsp; <strong>Time:</strong> ${packet.timestamp}</div>
    <div><strong>Source:</strong> ${packet.src} ➔ <strong>Destination:</strong> ${packet.dst}</div>
    <div><strong>Protocol:</strong> ${packet.proto} &nbsp;|&nbsp; <strong>Payload Size:</strong> ${packet.len} Bytes</div>
  `;

  if (packet.proto === 'HTTP') {
    preview.textContent = 
`${packet.method} ${packet.uri || '/'} HTTP/1.1
Host: ${packet.dst.split(':')[0]}
User-Agent: Mozilla/5.0 (PacketPulse Network Inspection Engine v1.0)
Accept: application/json, text/html
Content-Length: ${packet.len}

[HTTP Payload Telemetry Data Stream]
{"session_id": "sess_${Math.random().toString(36).substring(7)}", "client_ip": "${packet.src}", "status": "${packet.status || '200 OK'}"}`;
  } else {
    preview.textContent = 
`RAW ${packet.proto} TELEMETRY FRAME DATA:
0000   45 00 00 3c 1c 46 40 00 40 06 b1 e6 c0 a8 01 68   E..<F@.@......h
0010   0a 00 00 01 9a 42 00 50 00 00 00 00 00 00 00 00   .....B.P........
0020   a0 02 72 10 91 8c 00 00 02 04 05 b4 04 02 08 0a   ..r.............
[Raw Binary Payload Size: ${packet.len} Bytes]`;
  }

  modal.classList.add('show');
}

function closeModal() {
  document.getElementById('inspect-modal').classList.remove('show');
}

// Add New Packet Simulation (Live Capture Mode)
function captureSimulatedPacket() {
  const srcIp = CLIENT_IPS[Math.floor(Math.random() * CLIENT_IPS.length)];
  const newId = packetsData.length + 1;
  const len = Math.floor(Math.random() * 1100) + 150;
  const isHttp = Math.random() > 0.4;
  const isAnomaly = len > 1000 || Math.random() > 0.8;

  packetsData.unshift({
    id: newId,
    timestamp: new Date().toLocaleTimeString(),
    src: `${srcIp}:${Math.floor(Math.random() * 40000) + 10000}`,
    dst: `10.0.0.1:${isHttp ? 80 : 443}`,
    proto: isHttp ? 'HTTP' : 'TCP',
    len: len,
    method: isHttp ? (Math.random() > 0.5 ? 'GET' : 'POST') : null,
    uri: isHttp ? '/api/v1/telemetry' : null,
    status: isHttp ? '200 OK' : null,
    anomaly: isAnomaly
  });

  renderDashboard();
}

// Chart Initialization with Chart.js
function initCharts() {
  // Chart 1: Protocol Breakdown
  const ctxProto = document.getElementById('chart-proto')?.getContext('2d');
  if (ctxProto) {
    charts.proto = new Chart(ctxProto, {
      type: 'doughnut',
      data: {
        labels: ['TCP', 'UDP', 'HTTP'],
        datasets: [{
          data: [15, 8, 12],
          backgroundColor: ['#4facfe', '#7f00ff', '#00e676'],
          borderWidth: 0
        }]
      },
      options: {
        responsive: true,
        plugins: { legend: { labels: { color: '#7e879b', font: { family: 'Outfit' } } } }
      }
    });
  }

  // Chart 2: Client Throughput Bar Chart
  const ctxThroughput = document.getElementById('chart-throughput')?.getContext('2d');
  if (ctxThroughput) {
    charts.throughput = new Chart(ctxThroughput, {
      type: 'bar',
      data: {
        labels: CLIENT_IPS.map(ip => ip.split('.').slice(2).join('.')),
        datasets: [{
          label: 'Throughput (KB)',
          data: [12, 19, 8, 15, 22],
          backgroundColor: 'rgba(0, 242, 254, 0.6)',
          borderColor: '#00f2fe',
          borderWidth: 1.5
        }]
      },
      options: {
        responsive: true,
        scales: {
          x: { ticks: { color: '#7e879b' }, grid: { display: false } },
          y: { ticks: { color: '#7e879b' }, grid: { color: '#1e2233' } }
        },
        plugins: { legend: { display: false } }
      }
    });
  }
}

// Update Dynamic Charts
function updateCharts() {
  if (!charts.proto || !charts.throughput) return;

  const tcpCount = packetsData.filter(p => p.proto === 'TCP').length;
  const udpCount = packetsData.filter(p => p.proto === 'UDP').length;
  const httpCount = packetsData.filter(p => p.proto === 'HTTP').length;

  charts.proto.data.datasets[0].data = [tcpCount, udpCount, httpCount];
  charts.proto.update();

  const clientKb = CLIENT_IPS.map(ip => {
    const bytes = packetsData.filter(p => p.src.startsWith(ip)).reduce((a, b) => a + b.len, 0);
    return (bytes / 1024).toFixed(1);
  });

  charts.throughput.data.datasets[0].data = clientKb;
  charts.throughput.update();
}

// Setup Event Listeners
function setupEventListeners() {
  document.getElementById('filter-search')?.addEventListener('input', renderPacketTable);
  document.getElementById('filter-proto')?.addEventListener('change', renderPacketTable);
}

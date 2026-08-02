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
let currentTab = 'dashboard';

// Initialize Application
document.addEventListener('DOMContentLoaded', () => {
  generateInitialPackets(40);
  initCharts();
  renderDashboard();
  setupEventListeners();
});

// Tab Switcher Router
function switchTab(tabId) {
  currentTab = tabId;

  // Update Nav Active state
  document.querySelectorAll('.nav-item').forEach(item => {
    item.classList.toggle('active', item.dataset.tab === tabId);
  });

  // Update Tab Pages Visibility
  document.querySelectorAll('.tab-page').forEach(page => {
    page.style.display = page.id === `tab-${tabId}` ? 'block' : 'none';
  });

  // Update Topbar Titles
  const titles = {
    dashboard: { main: 'AetherPulse — Cyber Network Telemetry Pro', sub: 'Real-time packet inspection & HTTP payload diagnostics' },
    clients: { main: 'Concurrent Client Matrix', sub: 'Detailed bandwidth throughput analysis across 5 active client streams' },
    http: { main: 'HTTP Payload Deep Inspector', sub: 'Extracted HTTP/1.1 request & response telemetry metrics' },
    anomalies: { main: 'Automated Threat & Anomaly Diagnostics', sub: 'Flagged high payload spurts & server error diagnostics' }
  };

  if (titles[tabId]) {
    document.getElementById('page-title').textContent = titles[tabId].main;
    document.getElementById('page-subtitle').textContent = titles[tabId].sub;
  }

  // Trigger View Renderers
  if (tabId === 'dashboard') renderDashboard();
  if (tabId === 'clients') renderClientsTab();
  if (tabId === 'http') renderHttpTab();
  if (tabId === 'anomalies') renderAnomaliesTab();
}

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

// Render 5 Concurrent Client Throughput List (Dashboard Mini View)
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

// ===== RENDER TAB 2: CONCURRENT CLIENTS FULL MATRIX =====
function renderClientsTab() {
  const grid = document.getElementById('full-clients-grid');
  if (!grid) return;

  const totalBytes = packetsData.reduce((acc, p) => acc + p.len, 0) || 1;

  grid.innerHTML = CLIENT_IPS.map(ip => {
    const clientPkts = packetsData.filter(p => p.src.startsWith(ip));
    const bytes = clientPkts.reduce((a, b) => a + b.len, 0);
    const kb = (bytes / 1024).toFixed(1);
    const pct = Math.round((bytes / totalBytes) * 100);
    const tcpCount = clientPkts.filter(p => p.proto === 'TCP').length;
    const udpCount = clientPkts.filter(p => p.proto === 'UDP').length;
    const httpCount = clientPkts.filter(p => p.proto === 'HTTP').length;

    return `
      <div class="card-panel" style="background:var(--bg-sidebar);">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
          <div style="font-family:var(--font-mono); font-weight:700; font-size:16px; color:var(--accent-cyan);">${ip}</div>
          <span class="client-badge bg-http">STREAM ACTIVE</span>
        </div>
        <div style="font-size:24px; font-weight:800; font-family:var(--font-mono); color:#fff; margin-bottom:4px;">${kb} KB</div>
        <div style="font-size:11.5px; color:var(--text-muted); margin-bottom:12px;">${clientPkts.length} packets ingested (${pct}% of total traffic)</div>
        
        <div style="background:rgba(255,255,255,0.05); height:6px; border-radius:99px; overflow:hidden; margin-bottom:16px;">
          <div style="width:${pct}%; height:100%; background:linear-gradient(90deg, var(--accent-cyan), var(--accent-blue));"></div>
        </div>

        <div style="display:flex; justify-content:space-between; font-size:12px; color:var(--text-muted); border-top:1px solid var(--border); padding-top:10px;">
          <span>TCP: <strong style="color:var(--accent-blue);">${tcpCount}</strong></span>
          <span>UDP: <strong style="color:var(--accent-purple);">${udpCount}</strong></span>
          <span>HTTP: <strong style="color:var(--accent-green);">${httpCount}</strong></span>
        </div>
      </div>
    `;
  }).join('');
}

// ===== RENDER TAB 3: HTTP INSPECTOR FULL TAB =====
function renderHttpTab() {
  const httpPackets = packetsData.filter(p => p.proto === 'HTTP');
  const count200 = httpPackets.filter(p => p.status === '200 OK').length;
  const count404 = httpPackets.filter(p => p.status === '404 Not Found').length;
  const count500 = httpPackets.filter(p => p.status === '500 Server Error').length;

  document.getElementById('http-tab-total').textContent = httpPackets.length;
  document.getElementById('http-tab-200').textContent = count200;
  document.getElementById('http-tab-404').textContent = count404;
  document.getElementById('http-tab-500').textContent = count500;

  const tbody = document.getElementById('http-inspector-table-body');
  if (!tbody) return;

  tbody.innerHTML = httpPackets.map(p => `
    <tr onclick="inspectPacket(${p.id})">
      <td>#${p.id}</td>
      <td style="color:var(--text-muted);">${p.timestamp}</td>
      <td><span style="color:var(--accent-cyan); font-weight:700;">${p.method}</span></td>
      <td style="font-family:var(--font-mono); color:#fff;">${p.uri || '/'}</td>
      <td>
        <span class="proto-tag" style="${p.status === '500 Server Error' ? 'background:rgba(255,61,113,0.2);color:var(--accent-warn);' : p.status === '404 Not Found' ? 'background:rgba(255,170,0,0.2);color:var(--accent-orange);' : 'background:rgba(0,230,118,0.2);color:var(--accent-green);'}">
          ${p.status || '200 OK'}
        </span>
      </td>
      <td style="font-family:var(--font-mono);">${p.src}</td>
      <td>${p.len} Bytes</td>
      <td><button class="btn-cyber btn-outline" style="padding:3px 10px; font-size:11px;" onclick="event.stopPropagation(); inspectPacket(${p.id})">Inspect Payload</button></td>
    </tr>
  `).join('');
}

// ===== RENDER TAB 4: ANOMALY ALERTS FULL TAB =====
function renderAnomaliesTab() {
  const anomalies = packetsData.filter(p => p.anomaly);
  const tbody = document.getElementById('anomaly-table-body');
  if (!tbody) return;

  tbody.innerHTML = anomalies.map(p => {
    const is500 = p.status === '500 Server Error';
    const is404 = p.status === '404 Not Found';
    const typeText = is500 ? 'HTTP 500 Internal Server Exception' : is404 ? 'HTTP 404 Endpoint Scan' : 'High Payload Spurt (>1100 B)';
    const severity = is500 ? 'CRITICAL' : is404 ? 'WARNING' : 'HIGH';
    const sevColor = is500 ? 'background:var(--accent-warn);color:#000;' : is404 ? 'background:var(--accent-orange);color:#000;' : 'background:var(--accent-cyan);color:#000;';
    const recommendation = is500 ? 'Check server API stack trace & error logs' : is404 ? 'Audit endpoint router for broken link scan' : 'Inspect payload buffer overflow risks';

    return `
      <tr>
        <td>#EVT-${p.id}</td>
        <td style="color:var(--text-muted);">${p.timestamp}</td>
        <td style="font-family:var(--font-mono); color:var(--accent-cyan);">${p.src}</td>
        <td><strong>${typeText}</strong></td>
        <td>${p.len} Bytes</td>
        <td><span class="client-badge" style="${sevColor}">${severity}</span></td>
        <td style="font-size:12px; color:var(--text-muted);">${recommendation}</td>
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

  if (currentTab === 'dashboard') renderDashboard();
  if (currentTab === 'clients') renderClientsTab();
  if (currentTab === 'http') renderHttpTab();
  if (currentTab === 'anomalies') renderAnomaliesTab();
}

// Chart Initialization with Chart.js
function initCharts() {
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

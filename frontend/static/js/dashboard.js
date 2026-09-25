/* Real-time dashboard — consumes /ws/live and /api/snapshot */

const $ = (id) => document.getElementById(id);

let selectedDeviceIp = null;
let lastSnapshot = null;

function fmtBytes(n) {
  const v = Number(n) || 0;
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let x = v;
  while (x >= 1024 && i < u.length - 1) {
    x /= 1024;
    i += 1;
  }
  return `${x.toFixed(i === 0 ? 0 : 2)} ${u[i]}`;
}

function trunc(s, n = 36) {
  if (!s) return "—";
  s = String(s);
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function fmtTime(ts) {
  if (!ts) return "—";
  try {
    return new Date(ts * 1000).toLocaleTimeString();
  } catch {
    return String(ts);
  }
}

const chartOpts = {
  responsive: true,
  animation: false,
  scales: {
    x: { display: false },
    y: {
      beginAtZero: true,
      ticks: { color: "#8fa3b8" },
      grid: { color: "rgba(42,58,77,0.6)" },
    },
  },
  plugins: { legend: { labels: { color: "#8fa3b8" } } },
};

const bwChart = new Chart($("bwChart"), {
  type: "line",
  data: {
    labels: [],
    datasets: [
      {
        label: "Download Mbps",
        data: [],
        borderColor: "#3db8a0",
        backgroundColor: "rgba(61,184,160,0.12)",
        fill: true,
        tension: 0.3,
        pointRadius: 0,
      },
      {
        label: "Upload Mbps",
        data: [],
        borderColor: "#4d8fd6",
        backgroundColor: "rgba(77,143,214,0.08)",
        fill: true,
        tension: 0.3,
        pointRadius: 0,
      },
    ],
  },
  options: chartOpts,
});

const protoChart = new Chart($("protoChart"), {
  type: "doughnut",
  data: {
    labels: [],
    datasets: [
      {
        data: [],
        backgroundColor: ["#3db8a0", "#4d8fd6", "#d4a017", "#9b6bdb", "#d65a5a"],
        borderWidth: 0,
      },
    ],
  },
  options: {
    responsive: true,
    animation: false,
    plugins: { legend: { position: "right", labels: { color: "#8fa3b8" } } },
  },
});

const timelineChart = new Chart($("timelineChart"), {
  type: "line",
  data: {
    labels: [],
    datasets: [
      { label: "Down Mbps", data: [], borderColor: "#3db8a0", tension: 0.25, pointRadius: 0 },
      { label: "Up Mbps", data: [], borderColor: "#4d8fd6", tension: 0.25, pointRadius: 0 },
      { label: "pps / 100", data: [], borderColor: "#d4a017", tension: 0.25, pointRadius: 0 },
    ],
  },
  options: chartOpts,
});

const deviceBwChart = new Chart($("deviceBwChart"), {
  type: "line",
  data: {
    labels: [],
    datasets: [
      {
        label: "Download Mbps",
        data: [],
        borderColor: "#3db8a0",
        backgroundColor: "rgba(61,184,160,0.12)",
        fill: true,
        tension: 0.3,
        pointRadius: 0,
      },
      {
        label: "Upload Mbps",
        data: [],
        borderColor: "#4d8fd6",
        fill: true,
        tension: 0.3,
        pointRadius: 0,
      },
    ],
  },
  options: chartOpts,
});

const deviceProtoChart = new Chart($("deviceProtoChart"), {
  type: "doughnut",
  data: {
    labels: [],
    datasets: [
      {
        data: [],
        backgroundColor: ["#3db8a0", "#4d8fd6", "#d4a017", "#9b6bdb", "#d65a5a"],
        borderWidth: 0,
      },
    ],
  },
  options: {
    responsive: true,
    animation: false,
    plugins: { legend: { position: "right", labels: { color: "#8fa3b8" } } },
  },
});

const MAX_POINTS = 60;

function pushBw(up, down) {
  const labels = bwChart.data.labels;
  labels.push("");
  bwChart.data.datasets[0].data.push(down);
  bwChart.data.datasets[1].data.push(up);
  while (labels.length > MAX_POINTS) {
    labels.shift();
    bwChart.data.datasets[0].data.shift();
    bwChart.data.datasets[1].data.shift();
  }
  bwChart.update();
}

function selectDevice(ip) {
  selectedDeviceIp = ip;
  $("deviceDetailPanel").hidden = false;
  refreshDeviceDetail();
  if (lastSnapshot) renderDevices(lastSnapshot.devices || []);
}

function clearDeviceSelection() {
  selectedDeviceIp = null;
  $("deviceDetailPanel").hidden = true;
  if (lastSnapshot) {
    renderDevices(lastSnapshot.devices || []);
    renderFlows(lastSnapshot.flows || []);
    renderDests(lastSnapshot.top_destinations || []);
    renderAnomalies(lastSnapshot.anomalies || []);
  }
}

$("detailClear").addEventListener("click", clearDeviceSelection);

function renderDevices(devices) {
  const root = $("deviceCards");
  if (!devices || !devices.length) {
    root.innerHTML =
      '<p class="empty">No LAN clients yet. Connect M2/M3 to M1 hotspot and generate traffic.</p>';
    return;
  }
  root.innerHTML = devices
    .map((d) => {
      const on = d.online;
      const sel = selectedDeviceIp === d.ip ? "selected" : "";
      const svc = d.primary_app || d.possible_service
        ? `<div class="service-label">Likely: ${d.primary_app || d.possible_service} <span class="conf">(inference)</span></div>`
        : "";
      return `
      <div class="device-card ${on ? "" : "offline"} ${sel}" data-ip="${d.ip}">
        <div class="device-head">
          <span class="device-ip">${d.ip}</span>
          <span class="device-status ${on ? "on" : "off"}">${d.status}</span>
        </div>
        <div class="device-mac">MAC: ${d.mac || "resolving…"} · ${d.activity || ""}</div>
        <div class="device-stats">
          <div><span>Pkts ↑</span> <strong>${d.packets_sent}</strong></div>
          <div><span>Pkts ↓</span> <strong>${d.packets_recv}</strong></div>
          <div><span>Upload</span> <strong>${fmtBytes(d.bytes_up)}</strong></div>
          <div><span>Download</span> <strong>${fmtBytes(d.bytes_down)}</strong></div>
          <div><span>Mbps ↑</span> <strong>${d.mbps_up}</strong></div>
          <div><span>Mbps ↓</span> <strong>${d.mbps_down}</strong></div>
          <div><span>pps</span> <strong>${d.pps}</strong></div>
          <div><span>Avg pkt</span> <strong>${d.avg_pkt_size} B</strong></div>
        </div>
        <div class="class-row">
          <div class="class-label">${d.classification || "Unknown"}
            <span class="conf">· confidence ${(Number(d.confidence) * 100).toFixed(0)}%</span>
          </div>
          ${svc}
          <span class="infer-note">Click for full details</span>
        </div>
      </div>`;
    })
    .join("");

  root.querySelectorAll(".device-card").forEach((el) => {
    el.addEventListener("click", () => selectDevice(el.dataset.ip));
  });
}

function renderFlows(flows) {
  const tbody = $("flowsTable").querySelector("tbody");
  if (!flows || !flows.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">No active flows</td></tr>';
    return;
  }
  tbody.innerHTML = flows
    .slice(0, 40)
    .map((f) => {
      const remote =
        (f.destinations && f.destinations[0]) ||
        (f.device_ip === f.src_ip ? `${f.dst_ip}:${f.dst_port}` : `${f.src_ip}:${f.src_port}`);
      return `<tr>
        <td>${f.device_ip}</td>
        <td>${f.protocol}</td>
        <td title="${remote}">${trunc(remote, 32)}</td>
        <td>${f.packets}</td>
        <td>${fmtBytes(f.bytes)}</td>
        <td>${f.classification || "—"} ${
          f.confidence != null ? `(${(f.confidence * 100).toFixed(0)}%)` : ""
        }</td>
        <td>${f.possible_service || "—"}</td>
      </tr>`;
    })
    .join("");
}

function renderDests(dests) {
  const ul = $("destList");
  if (!dests || !dests.length) {
    ul.innerHTML = '<li class="empty">No destinations yet</li>';
    return;
  }
  ul.innerHTML = dests
    .map(
      (d) =>
        `<li><span title="${d.destination}">${trunc(d.destination, 40)}</span><strong>${fmtBytes(
          d.bytes
        )}</strong></li>`
    )
    .join("");
}

function renderAnomalies(items) {
  const ul = $("anomalyList");
  if (!items || !items.length) {
    ul.innerHTML = '<li class="empty">No flags</li>';
    return;
  }
  ul.innerHTML = items
    .slice(0, 12)
    .map(
      (a) =>
        `<li>
          <strong class="sev-${a.severity}">[${a.severity}] ${a.anomaly_type}</strong>
          <span>${a.device_ip}: ${a.message}</span>
        </li>`
    )
    .join("");
}

function renderTimeline(timeline) {
  if (!timeline || !timeline.length) return;
  timelineChart.data.labels = timeline.map(() => "");
  timelineChart.data.datasets[0].data = timeline.map((t) => t.mbps_down);
  timelineChart.data.datasets[1].data = timeline.map((t) => t.mbps_up);
  timelineChart.data.datasets[2].data = timeline.map((t) => (t.pps || 0) / 100);
  timelineChart.update();
}

function renderDeviceDetail(detail) {
  const d = detail.device || {};
  $("detailTitle").textContent = `Device details — ${d.ip || selectedDeviceIp}`;
  $("detailIdentity").innerHTML = `
    <span class="ip">${d.ip || "—"}</span>
    <span>MAC: <strong>${d.mac || "—"}</strong></span>
    <span>Status: <strong class="${d.online ? "device-status on" : "device-status off"}">${d.status || "—"}</strong></span>
    <span>Activity: <span class="activity-pill">${d.activity || "—"}</span></span>
    <span>Hostname: <strong>${d.hostname || "—"}</strong></span>
    <span>First seen: <strong>${fmtTime(d.first_seen)}</strong></span>
    <span>Last seen: <strong>${fmtTime(d.last_seen)}</strong> (${d.last_seen_ago_sec ?? "—"}s ago)</span>
    <span>Session: <strong>${d.session_duration_sec ?? "—"}s</strong></span>
    <span>Class: <strong class="class-label">${d.classification || "Unknown"}</strong>
      (${((d.confidence || 0) * 100).toFixed(0)}%)</span>
    <span>Likely open now: <strong class="service-label">${d.primary_app || d.possible_service || "Unknown"}</strong> (inference)</span>
  `;

  const apps = d.likely_apps || [];
  const domains = d.recent_domains || [];
  if (!apps.length) {
    $("likelyApps").innerHTML = `
      <h3>Likely open apps (inference)</h3>
      <p class="hint-mini">No app fingerprints yet. Open YouTube / WhatsApp / Instagram on the phone — DNS/SNI names must be visible (DoH may hide names).</p>
      <p class="empty">Recent domains: ${domains.length ? domains.map((x) => trunc(x, 28)).join(", ") : "none yet"}</p>`;
  } else {
    $("likelyApps").innerHTML = `
      <h3>Likely open apps (inference)</h3>
      <p class="hint-mini">Best-effort from DNS/SNI + live traffic. Encrypted content is never read — not 100% proof of which app UI is open.</p>
      ${apps
        .map(
          (a) => `
        <div class="app-row">
          <div>
            <div class="app-name">${a.app}</div>
            <div class="${a.active_now ? "app-live" : "app-idle"}">${
              a.active_now ? "ACTIVE NOW" : `last ${a.last_seen_ago_sec}s ago`
            }</div>
          </div>
          <div>${a.category}<br/><span class="conf">${(a.confidence * 100).toFixed(0)}%</span></div>
          <div>${fmtBytes(a.bytes)}</div>
          <div class="app-evidence" title="${(a.evidence || []).join(", ")}">${trunc(
            (a.evidence || []).join(", ") || "—",
            48
          )}</div>
        </div>`
        )
        .join("")}
      <p class="hint-mini" style="margin-top:0.55rem">Recent domains: ${
        domains.length ? domains.map((x) => trunc(x, 24)).join(" · ") : "—"
      }</p>`;
  }

  const stats = [
    ["Packets ↑", d.packets_sent],
    ["Packets ↓", d.packets_recv],
    ["Packets total", d.packets_total],
    ["Upload", fmtBytes(d.bytes_up)],
    ["Download", fmtBytes(d.bytes_down)],
    ["Total bytes", fmtBytes(d.bytes_total)],
    ["Mbps ↑ (avg)", d.mbps_up],
    ["Mbps ↓ (avg)", d.mbps_down],
    ["Mbps ↑ live", d.mbps_up_live],
    ["Mbps ↓ live", d.mbps_down_live],
    ["Mbps total", d.mbps_total],
    ["pps", d.pps],
    ["Avg pkt size", `${d.avg_pkt_size ?? 0} B`],
    ["Up/Down ratio", d.up_down_ratio],
    ["Active flows", detail.active_flows],
  ];
  $("detailStats").innerHTML = stats
    .map(
      ([label, val]) =>
        `<div class="detail-stat"><span>${label}</span><strong>${val ?? "—"}</strong></div>`
    )
    .join("");

  const tl = d.timeline || [];
  deviceBwChart.data.labels = tl.map(() => "");
  deviceBwChart.data.datasets[0].data = tl.map((t) => t.mbps_down);
  deviceBwChart.data.datasets[1].data = tl.map((t) => t.mbps_up);
  deviceBwChart.update();

  const protocols = detail.protocols || d.protocols || {};
  deviceProtoChart.data.labels = Object.keys(protocols);
  deviceProtoChart.data.datasets[0].data = Object.values(protocols);
  deviceProtoChart.update();

  const tbody = $("deviceFlowsTable").querySelector("tbody");
  const flows = detail.flows || [];
  if (!flows.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">No active flows for this device</td></tr>';
  } else {
    tbody.innerHTML = flows
      .map((f) => {
        const remote =
          (f.destinations && f.destinations.join(", ")) ||
          `${f.dst_ip}:${f.dst_port}`;
        return `<tr>
          <td>${f.protocol}</td>
          <td title="${remote}">${trunc(remote, 40)}</td>
          <td>${f.src_port} → ${f.dst_port}</td>
          <td>${f.packets}</td>
          <td>${fmtBytes(f.bytes_up)} / ${fmtBytes(f.bytes_down)}</td>
          <td>${f.classification || "—"} (${((f.confidence || 0) * 100).toFixed(0)}%)</td>
          <td>${f.possible_service || "—"}</td>
        </tr>`;
      })
      .join("");
  }

  const dests = detail.top_destinations || [];
  $("deviceDestList").innerHTML = dests.length
    ? dests
        .map(
          (x) =>
            `<li><span title="${x.destination}">${trunc(x.destination, 42)}</span><strong>${fmtBytes(
              x.bytes
            )}</strong></li>`
        )
        .join("")
    : '<li class="empty">None yet</li>';

  const anoms = detail.anomalies || [];
  $("deviceAnomalyList").innerHTML = anoms.length
    ? anoms
        .map(
          (a) =>
            `<li><strong class="sev-${a.severity}">[${a.severity}] ${a.anomaly_type}</strong><span>${a.message}</span></li>`
        )
        .join("")
    : '<li class="empty">No flags</li>';

  $("detailNote").textContent =
    (detail.classifier && detail.classifier.disclaimer) ||
    d.classification_note ||
    "";
}

async function refreshDeviceDetail() {
  if (!selectedDeviceIp) return;
  try {
    const res = await fetch(`/api/devices/${encodeURIComponent(selectedDeviceIp)}`);
    if (res.status === 404) {
      $("detailIdentity").innerHTML =
        '<p class="empty">Device no longer in active set.</p>';
      return;
    }
    if (!res.ok) return;
    renderDeviceDetail(await res.json());
  } catch (e) {
    console.warn(e);
  }
}

function applySnapshot(data) {
  lastSnapshot = data;
  const t = data.totals || {};
  $("kpiDevices").textContent = t.devices ?? 0;
  $("kpiActive").textContent = t.active_devices ?? 0;
  $("kpiBytes").textContent = fmtBytes(t.bytes ?? 0);
  $("kpiBw").textContent = `${((t.mbps_up || 0) + (t.mbps_down || 0)).toFixed(2)} Mbps`;
  $("kpiPps").textContent = `${t.pps ?? 0} pps`;
  $("kpiFlows").textContent = t.active_flows ?? 0;

  pushBw(t.mbps_up || 0, t.mbps_down || 0);

  const protocols = data.protocols || {};
  protoChart.data.labels = Object.keys(protocols);
  protoChart.data.datasets[0].data = Object.values(protocols);
  protoChart.update();

  renderDevices(data.devices || []);

  if (selectedDeviceIp) {
    const flows = (data.flows || []).filter((f) => f.device_ip === selectedDeviceIp);
    renderFlows(flows);
    refreshDeviceDetail();
  } else {
    renderFlows(data.flows || []);
    renderDests(data.top_destinations || []);
    renderAnomalies(data.anomalies || []);
  }

  renderTimeline(data.timeline || []);

  const st = data.status || {};
  $("ifaceLabel").textContent = `iface: ${st.iface || "—"} · gw: ${st.gateway_ip || "—"}`;

  const cap = $("captureBadge");
  if (st.capture_error) {
    cap.textContent = "Capture error";
    cap.className = "badge badge-err";
    cap.title = st.capture_error;
  } else if (st.capture_running) {
    cap.textContent = `Capturing (${st.packets_captured || 0} pkts)`;
    cap.className = "badge badge-on";
  } else {
    cap.textContent = "Capture stopped";
    cap.className = "badge badge-off";
  }

  if (data.classifier && data.classifier.disclaimer) {
    $("disclaimer").textContent = data.classifier.disclaimer;
  }
}

function connectWs() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/live`);
  const badge = $("connBadge");

  ws.onopen = () => {
    badge.textContent = "Live";
    badge.className = "badge badge-on";
    setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) ws.send("ping");
    }, 15000);
  };
  ws.onmessage = (ev) => {
    try {
      applySnapshot(JSON.parse(ev.data));
    } catch (e) {
      console.warn(e);
    }
  };
  ws.onclose = () => {
    badge.textContent = "Reconnecting…";
    badge.className = "badge badge-off";
    setTimeout(connectWs, 2000);
  };
  ws.onerror = () => ws.close();
}

async function bootstrap() {
  try {
    const res = await fetch("/api/snapshot");
    if (res.ok) applySnapshot(await res.json());
  } catch (e) {
    console.warn("snapshot fetch failed", e);
  }
  connectWs();
}

bootstrap();

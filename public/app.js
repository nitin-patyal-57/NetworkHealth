const state = {
  user: null,
  networks: [],
  devices: [],
  zones: [],
  alerts: [],
  recipients: [],
  users: [],
  auditLogs: [],
  settings: {},
  scanLogs: [],
  selectedDeviceId: null,
  collapsedNodes: new Set(),
  expandedPods: new Set(),
  mapFlowMode: 'pods',
  lastMapBounds: null,
  lastRenderedPosMap: new Map(),
  devicePage: 1,
  devicePageSize: 50,
  soundEnabled: true,
  popupsPaused: localStorage.getItem('noc_popups_paused') === 'true',
  suppressedPopupCount: 0,
  eventSource: null,
  map: {
    scale: 1, tx: 40, ty: 40,
    panning: false, panStartX: 0, panStartY: 0,
    draggingId: null, dragOffsetX: 0, dragOffsetY: 0, dragMoved: false
  }
};

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    credentials: 'same-origin',
    ...options
  });
  const json = await res.json().catch(() => ({ ok: false, error: { message: 'Invalid server response' } }));
  if (!res.ok || !json.ok) {
    throw new Error(json?.error?.message || `HTTP ${res.status}`);
  }
  return json.data !== undefined ? json.data : json;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

function calcSla(d) {
  if (!d || !d.uptime_checks) return '100.0%';
  return ((d.uptime_success / d.uptime_checks) * 100).toFixed(1) + '%';
}

// ---------------- Sound & Pop-Up Notifications ----------------
function playAlertChime(severity = 'critical') {
  if (!state.soundEnabled) return;
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = severity === 'resolved' ? 'sine' : 'triangle';
    osc.frequency.setValueAtTime(severity === 'critical' ? 880 : severity === 'warning' ? 660 : 520, ctx.currentTime);
    gain.gain.setValueAtTime(0.08, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.36);
  } catch {}
}

function showPopupNotification({ title, message, meta = '', severity = 'info', deviceId = '', alertId = '', sticky = false, force = false }) {
  if (state.popupsPaused && !force) return;
  const stack = document.getElementById('popup-stack');
  const card = document.createElement('div');
  card.className = `popup-card ${severity}`;
  card.innerHTML = `
    <div class="popup-top">
      <span class="popup-title">${escapeHtml(title)}</span>
      <button class="btn btn-ghost btn-sm popup-close" style="padding:2px 6px;">✕</button>
    </div>
    <div class="popup-msg">${escapeHtml(message)}</div>
    ${meta ? `<div class="popup-meta">${escapeHtml(meta)}</div>` : ''}
    <div class="popup-actions">
      ${deviceId ? `<button class="btn btn-secondary btn-sm popup-locate">View on Map</button>` : ''}
      ${alertId && severity !== 'resolved' ? `<button class="btn btn-primary btn-sm popup-ack">Acknowledge</button>` : ''}
    </div>
  `;
  card.querySelector('.popup-close').onclick = () => card.remove();
  if (deviceId) {
    card.querySelector('.popup-locate').onclick = () => { switchView('map'); selectDevice(deviceId); };
  }
  if (alertId && severity !== 'resolved') {
    card.querySelector('.popup-ack').onclick = async () => {
      try { await api(`/api/alerts/${alertId}/acknowledge`, { method: 'POST' }); card.remove(); refreshAllData(); }
      catch (e) { alert(e.message); }
    };
  }
  stack.prepend(card);
  if (!sticky) setTimeout(() => { if (card.parentNode) card.remove(); }, 10000);
}

function triggerBrowserNotification(title, body) {
  if (state.popupsPaused) return;
  if ('Notification' in window && Notification.permission === 'granted') {
    new Notification(title, { body });
  }
}

function applyPopupsStateUI() {
  const btn = document.getElementById('toggle-popups-btn');
  const banner = document.getElementById('popup-paused-banner');
  const countEl = document.getElementById('popup-suppressed-count');
  if (btn) {
    btn.textContent = state.popupsPaused ? 'Pop-ups: STOPPED' : 'Pop-ups: ON';
    btn.classList.toggle('active', !state.popupsPaused);
    btn.classList.toggle('paused', state.popupsPaused);
  }
  if (banner) {
    banner.classList.toggle('hidden', !state.popupsPaused);
  }
  if (countEl) {
    countEl.textContent = state.suppressedPopupCount > 0
      ? ` (${state.suppressedPopupCount} muted while stopped)`
      : '';
  }
}

// ---------------- Auth & Live SSE ----------------
async function checkAuth() {
  try {
    state.user = await api('/api/auth/me');
    enterApp();
  } catch {
    document.getElementById('login-screen').classList.remove('hidden');
    document.getElementById('app-shell').classList.add('hidden');
  }
}

let dashboardRefreshTimer = null;
function scheduleDashboardRefresh() {
  if (dashboardRefreshTimer) clearInterval(dashboardRefreshTimer);
  const secs = Math.max(60, Math.min(3600, parseInt(state.settings?.dashboard_refresh_seconds || '300', 10) || 300));
  dashboardRefreshTimer = setInterval(() => { refreshAllData(); }, secs * 1000);
}

async function enterApp() {
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('app-shell').classList.remove('hidden');
  document.getElementById('user-role-label').textContent = `${state.user.name} (${state.user.role})`;
  document.body.classList.toggle('role-non-admin', !state.user?.isAdmin);
  await refreshAllData();
  connectSSE();
  updateNotifyButton();
  applyPopupsStateUI();
  scheduleDashboardRefresh();
}

function connectSSE() {
  if (state.eventSource) state.eventSource.close();
  const dot = document.getElementById('sse-dot');
  const label = document.getElementById('sse-label');
  const es = new EventSource('/api/events');
  state.eventSource = es;

  es.addEventListener('connected', () => {
    dot.className = 'status-dot online';
    label.textContent = 'Live NOC Stream';
  });

  es.addEventListener('alert', (e) => {
    const data = JSON.parse(e.data);
    if (state.popupsPaused) {
      state.suppressedPopupCount++;
      applyPopupsStateUI();
      refreshAllData();
      return;
    }
    const title = data.alertType === 'escalation'
      ? 'URGENT ESCALATION'
      : data.severity === 'critical'
        ? 'CRITICAL PRODUCTION / NETWORK ISSUE'
        : data.severity === 'warning'
          ? 'LATENCY WARNING'
          : 'DEVICE RECOVERED';
    const emailNote = data.emailSent
      ? `Email dispatched to: ${data.emailTo}`
      : (data.emailError ? `Email notice: ${data.emailError}` : '');

    showPopupNotification({
      title, message: data.message, meta: emailNote, severity: data.severity,
      deviceId: data.device?.device_id || '', alertId: data.alertId || '', sticky: data.severity === 'critical'
    });
    playAlertChime(data.severity);
    triggerBrowserNotification(title, data.message);
    refreshAllData();
  });

  let mapRenderDebounce = null;
  es.addEventListener('device_update', (e) => {
    const { device } = JSON.parse(e.data);
    if (!device) return;
    const idx = state.devices.findIndex(d => d.device_id === device.device_id);
    if (idx >= 0) state.devices[idx] = { ...state.devices[idx], ...device };
    else state.devices.push(device);
    clearTimeout(mapRenderDebounce);
    mapRenderDebounce = setTimeout(() => { renderNetworkMap(); renderDashboardFlowchart(); renderOfflineDiagram(); }, 300);
    if (state.selectedDeviceId === device.device_id) populateInspector(device);
  });

  es.addEventListener('scan_progress', (e) => {
    const p = JSON.parse(e.data);
    const banner = document.getElementById('scan-banner');
    banner.classList.remove('hidden');
    const pct = p.total > 0 ? Math.round((p.scanned / p.total) * 100) : 0;
    document.getElementById('scan-banner-text').textContent = `Scanning ${p.subnet}: ${p.scanned}/${p.total} IPs (${p.online} online)`;
    document.getElementById('scan-bar-fill').style.width = `${pct}%`;
  });

  es.addEventListener('network_attached', (e) => {
    const info = JSON.parse(e.data);
    showPopupNotification({
      title: 'LAN Attached & Discovered',
      message: `Detected ${info.interface} (${info.cidr}). Fetching connected devices for dashboard...`,
      severity: 'resolved'
    });
    refreshAllData();
  });

  es.addEventListener('monitoring_state', (e) => {
    const { paused } = JSON.parse(e.data);
    applyMonitoringStateUI(Boolean(paused));
  });

  es.addEventListener('batch_saved', () => {
    // 1-minute raw batches store quietly in raw_data/ without loading the dashboard every minute
  });

  es.addEventListener('scan_complete', (e) => {
    const s = JSON.parse(e.data);
    document.getElementById('scan-banner').classList.add('hidden');
    showPopupNotification({
      title: 'Network Scan Complete',
      message: `${s.subnet}: ${s.online} active devices found out of ${s.total} addresses.`,
      severity: 'resolved'
    });
    refreshAllData();
  });

  es.onerror = () => {
    dot.className = 'status-dot offline';
    label.textContent = 'Reconnecting...';
  };
}

// ---------------- Data Loading ----------------
async function refreshAllData() {
  const tasks = [loadDashboard(), loadNetworks(), loadDevices(), loadAlerts(), loadRecipients(), loadSettings()];
  if (state.user?.isAdmin) {
    tasks.push(loadUsers(), loadAuditLogs());
  }
  await Promise.allSettled(tasks);
  const syncEl = document.getElementById('last-sync-label');
  if (syncEl) syncEl.textContent = `Sync: ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}`;
}

async function loadDashboard() {
  const dash = await api('/api/dashboard');
  document.getElementById('company-title').textContent = dash.companyName || 'Enterprise NOC';
  state.zones = dash.zones || [];
  state.scanLogs = dash.recentScans || [];

  document.getElementById('stat-networks').textContent = dash.totalNetworks;
  document.getElementById('stat-total').textContent = dash.totalDevices;
  document.getElementById('stat-online').textContent = dash.onlineDevices;
  document.getElementById('stat-net-down').textContent = dash.netDownDevices || 0;
  document.getElementById('stat-offline').textContent = dash.offlineDevices || 0;
  document.getElementById('stat-critical').textContent = dash.criticalDown;
  document.getElementById('stat-sla').textContent = `${dash.overallSla}%`;
  document.getElementById('stat-alerts').textContent = dash.activeAlertsCount;

  const badge = document.getElementById('nav-alert-badge');
  if (dash.activeAlertsCount > 0) {
    badge.textContent = dash.activeAlertsCount;
    badge.classList.remove('hidden');
  } else {
    badge.classList.add('hidden');
  }

  renderZones(dash.zones || [], dash.activeAlerts || []);
  renderAnalytics(dash);
  renderScanLogs();
  renderAccessUrls(dash.accessUrls || []);
  applyMonitoringStateUI(Boolean(dash.monitoringPaused));
}

function applyMonitoringStateUI(paused) {
  state.monitoringPaused = paused;
  const btn = document.getElementById('toggle-monitoring-btn');
  const banner = document.getElementById('paused-banner');
  if (btn) {
    btn.textContent = paused ? '24x7: PAUSED' : '24x7: RUNNING';
    btn.classList.toggle('active', !paused);
    btn.classList.toggle('paused', paused);
  }
  if (banner) {
    banner.classList.toggle('hidden', !paused);
  }
}

function renderAnalytics(dash) {
  document.getElementById('dash-avg-latency').textContent = `Fleet Avg: ${dash.avgFleetLatencyMs || 0} ms`;
  document.getElementById('dash-total-bw').textContent = `In/Out: ${dash.totalBwInKbps || 0} / ${dash.totalBwOutKbps || 0} Kbps`;

  const slowEl = document.getElementById('analytics-slow-list');
  const slowList = dash.topSlowDevices || [];
  slowEl.innerHTML = slowList.length
    ? slowList.map(d => `
        <div class="mini-row" onclick="locateAlertDevice('${d.device_id}')">
          <div><strong>${escapeHtml(d.name)}</strong> <span class="mono muted">${escapeHtml(d.ip_address)}</span></div>
          <strong style="color:${d.response_ms > 350 ? '#fbbf24' : '#4ade80'}">${d.response_ms} ms</strong>
        </div>`).join('')
    : '<div class="muted small">No latency samples yet.</div>';

  const bwEl = document.getElementById('analytics-bw-list');
  const bwList = dash.topBandwidthDevices || [];
  bwEl.innerHTML = bwList.length
    ? bwList.map(d => `
        <div class="mini-row" onclick="locateAlertDevice('${d.device_id}')">
          <div><strong>${escapeHtml(d.name)}</strong>${d.cpu_percent !== null && d.cpu_percent !== undefined ? ` <span class="muted">CPU ${d.cpu_percent}%</span>` : ''}</div>
          <span class="mono" style="color:#93c5fd;">↓${d.bw_in_kbps} / ↑${d.bw_out_kbps} Kbps</span>
        </div>`).join('')
    : '<div class="muted small">Enable SNMP on routers/switches to view live CPU, RAM &amp; Kbps traffic.</div>';

  const venEl = document.getElementById('analytics-vendor-list');
  const venList = dash.vendorSummary || [];
  venEl.innerHTML = venList.length
    ? venList.map(v => `
        <div class="mini-row" style="cursor:default;">
          <span>${escapeHtml(v.vendor)}</span>
          <strong>${v.count}</strong>
        </div>`).join('')
    : '<div class="muted small">No vendor MAC data yet.</div>';
}

function renderAccessUrls(urls) {
  const el = document.getElementById('access-urls-list');
  if (!el) return;
  el.innerHTML = urls.length
    ? urls.map(u => `
        <div class="detected-row">
          <div><strong>${escapeHtml(u.interface)}</strong> <span class="mono" style="margin-left:8px;color:#93c5fd;">${escapeHtml(u.url)}</span></div>
          <button class="btn btn-secondary btn-sm" onclick="copyText('${escapeHtml(u.url)}')">Copy URL</button>
        </div>`).join('')
    : '<div class="muted small">No network addresses detected.</div>';
}
window.copyText = (txt) => {
  navigator.clipboard?.writeText(txt).then(() => {
    showPopupNotification({ title: 'Copied', message: txt, severity: 'resolved' });
  }).catch(() => {});
};

async function loadNetworks() {
  state.networks = await api('/api/networks');
  renderNetworks();
  populateDropdowns();
}

async function loadDevices() {
  state.devices = await api('/api/devices');
  populateDropdowns();
  renderDevicesTable();
  renderDashboardFlowchart();
  renderOfflineDiagram();
  renderNetworkMap();
}

async function loadAlerts() {
  const filter = document.getElementById('alert-status-filter').value || 'active';
  state.alerts = await api(`/api/alerts?status=${encodeURIComponent(filter)}`);
  renderAlertsTable();
}

async function loadRecipients() {
  state.recipients = await api('/api/recipients');
  renderRecipientsTable();
}

async function loadUsers() {
  state.users = await api('/api/users');
  renderUsersTable();
}

async function loadAuditLogs() {
  state.auditLogs = await api('/api/audit-logs');
  renderAuditTable();
}

async function loadSettings() {
  state.settings = await api('/api/settings');
  document.getElementById('set-smtp-host').value = state.settings.smtp_host || '';
  document.getElementById('set-smtp-port').value = state.settings.smtp_port || '587';
  document.getElementById('set-smtp-user').value = state.settings.smtp_user || '';
  document.getElementById('set-smtp-pass').value = '';
  document.getElementById('set-smtp-from').value = state.settings.smtp_from || '';
  document.getElementById('set-company-name').value = state.settings.company_name || 'Company Enterprise Network';
  document.getElementById('set-interval').value = state.settings.monitoring_interval || '60';
  document.getElementById('set-dash-refresh').value = state.settings.dashboard_refresh_seconds || '300';
  document.getElementById('set-concurrency').value = state.settings.check_concurrency || '40';
  document.getElementById('set-batch-size').value = state.settings.batch_size_per_minute || '100';
  document.getElementById('set-raw-retention').value = state.settings.raw_data_retention_days || '30';
  document.getElementById('set-timeout').value = state.settings.ping_timeout || '2000';
  document.getElementById('set-slow-ms').value = state.settings.slow_threshold_ms || '350';
  document.getElementById('set-default-esc-email').value = state.settings.default_escalation_email || '';
  document.getElementById('set-rescan-mins').value = state.settings.auto_rescan_minutes ?? '5';
  document.getElementById('set-auto-lan').checked = state.settings.auto_discover_lan !== 'false';
  document.getElementById('set-snmp-comm').value = state.settings.default_snmp_community || 'public';
  document.getElementById('set-webhook-url').value = state.settings.webhook_url || '';
  document.getElementById('set-shift-start').value = state.settings.shift_start_hour ?? '9';
  document.getElementById('set-shift-end').value = state.settings.shift_end_hour ?? '19';
  document.getElementById('set-suppress-child').checked = state.settings.suppress_child_alerts !== 'false';
  document.getElementById('set-webhook-enabled').checked = state.settings.webhook_enabled === 'true';
  document.getElementById('set-alert-down').checked = state.settings.alert_on_down === 'true';
  document.getElementById('set-alert-slow').checked = state.settings.alert_on_slow === 'true';
  document.getElementById('set-alert-recovery').checked = state.settings.alert_on_recovery === 'true';
  document.getElementById('set-esc-enabled').checked = state.settings.escalation_enabled === 'true';
}

function populateDropdowns(excludeId = '') {
  const netOpts = state.networks.map(n => `<option value="${escapeHtml(n.network_id)}">${escapeHtml(n.name)} (${escapeHtml(n.cidr)})</option>`).join('');
  const curNetMap = document.getElementById('map-network-filter').value;
  document.getElementById('map-network-filter').innerHTML = `<option value="">All Networks</option>${netOpts}`;
  document.getElementById('map-network-filter').value = curNetMap;
  document.getElementById('dev-network').innerHTML = `<option value="">Unassigned</option>${netOpts}`;
  document.getElementById('csv-default-net').innerHTML = `<option value="">Unassigned</option>${netOpts}`;

  const zoneNames = Array.from(new Set(state.devices.map(d => d.zone || 'General'))).sort();
  const zOpts = zoneNames.map(z => `<option value="${escapeHtml(z)}">${escapeHtml(z)}</option>`).join('');
  const curZMap = document.getElementById('map-zone-filter').value;
  const curZDev = document.getElementById('device-zone-filter').value;
  document.getElementById('map-zone-filter').innerHTML = `<option value="">All Zones / Lines</option>${zOpts}`;
  document.getElementById('map-zone-filter').value = curZMap;
  document.getElementById('device-zone-filter').innerHTML = `<option value="">All Zones</option>${zOpts}`;
  document.getElementById('device-zone-filter').value = curZDev;

  const pOpts = state.devices
    .filter(d => d.device_id !== excludeId && ['router', 'switch', 'firewall', 'server'].includes(d.type))
    .concat(state.devices.filter(d => d.device_id !== excludeId && !['router', 'switch', 'firewall', 'server'].includes(d.type)))
    .slice(0, 200)
    .map(d => `<option value="${escapeHtml(d.device_id)}">${escapeHtml(d.name)} (${escapeHtml(d.ip_address)})</option>`)
    .join('');
  document.getElementById('dev-parent').innerHTML = `<option value="">None (Root Node)</option>${pOpts}`;
  document.getElementById('insp-edit-parent').innerHTML = `<option value="">None (Root Node)</option>${pOpts}`;
}

// ---------------- Navigation ----------------
function switchView(viewName) {
  document.querySelectorAll('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.view === viewName));
  document.querySelectorAll('.view-section').forEach(s => s.classList.toggle('active', s.id === `view-${viewName}`));
  if (viewName === 'map') { renderNetworkMap(); fitMapToScreen(); }
  if (viewName === 'alerts') loadAlerts();
  if (viewName === 'performance') loadPerformanceAnalysis();
}
document.querySelectorAll('.nav-item').forEach(btn => btn.addEventListener('click', () => switchView(btn.dataset.view)));

// ---------------- Production Zones View ----------------
function renderZones(zones, activeAlerts) {
  const grid = document.getElementById('zones-grid');
  if (zones.length === 0) {
    grid.innerHTML = `<div class="card"><p class="muted">No networks or devices configured yet. Click <strong>+ Add Network</strong> or <strong>Bulk CSV Import</strong> to onboard your company &amp; production lines.</p></div>`;
  } else {
    grid.innerHTML = zones.map(z => {
      const pOn = z.total ? (z.online / z.total) * 100 : 0;
      const pNetDown = z.total ? ((z.netDown || 0) / z.total) * 100 : 0;
      const pOff = z.total ? ((z.offline || 0) / z.total) * 100 : 0;
      const pMaint = z.total ? (z.maintenance / z.total) * 100 : 0;
      return `
        <div class="zone-card ${(z.netDown || 0) > 0 ? 'has-outage' : ''}">
          <div class="zone-card-top">
            <h4>${escapeHtml(z.zone)}</h4>
            <span class="status-pill ${(z.netDown || 0) > 0 ? 'net-down' : 'online'}">${(z.netDown || 0) > 0 ? `${z.netDown} NET DOWN` : 'HEALTHY'}</span>
          </div>
          <div class="zone-bar">
            <div class="zone-bar-online" style="width:${pOn}%"></div>
            <div class="zone-bar-net-down" style="width:${pNetDown}%"></div>
            <div class="zone-bar-device-off" style="width:${pOff}%"></div>
            <div class="zone-bar-maint" style="width:${pMaint}%"></div>
          </div>
          <div class="zone-metrics">
            <div><span>Devices</span><strong>${z.total}</strong></div>
            <div><span>Online</span><strong style="color:#4ade80">${z.online}</strong></div>
            <div><span>Offline</span><strong style="color:#94a3b8">${z.offline || 0}</strong></div>
            <div><span>Avg Ping</span><strong>${z.avgLatencyMs}ms</strong></div>
            <div><span>SLA</span><strong>${z.slaPercent}%</strong></div>
          </div>
          <div class="zone-actions">
            <button class="btn btn-secondary btn-sm" onclick="openZoneMap('${escapeHtml(z.zone)}')">Open Map</button>
            <button class="btn btn-ghost btn-sm" onclick="openZoneDevices('${escapeHtml(z.zone)}')">View Fleet</button>
          </div>
        </div>
      `;
    }).join('');
  }

  const tbody = document.getElementById('zones-incidents-tbody');
  if (activeAlerts.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">All production lines and company devices are operating normally.</td></tr>';
  } else {
    tbody.innerHTML = activeAlerts.slice(0, 25).map(a => `
      <tr>
        <td><span class="status-pill ${a.severity === 'critical' ? 'net-down' : 'warning'}">${escapeHtml(a.severity)}</span></td>
        <td><strong>${escapeHtml(a.zone || 'General')}</strong></td>
        <td><strong>${escapeHtml(a.device_name || '')}</strong><div class="mono small muted">${escapeHtml(a.ip_address || '')}</div></td>
        <td>${escapeHtml(a.message)} ${a.impacted_count > 0 ? `<span class="status-pill net-down">${a.impacted_count} downstream</span>` : ''}</td>
        <td>${a.email_sent ? `<span style="color:#4ade80">Sent: ${escapeHtml(a.email_to)}</span>` : `<span class="muted small">${escapeHtml(a.email_error || 'Pending')}</span>`}</td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick="locateAlertDevice('${a.device_id}')">Inspect</button>
          <button class="btn btn-ghost btn-sm" onclick="ackAlert('${a.alert_id}')">Ack</button>
        </td>
      </tr>
    `).join('');
  }
}

window.openZoneMap = (zone) => {
  document.getElementById('map-zone-filter').value = zone;
  switchView('map');
};
window.openZoneDevices = (zone) => {
  document.getElementById('device-zone-filter').value = zone;
  state.devicePage = 1;
  renderDevicesTable();
  switchView('devices');
};
window.locateAlertDevice = (devId) => {
  const target = state.devices.find(d => d.device_id === devId);
  if (target) {
    const critEl = document.getElementById('map-crit-filter');
    if (critEl && critEl.value) critEl.value = '';
    const zEl = document.getElementById('map-zone-filter');
    if (zEl && zEl.value && zEl.value !== (target.zone || 'General')) zEl.value = '';
    state.collapsedNodes.clear();
    // Auto-expand the segment pod containing target if in Pod View
    const parentId = target.parent_device_id || '__ROOT__';
    const siblings = state.devices.filter(d => (d.parent_device_id || '__ROOT__') === parentId);
    const pods = buildSegmentPods(siblings, parentId, 24);
    const ownerPod = pods.find(p => p.devices.some(x => x.device_id === devId));
    if (ownerPod) state.expandedPods.add(ownerPod.podId);
  }
  switchView('map');
  if (target) {
    const pos = state.lastRenderedPosMap.get(target.device_id);
    if (pos) {
      const container = document.getElementById('map-canvas-container');
      state.map.scale = 1;
      state.map.tx = Math.round((container.clientWidth || 900) / 2 - (pos.x + MAP_NODE_W / 2) * state.map.scale);
      state.map.ty = Math.round((container.clientHeight || 600) / 2 - (pos.y + MAP_NODE_H / 2) * state.map.scale);
      applyMapTransform();
    }
  }
  selectDevice(devId);
};
window.ackAlert = async (id) => { await api(`/api/alerts/${id}/acknowledge`, { method: 'POST' }); refreshAllData(); };

// ---------------- Scalable Network Map ----------------
function getNodeIconPath(type) {
  switch (type) {
    case 'router': return 'M4 14h16v4H4z M7 10l2-5 M17 10l-2-5 M12 10V4';
    case 'switch': return 'M3 8h18v8H3z M7 12h2 M11 12h2 M15 12h2';
    case 'firewall': return 'M4 5h16v14H4z M4 10h16 M4 15h16 M10 5v5 M14 10v5';
    case 'server': return 'M4 4h16v6H4z M4 14h16v6H4z M8 7h.01 M8 17h.01';
    case 'plc': return 'M4 4h16v16H4z M8 9h8 M8 13h5 M15 13h1';
    case 'access_point': return 'M12 18h.01 M8.5 14.5a5 5 0 0 1 7 0 M5 11a10 10 0 0 1 14 0';
    case 'printer': return 'M6 9V4h12v5 M6 18H4v-6h16v6h-2 M6 14h12v6H6z';
    default: return 'M4 5h16v10H4z M8 19h8 M12 15v4';
  }
}

function getFilteredMapDevices() {
  const netF = document.getElementById('map-network-filter').value;
  const zoneF = document.getElementById('map-zone-filter').value;
  const critF = document.getElementById('map-crit-filter').value;
  const slowMs = parseInt(state.settings.slow_threshold_ms || '350', 10);

  let devs = state.devices.filter(d => {
    if (netF && d.network_id !== netF) return false;
    if (zoneF && (d.zone || 'General') !== zoneF) return false;
    if (critF === 'active_net' && d.status === 'offline') return false;
    if (critF === 'offline_only' && d.status !== 'offline') return false;
    if (critF === 'critical' && d.criticality !== 'critical') return false;
    if (critF === 'issues' && !(d.status === 'net_down' || (d.status === 'online' && d.response_ms > slowMs))) return false;
    return true;
  });

  // Hide descendants of collapsed nodes
  const parentMap = new Map(devs.map(d => [d.device_id, d.parent_device_id]));
  const isHiddenByCollapse = (id) => {
    let cur = parentMap.get(id);
    let guard = 0;
    while (cur && guard++ < 15) {
      if (state.collapsedNodes.has(cur)) return true;
      cur = parentMap.get(cur);
    }
    return false;
  };
  return devs.filter(d => !isHiddenByCollapse(d.device_id));
}

const MAP_NODE_W = 204;
const MAP_NODE_H = 84;

function ipSortValue(ip) {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some(Number.isNaN)) return 0;
  return (((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256) + parts[3];
}

function computeDefaultPositions(devices) {
  const placed = new Map();
  const count = devices.length;
  if (count === 0) return placed;

  const byId = new Map(devices.map(d => [d.device_id, d]));
  const roots = devices.filter(d => !d.parent_device_id || !byId.has(d.parent_device_id));
  const childrenMap = new Map();
  for (const d of devices) {
    if (d.parent_device_id && byId.has(d.parent_device_id)) {
      if (!childrenMap.has(d.parent_device_id)) childrenMap.set(d.parent_device_id, []);
      childrenMap.get(d.parent_device_id).push(d);
    }
  }
  for (const list of childrenMap.values()) {
    list.sort((a, b) => (a.zone || '').localeCompare(b.zone || '') || ipSortValue(a.ip_address) - ipSortValue(b.ip_address));
  }

  // Generous card spacing + center spine corridor so backbone links never cross over cards
  const gapX = 236;
  const gapY = 140;
  const spineGap = 44;

  if (count <= 8) {
    let cursorX = 60;
    function layoutTree(node, depth) {
      const kids = childrenMap.get(node.device_id) || [];
      const y = 60 + depth * gapY;
      if (kids.length === 0) {
        placed.set(node.device_id, { x: cursorX, y });
        cursorX += gapX;
        return cursorX - gapX;
      }
      const kidXs = kids.map(k => layoutTree(k, depth + 1));
      const avgX = (kidXs[0] + kidXs[kidXs.length - 1]) / 2;
      placed.set(node.device_id, { x: avgX, y });
      return avgX;
    }
    roots.forEach(r => { layoutTree(r, 0); cursorX += 50; });
  } else {
    const leafCols = count <= 80 ? 4 : 8;
    let cursorX = 60;

    function layoutCluster(node, depth) {
      const kids = childrenMap.get(node.device_id) || [];
      const y = 60 + depth * gapY;
      const branchKids = kids.filter(k => (childrenMap.get(k.device_id) || []).length > 0);
      const leafKids = kids.filter(k => (childrenMap.get(k.device_id) || []).length === 0);

      if (kids.length === 0) {
        placed.set(node.device_id, { x: cursorX, y });
        cursorX += gapX;
        return { centerX: cursorX - gapX, maxY: y };
      }

      const startX = cursorX;
      let maxBranchY = y;
      if (branchKids.length > 0) {
        branchKids.forEach(bk => {
          const res = layoutCluster(bk, depth + 1);
          if (res.maxY > maxBranchY) maxBranchY = res.maxY;
        });
      }

      let gridCenterX = null;
      if (leafKids.length > 0) {
        const cols = Math.min(leafCols, leafKids.length);
        const multiRowEven = cols >= 2 && cols % 2 === 0 && leafKids.length > cols;
        const midCol = cols / 2;
        const gridStartX = branchKids.length > 0 ? cursorX + 30 : startX;
        const leafStartY = branchKids.length > 0 ? maxBranchY + gapY : y + gapY;

        let minBlockX = Infinity;
        let maxBlockX = -Infinity;
        leafKids.forEach((lk, idx) => {
          const col = idx % cols;
          const row = Math.floor(idx / cols);
          const corridorShift = multiRowEven ? (col >= midCol ? spineGap : 0) : 0;
          const x = gridStartX + col * gapX + corridorShift;
          const cy = leafStartY + row * gapY;
          placed.set(lk.device_id, { x, y: cy });
          if (x < minBlockX) minBlockX = x;
          if (x > maxBlockX) maxBlockX = x;
        });

        gridCenterX = Math.round((minBlockX + maxBlockX) / 2);
        cursorX = Math.max(cursorX, maxBlockX + gapX);
      }

      const spanEndX = Math.max(startX, cursorX - gapX);
      const centerX = gridCenterX !== null && branchKids.length === 0
        ? gridCenterX
        : Math.round((startX + spanEndX) / 2);
      placed.set(node.device_id, { x: centerX, y });
      return { centerX, maxY: maxBranchY };
    }

    const hierarchyRoots = roots.filter(r => (childrenMap.get(r.device_id) || []).length > 0);
    const orphanRoots = roots.filter(r => (childrenMap.get(r.device_id) || []).length === 0);

    hierarchyRoots.forEach(r => { layoutCluster(r, 0); cursorX += 70; });

    if (orphanRoots.length > 0) {
      const byZone = new Map();
      for (const d of orphanRoots) {
        const z = d.zone || 'General';
        if (!byZone.has(z)) byZone.set(z, []);
        byZone.get(z).push(d);
      }
      let gridY = hierarchyRoots.length > 0 ? Math.max(...Array.from(placed.values()).map(p => p.y), 60) + gapY + 40 : 60;
      const cols = count <= 80 ? 4 : 8;
      for (const [, list] of byZone.entries()) {
        list.forEach((d, idx) => {
          placed.set(d.device_id, {
            x: 60 + (idx % cols) * gapX,
            y: gridY + Math.floor(idx / cols) * gapY
          });
        });
        gridY += (Math.ceil(list.length / cols)) * gapY + 55;
      }
    }
  }

  devices.forEach((d, idx) => {
    if (!placed.has(d.device_id)) {
      placed.set(d.device_id, { x: 60 + (idx % 8) * gapX, y: 60 + Math.floor(idx / 8) * gapY });
    }
  });
  return placed;
}

function buildSegmentPods(leafDevs, parentId, podSize = 24) {
  const sorted = [...leafDevs].sort((a, b) =>
    (a.zone || 'General').localeCompare(b.zone || 'General') || ipSortValue(a.ip_address) - ipSortValue(b.ip_address)
  );
  const byZone = new Map();
  for (const d of sorted) {
    const z = d.zone || 'General';
    if (!byZone.has(z)) byZone.set(z, []);
    byZone.get(z).push(d);
  }
  const slowMs = parseInt(state.settings?.slow_threshold_ms || '350', 10);
  const pods = [];
  let idx = 0;
  for (const [zone, list] of byZone.entries()) {
    const totalChunks = Math.ceil(list.length / podSize);
    for (let c = 0; c < totalChunks; c++) {
      const slice = list.slice(c * podSize, (c + 1) * podSize);
      idx++;
      const firstIp = slice[0]?.ip_address || '';
      const lastIp = slice[slice.length - 1]?.ip_address || '';
      const shortRange = firstIp && lastIp && firstIp !== lastIp
        ? `.${firstIp.split('.').pop()} – .${lastIp.split('.').pop()}`
        : firstIp;
      const on = slice.filter(d => d.status === 'online').length;
      const nd = slice.filter(d => d.status === 'net_down').length;
      const off = slice.filter(d => d.status === 'offline').length;
      const slow = slice.filter(d => d.status === 'online' && d.response_ms > slowMs).length;
      const lats = slice.filter(d => d.status === 'online' && d.response_ms > 0).map(d => d.response_ms);
      const avgMs = lats.length ? Math.round(lats.reduce((a, b) => a + b, 0) / lats.length) : 0;
      pods.push({
        podId: `POD::${parentId}::${idx}`,
        parentId,
        index: idx,
        zone,
        title: totalChunks > 1 ? `${zone} • Block ${c + 1}` : zone,
        subtitle: `${shortRange} (${slice.length} devices)`,
        devices: slice,
        onlineCount: on,
        netDownCount: nd,
        offlineCount: off,
        slowCount: slow,
        avgMs
      });
    }
  }
  return pods;
}

function renderDashboardFlowchart() {
  const svg = document.getElementById('dash-flowchart-svg');
  const sumEl = document.getElementById('dash-flow-summary');
  if (!svg) return;
  svg.innerHTML = '';

  const devs = state.devices || [];
  if (sumEl) {
    const on = devs.filter(d => d.status === 'online').length;
    const nd = devs.filter(d => d.status === 'net_down').length;
    const off = devs.filter(d => d.status === 'offline').length;
    sumEl.textContent = `${devs.length} Total • ${on} Online • ${nd} Net Down • ${off} Offline`;
  }

  if (devs.length === 0) {
    svg.setAttribute('viewBox', '0 0 800 120');
    svg.setAttribute('height', '120');
    svg.innerHTML = `<text x="400" y="65" text-anchor="middle" fill="#64748b" font-size="13">No devices discovered yet. Connect LAN or add a network to render the flowchart.</text>`;
    return;
  }

  const byId = new Map(devs.map(d => [d.device_id, d]));
  const hubs = devs.filter(d => (!d.parent_device_id || !byId.has(d.parent_device_id)) && devs.some(c => c.parent_device_id === d.device_id));
  const primaryHub = hubs[0] || devs.find(d => ['router', 'switch', 'firewall'].includes(d.type)) || null;
  const leafDevs = primaryHub ? devs.filter(d => d.device_id !== primaryHub.device_id) : devs;
  const pods = buildSegmentPods(leafDevs, primaryHub ? primaryHub.device_id : '__ROOT__', 24);

  const podCols = pods.length <= 4 ? 1 : 2;
  const podRows = Math.ceil(pods.length / podCols);
  const podW = 240;
  const podH = 66;
  const podGapX = 266;
  const podGapY = 82;

  const col1X = 28;
  const col2X = 330;
  const col3X = col2X + (podCols === 2 ? podGapX + podW + 90 : podW + 105);
  const totalH = Math.max(290, 48 + podRows * podGapY + 24);
  const totalW = col3X + 235;
  const midY = Math.round(totalH / 2);

  const ns = 'http://www.w3.org/2000/svg';
  const mk = (tag, attrs) => {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
    return n;
  };

  const defs = mk('defs', {});
  defs.innerHTML = `
    <marker id="dash-arrow-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
    </marker>
    <marker id="dash-arrow-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#4ade80"/>
    </marker>
    <marker id="dash-arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#f87171"/>
    </marker>
    <marker id="dash-arrow-slate" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/>
    </marker>
  `;
  svg.appendChild(defs);

  const coreW = 225;
  const coreH = 92;
  const coreY = Math.round(midY - coreH / 2);
  const coreRightX = col1X + coreW;
  const coreCenterY = coreY + coreH / 2;

  const onCount = devs.filter(d => d.status === 'online').length;
  const ndCount = devs.filter(d => d.status === 'net_down').length;
  const offCount = devs.filter(d => d.status === 'offline').length;
  const outcomes = [
    { label: 'ONLINE (WORKING)', count: onCount, color: '#4ade80', bg: 'rgba(34,197,94,0.12)', arrow: 'dash-arrow-green', filter: 'active_net', targetView: 'map' },
    { label: 'NETWORK DOWN', count: ndCount, color: '#f87171', bg: 'rgba(239,68,68,0.12)', arrow: 'dash-arrow-red', filter: 'issues', targetView: 'map' },
    { label: 'OFFLINE (DEVICE OFF)', count: offCount, color: '#cbd5e1', bg: 'rgba(100,116,139,0.16)', arrow: 'dash-arrow-slate', filter: 'offline_only', targetView: 'map' }
  ];
  const outW = 205;
  const outH = 66;
  const outStartY = Math.round(midY - (outcomes.length * 86 - 20) / 2);

  const podCoords = pods.map((p, idx) => {
    const c = Math.floor(idx / podRows);
    const r = idx % podRows;
    return {
      pod: p,
      x: col2X + c * podGapX,
      y: Math.round((totalH - podRows * podGapY + 16) / 2) + r * podGapY
    };
  });

  podCoords.forEach(({ pod, x, y }) => {
    const py = y + podH / 2;
    const isErr = pod.netDownCount > 0;
    const busX = col1X + coreW + 38;
    svg.appendChild(mk('path', {
      d: `M ${coreRightX} ${coreCenterY} L ${busX} ${coreCenterY} L ${busX} ${py} L ${x - 2} ${py}`,
      fill: 'none',
      stroke: isErr ? 'rgba(248,113,113,0.7)' : 'rgba(56,189,248,0.45)',
      'stroke-width': 1.6,
      'marker-end': isErr ? 'url(#dash-arrow-red)' : 'url(#dash-arrow-blue)'
    }));

    const collectorX = col3X - 44;
    const targets = [];
    if (pod.onlineCount > 0) targets.push(0);
    if (pod.netDownCount > 0) targets.push(1);
    if (pod.offlineCount > 0) targets.push(2);
    for (const ti of targets) {
      const oy = outStartY + ti * 86 + outH / 2;
      svg.appendChild(mk('path', {
        d: `M ${x + podW} ${py} C ${collectorX} ${py}, ${collectorX} ${oy}, ${col3X - 4} ${oy}`,
        fill: 'none',
        stroke: ti === 1 ? 'rgba(248,113,113,0.45)' : ti === 2 ? 'rgba(148,163,184,0.45)' : 'rgba(74,222,128,0.28)',
        'stroke-width': 1.4,
        'marker-end': `url(#${outcomes[ti].arrow})`
      }));
    }
  });

  const coreDown = primaryHub && primaryHub.status === 'net_down';
  const coreG = mk('g', { transform: `translate(${col1X}, ${coreY})`, class: 'dash-flow-node' });
  coreG.innerHTML = `
    <rect class="flow-box" width="${coreW}" height="${coreH}" rx="12" fill="#111b2e" stroke="${coreDown ? '#f87171' : '#38bdf8'}" stroke-width="2"></rect>
    <rect x="0" y="8" width="5" height="${coreH - 16}" rx="2.5" fill="${coreDown ? '#f87171' : '#4ade80'}"></rect>
    <text x="18" y="27" fill="#7dd3fc" font-size="10.5" font-weight="700">CORE GATEWAY / LAN</text>
    <text x="18" y="47" fill="#f8fafc" font-size="13.5" font-weight="700">${escapeHtml((primaryHub ? primaryHub.name : 'Company Network').slice(0, 22))}</text>
    <text x="18" y="66" fill="#94a3b8" font-size="11.5" font-family="monospace">${escapeHtml(primaryHub ? primaryHub.ip_address : 'All Subnets')}</text>
    <text x="${coreW - 14}" y="78" text-anchor="end" fill="${coreDown ? '#f87171' : '#4ade80'}" font-size="11" font-weight="700">${coreDown ? 'NET DOWN' : `${primaryHub?.response_ms || 1}ms • ONLINE`}</text>
  `;
  coreG.onclick = () => {
    if (primaryHub) locateAlertDevice(primaryHub.device_id);
    else switchView('map');
  };
  svg.appendChild(coreG);

  podCoords.forEach(({ pod, x, y }) => {
    const borderCol = pod.netDownCount > 0 ? '#f87171' : pod.offlineCount > 0 ? '#94a3b8' : 'rgba(34,197,94,0.55)';
    const g = mk('g', { transform: `translate(${x}, ${y})`, class: 'dash-flow-node' });
    const pctOn = pod.devices.length ? (pod.onlineCount / pod.devices.length) * (podW - 24) : 0;
    const pctNd = pod.devices.length ? (pod.netDownCount / pod.devices.length) * (podW - 24) : 0;
    g.innerHTML = `
      <rect class="flow-box" width="${podW}" height="${podH}" rx="10" fill="#111b2e" stroke="${borderCol}" stroke-width="1.5"></rect>
      <text x="12" y="21" fill="#f8fafc" font-size="12" font-weight="700">${escapeHtml(pod.title.slice(0, 25))}</text>
      <text x="12" y="38" fill="#94a3b8" font-size="10.5" font-family="monospace">${escapeHtml(pod.subtitle)}</text>
      <text x="${podW - 12}" y="21" text-anchor="end" fill="#4ade80" font-size="11" font-weight="700">${pod.onlineCount}/${pod.devices.length} Up</text>
      <text x="${podW - 12}" y="38" text-anchor="end" fill="${pod.netDownCount > 0 ? '#f87171' : '#94a3b8'}" font-size="10">${pod.netDownCount > 0 ? `${pod.netDownCount} Net Down` : pod.offlineCount > 0 ? `${pod.offlineCount} Offline` : `${pod.avgMs}ms avg`}</text>
      <rect x="12" y="49" width="${podW - 24}" height="6" rx="3" fill="#1e293b"></rect>
      <rect x="12" y="49" width="${Math.round(pctOn)}" height="6" rx="3" fill="#22c55e"></rect>
      ${pctNd > 0 ? `<rect x="${12 + Math.round(pctOn)}" y="49" width="${Math.round(pctNd)}" height="6" rx="3" fill="#ef4444"></rect>` : ''}
    `;
    g.onclick = () => {
      state.mapFlowMode = 'pods';
      state.expandedPods.clear();
      state.expandedPods.add(pod.podId);
      switchView('map');
    };
    svg.appendChild(g);
  });

  outcomes.forEach((o, i) => {
    const oy = outStartY + i * 86;
    const g = mk('g', { transform: `translate(${col3X}, ${oy})`, class: 'dash-flow-node' });
    g.innerHTML = `
      <rect class="flow-box" width="${outW}" height="${outH}" rx="10" fill="${o.bg}" stroke="${o.color}" stroke-width="1.6"></rect>
      <text x="14" y="24" fill="${o.color}" font-size="10.5" font-weight="700">${o.label}</text>
      <text x="14" y="49" fill="#f8fafc" font-size="22" font-weight="700">${o.count}</text>
      <text x="${outW - 12}" y="47" text-anchor="end" fill="#94a3b8" font-size="11">View &#8594;</text>
    `;
    g.onclick = () => {
      document.getElementById('map-crit-filter').value = o.filter;
      switchView(o.targetView);
    };
    svg.appendChild(g);
  });

  svg.setAttribute('viewBox', `0 0 ${totalW} ${totalH}`);
  svg.setAttribute('width', totalW);
  svg.setAttribute('height', totalH);
}

const dashFlowBtn = document.getElementById('dash-open-flowchart-btn');
if (dashFlowBtn) dashFlowBtn.onclick = () => switchView('map');

function fitMapToScreen() {
  const container = document.getElementById('map-canvas-container');
  let bounds = state.lastMapBounds;
  if (!bounds) {
    const devices = getFilteredMapDevices();
    if (devices.length === 0) return;
    const defaults = computeDefaultPositions(devices);
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    devices.forEach(d => {
      const def = defaults.get(d.device_id);
      const x = d.pos_x !== null && d.pos_x !== undefined ? Number(d.pos_x) : def.x;
      const y = d.pos_y !== null && d.pos_y !== undefined ? Number(d.pos_y) : def.y;
      if (x < minX) minX = x;
      if (y < minY) minY = y;
      if (x + MAP_NODE_W > maxX) maxX = x + MAP_NODE_W;
      if (y + MAP_NODE_H > maxY) maxY = y + MAP_NODE_H;
    });
    bounds = { minX, minY, maxX, maxY };
  }
  const { minX, minY, maxX, maxY } = bounds;
  if (!Number.isFinite(minX) || !Number.isFinite(maxX)) return;
  const cw = Math.max(300, container.clientWidth || 900);
  const ch = Math.max(250, container.clientHeight || 600);
  const bw = Math.max(220, maxX - minX + 80);
  const bh = Math.max(140, maxY - minY + 80);
  const scale = Math.min(1.05, Math.max(0.15, Math.min(cw / bw, ch / bh)));
  state.map.scale = Number(scale.toFixed(2));
  state.map.tx = Math.round((cw - (maxX - minX) * state.map.scale) / 2 - minX * state.map.scale);
  state.map.ty = Math.round((ch - (maxY - minY) * state.map.scale) / 2 - minY * state.map.scale);
  applyMapTransform();
}

function renderOfflineDiagram() {
  const svg = document.getElementById('offline-diagram-svg');
  const emptyEl = document.getElementById('offline-diagram-empty');
  const countBadge = document.getElementById('offline-diagram-count');
  if (!svg || !emptyEl || !countBadge) return;

  const offlineDevs = state.devices
    .filter(d => d.status === 'offline')
    .sort((a, b) => (a.zone || '').localeCompare(b.zone || '') || ipSortValue(a.ip_address) - ipSortValue(b.ip_address));

  countBadge.textContent = `${offlineDevs.length} Offline`;
  svg.innerHTML = '';

  if (offlineDevs.length === 0) {
    svg.style.display = 'none';
    emptyEl.classList.remove('hidden');
    return;
  }
  svg.style.display = 'block';
  emptyEl.classList.add('hidden');

  const devById = new Map(state.devices.map(d => [d.device_id, d]));
  // Group offline devices by parent router/switch (or Zone if standalone)
  const groupsMap = new Map();
  for (const d of offlineDevs) {
    const parent = d.parent_device_id ? devById.get(d.parent_device_id) : null;
    const key = parent ? parent.device_id : `ZONE:${d.zone || 'General'}`;
    if (!groupsMap.has(key)) {
      groupsMap.set(key, {
        key,
        parent,
        label: parent ? parent.name : (d.zone || 'General'),
        subLabel: parent ? parent.ip_address : 'Zone / Unlinked Endpoints',
        parentStatus: parent ? parent.status : 'online',
        items: []
      });
    }
    groupsMap.get(key).items.push(d);
  }

  const cardW = 196;
  const cardH = 74;
  const gapX = 224;
  const gapY = 104;
  const spineGap = 36;
  const maxCols = 4;

  let curY = 20;
  let maxSvgW = 680;
  const ns = 'http://www.w3.org/2000/svg';
  const el = (tag, attrs) => {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
    return n;
  };

  for (const grp of groupsMap.values()) {
    const cols = Math.min(maxCols, grp.items.length);
    const multiRowEven = cols >= 2 && cols % 2 === 0 && grp.items.length > cols;
    const midCol = cols / 2;
    const blockStartX = 28;
    const leafStartY = curY + 114;

    const childPositions = grp.items.map((d, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const shift = multiRowEven && col >= midCol ? spineGap : 0;
      return { dev: d, x: blockStartX + col * gapX + shift, y: leafStartY + row * gapY, col, row };
    });

    const minX = childPositions[0].x;
    const maxCardRight = Math.max(...childPositions.map(c => c.x + cardW));
    maxSvgW = Math.max(maxSvgW, maxCardRight + 32);

    // Center parent hub directly above the group block
    const hubW = 224;
    const hubH = 60;
    const hubX = Math.round((minX + maxCardRight) / 2 - hubW / 2);
    const hubY = curY;
    const px = hubX + hubW / 2;
    const py = hubY + hubH;

    // Draw orthogonal slate backbone + horizontal distribution rails
    const rows = [];
    for (const cp of childPositions) {
      if (!rows[cp.row]) rows[cp.row] = [];
      rows[cp.row].push(cp);
    }

    if (rows.length === 1) {
      const railY = Math.round((py + rows[0][0].y) / 2);
      const xs = rows[0].map(c => c.x + cardW / 2);
      svg.appendChild(el('path', { d: `M ${px} ${py} L ${px} ${railY}`, stroke: '#475569', 'stroke-width': 2, fill: 'none' }));
      if (Math.max(...xs) > Math.min(...xs)) {
        svg.appendChild(el('path', { d: `M ${Math.min(px, ...xs)} ${railY} L ${Math.max(px, ...xs)} ${railY}`, stroke: '#475569', 'stroke-width': 1.6, fill: 'none' }));
      }
      for (const cp of rows[0]) {
        const kx = cp.x + cardW / 2;
        svg.appendChild(el('path', { d: `M ${kx} ${railY} L ${kx} ${cp.y}`, stroke: '#475569', 'stroke-width': 1.6, fill: 'none' }));
      }
    } else {
      let spineX = px;
      const overlaps = childPositions.some(c => spineX >= c.x - 8 && spineX <= c.x + cardW + 8);
      if (overlaps) spineX = minX - 18;
      const firstRailY = Math.min(py + 18, rows[0][0].y - 18);
      const lastRailY = rows[rows.length - 1][0].y - 18;

      const trunkD = spineX === px
        ? `M ${px} ${py} L ${px} ${lastRailY}`
        : `M ${px} ${py} L ${px} ${firstRailY} L ${spineX} ${firstRailY} L ${spineX} ${lastRailY}`;
      svg.appendChild(el('path', { d: trunkD, stroke: '#475569', 'stroke-width': 2, fill: 'none' }));

      for (const r of rows) {
        const railY = r[0].y - 18;
        const rxs = r.map(c => c.x + cardW / 2);
        svg.appendChild(el('path', {
          d: `M ${Math.min(spineX, ...rxs)} ${railY} L ${Math.max(spineX, ...rxs)} ${railY}`,
          stroke: '#475569', 'stroke-width': 1.6, fill: 'none'
        }));
        for (const cp of r) {
          const kx = cp.x + cardW / 2;
          svg.appendChild(el('path', { d: `M ${kx} ${railY} L ${kx} ${cp.y}`, stroke: '#475569', 'stroke-width': 1.6, fill: 'none' }));
        }
      }
    }

    // Hub card (Parent Router / Zone)
    const hubStroke = grp.parentStatus === 'online' ? 'rgba(34, 197, 94, 0.55)' : '#475569';
    const hubDot = grp.parentStatus === 'online' ? '#4ade80' : '#94a3b8';
    const hubG = el('g', { transform: `translate(${hubX}, ${hubY})`, class: grp.parent ? 'offline-node' : '' });
    hubG.innerHTML = `
      <rect class="node-card" width="${hubW}" height="${hubH}" rx="10" fill="#131e33" stroke="${hubStroke}" stroke-width="1.6"></rect>
      <circle cx="15" cy="21" r="4.5" fill="${hubDot}"></circle>
      <text x="27" y="24" fill="#f8fafc" font-size="12.5" font-weight="700">${escapeHtml(grp.label.slice(0, 22))}</text>
      <text x="15" y="44" fill="#94a3b8" font-size="10.5" font-family="monospace">${escapeHtml(grp.subLabel)}</text>
      <text x="${hubW - 12}" y="44" text-anchor="end" fill="#cbd5e1" font-size="10" font-weight="700">${grp.items.length} off</text>
    `;
    if (grp.parent) hubG.onclick = () => locateAlertDevice(grp.parent.device_id);
    svg.appendChild(hubG);

    // Offline leaf cards
    for (const cp of childPositions) {
      const d = cp.dev;
      const g = el('g', { transform: `translate(${cp.x}, ${cp.y})`, class: 'offline-node' });
      const seenTxt = d.last_seen ? formatTime(d.last_seen).split(',')[0] : 'Not seen';
      g.innerHTML = `
        <rect class="node-card" width="${cardW}" height="${cardH}" rx="9" fill="#0f172a" stroke="#475569" stroke-width="1.4"></rect>
        <rect x="0" y="6" width="4" height="${cardH - 12}" rx="2" fill="#64748b"></rect>
        <circle cx="15" cy="20" r="4" fill="#94a3b8"></circle>
        <text x="26" y="23" fill="#e2e8f0" font-size="12" font-weight="700">${escapeHtml(d.name.slice(0, 18))}</text>
        <text x="14" y="40" fill="#94a3b8" font-size="10.5" font-family="monospace">${escapeHtml(d.ip_address)}</text>
        <text x="14" y="59" fill="#64748b" font-size="10">${escapeHtml((d.zone || 'General').slice(0, 13))}</text>
        <rect x="${cardW - 66}" y="47" width="56" height="18" rx="5" fill="rgba(100,116,139,0.22)" stroke="#64748b" stroke-width="0.8"></rect>
        <text x="${cardW - 38}" y="59" text-anchor="middle" fill="#cbd5e1" font-size="9" font-weight="700">OFFLINE</text>
      `;
      g.title = `${d.name} (${d.ip_address}) • Last seen: ${seenTxt}`;
      g.onclick = () => locateAlertDevice(d.device_id);
      svg.appendChild(g);
    }

    curY = leafStartY + rows.length * gapY + 24;
  }

  svg.setAttribute('viewBox', `0 0 ${maxSvgW} ${curY}`);
  svg.setAttribute('width', maxSvgW);
  svg.setAttribute('height', curY);
}

const offlineMapBtn = document.getElementById('offline-open-map-btn');
if (offlineMapBtn) {
  offlineMapBtn.onclick = () => {
    document.getElementById('map-crit-filter').value = 'offline_only';
    switchView('map');
  };
}

function renderNetworkMap() {
  const devices = getFilteredMapDevices();
  const emptyEl = document.getElementById('map-empty-state');
  const linksLayer = document.getElementById('map-links-layer');
  const nodesLayer = document.getElementById('map-nodes-layer');
  linksLayer.innerHTML = '';
  nodesLayer.innerHTML = '';
  state.lastRenderedPosMap.clear();
  state.lastMapBounds = null;

  const podsBtn = document.getElementById('map-collapse-all');
  const expBtn = document.getElementById('map-expand-all');
  if (podsBtn) podsBtn.classList.toggle('active', state.mapFlowMode === 'pods');
  if (expBtn) expBtn.classList.toggle('active', state.mapFlowMode === 'expanded');

  if (devices.length === 0) {
    emptyEl.classList.remove('hidden');
    return;
  }
  emptyEl.classList.add('hidden');

  const slowMs = parseInt(state.settings.slow_threshold_ms || '350', 10);
  const childCountMap = new Map();
  for (const d of state.devices) {
    if (d.parent_device_id) {
      childCountMap.set(d.parent_device_id, (childCountMap.get(d.parent_device_id) || 0) + 1);
    }
  }

  const ns = 'http://www.w3.org/2000/svg';
  const mkSvg = (tag, attrs = {}) => {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
    return n;
  };
  const appendLinkPath = (dAttr, cls, arrow = true) => {
    const path = mkSvg('path', { d: dAttr, class: cls });
    if (arrow) path.setAttribute('marker-end', cls.includes('net-down') ? 'url(#flow-arrow-down)' : 'url(#flow-arrow)');
    linksLayer.appendChild(path);
  };

  const bounds = { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity };
  const trackBound = (x, y, w, h) => {
    if (x < bounds.minX) bounds.minX = x;
    if (y < bounds.minY) bounds.minY = y;
    if (x + w > bounds.maxX) bounds.maxX = x + w;
    if (y + h > bounds.maxY) bounds.maxY = y + h;
  };

  const renderDeviceCard = (d, pos) => {
    state.lastRenderedPosMap.set(d.device_id, pos);
    trackBound(pos.x, pos.y, MAP_NODE_W, MAP_NODE_H);
    const isSlow = d.status === 'online' && d.response_ms > slowMs;
    const statusClass = d.status === 'maintenance' ? 'status-maintenance' : d.status === 'offline' ? 'status-offline' : d.status === 'net_down' ? 'status-net_down' : isSlow ? 'status-warning' : d.status === 'online' ? 'status-online' : '';
    const statusColor = d.status === 'maintenance' ? '#c084fc' : d.status === 'offline' ? '#94a3b8' : d.status === 'net_down' ? '#f87171' : isSlow ? '#fbbf24' : d.status === 'online' ? '#4ade80' : '#94a3b8';
    const badgeBg = d.status === 'maintenance' ? 'rgba(168,85,247,0.16)' : d.status === 'offline' ? 'rgba(100,116,139,0.2)' : d.status === 'net_down' ? 'rgba(239,68,68,0.16)' : isSlow ? 'rgba(245,158,11,0.16)' : d.status === 'online' ? 'rgba(34,197,94,0.14)' : 'rgba(148,163,184,0.14)';
    const latencyLabel = d.status === 'maintenance' ? 'MAINT' : d.status === 'offline' ? 'OFFLINE' : d.status === 'net_down' ? 'NET DOWN' : isSlow ? `${d.response_ms}ms` : d.status === 'online' ? `${d.response_ms}ms` : 'WAIT';
    const kidsCount = childCountMap.get(d.device_id) || 0;
    const isCollapsed = state.collapsedNodes.has(d.device_id);

    const g = mkSvg('g', {
      class: `map-node ${statusClass} ${state.selectedDeviceId === d.device_id ? 'selected' : ''}`,
      transform: `translate(${pos.x}, ${pos.y})`
    });
    g.innerHTML = `
      <rect class="node-card" width="${MAP_NODE_W}" height="${MAP_NODE_H}"></rect>
      <rect x="0" y="6" width="4" height="${MAP_NODE_H - 12}" rx="2" fill="${statusColor}"></rect>
      <circle cx="17" cy="22" r="4.5" fill="${statusColor}"></circle>
      <g transform="translate(27, 11) scale(0.8)" stroke="#93c5fd" stroke-width="1.8" fill="none"><path d="${getNodeIconPath(d.type)}"></path></g>
      <text x="50" y="25" fill="#f8fafc" font-size="12.5" font-weight="700">${escapeHtml(d.name.slice(0, 17))}</text>
      ${d.criticality === 'critical' ? `<text x="${MAP_NODE_W - 12}" y="24" text-anchor="end" fill="#fbbf24" font-size="11.5">★</text>` : ''}
      <text x="14" y="45" fill="#94a3b8" font-size="11" font-family="monospace">${escapeHtml(d.ip_address)}</text>
      <line x1="12" y1="53" x2="${MAP_NODE_W - 12}" y2="53" stroke="rgba(148,163,184,0.12)" stroke-width="1"></line>
      <text x="14" y="70" fill="#7dd3fc" font-size="10.5">${escapeHtml((d.zone || 'General').slice(0, 14))}</text>
      <rect x="${MAP_NODE_W - 76}" y="57" width="66" height="19" rx="5" fill="${badgeBg}" stroke="${statusColor}" stroke-width="0.9"></rect>
      <text x="${MAP_NODE_W - 43}" y="70" text-anchor="middle" fill="${statusColor}" font-size="9.5" font-weight="700">${latencyLabel}</text>
      ${kidsCount > 0 ? `
        <g class="collapse-btn" transform="translate(${MAP_NODE_W / 2 - 15}, ${MAP_NODE_H - 8})" style="cursor:pointer;">
          <rect width="30" height="16" rx="8" fill="#1e293b" stroke="#475569"></rect>
          <text x="15" y="11" text-anchor="middle" fill="#cbd5e1" font-size="10" font-weight="700">${isCollapsed ? `+${kidsCount}` : '−'}</text>
        </g>` : ''}
    `;

    const colBtn = g.querySelector('.collapse-btn');
    if (colBtn) {
      colBtn.addEventListener('mousedown', (e) => e.stopPropagation());
      colBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (state.collapsedNodes.has(d.device_id)) state.collapsedNodes.delete(d.device_id);
        else state.collapsedNodes.add(d.device_id);
        renderNetworkMap();
      });
    }

    g.addEventListener('mousedown', (evt) => {
      evt.stopPropagation();
      const pt = clientToMapCoords(evt.clientX, evt.clientY);
      state.map.draggingId = d.device_id;
      state.map.dragOffsetX = pt.x - pos.x;
      state.map.dragOffsetY = pt.y - pos.y;
      state.map.dragMoved = false;
    });
    g.addEventListener('click', (evt) => {
      evt.stopPropagation();
      if (!state.map.dragMoved) selectDevice(d.device_id);
    });
    nodesLayer.appendChild(g);
  };

  const byId = new Map(devices.map(d => [d.device_id, d]));
  const hasLargeHub = (() => {
    if (devices.length <= 28) return false;
    const counts = new Map();
    for (const d of devices) {
      const p = (d.parent_device_id && byId.has(d.parent_device_id)) ? d.parent_device_id : '__ROOT__';
      counts.set(p, (counts.get(p) || 0) + 1);
    }
    return Array.from(counts.values()).some(c => c > 20);
  })();

  if (hasLargeHub) {
    const roots = devices.filter(d => !d.parent_device_id || !byId.has(d.parent_device_id));
    const hubs = roots.filter(r => devices.some(c => c.parent_device_id === r.device_id));
    const orphans = roots.filter(r => !devices.some(c => c.parent_device_id === r.device_id));

    let curClusterX = 60;
    const renderHubWithPods = (hubDev, leafDevs) => {
      const pods = buildSegmentPods(leafDevs, hubDev ? hubDev.device_id : '__ROOT__', 24);
      const isExpandedMode = state.mapFlowMode === 'expanded';
      const hubW = MAP_NODE_W;
      const hubH = MAP_NODE_H;

      if (!isExpandedMode) {
        const podW = 248;
        const podH = 104;
        const podGapX = 282;
        const podGapY = 148;
        const cols = Math.min(4, Math.max(1, pods.length));
        const multiRowEven = cols >= 2 && cols % 2 === 0 && pods.length > cols;
        const midCol = cols / 2;
        const spineGap = 44;

        let minX = Infinity, maxX = -Infinity;
        const podPositions = pods.map((pod, idx) => {
          const col = idx % cols;
          const row = Math.floor(idx / cols);
          const px = curClusterX + col * podGapX + (multiRowEven && col >= midCol ? spineGap : 0);
          const py = 200 + row * podGapY;
          if (px < minX) minX = px;
          if (px + podW > maxX) maxX = px + podW;
          return { pod, x: px, y: py, row };
        });

        const hubX = Math.round((minX + maxX - hubW) / 2);
        const hubY = 48;
        if (hubDev) renderDeviceCard(hubDev, { x: hubX, y: hubY });

        const hubBottomY = hubDev ? (hubY + hubH) : 110;
        const hubCenterX = Math.round((minX + maxX) / 2);
        const podRows = [];
        for (const pp of podPositions) {
          if (!podRows[pp.row]) podRows[pp.row] = [];
          podRows[pp.row].push(pp);
        }

        const parentDown = hubDev?.status === 'net_down';
        if (podRows.length === 1) {
          const railY = Math.round((hubBottomY + podRows[0][0].y) / 2);
          const xs = podRows[0].map(pp => pp.x + podW / 2);
          appendLinkPath(`M ${hubCenterX} ${hubBottomY} L ${hubCenterX} ${railY}`, `map-link trunk ${parentDown ? 'net-down' : 'online'}`, false);
          appendLinkPath(`M ${Math.min(hubCenterX, ...xs)} ${railY} L ${Math.max(hubCenterX, ...xs)} ${railY}`, `map-link ${parentDown ? 'net-down' : 'online'}`, false);
          for (const pp of podRows[0]) {
            const tx = pp.x + podW / 2;
            const isDown = pp.pod.netDownCount > 0 || parentDown;
            appendLinkPath(`M ${tx} ${railY} L ${tx} ${pp.y - 2}`, `map-link ${isDown ? 'net-down' : 'online'}`, true);
          }
        } else {
          let spineX = hubCenterX;
          if (podPositions.some(pp => spineX >= pp.x - 10 && spineX <= pp.x + podW + 10)) spineX = minX - 24;
          const firstRailY = Math.min(hubBottomY + 24, podRows[0][0].y - 24);
          const lastRailY = podRows[podRows.length - 1][0].y - 24;
          const trunkD = spineX === hubCenterX
            ? `M ${hubCenterX} ${hubBottomY} L ${hubCenterX} ${lastRailY}`
            : `M ${hubCenterX} ${hubBottomY} L ${hubCenterX} ${firstRailY} L ${spineX} ${firstRailY} L ${spineX} ${lastRailY}`;
          appendLinkPath(trunkD, `map-link trunk ${parentDown ? 'net-down' : 'online'}`, false);
          for (const r of podRows) {
            const railY = r[0].y - 24;
            const rxs = r.map(pp => pp.x + podW / 2);
            appendLinkPath(`M ${Math.min(spineX, ...rxs)} ${railY} L ${Math.max(spineX, ...rxs)} ${railY}`, `map-link ${parentDown ? 'net-down' : 'online'}`, false);
            for (const pp of r) {
              const tx = pp.x + podW / 2;
              const isDown = pp.pod.netDownCount > 0 || parentDown;
              appendLinkPath(`M ${tx} ${railY} L ${tx} ${pp.y - 2}`, `map-link ${isDown ? 'net-down' : 'online'}`, true);
            }
          }
        }

        const expandedHere = [];
        for (const pp of podPositions) {
          const { pod, x, y } = pp;
          trackBound(x, y, podW, podH);
          const isOpen = state.expandedPods.has(pod.podId);
          if (isOpen) expandedHere.push(pp);

          const stroke = pod.netDownCount > 0 ? '#f87171' : pod.offlineCount > 0 ? '#94a3b8' : 'rgba(34,197,94,0.55)';
          const pg = mkSvg('g', { class: 'flow-pod-node', transform: `translate(${x}, ${y})` });
          const pctOn = pod.devices.length ? Math.round((pod.onlineCount / pod.devices.length) * (podW - 28)) : 0;
          const pctNd = pod.devices.length ? Math.round((pod.netDownCount / pod.devices.length) * (podW - 28)) : 0;
          pg.innerHTML = `
            <rect class="pod-card" width="${podW}" height="${podH}" rx="11" fill="#111b2e" stroke="${stroke}" stroke-width="${isOpen ? 2.4 : 1.7}"></rect>
            <rect x="0" y="8" width="4" height="${podH - 16}" rx="2" fill="${pod.netDownCount > 0 ? '#f87171' : '#4ade80'}"></rect>
            <text x="14" y="24" fill="#f8fafc" font-size="13" font-weight="700">${escapeHtml(pod.title.slice(0, 22))}</text>
            <text x="14" y="42" fill="#94a3b8" font-size="11" font-family="monospace">${escapeHtml(pod.subtitle)}</text>
            <text x="14" y="61" fill="#4ade80" font-size="11" font-weight="700">${pod.onlineCount} Online</text>
            <text x="92" y="61" fill="${pod.netDownCount > 0 ? '#f87171' : '#64748b'}" font-size="10.5">${pod.netDownCount} Net Down</text>
            <text x="180" y="61" fill="#cbd5e1" font-size="10.5">${pod.offlineCount} Off</text>
            <rect x="14" y="71" width="${podW - 28}" height="6" rx="3" fill="#1e293b"></rect>
            <rect x="14" y="71" width="${pctOn}" height="6" rx="3" fill="#22c55e"></rect>
            ${pctNd > 0 ? `<rect x="${14 + pctOn}" y="71" width="${pctNd}" height="6" rx="3" fill="#ef4444"></rect>` : ''}
            <rect x="${podW / 2 - 54}" y="${podH - 14}" width="108" height="20" rx="10" fill="${isOpen ? '#2563eb' : '#1e293b'}" stroke="#475569"></rect>
            <text x="${podW / 2}" y="${podH - 1}" text-anchor="middle" fill="#f8fafc" font-size="10" font-weight="700">${isOpen ? '− Collapse Pod' : `+ Open ${pod.devices.length} Devices`}</text>
          `;
          pg.addEventListener('mousedown', (e) => e.stopPropagation());
          pg.addEventListener('click', (e) => {
            e.stopPropagation();
            if (state.expandedPods.has(pod.podId)) state.expandedPods.delete(pod.podId);
            else state.expandedPods.add(pod.podId);
            renderNetworkMap();
            fitMapToScreen();
          });
          nodesLayer.appendChild(pg);
        }

        let expY = 200 + podRows.length * podGapY + 26;
        let expX = minX;
        for (const pp of expandedHere) {
          const { pod } = pp;
          const cardCols = Math.min(4, pod.devices.length);
          const cardGapX = 228;
          const cardGapY = 114;
          const framePad = 24;
          const frameHeader = 44;
          const cardRowsCount = Math.ceil(pod.devices.length / cardCols);
          const frameW = framePad * 2 + (cardCols - 1) * cardGapX + MAP_NODE_W;
          const frameH = frameHeader + framePad + (cardRowsCount - 1) * cardGapY + MAP_NODE_H + 16;

          if (expX > minX && expX + frameW > Math.max(maxX + 400, 2600)) {
            expX = minX;
            expY += frameH + 40;
          }

          trackBound(expX, expY, frameW, frameH);
          const frameG = mkSvg('g', { transform: `translate(${expX}, ${expY})` });
          frameG.innerHTML = `
            <rect class="flow-pod-frame" width="${frameW}" height="${frameH}"></rect>
            <text x="18" y="27" fill="#93c5fd" font-size="13" font-weight="700">${escapeHtml(pod.title)} — ${escapeHtml(pod.subtitle)}</text>
          `;
          nodesLayer.appendChild(frameG);

          appendLinkPath(
            `M ${pp.x + podW / 2} ${pp.y + podH} C ${pp.x + podW / 2} ${expY - 25}, ${expX + frameW / 2} ${pp.y + podH + 25}, ${expX + frameW / 2} ${expY}`,
            `map-link ${pod.netDownCount > 0 ? 'net-down' : 'online'}`,
            true
          );

          pod.devices.forEach((d, i) => {
            const c = i % cardCols;
            const r = Math.floor(i / cardCols);
            renderDeviceCard(d, { x: expX + framePad + c * cardGapX, y: expY + frameHeader + r * cardGapY });
          });

          expX += frameW + 38;
        }

        curClusterX = Math.max(maxX, expX) + 100;
      } else {
        const podsPerRow = Math.min(4, Math.max(2, Math.ceil(Math.sqrt(pods.length))));
        const cardCols = 4;
        const cardGapX = 222;
        const cardGapY = 112;
        const framePad = 20;
        const frameHeader = 42;
        const podBoxW = framePad * 2 + (cardCols - 1) * cardGapX + MAP_NODE_W;
        const podBoxGapX = podBoxW + 52;

        const podRowMeta = [];
        for (let i = 0; i < pods.length; i += podsPerRow) {
          const slice = pods.slice(i, i + podsPerRow);
          const maxCardsInSlice = Math.max(...slice.map(p => p.devices.length));
          const maxCardRows = Math.ceil(maxCardsInSlice / cardCols);
          const boxH = frameHeader + (maxCardRows - 1) * cardGapY + MAP_NODE_H + 20;
          podRowMeta.push({ pods: slice, boxH });
        }

        const totalPodsWidth = Math.min(podsPerRow, pods.length) * podBoxGapX - 52;
        const hubX = Math.round(curClusterX + (totalPodsWidth - hubW) / 2);
        const hubY = 48;
        if (hubDev) renderDeviceCard(hubDev, { x: hubX, y: hubY });
        const hubBottomY = hubDev ? (hubY + hubH) : 110;
        const hubCenterX = Math.round(curClusterX + totalPodsWidth / 2);
        const parentDown = hubDev?.status === 'net_down';

        let curPodY = 190;
        let prevSpineBottomY = hubBottomY;
        const spineX = curClusterX - 28;
        if (podRowMeta.length > 1) {
          appendLinkPath(`M ${hubCenterX} ${hubBottomY} L ${hubCenterX} ${hubBottomY + 26} L ${spineX} ${hubBottomY + 26}`, `map-link trunk ${parentDown ? 'net-down' : 'online'}`, false);
        }

        podRowMeta.forEach((rm, rIdx) => {
          const railY = curPodY - 24;
          if (podRowMeta.length > 1) {
            appendLinkPath(`M ${spineX} ${rIdx === 0 ? hubBottomY + 26 : prevSpineBottomY} L ${spineX} ${railY}`, `map-link trunk ${parentDown ? 'net-down' : 'online'}`, false);
          } else {
            appendLinkPath(`M ${hubCenterX} ${hubBottomY} L ${hubCenterX} ${railY}`, `map-link trunk ${parentDown ? 'net-down' : 'online'}`, false);
          }

          const rowCenters = rm.pods.map((_, cIdx) => curClusterX + cIdx * podBoxGapX + podBoxW / 2);
          const startRailX = podRowMeta.length > 1 ? spineX : Math.min(hubCenterX, ...rowCenters);
          appendLinkPath(`M ${startRailX} ${railY} L ${Math.max(...rowCenters)} ${railY}`, `map-link ${parentDown ? 'net-down' : 'online'}`, false);

          rm.pods.forEach((pod, cIdx) => {
            const bx = curClusterX + cIdx * podBoxGapX;
            const by = curPodY;
            trackBound(bx, by, podBoxW, rm.boxH);

            const isDown = pod.netDownCount > 0 || parentDown;
            appendLinkPath(`M ${bx + podBoxW / 2} ${railY} L ${bx + podBoxW / 2} ${by - 2}`, `map-link ${isDown ? 'net-down' : 'online'}`, true);

            const frameG = mkSvg('g', { transform: `translate(${bx}, ${by})` });
            frameG.innerHTML = `
              <rect class="flow-pod-frame" width="${podBoxW}" height="${rm.boxH}"></rect>
              <text x="16" y="26" fill="#93c5fd" font-size="13" font-weight="700">${escapeHtml(pod.title)} • ${escapeHtml(pod.subtitle)}</text>
              <text x="${podBoxW - 16}" y="26" text-anchor="end" fill="${pod.netDownCount > 0 ? '#f87171' : '#4ade80'}" font-size="12" font-weight="700">${pod.onlineCount} Up${pod.netDownCount ? ` / ${pod.netDownCount} Net Down` : ''}${pod.offlineCount ? ` / ${pod.offlineCount} Off` : ''}</text>
            `;
            nodesLayer.appendChild(frameG);

            pod.devices.forEach((d, i) => {
              const c = i % cardCols;
              const r = Math.floor(i / cardCols);
              renderDeviceCard(d, { x: bx + framePad + c * cardGapX, y: by + frameHeader + r * cardGapY });
            });
          });

          prevSpineBottomY = railY;
          curPodY += rm.boxH + 56;
        });

        curClusterX += totalPodsWidth + 110;
      }
    };

    for (const h of hubs) {
      const kids = devices.filter(d => d.parent_device_id === h.device_id);
      renderHubWithPods(h, kids);
    }
    if (orphans.length > 0) {
      renderHubWithPods(null, orphans);
    }

    state.lastMapBounds = bounds;
    applyMapTransform();
    return;
  }

  const defaults = computeDefaultPositions(devices);
  const posMap = new Map();
  devices.forEach(d => {
    const def = defaults.get(d.device_id);
    posMap.set(d.device_id, {
      x: d.pos_x !== null && d.pos_x !== undefined ? Number(d.pos_x) : def.x,
      y: d.pos_y !== null && d.pos_y !== undefined ? Number(d.pos_y) : def.y
    });
  });

  const nodeW = MAP_NODE_W;
  const nodeH = MAP_NODE_H;
  const deviceById = new Map(devices.map(d => [d.device_id, d]));

  const childrenByParent = new Map();
  devices.forEach(d => {
    if (d.parent_device_id && posMap.has(d.parent_device_id)) {
      if (!childrenByParent.has(d.parent_device_id)) childrenByParent.set(d.parent_device_id, []);
      childrenByParent.get(d.parent_device_id).push(d);
    }
  });

  for (const [parentId, kids] of childrenByParent.entries()) {
    const p1 = posMap.get(parentId);
    const parentDev = deviceById.get(parentId);
    const px = p1.x + nodeW / 2;
    const py = p1.y + nodeH;

    const sortedKids = [...kids].sort((a, b) => posMap.get(a.device_id).y - posMap.get(b.device_id).y || posMap.get(a.device_id).x - posMap.get(b.device_id).x);
    const rows = [];
    for (const k of sortedKids) {
      const ky = posMap.get(k.device_id).y;
      const last = rows[rows.length - 1];
      if (last && Math.abs(last.y - ky) <= 25) last.items.push(k);
      else rows.push({ y: ky, items: [k] });
    }

    if (rows.length === 1) {
      const row = rows[0];
      const railY = Math.round((py + row.y) / 2);
      const xs = row.items.map(k => posMap.get(k.device_id).x + nodeW / 2);
      const minX = Math.min(px, ...xs);
      const maxX = Math.max(px, ...xs);
      const parentDown = parentDev?.status === 'net_down';

      appendLinkPath(`M ${px} ${py} L ${px} ${railY}`, `map-link trunk ${parentDown ? 'net-down' : 'online'}`, false);
      if (maxX > minX) appendLinkPath(`M ${minX} ${railY} L ${maxX} ${railY}`, `map-link ${parentDown ? 'net-down' : 'online'}`, false);
      for (const k of row.items) {
        const p2 = posMap.get(k.device_id);
        const kx = p2.x + nodeW / 2;
        const isDown = k.status === 'net_down' || parentDown;
        appendLinkPath(`M ${kx} ${railY} L ${kx} ${p2.y - 2}`, `map-link ${isDown ? 'net-down' : 'online'}`, true);
      }
    } else {
      let spineX = px;
      if (kids.some(k => { const cx = posMap.get(k.device_id).x; return spineX >= cx - 10 && spineX <= cx + nodeW + 10; })) {
        spineX = Math.min(...kids.map(k => posMap.get(k.device_id).x)) - 24;
      }
      const firstRailY = Math.min(py + 22, rows[0].y - 26);
      const lastRailY = rows[rows.length - 1].y - 26;
      const parentDown = parentDev?.status === 'net_down';

      const trunkPath = spineX === px
        ? `M ${px} ${py} L ${px} ${lastRailY}`
        : `M ${px} ${py} L ${px} ${firstRailY} L ${spineX} ${firstRailY} L ${spineX} ${lastRailY}`;
      appendLinkPath(trunkPath, `map-link trunk ${parentDown ? 'net-down' : 'online'}`, false);

      for (const row of rows) {
        const railY = row.y - 26;
        const rowXs = row.items.map(k => posMap.get(k.device_id).x + nodeW / 2);
        appendLinkPath(`M ${Math.min(spineX, ...rowXs)} ${railY} L ${Math.max(spineX, ...rowXs)} ${railY}`, `map-link ${parentDown ? 'net-down' : 'online'}`, false);
        for (const k of row.items) {
          const p2 = posMap.get(k.device_id);
          const kx = p2.x + nodeW / 2;
          const isDown = k.status === 'net_down' || parentDown;
          appendLinkPath(`M ${kx} ${railY} L ${kx} ${p2.y - 2}`, `map-link ${isDown ? 'net-down' : 'online'}`, true);
        }
      }
    }
  }

  devices.forEach(d => renderDeviceCard(d, posMap.get(d.device_id)));
  state.lastMapBounds = bounds;
  applyMapTransform();
}

function clientToMapCoords(cx, cy) {
  const rect = document.getElementById('network-map-svg').getBoundingClientRect();
  return { x: (cx - rect.left - state.map.tx) / state.map.scale, y: (cy - rect.top - state.map.ty) / state.map.scale };
}
function applyMapTransform() {
  document.getElementById('map-viewport').setAttribute('transform', `translate(${state.map.tx}, ${state.map.ty}) scale(${state.map.scale})`);
  document.getElementById('map-zoom-label').textContent = `${Math.round(state.map.scale * 100)}%`;
}

const mapSvg = document.getElementById('network-map-svg');
mapSvg.addEventListener('mousedown', (e) => {
  state.map.panning = true;
  state.map.panStartX = e.clientX - state.map.tx;
  state.map.panStartY = e.clientY - state.map.ty;
});
window.addEventListener('mousemove', (e) => {
  if (state.map.draggingId) {
    const pt = clientToMapCoords(e.clientX, e.clientY);
    const dev = state.devices.find(d => d.device_id === state.map.draggingId);
    if (dev) {
      dev.pos_x = Math.round(pt.x - state.map.dragOffsetX);
      dev.pos_y = Math.round(pt.y - state.map.dragOffsetY);
      state.map.dragMoved = true;
      renderNetworkMap();
    }
  } else if (state.map.panning) {
    state.map.tx = e.clientX - state.map.panStartX;
    state.map.ty = e.clientY - state.map.panStartY;
    applyMapTransform();
  }
});
window.addEventListener('mouseup', async () => {
  if (state.map.draggingId && state.map.dragMoved) {
    const dev = state.devices.find(d => d.device_id === state.map.draggingId);
    if (dev) {
      try { await api('/api/devices/positions/batch', { method: 'PUT', body: JSON.stringify({ positions: [{ device_id: dev.device_id, pos_x: dev.pos_x, pos_y: dev.pos_y }] }) }); } catch {}
    }
  }
  state.map.draggingId = null;
  state.map.panning = false;
});
mapSvg.addEventListener('wheel', (e) => {
  e.preventDefault();
  state.map.scale = Math.min(2.2, Math.max(0.1, state.map.scale * (e.deltaY < 0 ? 1.1 : 0.9)));
  applyMapTransform();
}, { passive: false });

document.getElementById('map-zoom-in').onclick = () => { state.map.scale = Math.min(2.2, state.map.scale + 0.15); applyMapTransform(); };
document.getElementById('map-zoom-out').onclick = () => { state.map.scale = Math.max(0.1, state.map.scale - 0.15); applyMapTransform(); };
document.getElementById('map-fit-view').onclick = fitMapToScreen;
document.getElementById('map-reset-view').onclick = () => { state.map.scale = 1; state.map.tx = 40; state.map.ty = 40; applyMapTransform(); };
document.getElementById('map-network-filter').onchange = () => { renderNetworkMap(); fitMapToScreen(); };
document.getElementById('map-zone-filter').onchange = () => { renderNetworkMap(); fitMapToScreen(); };
document.getElementById('map-crit-filter').onchange = () => { renderNetworkMap(); fitMapToScreen(); };

document.getElementById('map-collapse-all').onclick = () => {
  state.mapFlowMode = 'pods';
  state.expandedPods.clear();
  state.collapsedNodes.clear();
  renderNetworkMap();
  fitMapToScreen();
};
document.getElementById('map-expand-all').onclick = () => {
  state.collapsedNodes.clear();
  state.mapFlowMode = 'expanded';
  renderNetworkMap();
  fitMapToScreen();
};

document.getElementById('map-search-focus').addEventListener('keydown', (e) => {
  if (e.key !== 'Enter') return;
  const q = e.target.value.trim().toLowerCase();
  if (!q) return;
  const match = state.devices.find(d =>
    [d.name, d.ip_address, d.owner_name, d.zone].some(v => (v || '').toLowerCase().includes(q))
  );
  if (!match) {
    showPopupNotification({ title: 'Not Found', message: `No device matching "${q}"`, severity: 'warning' });
    return;
  }
  state.collapsedNodes.clear();
  const parentId = match.parent_device_id || '__ROOT__';
  const siblings = state.devices.filter(d => (d.parent_device_id || '__ROOT__') === parentId);
  const pods = buildSegmentPods(siblings, parentId, 24);
  const ownerPod = pods.find(p => p.devices.some(x => x.device_id === match.device_id));
  if (ownerPod) state.expandedPods.add(ownerPod.podId);
  renderNetworkMap();
  const pos = state.lastRenderedPosMap.get(match.device_id);
  if (pos) {
    const container = document.getElementById('map-canvas-container');
    state.map.scale = 1.05;
    state.map.tx = Math.round(container.clientWidth / 2 - (pos.x + MAP_NODE_W / 2) * state.map.scale);
    state.map.ty = Math.round(container.clientHeight / 2 - (pos.y + MAP_NODE_H / 2) * state.map.scale);
    applyMapTransform();
  }
  selectDevice(match.device_id);
});

document.getElementById('map-auto-layout').onclick = async () => {
  const devs = getFilteredMapDevices();
  const computed = computeDefaultPositions(devs);
  const positions = [];
  devs.forEach(d => {
    const p = computed.get(d.device_id);
    d.pos_x = p.x; d.pos_y = p.y;
    positions.push({ device_id: d.device_id, pos_x: p.x, pos_y: p.y });
  });
  renderNetworkMap();
  fitMapToScreen();
  try { await api('/api/devices/positions/batch', { method: 'PUT', body: JSON.stringify({ positions }) }); } catch {}
};

// ---------------- Device Inspector & Diagnostics ----------------
document.querySelectorAll('.insp-tab').forEach(tab => {
  tab.onclick = () => {
    document.querySelectorAll('.insp-tab').forEach(t => t.classList.toggle('active', t === tab));
    document.querySelectorAll('.insp-panel').forEach(p => p.classList.toggle('active', p.dataset.panel === tab.dataset.tab));
  };
});

async function selectDevice(deviceId) {
  state.selectedDeviceId = deviceId;
  const dev = state.devices.find(d => d.device_id === deviceId);
  if (!dev) return;
  populateInspector(dev);
  document.getElementById('device-inspector').classList.remove('hidden');
  renderNetworkMap();
  loadDeviceSparkline(deviceId);
}

async function loadDeviceSparkline(deviceId) {
  const svg = document.getElementById('insp-sparkline');
  try {
    const rows = await api(`/api/devices/${deviceId}/metrics`);
    if (!rows.length) {
      svg.innerHTML = '<text x="10" y="34" fill="#64748b" font-size="11">No latency samples yet</text>';
      return;
    }
    const maxMs = Math.max(20, ...rows.map(r => r.response_ms || 0));
    const pts = rows.map((r, i) => {
      const x = Math.round((i / Math.max(1, rows.length - 1)) * 268) + 6;
      const y = r.status === 'net_down' ? 58 : Math.max(6, 56 - Math.round(((r.response_ms || 0) / maxMs) * 48));
      return `${x},${y}`;
    }).join(' ');
    svg.innerHTML = `
      <polyline fill="none" stroke="#3b82f6" stroke-width="2" points="${pts}"></polyline>
      <text x="6" y="12" fill="#94a3b8" font-size="10">Max ${maxMs}ms</text>
    `;
  } catch {}
}

function populateInspector(dev) {
  const slowMs = parseInt(state.settings.slow_threshold_ms || '350', 10);
  const isSlow = dev.status === 'online' && dev.response_ms > slowMs;
  const pill = document.getElementById('insp-status-badge');
  pill.textContent = isSlow ? 'high ping' : dev.status === 'offline' ? 'offline' : dev.status === 'net_down' ? 'network down / ping problem' : dev.status === 'online' ? 'online' : dev.status;
  pill.className = `status-pill ${isSlow ? 'warning' : dev.status}`;

  document.getElementById('insp-id').value = dev.device_id;
  document.getElementById('insp-name').textContent = dev.name;
  document.getElementById('insp-ip').textContent = dev.ip_address + (dev.check_port > 0 ? `:${dev.check_port}` : '');
  document.getElementById('insp-sla-badge').textContent = `SLA: ${calcSla(dev)}`;
  document.getElementById('insp-ms').textContent = dev.status === 'online' ? `${dev.response_ms} ms` : '—';
  document.getElementById('insp-zone').textContent = dev.zone || 'General';
  document.getElementById('insp-mac').textContent = dev.mac_address || '—';
  document.getElementById('insp-vendor').textContent = dev.vendor || '—';

  document.getElementById('insp-edit-name').value = dev.name || '';
  document.getElementById('insp-edit-type').value = dev.type || 'device';
  document.getElementById('insp-edit-crit').value = dev.criticality || 'normal';
  document.getElementById('insp-edit-zone').value = dev.zone || 'General';
  document.getElementById('insp-edit-port').value = dev.check_port || 0;
  document.getElementById('insp-edit-mac').value = dev.mac_address || '';
  document.getElementById('insp-edit-threshold').value = dev.failure_threshold || 2;
  document.getElementById('insp-edit-alert-mode').value = dev.alert_mode || 'always';
  document.getElementById('insp-edit-http').value = dev.http_url || '';
  document.getElementById('insp-edit-snmp').checked = Boolean(dev.snmp_enabled);
  document.getElementById('insp-edit-snmp-comm').value = dev.snmp_community || 'public';
  document.getElementById('insp-edit-location').value = dev.location || '';

  renderSnmpBox(dev);
  document.getElementById('insp-edit-owner').value = dev.owner_name || '';
  document.getElementById('insp-edit-email').value = dev.alert_email || '';
  document.getElementById('insp-edit-esc-email').value = dev.escalation_email || '';
  document.getElementById('insp-edit-esc-mins').value = dev.escalation_minutes || 15;
  document.getElementById('insp-edit-monitored').checked = Boolean(dev.is_monitored);

  populateDropdowns(dev.device_id);
  document.getElementById('insp-edit-parent').value = dev.parent_device_id || '';

  const mBox = document.getElementById('maint-status-box');
  mBox.textContent = dev.maintenance_until && new Date(dev.maintenance_until) > new Date()
    ? `Maintenance active until ${formatTime(dev.maintenance_until)} (${dev.maintenance_reason || ''})`
    : 'Not in maintenance mode.';
}

document.getElementById('insp-close').onclick = () => {
  state.selectedDeviceId = null;
  document.getElementById('device-inspector').classList.add('hidden');
  renderNetworkMap();
};

document.getElementById('insp-form').onsubmit = async (e) => {
  e.preventDefault();
  const id = document.getElementById('insp-id').value;
  try {
    await api(`/api/devices/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        name: document.getElementById('insp-edit-name').value,
        type: document.getElementById('insp-edit-type').value,
        criticality: document.getElementById('insp-edit-crit').value,
        zone: document.getElementById('insp-edit-zone').value,
        check_port: parseInt(document.getElementById('insp-edit-port').value || '0', 10),
        parent_device_id: document.getElementById('insp-edit-parent').value,
        mac_address: document.getElementById('insp-edit-mac').value,
        failure_threshold: parseInt(document.getElementById('insp-edit-threshold').value || '2', 10),
        alert_mode: document.getElementById('insp-edit-alert-mode').value,
        http_url: document.getElementById('insp-edit-http').value,
        snmp_enabled: document.getElementById('insp-edit-snmp').checked,
        snmp_community: document.getElementById('insp-edit-snmp-comm').value,
        location: document.getElementById('insp-edit-location').value,
        owner_name: document.getElementById('insp-edit-owner').value,
        alert_email: document.getElementById('insp-edit-email').value,
        escalation_email: document.getElementById('insp-edit-esc-email').value,
        escalation_minutes: parseInt(document.getElementById('insp-edit-esc-mins').value || '15', 10),
        is_monitored: document.getElementById('insp-edit-monitored').checked
      })
    });
    await refreshAllData();
    selectDevice(id);
    showPopupNotification({ title: 'Saved', message: 'Device routing & alert contacts updated.', severity: 'resolved' });
  } catch (err) { alert(err.message); }
};

document.getElementById('insp-ping-btn').onclick = async () => {
  const id = document.getElementById('insp-id').value;
  try {
    const res = await api(`/api/devices/${id}/check`, { method: 'POST' });
    await refreshAllData();
    selectDevice(id);
    showPopupNotification({
      title: `Live Check: ${res.device.name}`,
      message: `${res.device.ip_address} is ${res.status.toUpperCase()} (${res.ms} ms)`,
      severity: res.status === 'online' ? 'resolved' : 'critical'
    });
  } catch (err) { alert(err.message); }
};

document.getElementById('insp-delete-btn').onclick = async () => {
  const id = document.getElementById('insp-id').value;
  if (!confirm('Remove this device?')) return;
  try {
    await api(`/api/devices/${id}`, { method: 'DELETE' });
    state.selectedDeviceId = null;
    document.getElementById('device-inspector').classList.add('hidden');
    await refreshAllData();
  } catch (err) { alert(err.message); }
};

async function runDiag(includeTrace) {
  const id = document.getElementById('insp-id').value;
  const out = document.getElementById('diag-results');
  out.textContent = includeTrace ? 'Running 5-ping test, port probe, and traceroute...' : 'Running 5-ping test and enterprise/PLC port probe...';
  try {
    const d = await api(`/api/devices/${id}/diagnose`, { method: 'POST', body: JSON.stringify({ includeTrace }) });
    const portsHtml = d.ports.map(p => `<span class="port-badge ${p.open ? 'open' : 'closed'}">${p.port} ${p.service}</span>`).join('');
    out.innerHTML = `
      <div><strong>Ping (5 packets):</strong> Loss <strong>${d.ping.lossPercent}%</strong> • Min ${d.ping.minMs}ms • Avg ${d.ping.avgMs}ms • Max ${d.ping.maxMs}ms • Jitter ${d.ping.jitterMs}ms</div>
      <div style="margin-top:8px;"><strong>Port Probe:</strong><div style="margin-top:4px;">${portsHtml}</div></div>
      ${d.traceroute ? `<div style="margin-top:8px;"><strong>Traceroute:</strong><pre class="mono small" style="white-space:pre-wrap;margin:4px 0 0;">${escapeHtml(d.traceroute.output)}</pre></div>` : ''}
    `;
  } catch (err) { out.textContent = err.message; }
}
document.getElementById('diag-run-btn').onclick = () => runDiag(false);
document.getElementById('diag-trace-btn').onclick = () => runDiag(true);
document.getElementById('diag-snmp-btn').onclick = async () => {
  const id = document.getElementById('insp-id').value;
  const out = document.getElementById('diag-results');
  out.textContent = 'Polling SNMP (CPU, RAM, uptime, interface traffic)...';
  try {
    const res = await api(`/api/devices/${id}/snmp-poll`, {
      method: 'POST',
      body: JSON.stringify({ community: document.getElementById('insp-edit-snmp-comm').value || 'public' })
    });
    renderSnmpBox(res.device);
    out.textContent = `SNMP poll succeeded (${res.snmp.interfaces.length} interfaces).`;
    await refreshAllData();
  } catch (err) { out.textContent = err.message; }
};

function renderSnmpBox(dev) {
  const box = document.getElementById('snmp-telemetry-box');
  if (!box) return;
  if (!dev.snmp_enabled && !dev.snmp_sys_descr) {
    box.classList.add('hidden');
    return;
  }
  let ifaces = [];
  try { ifaces = JSON.parse(dev.snmp_interfaces_json || '[]'); } catch {}
  const upHrs = dev.snmp_uptime_sec ? (dev.snmp_uptime_sec / 3600).toFixed(1) + 'h' : '—';
  box.classList.remove('hidden');
  box.innerHTML = `
    <div style="font-weight:700;font-size:12px;margin-bottom:4px;">SNMP Hardware &amp; Traffic</div>
    <div class="small muted">${escapeHtml(dev.snmp_sys_descr || '')}</div>
    <div class="small" style="margin:6px 0;">
      CPU: <strong>${dev.cpu_percent !== null && dev.cpu_percent !== undefined ? dev.cpu_percent + '%' : '—'}</strong> •
      RAM: <strong>${dev.ram_percent !== null && dev.ram_percent !== undefined ? dev.ram_percent + '%' : '—'}</strong> •
      Uptime: <strong>${upHrs}</strong> •
      Traffic: <strong>↓${dev.bw_in_kbps || 0} / ↑${dev.bw_out_kbps || 0} Kbps</strong>
    </div>
    ${ifaces.length ? `<div style="max-height:140px;overflow:auto;">${ifaces.slice(0, 12).map(i => `<div class="small" style="display:flex;justify-content:space-between;padding:2px 0;border-top:1px solid #1e293b;"><span>${i.up ? '🟢' : '🔴'} ${escapeHtml(i.name)} (${i.speedMbps}M)</span><span class="mono">↓${i.inKbps} ↑${i.outKbps}</span></div>`).join('')}</div>` : ''}
  `;
}
document.getElementById('diag-wol-btn').onclick = async () => {
  const id = document.getElementById('insp-id').value;
  try {
    const res = await api(`/api/devices/${id}/wol`, { method: 'POST' });
    showPopupNotification({ title: 'Wake-on-LAN Sent', message: res.message, severity: 'resolved' });
  } catch (err) { alert(err.message); }
};

window.setMaintenance = async (minutes) => {
  const id = document.getElementById('insp-id').value;
  try {
    await api(`/api/devices/${id}/maintenance`, {
      method: 'POST',
      body: JSON.stringify({ minutes, reason: document.getElementById('maint-reason').value })
    });
    await refreshAllData();
    selectDevice(id);
  } catch (err) { alert(err.message); }
};

// ---------------- Networks ----------------
function renderNetworks() {
  const grid = document.getElementById('networks-grid');
  if (!state.networks.length) {
    grid.innerHTML = `<div class="card"><p class="muted">No networks added yet. Click <strong>Detect Server Network</strong> or <strong>+ Add Network</strong>.</p></div>`;
    return;
  }
  grid.innerHTML = state.networks.map(n => `
    <div class="network-card">
      <div class="network-card-top">
        <div><h4>${escapeHtml(n.name)}</h4><span class="mono muted">${escapeHtml(n.cidr)} ${n.vlan_id ? `• ${escapeHtml(n.vlan_id)}` : ''}</span></div>
        <span class="status-pill online">${escapeHtml(n.zone || 'General')}</span>
      </div>
      <div class="muted small">${escapeHtml(n.description || 'Company LAN segment')}</div>
      <div class="network-stats">
        <span>Gateway: <strong class="mono">${escapeHtml(n.gateway_ip || 'Auto')}</strong></span>
        <span>Devices: <strong>${n.device_count || 0}</strong></span>
        <span style="color:#4ade80;">Online: <strong>${n.online_count || 0}</strong></span>
        <span style="color:#f87171;">Net Down: <strong>${n.net_down_count || 0}</strong></span>
        <span style="color:#94a3b8;">Offline: <strong>${n.offline_count || 0}</strong></span>
      </div>
      <div class="muted small">Last scan: ${formatTime(n.last_scanned_at)}</div>
      <div class="network-actions">
        <button class="btn btn-primary btn-sm" onclick="scanNetworkById('${n.network_id}')">Scan Now</button>
        <button class="btn btn-secondary btn-sm" onclick="viewNetworkOnMap('${n.network_id}')">View Map</button>
        <button class="btn btn-danger btn-sm" onclick="deleteNetwork('${n.network_id}')">Delete</button>
      </div>
    </div>
  `).join('');
}

window.scanNetworkById = async (id) => { try { await api(`/api/networks/${id}/scan`, { method: 'POST' }); await refreshAllData(); } catch (e) { alert(e.message); } };
window.viewNetworkOnMap = (id) => { document.getElementById('map-network-filter').value = id; switchView('map'); };
window.deleteNetwork = async (id) => {
  if (!confirm('Delete this network and its devices?')) return;
  try { await api(`/api/networks/${id}?deleteDevices=true`, { method: 'DELETE' }); await refreshAllData(); } catch (e) { alert(e.message); }
};

document.getElementById('discover-router-btn').onclick = async () => {
  const defaultGw = state.networks[0]?.gateway_ip || '192.168.6.1';
  const routerIp = prompt('Enter Gateway Router IP to query all LAN subnets & ARP devices via SNMP:', defaultGw);
  if (!routerIp) return;
  const community = prompt('SNMP Community String (usually "public"):', state.settings.default_snmp_community || 'public') || 'public';
  const btn = document.getElementById('discover-router-btn');
  btn.disabled = true; btn.textContent = 'Querying Router...';
  try {
    const res = await api('/api/networks/discover-router', {
      method: 'POST',
      body: JSON.stringify({ routerIp, community })
    });
    showPopupNotification({
      title: 'Router LAN Discovery Complete',
      message: `Found ${res.subnetsFound} router LAN subnet(s) and ${res.arpCount} ARP devices.`,
      severity: 'resolved'
    });
    await refreshAllData();
  } catch (e) {
    showPopupNotification({ title: 'Router SNMP Discovery', message: e.message, severity: 'warning', sticky: true });
  } finally {
    btn.disabled = false; btn.textContent = 'Discover Router LANs (SNMP)';
  }
};

document.getElementById('sync-lan-btn').onclick = async () => {
  const btn = document.getElementById('sync-lan-btn');
  btn.disabled = true; btn.textContent = 'Syncing LANs...';
  try {
    await api('/api/networks/sync-attached', { method: 'POST' });
    await refreshAllData();
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; btn.textContent = 'Sync Attached LANs'; }
};

document.getElementById('detect-network-btn').onclick = async () => {
  try {
    const list = await api('/api/networks/detect');
    const box = document.getElementById('detected-networks-box');
    box.classList.remove('hidden');
    document.getElementById('detected-networks-list').innerHTML = list.length
      ? list.map(i => `
          <div class="detected-row">
            <div><strong>${escapeHtml(i.interface)}</strong><div class="muted small">Server: <span class="mono">${escapeHtml(i.serverIp)}</span> • CIDR: <span class="mono">${escapeHtml(i.cidr)}</span></div></div>
            <button class="btn btn-primary btn-sm" onclick="useDetectedNetwork('${escapeHtml(i.interface)}','${escapeHtml(i.cidr)}','${escapeHtml(i.gatewayGuess)}')">Add &amp; Scan</button>
          </div>`).join('')
      : '<div class="muted">No active external IPv4 LAN interfaces found.</div>';
  } catch (e) { alert(e.message); }
};

window.useDetectedNetwork = (name, cidr, gw) => {
  document.getElementById('net-name').value = `${name} LAN`;
  document.getElementById('net-cidr').value = cidr;
  document.getElementById('net-gateway').value = gw;
  document.getElementById('net-autoscan').checked = true;
  document.getElementById('network-modal').classList.remove('hidden');
};

function renderScanLogs() {
  const tbody = document.getElementById('scan-logs-tbody');
  tbody.innerHTML = state.scanLogs.length
    ? state.scanLogs.map(l => `<tr><td class="mono">${escapeHtml(l.subnet)}</td><td>${l.devices_found}</td><td><strong>${l.devices_online}</strong></td><td>${formatTime(l.scanned_at)}</td></tr>`).join('')
    : '<tr><td colspan="4" class="muted">No scans recorded yet.</td></tr>';
}

// ---------------- Fleet Table (Paginated for 500+ Devices) ----------------
function renderDevicesTable() {
  const q = (document.getElementById('device-search').value || '').toLowerCase();
  const z = document.getElementById('device-zone-filter').value;
  const st = document.getElementById('device-status-filter').value;

  const filtered = state.devices.filter(d => {
    if (z && (d.zone || 'General') !== z) return false;
    if (st && d.status !== st) return false;
    if (!q) return true;
    return [d.name, d.ip_address, d.zone, d.type, d.owner_name, d.alert_email, d.location]
      .some(v => (v || '').toLowerCase().includes(q));
  });

  const totalPages = Math.max(1, Math.ceil(filtered.length / state.devicePageSize));
  if (state.devicePage > totalPages) state.devicePage = totalPages;
  const start = (state.devicePage - 1) * state.devicePageSize;
  const slice = filtered.slice(start, start + state.devicePageSize);

  document.getElementById('devices-page-info').textContent = `Showing ${slice.length} of ${filtered.length} devices (Page ${state.devicePage}/${totalPages})`;
  const tbody = document.getElementById('devices-tbody');
  if (!slice.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted">No devices match your filter.</td></tr>';
    return;
  }

  tbody.innerHTML = slice.map(d => {
    const statusLabel = d.status === 'online' ? 'Online' : d.status === 'offline' ? 'Offline' : d.status === 'net_down' ? 'Network Down / Ping Problem' : d.status;
    return `
    <tr>
      <td><span class="status-pill ${d.status}">${escapeHtml(statusLabel)}</span></td>
      <td><strong>${escapeHtml(d.name)}</strong><div class="muted small">${escapeHtml(d.zone || 'General')} ${d.location ? `• ${escapeHtml(d.location)}` : ''}</div></td>
      <td class="mono">${escapeHtml(d.ip_address)}${d.check_port > 0 ? `:${d.check_port}` : ''}</td>
      <td><div>${escapeHtml(d.criticality || 'normal')}</div><div class="muted small" style="text-transform:capitalize;">${escapeHtml(d.type)}</div></td>
      <td><div>${d.status === 'online' ? `${d.response_ms} ms` : '—'}</div><div class="muted small">SLA ${calcSla(d)}</div></td>
      <td>
        <div>${escapeHtml(d.owner_name || '—')}</div>
        <div class="small" style="color:${d.alert_email ? '#60a5fa' : '#94a3b8'};">${escapeHtml(d.alert_email || 'No primary email')}</div>
        ${d.escalation_email ? `<div class="muted small">Esc: ${escapeHtml(d.escalation_email)}</div>` : ''}
      </td>
      <td>
        <button class="btn btn-secondary btn-sm" onclick="pingDeviceById('${d.device_id}')">Check</button>
        <button class="btn btn-ghost btn-sm" onclick="locateAlertDevice('${d.device_id}')">Inspect</button>
      </td>
    </tr>
  `; }).join('');
}

document.getElementById('device-search').oninput = () => { state.devicePage = 1; renderDevicesTable(); };
document.getElementById('device-zone-filter').onchange = () => { state.devicePage = 1; renderDevicesTable(); };
document.getElementById('device-status-filter').onchange = () => { state.devicePage = 1; renderDevicesTable(); };
document.getElementById('devices-silence-btn').onclick = async () => {
  if (!confirm('Set all non-critical workstations/devices (not routers, switches, servers, or PLCs) to "Status Only" so powered-off PCs show Powered Off instead of triggering outage alerts?')) return;
  try {
    const res = await api('/api/devices/apply-policy', {
      method: 'POST',
      body: JSON.stringify({ scope: 'non_critical', alert_mode: 'presence' })
    });
    showPopupNotification({ title: 'Policy Applied', message: res.message || 'Non-critical devices set to Status Only.', severity: 'resolved' });
    await refreshAllData();
  } catch (err) { alert(err.message); }
};
document.getElementById('devices-prev-page').onclick = () => { if (state.devicePage > 1) { state.devicePage--; renderDevicesTable(); } };
document.getElementById('devices-next-page').onclick = () => { state.devicePage++; renderDevicesTable(); };

window.pingDeviceById = async (id) => {
  try {
    const res = await api(`/api/devices/${id}/check`, { method: 'POST' });
    await refreshAllData();
    showPopupNotification({
      title: `Check: ${res.device.name}`,
      message: `${res.device.ip_address} is ${res.status.toUpperCase()} (${res.ms} ms)`,
      severity: res.status === 'online' ? 'resolved' : 'critical'
    });
  } catch (e) { alert(e.message); }
};

// ---------------- Alerts, Recipients, Users, Audit ----------------
function renderAlertsTable() {
  const tbody = document.getElementById('alerts-tbody');
  if (!state.alerts.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">No alerts found for this filter.</td></tr>';
    return;
  }
  tbody.innerHTML = state.alerts.map(a => `
    <tr>
      <td><span class="status-pill ${a.severity === 'critical' ? 'net-down' : 'warning'}">${escapeHtml(a.severity)}${a.escalated ? ' • ESC' : ''}</span></td>
      <td><strong>${escapeHtml(a.zone || 'General')}</strong><div>${escapeHtml(a.device_name || '')}</div><div class="mono small muted">${escapeHtml(a.ip_address || '')}</div></td>
      <td>${escapeHtml(a.message)}</td>
      <td>${a.email_sent ? `<span style="color:#4ade80;">Sent to ${escapeHtml(a.email_to)}</span>` : `<span class="muted small">${escapeHtml(a.email_error || 'Not sent')}</span>`}</td>
      <td>${formatTime(a.created_at)}</td>
      <td>
        ${a.status === 'active'
          ? `${!a.acknowledged ? `<button class="btn btn-ghost btn-sm" onclick="ackAlert('${a.alert_id}')">Ack</button> ` : ''}<button class="btn btn-secondary btn-sm" onclick="resolveAlert('${a.alert_id}')">Resolve</button>`
          : `<span class="muted small">Resolved</span>`}
      </td>
    </tr>
  `).join('');
}
document.getElementById('alert-status-filter').onchange = loadAlerts;
document.getElementById('resolve-all-alerts-btn').onclick = async () => { await api('/api/alerts/resolve-all', { method: 'POST' }); await refreshAllData(); };
window.resolveAlert = async (id) => { await api(`/api/alerts/${id}/resolve`, { method: 'POST' }); await refreshAllData(); };

function renderRecipientsTable() {
  const tbody = document.getElementById('recipients-tbody');
  tbody.innerHTML = state.recipients.length
    ? state.recipients.map(r => `<tr><td>${escapeHtml(r.name || '—')}</td><td>${escapeHtml(r.email)}</td><td>${escapeHtml(r.zone_filter || 'all')}</td><td>${escapeHtml(r.alert_types)}</td><td><button class="btn btn-danger btn-sm" onclick="deleteRecipient('${r.recipient_id}')">Remove</button></td></tr>`).join('')
    : '<tr><td colspan="5" class="muted">No global recipients added.</td></tr>';
}
window.deleteRecipient = async (id) => { await api(`/api/recipients/${id}`, { method: 'DELETE' }); await loadRecipients(); };

function renderUsersTable() {
  const tbody = document.getElementById('users-tbody');
  tbody.innerHTML = state.users.map(u => `
    <tr>
      <td>${escapeHtml(u.full_name)}</td><td>${escapeHtml(u.email)}</td><td><strong>${escapeHtml(u.role)}</strong></td>
      <td>${u.user_id !== state.user?.userId ? `<button class="btn btn-danger btn-sm" onclick="deleteUser('${u.user_id}')">Remove</button>` : '<span class="muted small">You</span>'}</td>
    </tr>
  `).join('');
}
window.deleteUser = async (id) => { try { await api(`/api/users/${id}`, { method: 'DELETE' }); await loadUsers(); } catch (e) { alert(e.message); } };

function renderAuditTable() {
  const tbody = document.getElementById('audit-tbody');
  tbody.innerHTML = state.auditLogs.length
    ? state.auditLogs.map(l => `<tr><td class="small">${formatTime(l.created_at)}</td><td>${escapeHtml(l.user_email)}</td><td><strong>${escapeHtml(l.action)}</strong></td><td class="mono small">${escapeHtml(l.target)}</td><td class="small muted">${escapeHtml(l.details)}</td></tr>`).join('')
    : '<tr><td colspan="5" class="muted">No audit events yet.</td></tr>';
}

// ---------------- Forms & Modals ----------------
document.getElementById('add-recipient-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('/api/recipients', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('rec-name').value,
        email: document.getElementById('rec-email').value,
        zone_filter: document.getElementById('rec-zone').value || 'all',
        alert_types: document.getElementById('rec-types').value
      })
    });
    document.getElementById('rec-name').value = '';
    document.getElementById('rec-email').value = '';
    await loadRecipients();
  } catch (err) { alert(err.message); }
};

document.getElementById('add-user-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('/api/users', {
      method: 'POST',
      body: JSON.stringify({
        full_name: document.getElementById('usr-name').value,
        email: document.getElementById('usr-email').value,
        role: document.getElementById('usr-role').value,
        password: document.getElementById('usr-pass').value
      })
    });
    e.target.reset();
    await loadUsers();
  } catch (err) { alert(err.message); }
};

document.getElementById('smtp-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        smtp_host: document.getElementById('set-smtp-host').value,
        smtp_port: document.getElementById('set-smtp-port').value,
        smtp_user: document.getElementById('set-smtp-user').value,
        smtp_pass: document.getElementById('set-smtp-pass').value,
        smtp_from: document.getElementById('set-smtp-from').value
      })
    });
    showPopupNotification({ title: 'SMTP Saved', message: 'Mail server configuration updated.', severity: 'resolved' });
    await loadSettings();
  } catch (err) { alert(err.message); }
};

document.getElementById('send-test-email-btn').onclick = async () => {
  const to = document.getElementById('test-email-to').value.trim();
  if (!to) return alert('Enter a destination email first.');
  try {
    const res = await api('/api/settings/test-email', { method: 'POST', body: JSON.stringify({ to }) });
    showPopupNotification({ title: 'Test Email Sent', message: res.message || `Sent to ${to}`, severity: 'resolved' });
  } catch (err) {
    showPopupNotification({ title: 'SMTP Test Failed', message: err.message, severity: 'critical' });
  }
};

document.getElementById('monitor-settings-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        company_name: document.getElementById('set-company-name').value,
        monitoring_interval: document.getElementById('set-interval').value,
        dashboard_refresh_seconds: document.getElementById('set-dash-refresh').value,
        check_concurrency: document.getElementById('set-concurrency').value,
        batch_size_per_minute: document.getElementById('set-batch-size').value,
        raw_data_retention_days: document.getElementById('set-raw-retention').value,
        ping_timeout: document.getElementById('set-timeout').value,
        slow_threshold_ms: document.getElementById('set-slow-ms').value,
        default_escalation_email: document.getElementById('set-default-esc-email').value,
        auto_rescan_minutes: document.getElementById('set-rescan-mins').value,
        auto_discover_lan: document.getElementById('set-auto-lan').checked ? 'true' : 'false',
        default_snmp_community: document.getElementById('set-snmp-comm').value,
        webhook_url: document.getElementById('set-webhook-url').value,
        shift_start_hour: document.getElementById('set-shift-start').value,
        shift_end_hour: document.getElementById('set-shift-end').value,
        suppress_child_alerts: document.getElementById('set-suppress-child').checked ? 'true' : 'false',
        webhook_enabled: document.getElementById('set-webhook-enabled').checked ? 'true' : 'false',
        alert_on_down: document.getElementById('set-alert-down').checked ? 'true' : 'false',
        alert_on_slow: document.getElementById('set-alert-slow').checked ? 'true' : 'false',
        alert_on_recovery: document.getElementById('set-alert-recovery').checked ? 'true' : 'false',
        escalation_enabled: document.getElementById('set-esc-enabled').checked ? 'true' : 'false'
      })
    });
    showPopupNotification({ title: 'Engine Saved', message: 'Parallel monitoring & escalation rules updated.', severity: 'resolved' });
    await loadSettings();
    scheduleDashboardRefresh();
    await loadDashboard();
  } catch (err) { alert(err.message); }
};

document.getElementById('password-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({
        currentPassword: document.getElementById('pwd-current').value,
        newPassword: document.getElementById('pwd-new').value
      })
    });
    e.target.reset();
    showPopupNotification({ title: 'Password Updated', message: 'Password changed.', severity: 'resolved' });
  } catch (err) { alert(err.message); }
};

// Modals
function openNetworkModal() { document.getElementById('network-modal').classList.remove('hidden'); }
function openDeviceModal() { populateDropdowns(); document.getElementById('device-modal').classList.remove('hidden'); }
function openCsvModal() { populateDropdowns(); document.getElementById('csv-modal').classList.remove('hidden'); }

document.querySelectorAll('.modal-close, .modal-backdrop').forEach(el => {
  el.addEventListener('click', () => document.querySelectorAll('.modal').forEach(m => m.classList.add('hidden')));
});

document.getElementById('quick-add-network').onclick = openNetworkModal;
document.getElementById('open-add-network-btn').onclick = openNetworkModal;
document.getElementById('empty-add-network-btn').onclick = openNetworkModal;
document.getElementById('map-add-device-btn').onclick = openDeviceModal;
document.getElementById('devices-add-btn').onclick = openDeviceModal;
document.getElementById('zones-import-btn').onclick = openCsvModal;
document.getElementById('devices-import-btn').onclick = openCsvModal;
document.getElementById('empty-import-csv-btn').onclick = openCsvModal;

document.getElementById('zones-export-btn').onclick = () => window.open('/api/devices/export-csv', '_blank');
document.getElementById('devices-export-btn').onclick = () => window.open('/api/devices/export-csv', '_blank');
document.getElementById('zones-view-all-alerts').onclick = () => switchView('alerts');

document.getElementById('csv-file-input').onchange = async (e) => {
  const file = e.target.files?.[0];
  if (file) document.getElementById('csv-textarea').value = await file.text();
};
document.getElementById('csv-load-sample').onclick = () => {
  document.getElementById('csv-textarea').value = [
    'ip_address,name,type,zone,criticality,owner_name,alert_email,escalation_email,location,mac_address,check_port,parent_ip',
    '192.168.10.1,Core Plant Router,router,Core Server Room,critical,IT Head,it-head@company.com,cto@company.com,Main Rack,,0,',
    '192.168.10.2,Line-1 Switch,switch,Production Line 1,critical,Line1 Eng,line1@company.com,plant-mgr@company.com,Bay 1,,0,192.168.10.1',
    '192.168.10.21,Line-1 PLC-01,plc,Production Line 1,critical,Line1 Eng,line1@company.com,plant-mgr@company.com,Conveyor A,,502,192.168.10.2',
    '192.168.10.30,ERP Server,server,Core Server Room,critical,DBA Team,dba@company.com,it-head@company.com,Rack B,,443,192.168.10.1'
  ].join('\n');
};

document.getElementById('csv-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const res = await api('/api/devices/import-csv', {
      method: 'POST',
      body: JSON.stringify({
        csvText: document.getElementById('csv-textarea').value,
        defaultNetworkId: document.getElementById('csv-default-net').value,
        runInitialCheck: document.getElementById('csv-auto-check').checked
      })
    });
    document.getElementById('csv-modal').classList.add('hidden');
    showPopupNotification({
      title: 'Bulk Import Complete',
      message: `Imported ${res.imported} new and updated ${res.updated} devices.`,
      severity: 'resolved'
    });
    await refreshAllData();
  } catch (err) { alert(err.message); }
};

document.getElementById('network-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('/api/networks', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('net-name').value,
        zone: document.getElementById('net-zone').value,
        cidr: document.getElementById('net-cidr').value,
        gateway_ip: document.getElementById('net-gateway').value,
        vlan_id: document.getElementById('net-vlan').value,
        description: document.getElementById('net-desc').value,
        autoScan: document.getElementById('net-autoscan').checked
      })
    });
    document.getElementById('network-modal').classList.add('hidden');
    e.target.reset();
    await refreshAllData();
  } catch (err) { alert(err.message); }
};

document.getElementById('device-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('/api/devices', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('dev-name').value,
        ip_address: document.getElementById('dev-ip').value,
        type: document.getElementById('dev-type').value,
        criticality: document.getElementById('dev-crit').value,
        zone: document.getElementById('dev-zone').value,
        network_id: document.getElementById('dev-network').value,
        parent_device_id: document.getElementById('dev-parent').value,
        check_port: parseInt(document.getElementById('dev-port').value || '0', 10),
        owner_name: document.getElementById('dev-owner').value,
        alert_email: document.getElementById('dev-email').value,
        escalation_email: document.getElementById('dev-esc-email').value
      })
    });
    document.getElementById('device-modal').classList.add('hidden');
    e.target.reset();
    await refreshAllData();
  } catch (err) { alert(err.message); }
};

const refreshUiBtn = document.getElementById('quick-refresh-ui');
if (refreshUiBtn) {
  refreshUiBtn.onclick = async () => {
    refreshUiBtn.disabled = true;
    try { await refreshAllData(); }
    finally { refreshUiBtn.disabled = false; }
  };
}

document.getElementById('quick-check-all').onclick = async () => {
  const btn = document.getElementById('quick-check-all');
  btn.disabled = true; btn.textContent = 'Sweeping...';
  try {
    const res = await api('/api/devices/check-all', { method: 'POST' });
    if (res.background) {
      showPopupNotification({
        title: 'Full Fleet Sweep Running',
        message: `Checking ${res.totalMonitored} devices in background; dashboard will update when done.`,
        severity: 'resolved',
        force: true
      });
    } else {
      await refreshAllData();
      showPopupNotification({ title: 'Fleet Sweep Complete', message: `Checked ${res.checked} devices in parallel.`, severity: 'resolved' });
    }
  } catch (err) { alert(err.message); }
  finally { btn.disabled = false; btn.textContent = 'Sweep Fleet Now'; }
};

async function toggleMonitoring(pause) {
  const action = pause ? 'pause' : 'resume';
  if (pause && !confirm('Stop/Pause 24x7 monitoring? Background sweeps and outage emails will pause until you click Continue.')) return;
  try {
    const res = await api('/api/system/monitoring-control', {
      method: 'POST',
      body: JSON.stringify({ action })
    });
    applyMonitoringStateUI(Boolean(res.paused));
    showPopupNotification({
      title: res.paused ? 'Monitoring Paused' : '24x7 Monitoring Resumed',
      message: res.paused ? 'Background scanning and alerts are paused.' : 'Continuous 24x7 monitoring is active.',
      severity: res.paused ? 'warning' : 'resolved'
    });
  } catch (err) { alert(err.message); }
}
document.getElementById('toggle-monitoring-btn').onclick = () => toggleMonitoring(!state.monitoringPaused);
document.getElementById('banner-resume-btn').onclick = () => toggleMonitoring(false);

document.getElementById('toggle-wallboard').onclick = () => {
  const shell = document.getElementById('app-shell');
  const active = shell.classList.toggle('wallboard');
  document.getElementById('toggle-wallboard').classList.toggle('active', active);
};

document.getElementById('toggle-sound').onclick = () => {
  state.soundEnabled = !state.soundEnabled;
  const btn = document.getElementById('toggle-sound');
  btn.textContent = state.soundEnabled ? 'Sound: ON' : 'Sound: OFF';
  btn.classList.toggle('active', state.soundEnabled);
};

function setPopupsPaused(paused) {
  state.popupsPaused = Boolean(paused);
  localStorage.setItem('noc_popups_paused', state.popupsPaused ? 'true' : 'false');
  if (state.popupsPaused) {
    const stack = document.getElementById('popup-stack');
    if (stack) stack.innerHTML = '';
  } else {
    state.suppressedPopupCount = 0;
  }
  applyPopupsStateUI();
  showPopupNotification({
    title: state.popupsPaused ? 'Pop-up Notifications Stopped' : 'Pop-up Notifications Started',
    message: state.popupsPaused
      ? 'Pop-ups and alert chimes are stopped until you click Start Pop-ups.'
      : 'Live pop-up notifications are active again.',
    severity: state.popupsPaused ? 'warning' : 'resolved',
    force: true
  });
}

document.getElementById('toggle-popups-btn').onclick = () => setPopupsPaused(!state.popupsPaused);
document.getElementById('banner-start-popups-btn').onclick = () => setPopupsPaused(false);

function updateNotifyButton() {
  const btn = document.getElementById('toggle-desktop-notify');
  if (!('Notification' in window) || !window.isSecureContext) {
    btn.title = 'OS browser pop-ups require localhost or HTTPS; in-app pop-ups still work over LAN IP.';
    btn.classList.add('hidden');
    return;
  }
  if (Notification.permission === 'granted') { btn.textContent = 'OS Alerts: ON'; btn.classList.add('active'); }
  else { btn.textContent = 'Enable OS Alerts'; btn.classList.remove('active'); }
}
document.getElementById('toggle-desktop-notify').onclick = async () => {
  if ('Notification' in window && window.isSecureContext) {
    await Notification.requestPermission();
    updateNotifyButton();
  }
};

document.getElementById('login-form').onsubmit = async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('login-error');
  errEl.classList.add('hidden');
  try {
    state.user = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        email: document.getElementById('login-email').value,
        password: document.getElementById('login-password').value
      })
    });
    await enterApp();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
};

document.getElementById('logout-btn').onclick = async () => {
  await api('/api/auth/logout', { method: 'POST' });
  if (state.eventSource) state.eventSource.close();
  location.reload();
};

// ---------------- Performance Analysis & Raw Date Folder Browser ----------------
state.perfData = null;

async function loadPerformanceAnalysis() {
  try {
    const dateFilter = document.getElementById('perf-date-filter');
    const daysFilter = document.getElementById('perf-days-filter');
    const qs = new URLSearchParams();
    if (dateFilter.value) qs.set('date', dateFilter.value);
    if (daysFilter.value) qs.set('days', daysFilter.value);

    const data = await api(`/api/analytics/performance?${qs.toString()}`);
    state.perfData = data;

    document.getElementById('perf-stat-files').textContent = data.totalFilesAnalyzed || 0;
    document.getElementById('perf-stat-samples').textContent = data.totalSamplesAnalyzed || 0;
    document.getElementById('perf-stat-fix').textContent = data.needsFixCount || 0;
    document.getElementById('perf-stat-unstable').textContent = data.unstableCount || 0;
    document.getElementById('perf-stat-healthy').textContent = data.healthyCount || 0;
    document.getElementById('perf-raw-dir').textContent = data.baseDir || 'raw_data/';

    const avail = data.availableDates || [];
    const curDate = dateFilter.value;
    dateFilter.innerHTML = `<option value="">Latest Available Date</option>` +
      avail.map(d => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`).join('');
    if (curDate && avail.includes(curDate)) dateFilter.value = curDate;

    const rawSelect = document.getElementById('raw-dates-select');
    const curRawDate = rawSelect.value;
    rawSelect.innerHTML = `<option value="">Select Date Folder...</option>` +
      avail.map(d => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`).join('');
    const targetRawDate = (curRawDate && avail.includes(curRawDate)) ? curRawDate : (avail[0] || '');
    if (targetRawDate) {
      rawSelect.value = targetRawDate;
      loadRawFiles(targetRawDate);
    } else {
      document.getElementById('raw-files-list').innerHTML = '<div class="muted small">No raw date folders saved yet. Wait up to 1 minute for the first batch.</div>';
    }

    renderPerformanceTable();
  } catch (err) {
    console.error('Performance load failed:', err);
  }
}

function renderPerformanceTable() {
  const tbody = document.getElementById('perf-tbody');
  const data = state.perfData;
  if (!data || !data.devices || data.devices.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted">No raw batch samples recorded yet. Batch snapshots save every 1 minute into <code>raw_data/YYYY-MM-DD/</code>.</td></tr>';
    return;
  }
  const gradeFilter = document.getElementById('perf-grade-filter').value;
  let rows = data.devices;
  if (gradeFilter === 'issues') rows = rows.filter(d => d.healthGrade !== 'HEALTHY');
  else if (gradeFilter === 'NEEDS_FIX') rows = rows.filter(d => d.healthGrade === 'NEEDS_FIX');

  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted">No devices match this filter — fleet is healthy!</td></tr>';
    return;
  }

  tbody.innerHTML = rows.slice(0, 200).map(d => `
    <tr>
      <td><span class="health-badge ${escapeHtml(d.healthGrade)}">${escapeHtml(d.healthGrade.replace('_', ' '))}</span><div class="muted small">Score ${d.problemScore}</div></td>
      <td><strong>${escapeHtml(d.name)}</strong><div class="mono small muted">${escapeHtml(d.ip_address)} • ${escapeHtml(d.zone || 'General')}</div></td>
      <td><strong>${d.availabilityPct}%</strong> <span class="muted small">(${d.onlineCount}/${d.samples} up)</span><div class="small" style="color:${d.netDownCount > 0 ? '#f87171' : '#94a3b8'}">${d.netDownCount || 0} net down, ${d.slowCount || 0} slow, ${d.offlineCount || 0} offline</div></td>
      <td>${d.flapCount}</td>
      <td>${d.avgMs} ms / <strong>${d.maxMs} ms</strong></td>
      <td class="small">${escapeHtml(d.recommendation)}</td>
      <td><button class="btn btn-ghost btn-sm" onclick="locateAlertDevice('${d.device_id}')">Locate</button></td>
    </tr>
  `).join('');
}

async function loadRawFiles(dateStr) {
  const listEl = document.getElementById('raw-files-list');
  if (!dateStr) { listEl.innerHTML = ''; return; }
  try {
    const files = await api(`/api/raw-data/files?date=${encodeURIComponent(dateStr)}`);
    if (!files.length) {
      listEl.innerHTML = '<div class="muted small">No batch files in this folder yet.</div>';
      return;
    }
    listEl.innerHTML = files.map((f, idx) => `
      <button type="button" class="raw-file-item ${idx === 0 ? 'active' : ''}" data-date="${escapeHtml(dateStr)}" data-file="${escapeHtml(f.name)}">
        <span class="mono">${escapeHtml(f.name)}</span>
        <span class="muted">${f.sizeKb} KB</span>
      </button>
    `).join('');
    listEl.querySelectorAll('.raw-file-item').forEach(btn => {
      btn.onclick = () => {
        listEl.querySelectorAll('.raw-file-item').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        viewRawFile(btn.dataset.date, btn.dataset.file);
      };
    });
    viewRawFile(dateStr, files[0].name);
  } catch (err) {
    listEl.innerHTML = `<div class="muted small">${escapeHtml(err.message)}</div>`;
  }
}

async function viewRawFile(dateStr, fileName) {
  const preview = document.getElementById('raw-file-preview');
  preview.textContent = 'Loading batch snapshot...';
  try {
    const json = await api(`/api/raw-data/file?date=${encodeURIComponent(dateStr)}&name=${encodeURIComponent(fileName)}`);
    preview.textContent = JSON.stringify(json, null, 2);
  } catch (err) {
    preview.textContent = `Error: ${err.message}`;
  }
}

document.getElementById('perf-date-filter').onchange = loadPerformanceAnalysis;
document.getElementById('perf-days-filter').onchange = loadPerformanceAnalysis;
document.getElementById('perf-grade-filter').onchange = renderPerformanceTable;
document.getElementById('perf-refresh-btn').onclick = loadPerformanceAnalysis;
document.getElementById('perf-export-btn').onclick = () => {
  const rows = state.perfData?.devices || [];
  if (!rows.length) return alert('No performance data loaded yet.');
  const csvEsc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [
    ['Grade', 'Score', 'Name', 'IP Address', 'Zone', 'Availability %', 'Net Down Count', 'Offline Count', 'Flaps', 'Avg ms', 'Max ms', 'Recommendation'].join(',')
  ];
  for (const d of rows) {
    lines.push([
      d.healthGrade, d.problemScore, csvEsc(d.name), csvEsc(d.ip_address), csvEsc(d.zone || 'General'),
      d.availabilityPct, d.netDownCount || 0, d.offlineCount || 0, d.flapCount || 0,
      d.avgMs || 0, d.maxMs || 0, csvEsc(d.recommendation)
    ].join(','));
  }
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `network-fix-report-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
};
document.getElementById('raw-dates-select').onchange = (e) => loadRawFiles(e.target.value);

checkAuth();

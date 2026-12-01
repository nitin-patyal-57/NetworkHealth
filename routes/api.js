const express = require('express');
const bcrypt = require('bcryptjs');
const router = express.Router();
const { run, get, all } = require('../database');
const { requireLogin, requireOperator, requireAdmin } = require('./auth');
const { addClient, broadcast } = require('../events');
const {
  detectLocalNetworks,
  syncAttachedNetworks,
  discoverFromRouterSnmp,
  scanSubnet,
  saveScanResults,
  checkDevice,
  runMonitoringSweep,
  cidrToIps,
  getSettingsMap,
  pingDiagnostics,
  scanCommonPorts,
  sendWakeOnLan,
  runTraceroute,
  isValidHostOrIp
} = require('../scanner');
const { sendTestEmail, resetTransporter } = require('../emailer');
const { lookupMacVendor, pollSnmpDevice } = require('../snmp');
const { listRawDates, listRawFilesForDate, readRawFile, analyzePerformance } = require('../rawStorage');

let activeScanRunning = false;

router.use(requireLogin);

async function logAudit(req, action, target = '', details = '') {
  try {
    await run(
      'INSERT INTO audit_logs (user_email, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)',
      [req.session?.user?.email || 'system', action, target, details, new Date().toISOString()]
    );
  } catch {}
}

// SSE live stream
router.get('/events', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();
  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
  addClient(res);

  const keepAlive = setInterval(() => {
    try { res.write(': keepalive\n\n'); } catch { clearInterval(keepAlive); }
  }, 25000);
  res.on('close', () => clearInterval(keepAlive));
});

// Executive dashboard & zone summary
router.get('/dashboard', async (req, res) => {
  try {
    const networks = await all('SELECT * FROM networks ORDER BY created_at DESC');
    const devices = await all('SELECT * FROM devices');
    const activeAlerts = await all(`
      SELECT a.*, d.name AS device_name, d.ip_address, d.type AS device_type, d.zone, d.criticality, d.owner_name, d.alert_email
      FROM alerts a
      LEFT JOIN devices d ON d.device_id = a.device_id
      WHERE a.status = 'active'
      ORDER BY a.created_at DESC
    `);
    const recentScans = await all('SELECT * FROM scan_logs ORDER BY scanned_at DESC LIMIT 12');
    const settings = await getSettingsMap();
    const slowThreshold = parseInt(settings.slow_threshold_ms || '350', 10);

    const online = devices.filter(d => d.status === 'online').length;
    const netDown = devices.filter(d => d.status === 'net_down').length;
    const offline = devices.filter(d => d.status === 'offline').length;
    const maintenance = devices.filter(d => d.status === 'maintenance').length;
    const slow = devices.filter(d => d.status === 'online' && d.response_ms > slowThreshold).length;
    const criticalDown = devices.filter(d => d.status === 'net_down' && d.criticality === 'critical').length;

    const totalChecks = devices.reduce((acc, d) => acc + (d.uptime_checks || 0), 0);
    const totalSuccess = devices.reduce((acc, d) => acc + (d.uptime_success || 0), 0);
    const overallSla = totalChecks > 0 ? Number(((totalSuccess / totalChecks) * 100).toFixed(2)) : 100;

    // Dashboard Analytics: Top High-Latency, Bandwidth, and Hardware Vendors
    const onlineWithLat = devices.filter(d => d.status === 'online' && d.response_ms > 0);
    const avgFleetLatencyMs = onlineWithLat.length
      ? Math.round(onlineWithLat.reduce((a, d) => a + d.response_ms, 0) / onlineWithLat.length)
      : 0;
    const topSlowDevices = [...onlineWithLat]
      .sort((a, b) => b.response_ms - a.response_ms)
      .slice(0, 6)
      .map(d => ({ device_id: d.device_id, name: d.name, ip_address: d.ip_address, zone: d.zone, response_ms: d.response_ms }));

    const topBandwidthDevices = [...devices]
      .filter(d => (d.bw_in_kbps || 0) + (d.bw_out_kbps || 0) > 0)
      .sort((a, b) => ((b.bw_in_kbps || 0) + (b.bw_out_kbps || 0)) - ((a.bw_in_kbps || 0) + (a.bw_out_kbps || 0)))
      .slice(0, 6)
      .map(d => ({
        device_id: d.device_id, name: d.name, ip_address: d.ip_address,
        bw_in_kbps: d.bw_in_kbps || 0, bw_out_kbps: d.bw_out_kbps || 0,
        cpu_percent: d.cpu_percent, ram_percent: d.ram_percent
      }));

    const totalBwInKbps = Number(devices.reduce((a, d) => a + (d.bw_in_kbps || 0), 0).toFixed(1));
    const totalBwOutKbps = Number(devices.reduce((a, d) => a + (d.bw_out_kbps || 0), 0).toFixed(1));

    const vendorCounts = new Map();
    for (const d of devices) {
      const v = d.vendor || 'Unidentified';
      vendorCounts.set(v, (vendorCounts.get(v) || 0) + 1);
    }
    const vendorSummary = Array.from(vendorCounts.entries())
      .map(([vendor, count]) => ({ vendor, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);

    // Group by Zone / Production Line
    const zoneMap = new Map();
    for (const d of devices) {
      const z = d.zone || 'General';
      if (!zoneMap.has(z)) {
        zoneMap.set(z, { zone: z, total: 0, online: 0, netDown: 0, offline: 0, slow: 0, maintenance: 0, criticalDown: 0, latencySum: 0, latencyCount: 0, checks: 0, success: 0 });
      }
      const g = zoneMap.get(z);
      g.total++;
      if (d.status === 'online') {
        g.online++;
        g.latencySum += d.response_ms || 0;
        g.latencyCount++;
        if (d.response_ms > slowThreshold) g.slow++;
      } else if (d.status === 'net_down') {
        g.netDown++;
        if (d.criticality === 'critical') g.criticalDown++;
      } else if (d.status === 'offline') {
        g.offline++;
      } else if (d.status === 'maintenance') {
        g.maintenance++;
      }
      g.checks += d.uptime_checks || 0;
      g.success += d.uptime_success || 0;
    }

    const zones = Array.from(zoneMap.values()).map(g => ({
      zone: g.zone,
      total: g.total,
      online: g.online,
      netDown: g.netDown,
      offline: g.offline,
      slow: g.slow,
      maintenance: g.maintenance,
      criticalDown: g.criticalDown,
      avgLatencyMs: g.latencyCount > 0 ? Math.round(g.latencySum / g.latencyCount) : 0,
      slaPercent: g.checks > 0 ? Number(((g.success / g.checks) * 100).toFixed(2)) : 100
    }));

    const lanInterfaces = await detectLocalNetworks();
    const port = req.app?.locals?.port || process.env.PORT || 8000;
    const accessUrls = [
      { interface: 'Localhost', url: `http://localhost:${port}` },
      ...lanInterfaces.map(i => ({ interface: i.interface, ip: i.serverIp, url: `http://${i.serverIp}:${port}` }))
    ];

    res.json({
      ok: true,
      data: {
        companyName: settings.company_name || 'Company Enterprise Network',
        monitoringPaused: settings.monitoring_paused === 'true',
        accessUrls,
        totalNetworks: networks.length,
        totalDevices: devices.length,
        onlineDevices: online,
        netDownDevices: netDown,
        offlineDevices: offline,
        maintenanceDevices: maintenance,
        slowDevices: slow,
        criticalDown,
        overallSla,
        avgFleetLatencyMs,
        totalBwInKbps,
        totalBwOutKbps,
        topSlowDevices,
        topBandwidthDevices,
        vendorSummary,
        activeAlertsCount: activeAlerts.length,
        activeAlerts,
        zones,
        recentScans
      }
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Networks
router.get('/networks/detect', async (req, res) => {
  try {
    res.json({ ok: true, data: await detectLocalNetworks() });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'DETECT_ERROR', message: err.message } });
  }
});

router.post('/networks/sync-attached', requireOperator, async (req, res) => {
  try {
    const result = await syncAttachedNetworks({ forceRescan: true });
    await logAudit(req, 'SYNC_ATTACHED_LAN', 'auto-detect', JSON.stringify(result));
    res.json({ ok: true, data: result });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SYNC_ERROR', message: err.message } });
  }
});

router.post('/networks/discover-router', requireOperator, async (req, res) => {
  try {
    const { routerIp, community = 'public' } = req.body || {};
    if (!routerIp || !routerIp.trim()) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Router IP is required (e.g. 192.168.6.1).' } });
    }
    const result = await discoverFromRouterSnmp(routerIp.trim(), community.trim(), { autoScan: true, silentIfUnreachable: false });
    await logAudit(req, 'DISCOVER_ROUTER_SNMP', routerIp.trim(), `Subnets=${result.subnetsFound}, ARP=${result.arpCount}`);
    res.json({ ok: true, data: result });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'ROUTER_SNMP_ERROR', message: err.message } });
  }
});

router.get('/networks', async (req, res) => {
  try {
    const networks = await all(`
      SELECT n.*,
        (SELECT COUNT(*) FROM devices d WHERE d.network_id = n.network_id) AS device_count,
        (SELECT COUNT(*) FROM devices d WHERE d.network_id = n.network_id AND d.status = 'online') AS online_count,
        (SELECT COUNT(*) FROM devices d WHERE d.network_id = n.network_id AND d.status = 'net_down') AS net_down_count,
        (SELECT COUNT(*) FROM devices d WHERE d.network_id = n.network_id AND d.status = 'offline') AS offline_count
      FROM networks n
      ORDER BY n.created_at DESC
    `);
    res.json({ ok: true, data: networks });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/networks', requireOperator, async (req, res) => {
  try {
    const {
      name, cidr, gateway_ip = '', zone = 'General', vlan_id = '',
      description = '', scan_interval_mins = 0, autoScan = false
    } = req.body || {};

    if (!name || !cidr) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Network name and CIDR (e.g. 192.168.1.0/24) are required.' } });
    }
    cidrToIps(cidr);
    const cleanCidr = cidr.trim();
    const now = new Date().toISOString();
    const existing = await get('SELECT * FROM networks WHERE cidr = ?', [cleanCidr]);

    let networkId;
    if (existing) {
      networkId = existing.network_id;
      await run(
        `UPDATE networks SET name=?, gateway_ip=?, zone=?, vlan_id=?, description=?, updated_at=? WHERE network_id=?`,
        [
          name.trim(),
          gateway_ip.trim() || existing.gateway_ip,
          zone.trim() || existing.zone,
          vlan_id.trim() || existing.vlan_id,
          description.trim() || existing.description,
          now,
          networkId
        ]
      );
      await logAudit(req, 'UPDATE_NETWORK_DUP', networkId, `Reused existing ${cleanCidr}`);
    } else {
      networkId = 'NET-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
      await run(
        `INSERT INTO networks (network_id, name, cidr, gateway_ip, zone, vlan_id, description, scan_interval_mins, is_active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
        [networkId, name.trim(), cleanCidr, gateway_ip.trim(), zone.trim() || 'General', vlan_id.trim(), description.trim(), parseInt(scan_interval_mins || 0, 10) || 0, now, now]
      );
      await logAudit(req, 'ADD_NETWORK', networkId, `${name.trim()} (${cleanCidr}) Zone: ${zone}`);
    }
    const created = await get('SELECT * FROM networks WHERE network_id = ?', [networkId]);
    let scanSummary = null;
    if (autoScan && !activeScanRunning) {
      activeScanRunning = true;
      try {
        const settings = await getSettingsMap();
        const timeout = parseInt(settings.ping_timeout || '1500', 10);
        const results = await scanSubnet(created.cidr, timeout, networkId);
        scanSummary = await saveScanResults(created.cidr, results, networkId, created.gateway_ip, created.zone);
      } finally {
        activeScanRunning = false;
      }
    }
    res.status(201).json({ ok: true, data: { network: created, scanSummary } });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: err.message } });
  }
});

router.put('/networks/:id', requireOperator, async (req, res) => {
  try {
    const existing = await get('SELECT * FROM networks WHERE network_id = ?', [req.params.id]);
    if (!existing) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Network not found.' } });
    const b = req.body || {};
    if (b.cidr) cidrToIps(b.cidr);

    const now = new Date().toISOString();
    await run(
      `UPDATE networks SET name=?, cidr=?, gateway_ip=?, zone=?, vlan_id=?, description=?, scan_interval_mins=?, is_active=?, updated_at=? WHERE network_id=?`,
      [
        b.name !== undefined ? b.name.trim() : existing.name,
        b.cidr !== undefined ? b.cidr.trim() : existing.cidr,
        b.gateway_ip !== undefined ? b.gateway_ip.trim() : existing.gateway_ip,
        b.zone !== undefined ? b.zone.trim() : existing.zone,
        b.vlan_id !== undefined ? b.vlan_id.trim() : existing.vlan_id,
        b.description !== undefined ? b.description.trim() : existing.description,
        b.scan_interval_mins !== undefined ? (parseInt(b.scan_interval_mins || 0, 10) || 0) : existing.scan_interval_mins,
        b.is_active !== undefined ? (b.is_active ? 1 : 0) : existing.is_active,
        now,
        req.params.id
      ]
    );
    await logAudit(req, 'UPDATE_NETWORK', req.params.id, b.name || existing.name);
    res.json({ ok: true, data: await get('SELECT * FROM networks WHERE network_id = ?', [req.params.id]) });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: err.message } });
  }
});

router.delete('/networks/:id', requireAdmin, async (req, res) => {
  try {
    const existing = await get('SELECT * FROM networks WHERE network_id = ?', [req.params.id]);
    if (!existing) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Network not found.' } });
    if (req.query.deleteDevices === 'true') {
      const devs = await all('SELECT device_id FROM devices WHERE network_id = ?', [req.params.id]);
      for (const d of devs) {
        await run('DELETE FROM alerts WHERE device_id = ?', [d.device_id]);
        await run('DELETE FROM device_metrics WHERE device_id = ?', [d.device_id]);
      }
      await run('DELETE FROM devices WHERE network_id = ?', [req.params.id]);
    } else {
      await run("UPDATE devices SET network_id = '' WHERE network_id = ?", [req.params.id]);
    }
    await run('DELETE FROM networks WHERE network_id = ?', [req.params.id]);
    await logAudit(req, 'DELETE_NETWORK', req.params.id, existing.name);
    res.json({ ok: true, message: 'Network deleted.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/networks/:id/scan', requireOperator, async (req, res) => {
  if (activeScanRunning) {
    return res.status(409).json({ ok: false, error: { code: 'SCAN_IN_PROGRESS', message: 'A network scan is already running.' } });
  }
  try {
    const network = await get('SELECT * FROM networks WHERE network_id = ?', [req.params.id]);
    if (!network) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Network not found.' } });
    activeScanRunning = true;
    const settings = await getSettingsMap();
    const timeout = parseInt(settings.ping_timeout || '1500', 10);
    const results = await scanSubnet(network.cidr, timeout, network.network_id);
    const summary = await saveScanResults(network.cidr, results, network.network_id, network.gateway_ip, network.zone);
    await logAudit(req, 'SCAN_NETWORK', network.network_id, `${network.cidr} (${summary.online} online)`);
    res.json({ ok: true, data: summary });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'SCAN_ERROR', message: err.message } });
  } finally {
    activeScanRunning = false;
  }
});

// Devices list & search (optimized for 500+ devices)
router.get('/devices', async (req, res) => {
  try {
    const { network_id, zone, status, type, criticality } = req.query;
    let sql = `
      SELECT d.*, n.name AS network_name, n.cidr AS network_cidr
      FROM devices d
      LEFT JOIN networks n ON n.network_id = d.network_id
      WHERE 1=1
    `;
    const params = [];
    if (network_id) { sql += ' AND d.network_id = ?'; params.push(network_id); }
    if (zone) { sql += ' AND d.zone = ?'; params.push(zone); }
    if (status) { sql += ' AND d.status = ?'; params.push(status); }
    if (type) { sql += ' AND d.type = ?'; params.push(type); }
    if (criticality) { sql += ' AND d.criticality = ?'; params.push(criticality); }
    sql += ' ORDER BY d.criticality = "critical" DESC, d.type = "router" DESC, d.ip_address ASC';
    res.json({ ok: true, data: await all(sql, params) });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Export device inventory + SLA report CSV
router.get('/devices/export-csv', async (req, res) => {
  try {
    const devices = await all('SELECT * FROM devices ORDER BY zone, ip_address');
    const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const header = ['device_id', 'name', 'ip_address', 'type', 'zone', 'criticality', 'status', 'response_ms', 'sla_percent', 'owner_name', 'alert_email', 'escalation_email', 'mac_address', 'location', 'check_port', 'last_seen'].join(',');
    const lines = devices.map(d => {
      const sla = d.uptime_checks > 0 ? ((d.uptime_success / d.uptime_checks) * 100).toFixed(2) : '100.00';
      return [
        d.device_id, d.name, d.ip_address, d.type, d.zone, d.criticality, d.status,
        d.response_ms, sla, d.owner_name, d.alert_email, d.escalation_email,
        d.mac_address, d.location, d.check_port, d.last_seen
      ].map(esc).join(',');
    });
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="company-network-devices.csv"');
    res.send([header, ...lines].join('\n'));
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Bulk CSV import for 500+ employee workstations, routers, switches, and PLC production lines
router.post('/devices/import-csv', requireOperator, async (req, res) => {
  try {
    const { csvText, defaultNetworkId = '', runInitialCheck = false } = req.body || {};
    if (!csvText || !csvText.trim()) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'CSV text is required.' } });
    }
    const rows = csvText.trim().split(/\r?\n/).filter(l => l.trim());
    if (rows.length === 0) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'CSV has no rows.' } });
    }

    const parseCsvLine = (line) => {
      const cols = [];
      let cur = '', inQ = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === '"') { inQ = !inQ; }
        else if (ch === ',' && !inQ) { cols.push(cur.trim()); cur = ''; }
        else { cur += ch; }
      }
      cols.push(cur.trim());
      return cols;
    };

    const firstCols = parseCsvLine(rows[0]).map(c => c.toLowerCase());
    const hasHeader = firstCols.includes('ip') || firstCols.includes('ip_address') || firstCols.includes('name');
    const dataRows = hasHeader ? rows.slice(1) : rows;
    const colIdx = (names, fallback) => {
      if (!hasHeader) return fallback;
      for (const n of names) {
        const i = firstCols.indexOf(n);
        if (i >= 0) return i;
      }
      return -1;
    };

    const iIp = colIdx(['ip_address', 'ip'], 0);
    const iName = colIdx(['name', 'device_name'], 1);
    const iType = colIdx(['type', 'device_type'], 2);
    const iZone = colIdx(['zone', 'production_line', 'line'], 3);
    const iCrit = colIdx(['criticality', 'priority'], 4);
    const iOwner = colIdx(['owner_name', 'owner'], 5);
    const iEmail = colIdx(['alert_email', 'email'], 6);
    const iEscEmail = colIdx(['escalation_email'], 7);
    const iLoc = colIdx(['location'], 8);
    const iMac = colIdx(['mac_address', 'mac'], 9);
    const iPort = colIdx(['check_port', 'port'], 10);
    const iParentIp = colIdx(['parent_ip'], 11);

    const now = new Date().toISOString();
    let imported = 0;
    let updated = 0;
    const parentQueue = [];

    await run('BEGIN TRANSACTION');
    try {
      for (const raw of dataRows) {
        const c = parseCsvLine(raw);
        const ip = iIp >= 0 ? (c[iIp] || '').trim() : '';
        const name = iName >= 0 ? (c[iName] || '').trim() : '';
        if (!ip || !name || !isValidHostOrIp(ip)) continue;

        const type = (iType >= 0 && c[iType]) ? c[iType].toLowerCase() : 'device';
        const zone = (iZone >= 0 && c[iZone]) ? c[iZone] : 'General';
        const crit = (iCrit >= 0 && c[iCrit]) ? c[iCrit].toLowerCase() : 'normal';
        const owner = iOwner >= 0 ? (c[iOwner] || '') : '';
        const email = iEmail >= 0 ? (c[iEmail] || '') : '';
        const escEmail = iEscEmail >= 0 ? (c[iEscEmail] || '') : '';
        const loc = iLoc >= 0 ? (c[iLoc] || '') : '';
        const mac = iMac >= 0 ? (c[iMac] || '') : '';
        const port = iPort >= 0 ? (parseInt(c[iPort] || '0', 10) || 0) : 0;
        const parentIp = iParentIp >= 0 ? (c[iParentIp] || '').trim() : '';

        const existing = await get('SELECT device_id FROM devices WHERE ip_address = ?', [ip]);
        let devId;
        if (existing) {
          devId = existing.device_id;
          await run(
            `UPDATE devices SET name=?, type=?, zone=?, criticality=?, owner_name=?, alert_email=?, escalation_email=?, location=?, mac_address=?, check_port=?, updated_at=? WHERE device_id=?`,
            [name, type, zone, crit, owner, email, escEmail, loc, mac, port, now, devId]
          );
          updated++;
        } else {
          devId = 'DEV-' + Date.now() + '-' + Math.floor(Math.random() * 1000000);
          await run(
            `INSERT INTO devices (
              device_id, network_id, ip_address, name, type, zone, criticality, owner_name,
              alert_email, escalation_email, location, mac_address, check_port, status, is_monitored,
              created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unknown', 1, ?, ?)`,
            [devId, defaultNetworkId, ip, name, type, zone, crit, owner, email, escEmail, loc, mac, port, now, now]
          );
          imported++;
        }
        if (parentIp) parentQueue.push({ devId, parentIp });
      }

      for (const item of parentQueue) {
        const parent = await get('SELECT device_id FROM devices WHERE ip_address = ?', [item.parentIp]);
        if (parent) {
          await run('UPDATE devices SET parent_device_id = ? WHERE device_id = ?', [parent.device_id, item.devId]);
        }
      }
      await run('COMMIT');
    } catch (e) {
      await run('ROLLBACK');
      throw e;
    }

    await logAudit(req, 'IMPORT_CSV', `${imported + updated} devices`, `Inserted: ${imported}, Updated: ${updated}`);
    if (runInitialCheck) {
      runMonitoringSweep().catch(() => {});
    }
    res.json({ ok: true, data: { imported, updated, totalProcessed: imported + updated } });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'IMPORT_ERROR', message: err.message } });
  }
});

// Add single device
router.post('/devices', requireOperator, async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.ip_address || !b.name) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Device name and IP address are required.' } });
    }
    const cleanIp = b.ip_address.trim();
    if (!isValidHostOrIp(cleanIp)) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Invalid IPv4 address or hostname.' } });
    }
    const dup = await get('SELECT device_id, name FROM devices WHERE ip_address = ?', [cleanIp]);
    if (dup) {
      return res.status(400).json({ ok: false, error: { code: 'DUPLICATE_IP', message: `IP ${cleanIp} is already monitored by "${dup.name}".` } });
    }
    const deviceId = 'DEV-' + Date.now() + '-' + Math.floor(Math.random() * 10000);
    const now = new Date().toISOString();
    const vendor = (b.vendor || '').trim() || lookupMacVendor(b.mac_address);
    await run(
      `INSERT INTO devices (
        device_id, network_id, parent_device_id, ip_address, name, hostname, type, zone, criticality,
        location, mac_address, vendor, http_url, snmp_enabled, snmp_community, alert_mode, status, response_ms, is_monitored, owner_name, alert_email,
        escalation_email, escalation_minutes, failure_threshold, check_port, notes, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unknown', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        deviceId, b.network_id || '', b.parent_device_id || '', b.ip_address.trim(), b.name.trim(),
        (b.hostname || '').trim(), b.type || 'device', (b.zone || 'General').trim(), b.criticality || 'normal',
        (b.location || '').trim(), (b.mac_address || '').trim(), vendor, (b.http_url || '').trim(),
        b.snmp_enabled ? 1 : 0, (b.snmp_community || 'public').trim(), b.alert_mode || 'always',
        b.is_monitored === false ? 0 : 1,
        (b.owner_name || '').trim(), (b.alert_email || '').trim(), (b.escalation_email || '').trim(),
        parseInt(b.escalation_minutes || 15, 10) || 15, parseInt(b.failure_threshold || 1, 10) || 1,
        parseInt(b.check_port || 0, 10) || 0, (b.notes || '').trim(), now, now
      ]
    );

    let device = await get('SELECT * FROM devices WHERE device_id = ?', [deviceId]);
    if (device.is_monitored) {
      await checkDevice(device);
      device = await get('SELECT * FROM devices WHERE device_id = ?', [deviceId]);
    }
    await logAudit(req, 'ADD_DEVICE', deviceId, `${device.name} (${device.ip_address})`);
    res.status(201).json({ ok: true, data: device });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Batch save topology node positions
router.put('/devices/positions/batch', requireOperator, async (req, res) => {
  try {
    const { positions } = req.body || {};
    if (!Array.isArray(positions)) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'positions array is required.' } });
    }
    await run('BEGIN TRANSACTION');
    try {
      for (const p of positions) {
        if (p.device_id) {
          await run('UPDATE devices SET pos_x = ?, pos_y = ? WHERE device_id = ?', [p.pos_x ?? null, p.pos_y ?? null, p.device_id]);
        }
      }
      await run('COMMIT');
    } catch (e) {
      await run('ROLLBACK');
      throw e;
    }
    res.json({ ok: true, message: 'Map layout saved.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Bulk apply alert policy (e.g. set non-critical employee PCs/devices to 'presence' so powered-off PCs don't trigger alarms)
router.post('/devices/apply-policy', requireOperator, async (req, res) => {
  try {
    const { scope = 'non_critical', alert_mode = 'presence' } = req.body || {};
    if (!['always', 'business_hours', 'presence'].includes(alert_mode)) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Invalid alert_mode.' } });
    }
    if (scope === 'non_critical') {
      await run(
        "UPDATE devices SET alert_mode = ? WHERE criticality != 'critical' AND type NOT IN ('router','switch','firewall','server','plc')",
        [alert_mode]
      );
      if (alert_mode === 'presence') {
        await run(
          `UPDATE devices SET status = 'offline'
           WHERE status = 'net_down' AND alert_mode = 'presence'
             AND (parent_device_id = '' OR parent_device_id IS NULL OR parent_device_id NOT IN (SELECT device_id FROM devices WHERE status = 'net_down'))`
        );
      }
    } else if (scope === 'all') {
      await run('UPDATE devices SET alert_mode = ?', [alert_mode]);
    }
    await logAudit(req, 'APPLY_ALERT_POLICY', scope, `alert_mode=${alert_mode}`);
    res.json({ ok: true, message: `Updated alert policy to ${alert_mode} for ${scope}.` });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Parallel health check across all monitored devices (full fleet on-demand)
router.post('/devices/check-all', requireOperator, async (req, res) => {
  try {
    const row = await get('SELECT COUNT(*) AS cnt FROM devices WHERE is_monitored = 1');
    const total = row?.cnt || 0;
    if (total > 150) {
      runMonitoringSweep({ fullSweep: true }).then((s) => {
        broadcast('scan_complete', { networkId: 'fleet', subnet: 'Full Fleet Sweep', total: s.checked || total, online: s.checked || 0 });
      }).catch(() => {});
      await logAudit(req, 'CHECK_ALL_DEVICES', 'fleet', `Started background full sweep (${total} devices)`);
      return res.json({ ok: true, data: { background: true, totalMonitored: total, checked: 0 } });
    }
    const summary = await runMonitoringSweep({ fullSweep: true });
    await logAudit(req, 'CHECK_ALL_DEVICES', 'fleet', `Checked ${summary.checked} devices in parallel`);
    res.json({ ok: true, data: summary });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Update device
router.put('/devices/:id', requireOperator, async (req, res) => {
  try {
    const existing = await get('SELECT * FROM devices WHERE device_id = ?', [req.params.id]);
    if (!existing) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Device not found.' } });
    const b = req.body || {};
    if (b.ip_address !== undefined && !isValidHostOrIp(b.ip_address)) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Invalid IPv4 address or hostname.' } });
    }
    const now = new Date().toISOString();
    await run(
      `UPDATE devices SET
        ip_address=?, name=?, hostname=?, type=?, zone=?, criticality=?, location=?, mac_address=?, vendor=?,
        http_url=?, snmp_enabled=?, snmp_community=?, alert_mode=?,
        network_id=?, parent_device_id=?, owner_name=?, alert_email=?, escalation_email=?,
        escalation_minutes=?, failure_threshold=?, check_port=?, is_monitored=?, notes=?,
        pos_x=?, pos_y=?, updated_at=?
       WHERE device_id=?`,
      [
        b.ip_address !== undefined ? b.ip_address.trim() : existing.ip_address,
        b.name !== undefined ? b.name.trim() : existing.name,
        b.hostname !== undefined ? b.hostname.trim() : existing.hostname,
        b.type !== undefined ? b.type : existing.type,
        b.zone !== undefined ? b.zone.trim() : existing.zone,
        b.criticality !== undefined ? b.criticality : existing.criticality,
        b.location !== undefined ? b.location.trim() : existing.location,
        b.mac_address !== undefined ? b.mac_address.trim() : existing.mac_address,
        b.vendor !== undefined ? b.vendor.trim() : (existing.vendor || lookupMacVendor(b.mac_address || existing.mac_address)),
        b.http_url !== undefined ? b.http_url.trim() : existing.http_url,
        b.snmp_enabled !== undefined ? (b.snmp_enabled ? 1 : 0) : existing.snmp_enabled,
        b.snmp_community !== undefined ? b.snmp_community.trim() : existing.snmp_community,
        b.alert_mode !== undefined ? b.alert_mode : (existing.alert_mode || 'always'),
        b.network_id !== undefined ? b.network_id : existing.network_id,
        b.parent_device_id !== undefined ? b.parent_device_id : existing.parent_device_id,
        b.owner_name !== undefined ? b.owner_name.trim() : existing.owner_name,
        b.alert_email !== undefined ? b.alert_email.trim() : existing.alert_email,
        b.escalation_email !== undefined ? b.escalation_email.trim() : existing.escalation_email,
        b.escalation_minutes !== undefined ? (parseInt(b.escalation_minutes || 15, 10) || 15) : existing.escalation_minutes,
        b.failure_threshold !== undefined ? (parseInt(b.failure_threshold || 2, 10) || 1) : existing.failure_threshold,
        b.check_port !== undefined ? (parseInt(b.check_port || 0, 10) || 0) : existing.check_port,
        b.is_monitored !== undefined ? (b.is_monitored ? 1 : 0) : existing.is_monitored,
        b.notes !== undefined ? b.notes : existing.notes,
        b.pos_x !== undefined ? b.pos_x : existing.pos_x,
        b.pos_y !== undefined ? b.pos_y : existing.pos_y,
        now,
        req.params.id
      ]
    );
    await logAudit(req, 'UPDATE_DEVICE', req.params.id, b.name || existing.name);
    res.json({ ok: true, data: await get('SELECT * FROM devices WHERE device_id = ?', [req.params.id]) });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Device latency & availability metrics history
router.get('/devices/:id/metrics', async (req, res) => {
  try {
    const rows = await all(
      'SELECT status, response_ms, recorded_at FROM device_metrics WHERE device_id = ? ORDER BY recorded_at DESC LIMIT 40',
      [req.params.id]
    );
    res.json({ ok: true, data: rows.reverse() });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Single device live check
router.post('/devices/:id/check', requireOperator, async (req, res) => {
  try {
    const device = await get('SELECT * FROM devices WHERE device_id = ?', [req.params.id]);
    if (!device) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Device not found.' } });
    const checkRes = await checkDevice(device);
    const updated = await get('SELECT * FROM devices WHERE device_id = ?', [req.params.id]);
    res.json({ ok: true, data: { ...checkRes, device: updated } });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Live SNMP Telemetry Poll (CPU, RAM, Bandwidth, Interface Ports)
router.post('/devices/:id/snmp-poll', requireOperator, async (req, res) => {
  try {
    const device = await get('SELECT * FROM devices WHERE device_id = ?', [req.params.id]);
    if (!device) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Device not found.' } });
    const settings = await getSettingsMap();
    const community = (req.body?.community || device.snmp_community || settings.default_snmp_community || 'public').trim();
    const snmpData = await pollSnmpDevice(device.ip_address, community, 1800);
    if (!snmpData.reachable) {
      return res.status(400).json({ ok: false, error: { code: 'SNMP_UNREACHABLE', message: `SNMP not responding on ${device.ip_address} (community "${community}")` } });
    }
    await run(
      `UPDATE devices SET
        snmp_enabled=1, snmp_community=?, snmp_sys_descr=?, snmp_uptime_sec=?,
        cpu_percent=?, ram_percent=?, bw_in_kbps=?, bw_out_kbps=?, snmp_interfaces_json=?
       WHERE device_id=?`,
      [
        community, snmpData.sysDescr.slice(0, 300), snmpData.uptimeSec || 0,
        snmpData.cpuPercent, snmpData.ramPercent, snmpData.bwInKbps || 0, snmpData.bwOutKbps || 0,
        JSON.stringify(snmpData.interfaces || []), device.device_id
      ]
    );
    await logAudit(req, 'SNMP_POLL', device.device_id, `${device.ip_address} (${snmpData.interfaces.length} interfaces)`);
    res.json({ ok: true, data: { snmp: snmpData, device: await get('SELECT * FROM devices WHERE device_id = ?', [device.device_id]) } });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SNMP_ERROR', message: err.message } });
  }
});

// Live Diagnostics: 5-packet ping loss/jitter + port probe + optional traceroute
router.post('/devices/:id/diagnose', requireOperator, async (req, res) => {
  try {
    const device = await get('SELECT * FROM devices WHERE device_id = ?', [req.params.id]);
    if (!device) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Device not found.' } });
    const { includeTrace = false } = req.body || {};
    const [pingStats, ports] = await Promise.all([
      pingDiagnostics(device.ip_address, 5, 1200),
      scanCommonPorts(device.ip_address, device.check_port || 0, 900)
    ]);
    await run('UPDATE devices SET last_packet_loss = ? WHERE device_id = ?', [pingStats.lossPercent, device.device_id]);
    let traceroute = null;
    if (includeTrace) {
      traceroute = await runTraceroute(device.ip_address);
    }
    await logAudit(req, 'DIAGNOSE_DEVICE', device.device_id, `${device.ip_address} loss=${pingStats.lossPercent}%`);
    res.json({ ok: true, data: { ping: pingStats, ports, traceroute } });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'DIAG_ERROR', message: err.message } });
  }
});

// Wake-on-LAN control
router.post('/devices/:id/wol', requireOperator, async (req, res) => {
  try {
    const device = await get('SELECT * FROM devices WHERE device_id = ?', [req.params.id]);
    if (!device) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Device not found.' } });
    const result = await sendWakeOnLan(device.mac_address);
    await logAudit(req, 'WAKE_ON_LAN', device.device_id, `MAC ${device.mac_address}`);
    res.json({ ok: true, data: result, message: `Wake-on-LAN packet sent to ${device.mac_address}` });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'WOL_ERROR', message: err.message } });
  }
});

// Maintenance window toggle
router.post('/devices/:id/maintenance', requireOperator, async (req, res) => {
  try {
    const device = await get('SELECT * FROM devices WHERE device_id = ?', [req.params.id]);
    if (!device) return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: 'Device not found.' } });
    const { minutes = 60, reason = 'Planned maintenance' } = req.body || {};
    const until = minutes > 0 ? new Date(Date.now() + minutes * 60000).toISOString() : '';
    await run(
      'UPDATE devices SET maintenance_until = ?, maintenance_reason = ?, status = ? WHERE device_id = ?',
      [until, minutes > 0 ? reason : '', minutes > 0 ? 'maintenance' : 'unknown', device.device_id]
    );
    await logAudit(req, 'MAINTENANCE_MODE', device.device_id, minutes > 0 ? `${minutes}m: ${reason}` : 'Cleared maintenance');
    res.json({ ok: true, data: await get('SELECT * FROM devices WHERE device_id = ?', [device.device_id]) });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.delete('/devices/:id', requireAdmin, async (req, res) => {
  try {
    await run("UPDATE devices SET parent_device_id = '' WHERE parent_device_id = ?", [req.params.id]);
    await run('DELETE FROM alerts WHERE device_id = ?', [req.params.id]);
    await run('DELETE FROM device_metrics WHERE device_id = ?', [req.params.id]);
    await run('DELETE FROM devices WHERE device_id = ?', [req.params.id]);
    await logAudit(req, 'DELETE_DEVICE', req.params.id, '');
    res.json({ ok: true, message: 'Device deleted.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Alerts
router.get('/alerts', async (req, res) => {
  try {
    const { status } = req.query;
    let sql = `
      SELECT a.*, d.name AS device_name, d.ip_address, d.type AS device_type, d.zone, d.criticality, d.owner_name, d.alert_email
      FROM alerts a
      LEFT JOIN devices d ON d.device_id = a.device_id
    `;
    const params = [];
    if (status && status !== 'all') {
      sql += ' WHERE a.status = ?';
      params.push(status);
    }
    sql += ' ORDER BY a.created_at DESC LIMIT 300';
    res.json({ ok: true, data: await all(sql, params) });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/alerts/:id/acknowledge', requireOperator, async (req, res) => {
  try {
    await run('UPDATE alerts SET acknowledged = 1, acknowledged_by = ? WHERE alert_id = ?', [req.session.user.email, req.params.id]);
    await logAudit(req, 'ACK_ALERT', req.params.id, '');
    res.json({ ok: true, message: 'Alert acknowledged.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/alerts/:id/resolve', requireOperator, async (req, res) => {
  try {
    await run(
      "UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = ? WHERE alert_id = ?",
      [new Date().toISOString(), req.session.user.email, req.params.id]
    );
    await logAudit(req, 'RESOLVE_ALERT', req.params.id, '');
    res.json({ ok: true, message: 'Alert resolved.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/alerts/resolve-all', requireOperator, async (req, res) => {
  try {
    await run(
      "UPDATE alerts SET status = 'resolved', resolved_at = ?, resolved_by = ? WHERE status = 'active'",
      [new Date().toISOString(), req.session.user.email]
    );
    await logAudit(req, 'RESOLVE_ALL_ALERTS', 'all', '');
    res.json({ ok: true, message: 'All active alerts resolved.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Recipients
router.get('/recipients', async (req, res) => {
  try {
    res.json({ ok: true, data: await all('SELECT * FROM email_recipients ORDER BY created_at DESC') });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/recipients', requireAdmin, async (req, res) => {
  try {
    const { email, name = '', zone_filter = 'all', alert_types = 'all', is_active = 1 } = req.body || {};
    if (!email || !email.trim()) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Email address is required.' } });
    }
    const recipientId = 'RCP-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
    await run(
      'INSERT INTO email_recipients (recipient_id, email, name, zone_filter, alert_types, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [recipientId, email.trim(), name.trim(), zone_filter.trim() || 'all', alert_types, is_active ? 1 : 0, new Date().toISOString()]
    );
    res.status(201).json({ ok: true, data: await get('SELECT * FROM email_recipients WHERE recipient_id = ?', [recipientId]) });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.delete('/recipients/:id', requireAdmin, async (req, res) => {
  try {
    await run('DELETE FROM email_recipients WHERE recipient_id = ?', [req.params.id]);
    res.json({ ok: true, message: 'Recipient deleted.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Users & RBAC management
router.get('/users', requireAdmin, async (req, res) => {
  try {
    res.json({ ok: true, data: await all('SELECT user_id, email, full_name, role, created_at FROM users ORDER BY created_at DESC') });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/users', requireAdmin, async (req, res) => {
  try {
    const { email, full_name, role = 'Operator', password } = req.body || {};
    if (!email || !full_name || !password || password.length < 6) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Email, full name, and password (min 6 chars) required.' } });
    }
    const userId = 'USR-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
    const hash = bcrypt.hashSync(password, 10);
    await run(
      'INSERT INTO users (user_id, email, full_name, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      [userId, email.trim(), full_name.trim(), role, hash, new Date().toISOString()]
    );
    await logAudit(req, 'CREATE_USER', email.trim(), `Role: ${role}`);
    res.status(201).json({ ok: true, data: await get('SELECT user_id, email, full_name, role, created_at FROM users WHERE user_id = ?', [userId]) });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: err.message } });
  }
});

router.delete('/users/:id', requireAdmin, async (req, res) => {
  try {
    if (req.params.id === req.session.user.userId) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Cannot delete the currently logged-in user.' } });
    }
    await run('DELETE FROM users WHERE user_id = ?', [req.params.id]);
    await logAudit(req, 'DELETE_USER', req.params.id, '');
    res.json({ ok: true, message: 'User removed.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Pause or resume 24x7 background monitoring from dashboard
router.post('/system/monitoring-control', requireOperator, async (req, res) => {
  try {
    const { action } = req.body || {};
    if (!['pause', 'resume'].includes(action)) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'action must be pause or resume.' } });
    }
    const paused = action === 'pause';
    await run(
      "INSERT INTO settings (key, value) VALUES ('monitoring_paused', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      [paused ? 'true' : 'false']
    );
    await logAudit(req, paused ? 'PAUSE_MONITORING' : 'RESUME_MONITORING', 'engine', '');
    broadcast('monitoring_state', { paused });
    if (!paused) {
      runMonitoringSweep().catch(() => {});
    }
    res.json({ ok: true, data: { paused } });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Performance & Problem-Device Analysis from stored raw_data/YYYY-MM-DD/ snapshots
router.get('/analytics/performance', async (req, res) => {
  try {
    const { date = '', days = '1' } = req.query;
    const settings = await getSettingsMap();
    const slowThresholdMs = parseInt(settings.slow_threshold_ms || '350', 10);
    const analysis = analyzePerformance({ date, days: parseInt(days, 10) || 1, slowThresholdMs });
    res.json({ ok: true, data: analysis });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'ANALYSIS_ERROR', message: err.message } });
  }
});

// Browse raw_data date folders & snapshot files
router.get('/raw-data/dates', (req, res) => {
  try {
    res.json({ ok: true, data: listRawDates() });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'RAW_DATA_ERROR', message: err.message } });
  }
});

router.get('/raw-data/files', (req, res) => {
  try {
    const { date = '' } = req.query;
    res.json({ ok: true, data: listRawFilesForDate(date) });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'RAW_DATA_ERROR', message: err.message } });
  }
});

router.get('/raw-data/file', (req, res) => {
  try {
    const { date = '', name = '' } = req.query;
    res.json({ ok: true, data: readRawFile(date, name) });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'RAW_DATA_ERROR', message: err.message } });
  }
});

// Audit logs
router.get('/audit-logs', requireAdmin, async (req, res) => {
  try {
    res.json({ ok: true, data: await all('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 150') });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

// Settings
router.get('/settings', async (req, res) => {
  try {
    const map = await getSettingsMap();
    res.json({ ok: true, data: { ...map, smtp_pass_set: Boolean(map.smtp_pass), smtp_pass: '' } });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.put('/settings', requireAdmin, async (req, res) => {
  try {
    const updates = req.body || {};
    for (const [key, val] of Object.entries(updates)) {
      if (key === 'smtp_pass' && (!val || val === '')) continue;
      if (key === 'smtp_pass_set') continue;
      await run('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', [
        key, String(val ?? '')
      ]);
    }
    resetTransporter();
    await logAudit(req, 'UPDATE_SETTINGS', 'system', Object.keys(updates).filter(k => k !== 'smtp_pass').join(','));
    const map = await getSettingsMap();
    res.json({ ok: true, data: { ...map, smtp_pass_set: Boolean(map.smtp_pass), smtp_pass: '' } });
  } catch (err) {
    res.status(500).json({ ok: false, error: { code: 'SERVER_ERROR', message: err.message } });
  }
});

router.post('/settings/test-email', requireAdmin, async (req, res) => {
  try {
    const { to } = req.body || {};
    if (!to || !to.trim()) {
      return res.status(400).json({ ok: false, error: { code: 'VALIDATION', message: 'Destination email is required.' } });
    }
    await sendTestEmail(to.trim());
    res.json({ ok: true, message: `Test email sent to ${to.trim()}` });
  } catch (err) {
    res.status(400).json({ ok: false, error: { code: 'SMTP_ERROR', message: err.message } });
  }
});

module.exports = router;

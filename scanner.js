const os = require('os');
const net = require('net');
const dgram = require('dgram');
const dns = require('dns').promises;
const { exec, execFile } = require('child_process');

function isValidHostOrIp(target) {
  const s = String(target || '').trim();
  if (!s || s.length > 253) return false;
  if (/^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(s)) return true;
  if (/^[\d.]+$/.test(s)) return false;
  return /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/.test(s);
}
const { run, get, all } = require('./database');
const { sendAlertEmail } = require('./emailer');
const { broadcast } = require('./events');
const { lookupMacVendor, pollSnmpDevice, discoverRouterViaSnmp } = require('./snmp');
const { saveRawBatch, pruneOldRawFolders } = require('./rawStorage');

function isWindows() {
  return process.platform === 'win32';
}

function ipToInt(ip) {
  const parts = String(ip || '').trim().split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function intToIp(intVal) {
  return [
    (intVal >>> 24) & 0xFF,
    (intVal >>> 16) & 0xFF,
    (intVal >>> 8) & 0xFF,
    intVal & 0xFF
  ].join('.');
}

function netmaskToCidrBits(netmask) {
  const intVal = ipToInt(netmask);
  if (intVal === null) return 24;
  return intVal.toString(2).split('1').length - 1;
}

/**
 * Concurrency pool so 500+ company & production-line devices are monitored in seconds
 */
async function runWithConcurrency(items, concurrency, fn) {
  const results = new Array(items.length);
  let idx = 0;
  const limit = Math.max(1, Math.min(concurrency || 40, items.length || 1));

  async function worker() {
    while (true) {
      const current = idx++;
      if (current >= items.length) break;
      results[current] = await fn(items[current], current);
    }
  }

  await Promise.all(Array.from({ length: limit }, () => worker()));
  return results;
}

/**
 * Read active default gateways from OS routing table
 */
function getDefaultGateways() {
  return new Promise((resolve) => {
    const cmd = isWindows() ? 'route print 0.0.0.0' : 'ip route show default';
    exec(cmd, { timeout: 2500 }, (err, stdout) => {
      const gateways = [];
      if (err || !stdout) return resolve(gateways);
      for (const line of stdout.split(/\r?\n/)) {
        if (isWindows()) {
          const m = line.match(/0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)/);
          if (m) gateways.push({ gateway: m[1], localIp: m[2] });
        } else {
          const m = line.match(/default\s+via\s+(\d+\.\d+\.\d+\.\d+)/);
          if (m) gateways.push({ gateway: m[1], localIp: '' });
        }
      }
      resolve(gateways);
    });
  });
}

/**
 * Detect active IPv4 LAN interfaces on the server (ignoring loopback & 169.254.x.x APIPA)
 */
async function detectLocalNetworks() {
  const interfaces = os.networkInterfaces();
  const gateways = await getDefaultGateways();
  const detected = [];
  const seen = new Set();

  for (const [ifaceName, addrs] of Object.entries(interfaces)) {
    for (const addr of addrs || []) {
      if (addr.family === 'IPv4' && !addr.internal) {
        if (addr.address.startsWith('169.254.') || addr.address === '0.0.0.0') continue;
        const bits = netmaskToCidrBits(addr.netmask);
        // Cap auto-detected broadcast scan size at /21 (2,046 hosts) for 800+ device company LANs
        const scanBits = Math.max(bits, 21);
        const ipInt = ipToInt(addr.address);
        const mask = (~0 << (32 - scanBits)) >>> 0;
        const networkInt = (ipInt & mask) >>> 0;
        const networkIp = intToIp(networkInt);
        const cidr = `${networkIp}/${scanBits}`;

        const gwMatch = gateways.find(g => g.localIp === addr.address) || gateways[0];
        let gatewayGuess = intToIp((networkInt + 1) >>> 0);
        if (gwMatch && ipToInt(gwMatch.gateway) !== null) {
          const gwInt = ipToInt(gwMatch.gateway);
          if ((gwInt & mask) >>> 0 === networkInt) {
            gatewayGuess = gwMatch.gateway;
          }
        }

        if (!seen.has(cidr)) {
          seen.add(cidr);
          detected.push({
            interface: ifaceName,
            serverIp: addr.address,
            netmask: addr.netmask,
            cidr,
            gatewayGuess
          });
        }
      }
    }
  }
  return detected;
}

/**
 * Expand CIDR (/20 to /32) into host IPs (up to 4,094 hosts for large 500+ device company LANs)
 */
function cidrToIps(cidr) {
  if (!cidr || typeof cidr !== 'string' || !cidr.includes('/')) {
    throw new Error('Invalid CIDR format. Example: 192.168.1.0/24 or 10.10.0.0/22');
  }
  const [ipPart, bitsPart] = cidr.trim().split('/');
  const bits = parseInt(bitsPart, 10);
  if (Number.isNaN(bits) || bits < 20 || bits > 32) {
    throw new Error('Subnet prefix must be between /20 (4,094 hosts) and /32.');
  }
  const ipInt = ipToInt(ipPart.trim());
  if (ipInt === null) {
    throw new Error('Invalid IPv4 network address.');
  }
  if (bits === 32) {
    return [intToIp(ipInt)];
  }
  const mask = (~0 << (32 - bits)) >>> 0;
  const network = (ipInt & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const ips = [];
  for (let i = network + 1; i < broadcast; i++) {
    ips.push(intToIp(i >>> 0));
  }
  return ips;
}

function pingIp(ip, timeoutMs = 2000, count = 1) {
  return new Promise((resolve) => {
    const cleanIp = String(ip || '').trim();
    if (!isValidHostOrIp(cleanIp)) return resolve({ alive: false, ms: 0 });
    const start = Date.now();
    const args = isWindows()
      ? ['-n', String(count), '-w', String(timeoutMs), cleanIp]
      : ['-c', String(count), '-W', String(Math.max(1, Math.ceil(timeoutMs / 1000))), cleanIp];

    execFile('ping', args, { timeout: timeoutMs * count + 2000, windowsHide: true }, (error, stdout) => {
      const elapsed = Date.now() - start;
      const out = (stdout || '').toString();
      const lower = out.toLowerCase();
      const alive = lower.includes('ttl=') || lower.includes('bytes from');
      let rtt = elapsed;
      const match = out.match(/time[=<]\s*(\d+(?:\.\d+)?)\s*ms/i);
      if (match) {
        rtt = Math.max(1, Math.round(parseFloat(match[1])));
      }
      resolve({ alive, ms: alive ? rtt : 0 });
    });
  });
}

function checkTcpPort(ip, port, timeoutMs = 2000) {
  return new Promise((resolve) => {
    if (!port || port <= 0) return resolve({ open: true, ms: 0 });
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const finish = (open) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ open, ms: open ? Math.max(1, Date.now() - start) : 0 });
    };

    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish(true));
    socket.on('timeout', () => finish(false));
    socket.on('error', () => finish(false));
    socket.connect(port, ip);
  });
}

function getArpTable() {
  return new Promise((resolve) => {
    exec('arp -a', { timeout: 3000 }, (error, stdout) => {
      const map = new Map();
      if (error || !stdout) return resolve(map);
      for (const line of stdout.split(/\r?\n/)) {
        const match = line.match(/(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})/);
        if (match) {
          map.set(match[1], match[2].replace(/-/g, ':').toUpperCase());
        }
      }
      resolve(map);
    });
  });
}

async function resolveHostname(ip) {
  try {
    const hostnames = await Promise.race([
      dns.reverse(ip),
      new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 600))
    ]);
    return hostnames && hostnames[0] ? hostnames[0] : '';
  } catch {
    return '';
  }
}

async function probeCommonTcpFast(ip, ports = [445, 80, 443, 3389, 22, 9100], timeoutMs = 350) {
  const checks = await Promise.all(ports.map(async (p) => {
    const r = await checkTcpPort(ip, p, timeoutMs);
    return r.open ? { port: p, ms: r.ms } : null;
  }));
  return checks.find(Boolean) || null;
}

async function scanSubnet(subnet, timeoutMs = 1500, networkId = '') {
  const ips = cidrToIps(subnet);
  const results = new Array(ips.length);
  const batchSize = 24;
  const tcpPorts = ips.length <= 512 ? [445, 80, 443, 3389, 22, 9100] : [445, 80, 443];
  let onlineCount = 0;

  broadcast('scan_progress', { networkId, subnet, scanned: 0, total: ips.length, online: 0 });

  for (let i = 0; i < ips.length; i += batchSize) {
    const batch = ips.slice(i, i + batchSize);
    const batchRes = await Promise.all(batch.map(async (ip) => {
      const ping = await pingIp(ip, timeoutMs, 2);
      if (ping.alive) return { ip, alive: true, ms: ping.ms, tcpPort: 0 };
      const tcp = await probeCommonTcpFast(ip, tcpPorts, 350);
      if (tcp) return { ip, alive: true, ms: tcp.ms, tcpPort: tcp.port };
      return { ip, alive: false, ms: 0, tcpPort: 0 };
    }));
    batchRes.forEach((r, idx) => {
      if (r.alive) onlineCount++;
      results[i + idx] = r;
    });

    broadcast('scan_progress', {
      networkId,
      subnet,
      scanned: Math.min(i + batchSize, ips.length),
      total: ips.length,
      online: onlineCount
    });
  }

  return results;
}

async function saveScanResults(subnet, results, networkId = '', gatewayIp = '', defaultZone = 'General') {
  const scanId = 'SCAN-' + Date.now();
  const now = new Date().toISOString();
  const arpMap = await getArpTable();

  // Also include hosts inside this subnet that resolved in ARP (discovers Windows PCs with ICMP firewall)
  const scannedIpSet = new Set(results.map(r => r.ip));
  const aliveMap = new Map(results.filter(r => r.alive).map(r => [r.ip, r]));

  const arpOnlyIps = [];
  for (const [ip, mac] of arpMap.entries()) {
    if (!scannedIpSet.has(ip) || aliveMap.has(ip)) continue;
    if (!mac || mac === 'FF:FF:FF:FF:FF:FF' || mac.startsWith('01:00:5E') || mac.startsWith('33:33:')) continue;
    arpOnlyIps.push(ip);
  }

  const arpPortMap = new Map();
  await runWithConcurrency(arpOnlyIps, 20, async (ip) => {
    for (const port of [445, 135, 80, 443, 3389, 22]) {
      const pRes = await checkTcpPort(ip, port, 600);
      if (pRes.open) {
        aliveMap.set(ip, { ip, alive: true, ms: pRes.ms });
        arpPortMap.set(ip, port);
        return;
      }
    }
    // Still reachable at Layer-2 ARP on LAN
    aliveMap.set(ip, { ip, alive: true, ms: 1 });
  });

  const aliveResults = Array.from(aliveMap.values());

  let zone = defaultZone;
  if (networkId) {
    const netRow = await get('SELECT zone FROM networks WHERE network_id = ?', [networkId]);
    if (netRow && netRow.zone) zone = netRow.zone;
    await run('UPDATE networks SET last_scanned_at = ?, updated_at = ? WHERE network_id = ?', [now, now, networkId]);
  }

  await run(
    'INSERT INTO scan_logs (scan_id, network_id, subnet, devices_found, devices_online, scanned_at) VALUES (?, ?, ?, ?, ?, ?)',
    [scanId, networkId, subnet, results.length, aliveResults.length, now]
  );

  const hostnameMap = new Map();
  await runWithConcurrency(aliveResults, 25, async (r) => {
    const h = await resolveHostname(r.ip);
    if (h) hostnameMap.set(r.ip, h);
  });

  const routerIp = gatewayIp || (aliveResults.find(r => r.ip.endsWith('.1')) || aliveResults.find(r => r.ip.endsWith('.254')))?.ip || '';
  let routerDeviceId = '';
  if (routerIp) {
    const existingRouter = await get('SELECT device_id FROM devices WHERE ip_address = ?', [routerIp]);
    if (existingRouter) routerDeviceId = existingRouter.device_id;
  }

  for (const r of aliveResults) {
    const existing = await get('SELECT device_id, mac_address, hostname, vendor FROM devices WHERE ip_address = ?', [r.ip]);
    const mac = arpMap.get(r.ip) || '';
    const vendor = lookupMacVendor(mac);
    const hostname = hostnameMap.get(r.ip) || '';
    const isGateway = routerIp && r.ip === routerIp;

    if (!existing) {
      const deviceId = 'DEV-' + Date.now() + '-' + Math.floor(Math.random() * 100000);
      const discoveredPort = r.tcpPort || arpPortMap.get(r.ip) || 0;
      const inferredType = isGateway ? 'router' : (discoveredPort === 9100 ? 'printer' : discoveredPort === 22 ? 'server' : 'device');
      const criticality = isGateway ? 'critical' : 'normal';
      const defaultAlertMode = (inferredType === 'router' || inferredType === 'server' || inferredType === 'switch') ? 'always' : 'presence';
      const defaultName = isGateway
        ? `Gateway Router (${r.ip})`
        : (hostname ? hostname.split('.')[0] : `Device-${r.ip.split('.').slice(-2).join('-')}`);

      await run(
        `INSERT INTO devices (
          device_id, network_id, parent_device_id, ip_address, name, hostname, type, zone, criticality,
          mac_address, vendor, alert_mode, check_port, status, response_ms, last_seen, is_monitored, uptime_checks, uptime_success,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?, 1, 1, 1, ?, ?)`,
        [
          deviceId, networkId, isGateway ? '' : routerDeviceId, r.ip, defaultName, hostname,
          inferredType, zone, criticality, mac, vendor, defaultAlertMode, discoveredPort, r.ms, now, now, now
        ]
      );
      if (isGateway) routerDeviceId = deviceId;
    } else {
      const discoveredPort = r.tcpPort || arpPortMap.get(r.ip) || 0;
      await run(
        `UPDATE devices
         SET status='online',
             response_ms=?,
             last_seen=?,
             updated_at=?,
             consecutive_failures=0,
             network_id=CASE WHEN network_id='' THEN ? ELSE network_id END,
             zone=CASE WHEN zone='' OR zone='General' THEN ? ELSE zone END,
             check_port=CASE WHEN check_port=0 AND ? > 0 THEN ? ELSE check_port END,
             mac_address=CASE WHEN ? != '' THEN ? ELSE mac_address END,
             vendor=CASE WHEN ? != '' THEN ? ELSE vendor END,
             hostname=CASE WHEN ? != '' THEN ? ELSE hostname END
         WHERE device_id=?`,
        [r.ms, now, now, networkId, zone, discoveredPort, discoveredPort, mac, mac, vendor, vendor, hostname, hostname, existing.device_id]
      );
      if (isGateway) routerDeviceId = existing.device_id;
    }
  }

  if (networkId && routerDeviceId) {
    await run(
      `UPDATE devices SET parent_device_id = ?
       WHERE network_id = ? AND device_id != ? AND (parent_device_id IS NULL OR parent_device_id = '')`,
      [routerDeviceId, networkId, routerDeviceId]
    );
  }

  // Classify previously registered devices in this network that did not respond during the scan
  if (networkId) {
    const existingNetDevs = await all('SELECT * FROM devices WHERE network_id = ? AND is_monitored = 1', [networkId]);
    const missingDevs = existingNetDevs.filter(d => !aliveMap.has(d.ip_address));
    if (missingDevs.length > 0) {
      const settings = await getSettingsMap();
      const gatewayMissing = Boolean(routerIp && !aliveMap.has(routerIp));
      const massDrop = existingNetDevs.length >= 10 && (missingDevs.length / existingNetDevs.length) >= 0.7;
      const subnetNetworkDown = gatewayMissing || massDrop;
      const reason = gatewayMissing
        ? `Gateway (${routerIp}) / network unreachable`
        : (massDrop ? 'Subnet network / switch down' : 'Not responding to ping / TCP');
      for (const dev of missingDevs) {
        const isInfra = (dev.alert_mode || 'always') === 'always';
        await handleDeviceTransition(dev, { alive: false, ms: 0, issueReason: reason }, settings, {
          forceNetworkDown: subnetNetworkDown || isInfra
        });
      }
    }
  }

  const summary = { scanId, networkId, subnet, total: results.length, online: aliveResults.length };
  broadcast('scan_complete', summary);
  return summary;
}

function isInMaintenance(device) {
  if (!device.maintenance_until) return false;
  const until = new Date(device.maintenance_until).getTime();
  return !Number.isNaN(until) && until > Date.now();
}

async function countDownstreamDevices(rootId) {
  const allDevs = await all('SELECT device_id, parent_device_id FROM devices');
  const childrenMap = new Map();
  for (const d of allDevs) {
    if (d.parent_device_id) {
      if (!childrenMap.has(d.parent_device_id)) childrenMap.set(d.parent_device_id, []);
      childrenMap.get(d.parent_device_id).push(d.device_id);
    }
  }
  let count = 0;
  const queue = [...(childrenMap.get(rootId) || [])];
  const visited = new Set([rootId]);
  while (queue.length) {
    const id = queue.shift();
    if (visited.has(id)) continue;
    visited.add(id);
    count++;
    for (const kid of (childrenMap.get(id) || [])) {
      queue.push(kid);
    }
  }
  return count;
}

async function resolveAlertRecipients(device, alertType) {
  const emailSet = new Set();

  if (device.alert_email && device.alert_email.trim()) {
    device.alert_email
      .split(',')
      .map(e => e.trim())
      .filter(Boolean)
      .forEach(e => emailSet.add(e));
  }

  const globalRecipients = await all('SELECT email, alert_types, zone_filter FROM email_recipients WHERE is_active = 1');
  const devZone = (device.zone || 'General').toLowerCase();
  for (const r of globalRecipients) {
    const types = (r.alert_types || 'all').split(',').map(t => t.trim().toLowerCase());
    const zFilter = (r.zone_filter || 'all').split(',').map(z => z.trim().toLowerCase());
    const typeMatch = types.includes('all') || types.includes(alertType.toLowerCase());
    const zoneMatch = zFilter.includes('all') || zFilter.includes(devZone);
    if (typeMatch && zoneMatch && r.email && r.email.trim()) {
      emailSet.add(r.email.trim());
    }
  }

  return Array.from(emailSet);
}

async function dispatchDeviceEmail(device, alertType, { title, severityLabel, color, reason, ms, recipientsOverride = null }) {
  try {
    const recipients = recipientsOverride || await resolveAlertRecipients(device, alertType);
    if (recipients.length === 0) {
      return { sent: false, to: '', error: 'No recipient email assigned to this device or zone.' };
    }
    const html = `
      <div style="font-family:Arial,sans-serif;max-width:620px;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
        <div style="background:${color};color:#fff;padding:16px 20px;">
          <div style="font-size:12px;letter-spacing:1px;font-weight:bold;">${severityLabel} • ${(device.zone || 'General').toUpperCase()}</div>
          <h2 style="margin:4px 0 0;font-size:18px;">${title}</h2>
        </div>
        <div style="padding:20px;color:#1e293b;background:#ffffff;">
          <table style="width:100%;border-collapse:collapse;font-size:14px;">
            <tr><td style="padding:6px 0;color:#64748b;width:165px;">Device Name</td><td style="padding:6px 0;font-weight:bold;">${device.name}</td></tr>
            <tr><td style="padding:6px 0;color:#64748b;">IP Address</td><td style="padding:6px 0;font-family:monospace;">${device.ip_address}${device.check_port > 0 ? ':' + device.check_port : ''}</td></tr>
            <tr><td style="padding:6px 0;color:#64748b;">Production Line / Zone</td><td style="padding:6px 0;font-weight:bold;">${device.zone || 'General'}</td></tr>
            <tr><td style="padding:6px 0;color:#64748b;">Device Type &amp; Tier</td><td style="padding:6px 0;text-transform:capitalize;">${device.type || 'device'} (${device.criticality || 'normal'})</td></tr>
            <tr><td style="padding:6px 0;color:#64748b;">Location</td><td style="padding:6px 0;">${device.location || '—'}</td></tr>
            <tr><td style="padding:6px 0;color:#64748b;">Assigned Person</td><td style="padding:6px 0;">${device.owner_name || '—'}</td></tr>
            <tr><td style="padding:6px 0;color:#64748b;">Issue Details</td><td style="padding:6px 0;color:${color};font-weight:bold;">${reason}</td></tr>
            ${ms ? `<tr><td style="padding:6px 0;color:#64748b;">Latency</td><td style="padding:6px 0;">${ms} ms</td></tr>` : ''}
            <tr><td style="padding:6px 0;color:#64748b;">Detected At</td><td style="padding:6px 0;">${new Date().toLocaleString()}</td></tr>
          </table>
        </div>
      </div>
    `;
    const emailRes = await sendAlertEmail(title, html, recipients.join(','));
    const settings = await getSettingsMap();
    await sendWebhookNotification(settings, { title, message: reason, severity: alertType === 'device_recovered' ? 'resolved' : 'critical' });
    return emailRes;
  } catch (e) {
    return { sent: false, to: '', error: e.message };
  }
}

function isWithinShiftHours(settings) {
  const start = parseInt(settings.shift_start_hour ?? '9', 10);
  const end = parseInt(settings.shift_end_hour ?? '19', 10);
  const hr = new Date().getHours();
  if (start <= end) return hr >= start && hr < end;
  return hr >= start || hr < end;
}

function shouldAlertForDevice(device, settings) {
  const mode = device.alert_mode || 'always';
  if (mode === 'presence') return false;
  if (mode === 'business_hours') return isWithinShiftHours(settings);
  return true;
}

async function handleDeviceTransition(device, { alive, ms, issueReason }, settingsCache = null, { forceNetworkDown = false, quietUpdates = false } = {}) {
  const settings = settingsCache || await getSettingsMap();
  const now = new Date().toISOString();

  if (isInMaintenance(device)) {
    await run(
      "UPDATE devices SET status='maintenance', response_ms=?, updated_at=? WHERE device_id=?",
      [alive ? ms : 0, now, device.device_id]
    );
    const updated = await get('SELECT * FROM devices WHERE device_id = ?', [device.device_id]);
    if (!quietUpdates || device.status !== 'maintenance') {
      broadcast('device_update', { device: updated });
    }
    return { deviceId: device.device_id, status: 'maintenance', ms: alive ? ms : 0, alive: true, issueReason: '', updatedDevice: updated };
  }

  const totalChecks = (device.uptime_checks || 0) + 1;
  const totalSuccess = (device.uptime_success || 0) + (alive ? 1 : 0);
  const prevStatus = device.status;

  if (alive) {
    await run(
      `UPDATE devices SET
        status='online', response_ms=?, last_seen=?, updated_at=?,
        consecutive_failures=0, downtime_started_at='',
        uptime_checks=?, uptime_success=?
       WHERE device_id=?`,
      [ms, now, now, totalChecks, totalSuccess, device.device_id]
    );
    await run(
      'INSERT INTO device_metrics (device_id, status, response_ms, recorded_at) VALUES (?, ?, ?, ?)',
      [device.device_id, 'online', ms, now]
    );

    const updatedDevice = await get('SELECT * FROM devices WHERE device_id = ?', [device.device_id]);
    if (!quietUpdates || prevStatus !== 'online') {
      broadcast('device_update', { device: updatedDevice });
    }

    // Recover active down alert
    if (prevStatus === 'net_down') {
      const activeDown = await all(
        "SELECT alert_id FROM alerts WHERE device_id = ? AND alert_type = 'device_down' AND status = 'active'",
        [device.device_id]
      );
      if (activeDown.length > 0) {
        await run(
          "UPDATE alerts SET status='resolved', resolved_at=?, resolved_by='system-auto' WHERE device_id=? AND alert_type='device_down' AND status='active'",
          [now, device.device_id]
        );
        const msg = `[${device.zone || 'General'}] ${(device.type || 'device').toUpperCase()} "${device.name}" (${device.ip_address}) RECOVERED (${ms}ms)`;
        let emailResult = { sent: false, to: '', error: '' };
        if (settings.alert_on_recovery === 'true') {
          emailResult = await dispatchDeviceEmail(device, 'device_recovered', {
            title: `RECOVERED: [${device.zone || 'General'}] ${device.name} (${device.ip_address}) is ONLINE`,
            severityLabel: 'RESOLVED',
            color: '#16a34a',
            reason: `Device recovered and responded in ${ms}ms`,
            ms
          });
        }
        broadcast('alert', {
          alertId: activeDown[0].alert_id,
          alertType: 'device_recovered',
          severity: 'resolved',
          message: msg,
          device: updatedDevice,
          emailSent: emailResult.sent,
          emailTo: emailResult.to,
          emailError: emailResult.error
        });
      }
    }

    // Slow latency alert check
    const slowThreshold = parseInt(settings.slow_threshold_ms || '350', 10);
    if (ms > slowThreshold && settings.alert_on_slow === 'true') {
      const existingSlow = await get(
        "SELECT alert_id FROM alerts WHERE device_id = ? AND alert_type = 'slow_response' AND status = 'active'",
        [device.device_id]
      );
      if (!existingSlow) {
        const alertId = 'ALT-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
        const message = `[${device.zone || 'General'}] HIGH LATENCY: "${device.name}" (${device.ip_address}) at ${ms}ms (limit ${slowThreshold}ms)`;
        const emailResult = await dispatchDeviceEmail(device, 'slow_response', {
          title: `LATENCY WARNING: [${device.zone || 'General'}] ${device.name} (${ms}ms)`,
          severityLabel: 'WARNING',
          color: '#d97706',
          reason: `High response time: ${ms}ms (threshold ${slowThreshold}ms)`,
          ms
        });
        await run(
          `INSERT INTO alerts (
            alert_id, device_id, network_id, alert_type, message, severity, status,
            email_sent, email_to, email_error, created_at
          ) VALUES (?, ?, ?, 'slow_response', ?, 'warning', 'active', ?, ?, ?, ?)`,
          [alertId, device.device_id, device.network_id || '', message, emailResult.sent ? 1 : 0, emailResult.to, emailResult.error, now]
        );
        broadcast('alert', {
          alertId, alertType: 'slow_response', severity: 'warning', message,
          device: updatedDevice, emailSent: emailResult.sent, emailTo: emailResult.to, emailError: emailResult.error
        });
      }
    } else if (ms <= slowThreshold) {
      await run(
        "UPDATE alerts SET status='resolved', resolved_at=?, resolved_by='system-auto' WHERE device_id=? AND alert_type='slow_response' AND status='active'",
        [now, device.device_id]
      );
    }

    return { deviceId: device.device_id, status: 'online', ms, alive: true, issueReason: '', updatedDevice };
  }

  // Failed check -> flap protection via failure_threshold
  const failures = (device.consecutive_failures || 0) + 1;
  const threshold = Math.max(1, parseInt(device.failure_threshold || '2', 10));
  const confirmedDown = failures >= threshold;
  const alertAllowed = shouldAlertForDevice(device, settings);

  // Check if upstream router/switch already has Network Down (root-cause suppression)
  let parentOffline = false;
  if (device.parent_device_id && settings.suppress_child_alerts !== 'false') {
    const parentRow = await get('SELECT status FROM devices WHERE device_id = ?', [device.parent_device_id]);
    if (parentRow && parentRow.status === 'net_down') parentOffline = true;
  }

  // Canonical states:
  //   'net_down' = Network Down / Ping Problem (infra/parent outage/subnet outage)
  //   'offline'  = Device Offline / Powered Off (non-critical presence endpoint off while router is UP)
  const isNetworkDown = alertAllowed || parentOffline || forceNetworkDown;
  const downState = isNetworkDown ? 'net_down' : 'offline';
  const newStatus = confirmedDown ? downState : (prevStatus === 'unknown' ? downState : prevStatus);
  const downtimeStart = (confirmedDown && alertAllowed) ? (device.downtime_started_at || now) : (device.downtime_started_at || '');
  const nextChecks = (alertAllowed && !parentOffline) ? totalChecks : (device.uptime_checks || 0);
  const nextSuccess = (alertAllowed && !parentOffline) ? totalSuccess : (device.uptime_success || 0);

  await run(
    `UPDATE devices SET
      status=?, response_ms=0, updated_at=?,
      consecutive_failures=?, downtime_started_at=?,
      uptime_checks=?, uptime_success=?
     WHERE device_id=?`,
    [newStatus, now, failures, downtimeStart, nextChecks, nextSuccess, device.device_id]
  );

  if (confirmedDown && alertAllowed) {
    await run(
      'INSERT INTO device_metrics (device_id, status, response_ms, recorded_at) VALUES (?, ?, ?, ?)',
      [device.device_id, 'net_down', 0, now]
    );
  }

  const updatedDevice = await get('SELECT * FROM devices WHERE device_id = ?', [device.device_id]);
  if (!quietUpdates || prevStatus !== newStatus) {
    broadcast('device_update', { device: updatedDevice });
  }

  if (confirmedDown && alertAllowed && !parentOffline && settings.alert_on_down === 'true') {
    const existingDown = await get(
      "SELECT alert_id FROM alerts WHERE device_id = ? AND alert_type = 'device_down' AND status = 'active'",
      [device.device_id]
    );
    if (!existingDown) {
      const impactedCount = await countDownstreamDevices(device.device_id);
      const alertId = 'ALT-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
      const impactText = impactedCount > 0 ? ` — impacts ${impactedCount} downstream device(s)` : '';
      const reason = (issueReason || 'ping problem / network unreachable') + impactText;
      const message = `[${device.zone || 'General'}] ${(device.type || 'device').toUpperCase()} "${device.name}" (${device.ip_address}) — NETWORK DOWN / PING PROBLEM (${reason})`;

      const emailResult = await dispatchDeviceEmail(device, 'device_down', {
        title: `NETWORK DOWN / PING PROBLEM: [${device.zone || 'General'}] ${device.name} (${device.ip_address})`,
        severityLabel: device.criticality === 'critical' ? 'CRITICAL NETWORK OUTAGE' : 'NETWORK / PING PROBLEM',
        color: '#dc2626',
        reason,
        ms: 0
      });

      await run(
        `INSERT INTO alerts (
          alert_id, device_id, network_id, alert_type, message, severity, status,
          impacted_count, email_sent, email_to, email_error, created_at
        ) VALUES (?, ?, ?, 'device_down', ?, 'critical', 'active', ?, ?, ?, ?, ?)`,
        [
          alertId, device.device_id, device.network_id || '', message, impactedCount,
          emailResult.sent ? 1 : 0, emailResult.to, emailResult.error, now
        ]
      );

      broadcast('alert', {
        alertId, alertType: 'device_down', severity: 'critical', message, impactedCount,
        device: updatedDevice, emailSent: emailResult.sent, emailTo: emailResult.to, emailError: emailResult.error
      });
    }
  }

  return { deviceId: device.device_id, status: newStatus, ms: 0, alive: false, issueReason: issueReason || '', updatedDevice };
}

async function sendWebhookNotification(settings, { title, message, severity }) {
  try {
    if (settings.webhook_enabled !== 'true' || !settings.webhook_url || !settings.webhook_url.trim()) return;
    const url = settings.webhook_url.trim();
    const emoji = severity === 'critical' ? '🚨' : severity === 'warning' ? '⚠️' : '✅';
    const text = `${emoji} **${title}**\n${message}`;
    await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, content: text, summary: title, title, message, severity })
    });
  } catch (e) {
    console.error('Webhook dispatch failed:', e.message);
  }
}

async function checkHttpEndpoint(url, timeoutMs = 2500) {
  if (!url || !url.trim()) return { ok: true, status: 0, ms: 0 };
  const start = Date.now();
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url.trim(), { method: 'GET', signal: controller.signal });
    const ms = Math.max(1, Date.now() - start);
    return { ok: res.status < 500, status: res.status, ms };
  } catch (err) {
    return { ok: false, status: 0, ms: 0, error: err.message };
  } finally {
    clearTimeout(t);
  }
}

async function checkDevice(device, settingsCache = null, arpMap = null, { quietUpdates = false } = {}) {
  const settings = settingsCache || await getSettingsMap();
  const timeout = parseInt(settings.ping_timeout || '2000', 10);
  const pingResult = await pingIp(device.ip_address, timeout);
  const checkPort = parseInt(device.check_port || 0, 10);

  let alive = pingResult.alive;
  let ms = pingResult.ms;
  let issueReason = pingResult.alive ? '' : 'Ping problem / host unreachable';

  if (checkPort > 0) {
    const portResult = await checkTcpPort(device.ip_address, checkPort, timeout);
    if (portResult.open) {
      alive = true;
      ms = pingResult.alive ? pingResult.ms : portResult.ms;
      issueReason = '';
    } else {
      alive = false;
      ms = 0;
      issueReason = pingResult.alive
        ? `TCP port ${checkPort} unreachable`
        : `Network/Ping unreachable & TCP port ${checkPort} closed`;
    }
  } else if (!alive && arpMap && !(device.http_url && device.http_url.trim())) {
    const mac = arpMap.get(device.ip_address);
    if (mac && mac !== 'FF:FF:FF:FF:FF:FF' && !mac.startsWith('01:00:5E') && !mac.startsWith('33:33:')) {
      alive = true;
      ms = 1;
      issueReason = '';
      if (!device.mac_address) {
        const v = lookupMacVendor(mac);
        await run('UPDATE devices SET mac_address = ?, vendor = CASE WHEN vendor="" THEN ? ELSE vendor END WHERE device_id = ?', [mac, v, device.device_id]);
      }
    }
  }

  // Optional HTTP/HTTPS endpoint check (e.g. ERP / MES web health URL)
  if (device.http_url && device.http_url.trim()) {
    const httpRes = await checkHttpEndpoint(device.http_url, timeout + 1000);
    await run('UPDATE devices SET http_status = ? WHERE device_id = ?', [httpRes.status, device.device_id]);
    if (!httpRes.ok) {
      alive = false;
      ms = 0;
      issueReason = httpRes.status ? `HTTP endpoint returned ${httpRes.status}` : `HTTP endpoint unreachable (${device.http_url})`;
    } else if (!alive) {
      alive = true;
      ms = httpRes.ms;
      issueReason = '';
    }
  }

  // Optional SNMP hardware & interface bandwidth polling when enabled
  if (alive && device.snmp_enabled) {
    const comm = device.snmp_community || settings.default_snmp_community || 'public';
    const snmpData = await pollSnmpDevice(device.ip_address, comm, Math.min(timeout, 1500));
    if (snmpData.reachable) {
      await run(
        `UPDATE devices SET
          snmp_sys_descr=?, snmp_uptime_sec=?, cpu_percent=?, ram_percent=?,
          bw_in_kbps=?, bw_out_kbps=?, snmp_interfaces_json=?
         WHERE device_id=?`,
        [
          snmpData.sysDescr.slice(0, 300),
          snmpData.uptimeSec || 0,
          snmpData.cpuPercent,
          snmpData.ramPercent,
          snmpData.bwInKbps || 0,
          snmpData.bwOutKbps || 0,
          JSON.stringify(snmpData.interfaces || []),
          device.device_id
        ]
      );
    }
  }

  // Fill vendor if MAC present and vendor missing
  if (device.mac_address && !device.vendor) {
    const v = lookupMacVendor(device.mac_address);
    if (v) await run('UPDATE devices SET vendor = ? WHERE device_id = ?', [v, device.device_id]);
  }

  return handleDeviceTransition(device, { alive, ms, issueReason }, settings, { quietUpdates });
}

let sweepInProgress = false;

/**
 * 1-minute round-robin monitoring sweep: checks 100 devices per minute (loops across 800+ devices
 * every ~8-9 minutes), saves raw snapshots quietly into raw_data/YYYY-MM-DD/, and runs escalations.
 */
async function runMonitoringSweep({ fullSweep = false } = {}) {
  if (sweepInProgress && !fullSweep) {
    return { checked: 0, skipped: true };
  }
  sweepInProgress = true;
  try {
    const settings = await getSettingsMap();
    if (!fullSweep && settings.monitoring_paused === 'true') {
      return { checked: 0, paused: true };
    }

    const concurrency = Math.max(5, Math.min(150, parseInt(settings.check_concurrency || '60', 10)));
    const batchSize = Math.max(10, Math.min(1000, parseInt(settings.batch_size_per_minute || '100', 10)));
    const allDevices = await all('SELECT * FROM devices WHERE is_monitored = 1 ORDER BY ip_address ASC, device_id ASC');
    const totalMonitored = allDevices.length;

    if (totalMonitored === 0) {
      return { checked: 0, totalMonitored: 0, batchIndex: 1, totalBatches: 1 };
    }

    let targetDevices = allDevices;
    let offsetStart = 0;
    let batchIndex = 1;
    let totalBatches = 1;

    if (!fullSweep && totalMonitored > batchSize) {
      totalBatches = Math.ceil(totalMonitored / batchSize);
      let cursor = parseInt(settings.raw_data_cursor || '0', 10) || 0;
      if (cursor < 0 || cursor >= totalMonitored) cursor = 0;

      offsetStart = cursor;
      batchIndex = Math.floor(cursor / batchSize) + 1;
      targetDevices = allDevices.slice(cursor, cursor + batchSize);

      const nextCursor = (cursor + batchSize >= totalMonitored) ? 0 : (cursor + batchSize);
      await run(
        "INSERT INTO settings (key, value) VALUES ('raw_data_cursor', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [String(nextCursor)]
      );
    }

    const arpMap = await getArpTable();
    const rawRecords = [];
    await runWithConcurrency(targetDevices, concurrency, async (d, idx) => {
      try {
        const res = await checkDevice(d, settings, arpMap, { quietUpdates: !fullSweep });
        const dev = res.updatedDevice || d;
        const stateLabel = res.status === 'online'
          ? 'Online'
          : res.status === 'offline'
            ? 'Offline'
            : res.status === 'net_down'
              ? 'Network Down / Ping Problem'
              : res.status;
        rawRecords[idx] = {
          device_id: dev.device_id,
          name: dev.name,
          ip_address: dev.ip_address,
          type: dev.type,
          zone: dev.zone || 'General',
          criticality: dev.criticality || 'normal',
          status: res.status,
          state_label: stateLabel,
          alive: Boolean(res.alive),
          response_ms: res.ms || 0,
          check_port: dev.check_port || 0,
          http_status: dev.http_status || 0,
          cpu_percent: dev.cpu_percent ?? null,
          ram_percent: dev.ram_percent ?? null,
          bw_in_kbps: dev.bw_in_kbps || 0,
          bw_out_kbps: dev.bw_out_kbps || 0,
          issue_reason: res.issueReason || '',
          mac_address: dev.mac_address || '',
          vendor: dev.vendor || '',
          parent_device_id: dev.parent_device_id || '',
          owner_name: dev.owner_name || '',
          alert_email: dev.alert_email || '',
          checked_at: new Date().toISOString()
        };
      } catch (e) {
        console.error(`Check error (${d.ip_address}):`, e.message);
      }
    });

    const cleanRecords = rawRecords.filter(Boolean);
    let savedFile = null;
    if (cleanRecords.length > 0) {
      savedFile = saveRawBatch({
        batchIndex,
        totalBatches,
        totalMonitored,
        offsetStart,
        devices: cleanRecords
      });
      broadcast('batch_saved', {
        dateStr: savedFile.dateStr,
        fileName: savedFile.fileName,
        batchIndex,
        totalBatches,
        count: cleanRecords.length,
        totalMonitored
      });
    }

    if (settings.escalation_enabled === 'true') {
      await checkEscalations(settings);
    }
    await pruneOldMetrics();
    pruneOldRawFolders(parseInt(settings.raw_data_retention_days || '30', 10));

    return {
      checked: cleanRecords.length,
      totalMonitored,
      batchIndex,
      totalBatches,
      rawFile: savedFile ? `${savedFile.dateStr}/${savedFile.fileName}` : ''
    };
  } finally {
    sweepInProgress = false;
  }
}

async function checkEscalations(settingsCache = null) {
  const settings = settingsCache || await getSettingsMap();
  const activeAlerts = await all(`
    SELECT a.*, d.name, d.ip_address, d.type, d.zone, d.criticality, d.location, d.owner_name,
           d.alert_email, d.escalation_email, d.escalation_minutes, d.check_port
    FROM alerts a
    JOIN devices d ON d.device_id = a.device_id
    WHERE a.status = 'active' AND a.acknowledged = 0 AND a.escalated = 0 AND a.severity = 'critical'
  `);

  const nowMs = Date.now();
  for (const a of activeAlerts) {
    const waitMins = Math.max(1, parseInt(a.escalation_minutes || '15', 10));
    const createdMs = new Date(a.created_at).getTime();
    if (nowMs - createdMs >= waitMins * 60 * 1000) {
      const escTargets = (a.escalation_email || settings.default_escalation_email || '')
        .split(',').map(x => x.trim()).filter(Boolean);
      const now = new Date().toISOString();
      let emailRes = { sent: false, to: '', error: 'No escalation email configured' };
      if (escTargets.length > 0) {
        emailRes = await dispatchDeviceEmail(a, 'escalation', {
          title: `ESCALATION (Unacknowledged > ${waitMins}m): [${a.zone || 'General'}] ${a.name} is DOWN`,
          severityLabel: 'ESCALATED INCIDENT',
          color: '#991b1b',
          reason: `${a.message} — Unacknowledged for ${waitMins}+ minutes`,
          ms: 0,
          recipientsOverride: escTargets
        });
      }
      await run('UPDATE alerts SET escalated = 1, escalated_at = ? WHERE alert_id = ?', [now, a.alert_id]);
      broadcast('alert', {
        alertId: a.alert_id,
        alertType: 'escalation',
        severity: 'critical',
        message: `ESCALATED: ${a.message} (unacknowledged for ${waitMins}m)`,
        device: a,
        emailSent: emailRes.sent,
        emailTo: emailRes.to,
        emailError: emailRes.error
      });
    }
  }
}

async function pruneOldMetrics() {
  try {
    const maxRow = await get('SELECT MAX(metric_id) AS m FROM device_metrics');
    if (maxRow && maxRow.m > 50000) {
      await run('DELETE FROM device_metrics WHERE metric_id < ?', [maxRow.m - 50000]);
    }
  } catch { }
}

/**
 * Live Diagnostics: 5-packet ping loss + jitter, multi-port scan, traceroute, Wake-on-LAN
 */
async function pingDiagnostics(ip, count = 5, timeoutMs = 1500) {
  const samples = [];
  for (let i = 0; i < count; i++) {
    samples.push(await pingIp(ip, timeoutMs));
  }
  const ok = samples.filter(s => s.alive).map(s => s.ms);
  const lossPercent = Math.round(((count - ok.length) / count) * 100);
  const minMs = ok.length ? Math.min(...ok) : 0;
  const maxMs = ok.length ? Math.max(...ok) : 0;
  const avgMs = ok.length ? Math.round(ok.reduce((a, b) => a + b, 0) / ok.length) : 0;
  const jitterMs = ok.length > 1 ? maxMs - minMs : 0;
  return { sent: count, received: ok.length, lossPercent, minMs, avgMs, maxMs, jitterMs, samples };
}

async function scanCommonPorts(ip, customPort = 0, timeoutMs = 1000) {
  const defaultPorts = [
    { port: 22, service: 'SSH' },
    { port: 80, service: 'HTTP' },
    { port: 443, service: 'HTTPS' },
    { port: 445, service: 'SMB / Windows Share' },
    { port: 502, service: 'Modbus TCP (PLC)' },
    { port: 1433, service: 'MSSQL' },
    { port: 3306, service: 'MySQL' },
    { port: 3389, service: 'RDP' },
    { port: 4840, service: 'OPC-UA (Industrial)' },
    { port: 5432, service: 'PostgreSQL' },
    { port: 8080, service: 'HTTP Alt / MES' },
    { port: 9100, service: 'Label / Network Printer' }
  ];
  if (customPort > 0 && !defaultPorts.some(p => p.port === customPort)) {
    defaultPorts.unshift({ port: customPort, service: 'Monitored Port' });
  }
  return Promise.all(defaultPorts.map(async (p) => {
    const r = await checkTcpPort(ip, p.port, timeoutMs);
    return { port: p.port, service: p.service, open: r.open, ms: r.ms };
  }));
}

function sendWakeOnLan(macAddress) {
  return new Promise((resolve, reject) => {
    const clean = String(macAddress || '').replace(/[^0-9a-fA-F]/g, '');
    if (clean.length !== 12) {
      return reject(new Error('Valid MAC address (e.g. AA:BB:CC:DD:EE:FF) is required for Wake-on-LAN.'));
    }
    const macBytes = Buffer.from(clean, 'hex');
    const packet = Buffer.alloc(6 + 16 * 6, 0xFF);
    for (let i = 0; i < 16; i++) {
      macBytes.copy(packet, 6 + i * 6);
    }
    const client = dgram.createSocket('udp4');
    client.once('error', (err) => {
      client.close();
      reject(err);
    });
    client.bind(() => {
      client.setBroadcast(true);
      client.send(packet, 0, packet.length, 9, '255.255.255.255', (err) => {
        client.close();
        if (err) reject(err);
        else resolve({ sent: true, mac: macAddress });
      });
    });
  });
}

function runTraceroute(ip) {
  return new Promise((resolve) => {
    const cleanIp = String(ip || '').trim();
    if (!isValidHostOrIp(cleanIp)) return resolve({ output: 'Invalid target IP or hostname.' });
    const bin = isWindows() ? 'tracert' : 'traceroute';
    const args = isWindows()
      ? ['-d', '-h', '10', '-w', '800', cleanIp]
      : ['-n', '-m', '10', '-w', '1', cleanIp];
    execFile(bin, args, { timeout: 15000, windowsHide: true }, (err, stdout, stderr) => {
      resolve({
        output: (stdout || stderr || (err ? err.message : '')).toString().trim()
      });
    });
  });
}

async function getSettingsMap() {
  const rows = await all('SELECT key, value FROM settings');
  const map = {};
  rows.forEach(r => { map[r.key] = r.value; });
  return map;
}

let lanSyncInProgress = false;
const knownAttachedCidrs = new Set();

/**
 * Automatically detect newly attached LANs (e.g. Ethernet plugged into the 24x7 PC),
 * register them if missing, scan all connected devices, and periodically re-scan for new connections.
 */
async function syncAttachedNetworks({ forceRescan = false, detectedOverride = null } = {}) {
  if (lanSyncInProgress) return { skipped: true };
  lanSyncInProgress = true;
  const actions = [];
  try {
    const settings = await getSettingsMap();
    if (!forceRescan && settings.auto_discover_lan === 'false') {
      return { skipped: true, reason: 'disabled' };
    }

    const detected = detectedOverride || await detectLocalNetworks();
    const timeout = parseInt(settings.ping_timeout || '1500', 10);
    const rescanMinutes = Math.max(0, parseInt(settings.auto_rescan_minutes || '5', 10) || 0);
    const nowIso = new Date().toISOString();

    for (const iface of detected) {
      let netRow = await get('SELECT * FROM networks WHERE cidr = ?', [iface.cidr]);
      const isNewToDb = !netRow;
      const justAttached = !knownAttachedCidrs.has(iface.cidr);
      knownAttachedCidrs.add(iface.cidr);

      if (isNewToDb) {
        const networkId = 'NET-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
        const zoneName = iface.interface || 'Company LAN';
        await run(
          `INSERT INTO networks (network_id, name, cidr, gateway_ip, zone, vlan_id, description, is_active, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, '', ?, 1, ?, ?)`,
          [
            networkId,
            `${iface.interface} (${iface.cidr})`,
            iface.cidr,
            iface.gatewayGuess || '',
            zoneName,
            `Auto-detected from ${iface.serverIp}`,
            nowIso,
            nowIso
          ]
        );
        netRow = await get('SELECT * FROM networks WHERE network_id = ?', [networkId]);
        broadcast('network_attached', {
          network: netRow,
          interface: iface.interface,
          serverIp: iface.serverIp,
          cidr: iface.cidr,
          gateway: iface.gatewayGuess
        });
      }

      const lastScanMs = netRow.last_scanned_at ? new Date(netRow.last_scanned_at).getTime() : 0;
      const dueForRescan = rescanMinutes > 0 && (Date.now() - lastScanMs >= rescanMinutes * 60 * 1000);

      if (forceRescan || isNewToDb || justAttached || dueForRescan) {
        const results = await scanSubnet(netRow.cidr, timeout, netRow.network_id);
        const summary = await saveScanResults(netRow.cidr, results, netRow.network_id, netRow.gateway_ip || iface.gatewayGuess, netRow.zone);
        actions.push({ cidr: netRow.cidr, isNew: isNewToDb, online: summary.online, total: summary.total });

        // Also query gateway router via SNMP (if enabled) for any secondary LAN subnets/VLANs
        const gwIp = netRow.gateway_ip || iface.gatewayGuess;
        if (gwIp && (isNewToDb || justAttached || forceRescan)) {
          await discoverFromRouterSnmp(gwIp, settings.default_snmp_community || 'public', { autoScan: true, silentIfUnreachable: true });
        }
      }
    }

    // Remove unplugged interfaces from active attached set so re-plugging triggers immediate rescan
    const currentCidrs = new Set(detected.map(d => d.cidr));
    for (const oldCidr of Array.from(knownAttachedCidrs)) {
      if (!currentCidrs.has(oldCidr)) {
        knownAttachedCidrs.delete(oldCidr);
      }
    }

    return { detected: detected.length, scanned: actions };
  } catch (e) {
    console.error('LAN auto-sync error:', e.message);
    return { error: e.message };
  } finally {
    lanSyncInProgress = false;
  }
}

/**
 * Query a router via SNMP to fetch ALL LAN subnets & ARP clients connected to that router
 */
async function discoverFromRouterSnmp(routerIp, community = 'public', { autoScan = true, silentIfUnreachable = false } = {}) {
  const res = await discoverRouterViaSnmp(routerIp, community, 1600);
  if (!res.reachable) {
    if (!silentIfUnreachable) {
      throw new Error(`Router ${routerIp} did not respond to SNMP ("${community}"). Enable SNMP on your router, connect via wired LAN if Wi-Fi isolation is active, or add each router LAN subnet manually via + Add Network.`);
    }
    return { reachable: false, subnetsAdded: 0, devicesImported: 0 };
  }

  const now = new Date().toISOString();
  const settings = await getSettingsMap();
  const timeout = parseInt(settings.ping_timeout || '1500', 10);
  let subnetsAdded = 0;
  let devicesImported = 0;

  let routerDev = await get('SELECT device_id FROM devices WHERE ip_address = ?', [routerIp]);
  const routerId = routerDev ? routerDev.device_id : '';

  for (const s of res.subnets) {
    let netRow = await get('SELECT * FROM networks WHERE cidr = ?', [s.cidr]);
    if (!netRow) {
      const networkId = 'NET-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
      await run(
        `INSERT INTO networks (network_id, name, cidr, gateway_ip, zone, description, is_active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
        [networkId, `Router LAN (${s.cidr})`, s.cidr, s.gatewayIp, 'Router LAN', `Discovered via SNMP from ${routerIp}`, now, now]
      );
      netRow = await get('SELECT * FROM networks WHERE network_id = ?', [networkId]);
      subnetsAdded++;
      broadcast('network_attached', { network: netRow, interface: 'Router SNMP', serverIp: s.gatewayIp, cidr: s.cidr, gateway: s.gatewayIp });
    }
    if (autoScan) {
      const scanRes = await scanSubnet(netRow.cidr, timeout, netRow.network_id);
      await saveScanResults(netRow.cidr, scanRes, netRow.network_id, s.gatewayIp, netRow.zone);
    }
  }

  // Import router's own ARP table entries (includes LAN/Wi-Fi devices that block ping)
  for (const entry of res.arpEntries) {
    const existing = await get('SELECT device_id FROM devices WHERE ip_address = ?', [entry.ip]);
    const vendor = lookupMacVendor(entry.mac);
    if (!existing) {
      const deviceId = 'DEV-' + Date.now() + '-' + Math.floor(Math.random() * 100000);
      await run(
        `INSERT INTO devices (
          device_id, network_id, parent_device_id, ip_address, name, type, zone,
          mac_address, vendor, alert_mode, status, is_monitored, created_at, updated_at
        ) VALUES (?, '', ?, ?, ?, 'device', 'Router LAN', ?, ?, 'presence', 'online', 1, ?, ?)`,
        [deviceId, routerId, entry.ip, `Device-${entry.ip.split('.').slice(-2).join('-')}`, entry.mac, vendor, now, now]
      );
      devicesImported++;
    } else if (entry.mac) {
      await run(
        `UPDATE devices SET mac_address=CASE WHEN mac_address='' THEN ? ELSE mac_address END, vendor=CASE WHEN vendor='' THEN ? ELSE vendor END WHERE device_id=?`,
        [entry.mac, vendor, existing.device_id]
      );
    }
  }

  return { reachable: true, sysName: res.sysName, subnetsFound: res.subnets.length, subnetsAdded, arpCount: res.arpEntries.length, devicesImported };
}

module.exports = {
  detectLocalNetworks,
  syncAttachedNetworks,
  discoverFromRouterSnmp,
  pingIp,
  checkTcpPort,
  scanSubnet,
  saveScanResults,
  checkDevice,
  runMonitoringSweep,
  checkEscalations,
  cidrToIps,
  getSettingsMap,
  pingDiagnostics,
  scanCommonPorts,
  sendWakeOnLan,
  runTraceroute,
  isValidHostOrIp
};

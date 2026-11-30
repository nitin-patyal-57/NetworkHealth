const snmp = require('net-snmp');

// Top enterprise, networking, server, printer, camera, and industrial PLC OUI prefixes
const OUI_TABLE = {
  '00:00:0C': 'Cisco', '00:1A:A1': 'Cisco', '00:26:0B': 'Cisco', 'F4:CF:E2': 'Cisco', '58:AC:78': 'Cisco',
  '00:1B:21': 'Intel', '3C:97:0E': 'Intel', 'A4:4C:C8': 'Intel', 'D8:FC:93': 'Intel', '8C:8D:28': 'Intel',
  '00:50:56': 'VMware', '00:0C:29': 'VMware', '00:15:5D': 'Microsoft Hyper-V', '08:00:27': 'VirtualBox',
  '18:E8:29': 'Ubiquiti', '24:A4:3C': 'Ubiquiti', '44:D9:E7': 'Ubiquiti', '78:8A:20': 'Ubiquiti', 'FC:EC:DA': 'Ubiquiti',
  '4C:5E:0C': 'MikroTik', '64:D1:54': 'MikroTik', 'D4:CA:6D': 'MikroTik', 'B8:69:F4': 'MikroTik', 'CC:2D:E0': 'MikroTik',
  '14:CC:20': 'TP-Link', '50:C7:BF': 'TP-Link', 'B0:4E:26': 'TP-Link', 'C0:25:E9': 'TP-Link', 'E8:94:F6': 'TP-Link',
  '00:1E:58': 'D-Link', '1C:7E:E5': 'D-Link', 'C8:BE:19': 'D-Link',
  '00:1F:33': 'Netgear', '20:4E:7F': 'Netgear', 'A0:04:60': 'Netgear', 'E0:91:F5': 'Netgear',
  '00:1A:1E': 'Aruba / HPE', '20:A6:CD': 'Aruba / HPE', '94:B4:0F': 'Aruba / HPE', '00:25:B3': 'HP / HPE',
  'D4:BE:D9': 'Dell', 'F8:BC:12': 'Dell', '18:03:73': 'Dell', 'B8:AC:6F': 'Dell',
  '00:21:CC': 'Lenovo', '28:D2:44': 'Lenovo', '54:EE:75': 'Lenovo', '98:FA:9B': 'Lenovo',
  '00:0E:8C': 'Siemens (Industrial)', '00:1B:1B': 'Siemens (Industrial)', '28:63:36': 'Siemens (Industrial)', 'AC:64:17': 'Siemens (Industrial)',
  '00:80:F4': 'Schneider Electric', '00:00:54': 'Schneider Electric',
  '00:00:BC': 'Rockwell / Allen-Bradley', '00:1D:9C': 'Rockwell / Allen-Bradley', 'F4:54:33': 'Rockwell / Allen-Bradley',
  '00:00:0A': 'Omron',
  '00:09:0F': 'Fortinet', '70:4C:A5': 'Fortinet', '90:6C:AC': 'Fortinet',
  'C0:EA:E4': 'SonicWall', '00:17:C5': 'SonicWall',
  'B4:A3:82': 'Hikvision', '4C:BD:8F': 'Hikvision', 'C0:56:E3': 'Hikvision',
  '3C:EF:8C': 'Dahua', '90:02:A9': 'Dahua',
  '00:07:4D': 'Zebra Technologies', 'AC:3F:A4': 'Zebra Technologies',
  '00:80:77': 'Brother Printer', '30:05:5C': 'Brother Printer',
  '00:1E:8F': 'Canon', '00:00:85': 'Canon',
  'B8:27:EB': 'Raspberry Pi', 'DC:A6:32': 'Raspberry Pi', 'E4:5F:01': 'Raspberry Pi',
  '24:0A:C4': 'Espressif IoT', '30:AE:A4': 'Espressif IoT', 'A4:CF:12': 'Espressif IoT',
  '00:E0:4C': 'Realtek', '52:54:00': 'QEMU / KVM'
};

function lookupMacVendor(mac) {
  if (!mac) return '';
  const clean = mac.toUpperCase().replace(/-/g, ':');
  const prefix = clean.split(':').slice(0, 3).join(':');
  return OUI_TABLE[prefix] || '';
}

// Cache previous octet counters per device/interface to compute real Kbps rates
const prevIfCounters = new Map();

function snmpGet(session, oids) {
  return new Promise((resolve, reject) => {
    session.get(oids, (err, varbinds) => {
      if (err) return reject(err);
      resolve(varbinds || []);
    });
  });
}

function snmpSubtree(session, oid, maxRepetitions = 20) {
  return new Promise((resolve) => {
    const rows = [];
    session.subtree(oid, maxRepetitions, (varbinds) => {
      for (const vb of varbinds) {
        if (!snmp.isVarbindError(vb)) rows.push(vb);
      }
    }, (err) => {
      if (err && rows.length === 0) return resolve([]);
      resolve(rows);
    });
  });
}

async function pollSnmpDevice(ip, community = 'public', timeoutMs = 1500) {
  const session = snmp.createSession(ip, community || 'public', {
    port: 161,
    retries: 0,
    timeout: timeoutMs,
    version: snmp.Version2c
  });

  try {
    // 1. Basic system OIDs: sysDescr, sysUpTime, sysName
    const sysVbs = await snmpGet(session, [
      '1.3.6.1.2.1.1.1.0',
      '1.3.6.1.2.1.1.3.0',
      '1.3.6.1.2.1.1.5.0'
    ]);

    const sysDescr = sysVbs[0] && !snmp.isVarbindError(sysVbs[0]) ? String(sysVbs[0].value || '') : '';
    const sysUpTicks = sysVbs[1] && !snmp.isVarbindError(sysVbs[1]) ? Number(sysVbs[1].value || 0) : 0;
    const sysName = sysVbs[2] && !snmp.isVarbindError(sysVbs[2]) ? String(sysVbs[2].value || '') : '';
    const uptimeSec = Math.round(sysUpTicks / 100);

    // 2. Host-Resources CPU & RAM (if supported by host/router)
    let cpuPercent = null;
    try {
      const cpuRows = await snmpSubtree(session, '1.3.6.1.2.1.25.3.3.1.2');
      if (cpuRows.length > 0) {
        const vals = cpuRows.map(r => Number(r.value)).filter(v => !Number.isNaN(v));
        if (vals.length) cpuPercent = Math.round(vals.reduce((a, b) => a + b, 0) / vals.length);
      }
    } catch {}

    let ramPercent = null;
    try {
      const [types, units, sizes, used] = await Promise.all([
        snmpSubtree(session, '1.3.6.1.2.1.25.2.3.1.2'),
        snmpSubtree(session, '1.3.6.1.2.1.25.2.3.1.4'),
        snmpSubtree(session, '1.3.6.1.2.1.25.2.3.1.5'),
        snmpSubtree(session, '1.3.6.1.2.1.25.2.3.1.6')
      ]);
      // hrStorageRam OID ends with .25.2.1.2
      for (let i = 0; i < types.length; i++) {
        if (String(types[i].value || '').endsWith('.25.2.1.2')) {
          const total = Number(sizes[i]?.value || 0) * Number(units[i]?.value || 1);
          const u = Number(used[i]?.value || 0) * Number(units[i]?.value || 1);
          if (total > 0) {
            ramPercent = Math.round((u / total) * 100);
            break;
          }
        }
      }
    } catch {}

    // 3. Network Interfaces (ifDescr, ifSpeed, ifOperStatus, ifInOctets, ifOutOctets)
    const [ifDescrs, ifSpeeds, ifStatuses, ifIn, ifOut] = await Promise.all([
      snmpSubtree(session, '1.3.6.1.2.1.2.2.1.2'),
      snmpSubtree(session, '1.3.6.1.2.1.2.2.1.5'),
      snmpSubtree(session, '1.3.6.1.2.1.2.2.1.8'),
      snmpSubtree(session, '1.3.6.1.2.1.2.2.1.10'),
      snmpSubtree(session, '1.3.6.1.2.1.2.2.1.16')
    ]);

    const idxMap = new Map();
    const put = (rows, key) => {
      for (const r of rows) {
        const idx = r.oid.split('.').pop();
        if (!idxMap.has(idx)) idxMap.set(idx, { index: idx });
        idxMap.get(idx)[key] = r.value;
      }
    };
    put(ifDescrs, 'descr');
    put(ifSpeeds, 'speed');
    put(ifStatuses, 'operStatus');
    put(ifIn, 'inOctets');
    put(ifOut, 'outOctets');

    const nowMs = Date.now();
    let totalInKbps = 0;
    let totalOutKbps = 0;
    const interfaces = [];

    for (const [idx, row] of idxMap.entries()) {
      const name = String(row.descr || `if-${idx}`);
      if (/loopback|null/i.test(name)) continue;
      const up = Number(row.operStatus) === 1;
      const speedMbps = Math.round(Number(row.speed || 0) / 1000000);
      const inOct = Number(row.inOctets || 0);
      const outOct = Number(row.outOctets || 0);
      const cacheKey = `${ip}|${idx}`;
      const prev = prevIfCounters.get(cacheKey);
      let inKbps = 0;
      let outKbps = 0;

      if (prev && nowMs > prev.time) {
        const dtSec = (nowMs - prev.time) / 1000;
        const dIn = inOct >= prev.inOct ? inOct - prev.inOct : 0;
        const dOut = outOct >= prev.outOct ? outOct - prev.outOct : 0;
        inKbps = Number(((dIn * 8) / dtSec / 1000).toFixed(1));
        outKbps = Number(((dOut * 8) / dtSec / 1000).toFixed(1));
      }
      prevIfCounters.set(cacheKey, { time: nowMs, inOct, outOct });

      totalInKbps += inKbps;
      totalOutKbps += outKbps;
      interfaces.push({ index: idx, name, up, speedMbps, inKbps, outKbps });
    }

    return {
      reachable: true,
      sysDescr,
      sysName,
      uptimeSec,
      cpuPercent,
      ramPercent,
      bwInKbps: Number(totalInKbps.toFixed(1)),
      bwOutKbps: Number(totalOutKbps.toFixed(1)),
      interfaces: interfaces.slice(0, 24)
    };
  } catch (err) {
    return { reachable: false, error: err.message };
  } finally {
    try { session.close(); } catch {}
  }
}

function isPrivateLanIp(ip) {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some(Number.isNaN)) return false;
  if (parts[0] === 10) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  return false;
}

function ipAndMaskToCidr(ip, mask) {
  const toInt = s => s.split('.').reduce((a, o) => ((a << 8) | Number(o)) >>> 0, 0);
  const maskInt = toInt(mask);
  const bits = maskInt.toString(2).split('1').length - 1;
  if (bits < 20 || bits > 30) return null;
  const netInt = (toInt(ip) & maskInt) >>> 0;
  const netIp = [(netInt >>> 24) & 255, (netInt >>> 16) & 255, (netInt >>> 8) & 255, netInt & 255].join('.');
  return `${netIp}/${bits}`;
}

/**
 * Query a router via SNMP for ALL LAN subnets configured on it (ipAddrTable)
 * and ALL devices in the router's ARP table (ipNetToMediaTable).
 */
async function discoverRouterViaSnmp(routerIp, community = 'public', timeoutMs = 1500) {
  const session = snmp.createSession(routerIp, community || 'public', {
    port: 161,
    retries: 0,
    timeout: timeoutMs,
    version: snmp.Version2c
  });

  try {
    const sysVbs = await snmpGet(session, ['1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.5.0']);
    const sysDescr = sysVbs[0] && !snmp.isVarbindError(sysVbs[0]) ? String(sysVbs[0].value || '') : '';
    const sysName = sysVbs[1] && !snmp.isVarbindError(sysVbs[1]) ? String(sysVbs[1].value || '') : '';

    const [addrIps, addrMasks, arpMacs, arpIps] = await Promise.all([
      snmpSubtree(session, '1.3.6.1.2.1.4.20.1.1'),
      snmpSubtree(session, '1.3.6.1.2.1.4.20.1.3'),
      snmpSubtree(session, '1.3.6.1.2.1.4.22.1.2'),
      snmpSubtree(session, '1.3.6.1.2.1.4.22.1.3')
    ]);

    const subnets = [];
    const seenCidr = new Set();
    for (let i = 0; i < addrIps.length; i++) {
      const ip = String(addrIps[i]?.value || '');
      const mask = String(addrMasks[i]?.value || '255.255.255.0');
      if (!isPrivateLanIp(ip)) continue;
      const cidr = ipAndMaskToCidr(ip, mask);
      if (cidr && !seenCidr.has(cidr)) {
        seenCidr.add(cidr);
        subnets.push({ cidr, gatewayIp: ip, netmask: mask });
      }
    }

    const arpEntries = [];
    const seenIp = new Set();
    for (let i = 0; i < arpIps.length; i++) {
      const ip = String(arpIps[i]?.value || '');
      if (!isPrivateLanIp(ip) || seenIp.has(ip)) continue;
      const rawMac = arpMacs[i]?.value;
      let mac = '';
      if (Buffer.isBuffer(rawMac) && rawMac.length === 6) {
        mac = Array.from(rawMac).map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
      }
      seenIp.add(ip);
      arpEntries.push({ ip, mac });
    }

    return { reachable: true, sysDescr, sysName, subnets, arpEntries };
  } catch (err) {
    return { reachable: false, error: err.message, subnets: [], arpEntries: [] };
  } finally {
    try { session.close(); } catch {}
  }
}

module.exports = { lookupMacVendor, pollSnmpDevice, discoverRouterViaSnmp };

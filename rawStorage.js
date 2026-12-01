const fs = require('fs');
const path = require('path');

function getRawBaseDir() {
  return process.env.RAW_DATA_DIR
    ? path.resolve(process.env.RAW_DATA_DIR)
    : path.join(__dirname, 'raw_data');
}

function getLocalDateStr(d = new Date()) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function getTimeStampFile(d = new Date()) {
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}-${mm}-${ss}`;
}

function isValidDateFolder(str) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(str || ''));
}

/**
 * Save a 1-minute batch (e.g. 100 devices) of raw telemetry into raw_data/YYYY-MM-DD/
 */
function saveRawBatch({ batchIndex, totalBatches, totalMonitored, offsetStart, devices }) {
  const now = new Date();
  const dateStr = getLocalDateStr(now);
  const timeStr = getTimeStampFile(now);
  const baseDir = getRawBaseDir();
  const dateDir = path.join(baseDir, dateStr);
  fs.mkdirSync(dateDir, { recursive: true });

  let fileName = `batch_${timeStr}_chunk-${batchIndex}-of-${totalBatches}.json`;
  let filePath = path.join(dateDir, fileName);
  if (fs.existsSync(filePath)) {
    fileName = `batch_${timeStr}-${String(now.getMilliseconds()).padStart(3, '0')}_chunk-${batchIndex}-of-${totalBatches}.json`;
    filePath = path.join(dateDir, fileName);
  }

  const onlineCount = devices.filter(d => d.status === 'online').length;
  const netDownCount = devices.filter(d => d.status === 'net_down').length;
  const offlineCount = devices.filter(d => d.status === 'offline').length;
  const latVals = devices.filter(d => d.status === 'online' && d.response_ms > 0).map(d => d.response_ms);
  const avgLatencyMs = latVals.length ? Math.round(latVals.reduce((a, b) => a + b, 0) / latVals.length) : 0;

  const payload = {
    recordedAt: now.toISOString(),
    date: dateStr,
    batchIndex,
    totalBatches,
    offsetStart,
    batchDeviceCount: devices.length,
    totalMonitoredDevices: totalMonitored,
    summary: { onlineCount, netDownCount, offlineCount, avgLatencyMs },
    devices
  };

  fs.writeFileSync(filePath, JSON.stringify(payload, null, 2));
  return { dateStr, fileName, filePath, count: devices.length };
}

function pruneOldRawFolders(retentionDays = 30) {
  try {
    const baseDir = getRawBaseDir();
    if (!fs.existsSync(baseDir)) return 0;
    const cutoff = Date.now() - Math.max(1, retentionDays) * 86400 * 1000;
    let removed = 0;
    for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
      if (entry.isDirectory() && isValidDateFolder(entry.name)) {
        const folderTime = new Date(entry.name + 'T00:00:00').getTime();
        if (!Number.isNaN(folderTime) && folderTime < cutoff) {
          fs.rmSync(path.join(baseDir, entry.name), { recursive: true, force: true });
          removed++;
        }
      }
    }
    return removed;
  } catch {
    return 0;
  }
}

function listRawDates() {
  const baseDir = getRawBaseDir();
  if (!fs.existsSync(baseDir)) return [];
  const folders = [];
  for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
    if (entry.isDirectory() && isValidDateFolder(entry.name)) {
      const full = path.join(baseDir, entry.name);
      const files = fs.readdirSync(full).filter(f => f.startsWith('batch_') && f.endsWith('.json'));
      let totalBytes = 0;
      for (const f of files) {
        try { totalBytes += fs.statSync(path.join(full, f)).size; } catch {}
      }
      folders.push({
        date: entry.name,
        fileCount: files.length,
        sizeKb: Math.round(totalBytes / 1024)
      });
    }
  }
  return folders.sort((a, b) => b.date.localeCompare(a.date));
}

function listRawFilesForDate(dateStr) {
  if (!isValidDateFolder(dateStr)) return [];
  const dir = path.join(getRawBaseDir(), dateStr);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .filter(f => f.startsWith('batch_') && f.endsWith('.json'))
    .sort()
    .reverse()
    .map(name => {
      const st = fs.statSync(path.join(dir, name));
      return { name, sizeKb: Math.max(1, Math.round(st.size / 1024)), modifiedAt: st.mtime.toISOString() };
    });
}

function readRawFile(dateStr, fileName) {
  if (!isValidDateFolder(dateStr)) throw new Error('Invalid date folder.');
  const safeName = path.basename(String(fileName || ''));
  if (!safeName.startsWith('batch_') || !safeName.endsWith('.json')) throw new Error('Invalid file name.');
  const full = path.join(getRawBaseDir(), dateStr, safeName);
  if (!fs.existsSync(full)) throw new Error('Raw data file not found.');
  return JSON.parse(fs.readFileSync(full, 'utf8'));
}

function aggregateDateFolder(dir, slowThresholdMs) {
  const files = fs.readdirSync(dir).filter(f => f.startsWith('batch_') && f.endsWith('.json')).sort();
  if (files.length === 0) return { fileCount: 0, sampleCount: 0, devices: [] };

  const lastFile = files[files.length - 1];
  const summaryPath = path.join(dir, '_daily_summary.json');
  try {
    if (fs.existsSync(summaryPath)) {
      const cached = JSON.parse(fs.readFileSync(summaryPath, 'utf8'));
      if (cached && cached.fileCount === files.length && cached.lastFile === lastFile && cached.slowThresholdMs === slowThresholdMs) {
        return cached;
      }
    }
  } catch {}

  const perDevice = new Map();
  let fileCount = 0;
  let sampleCount = 0;

  for (const file of files) {
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
    } catch {
      continue;
    }
    fileCount++;
    const recAt = parsed.recordedAt || '';
    const isV2File = parsed.summary && parsed.summary.netDownCount !== undefined;
    for (const item of (parsed.devices || [])) {
      sampleCount++;
      if (!perDevice.has(item.device_id)) {
        perDevice.set(item.device_id, {
          device_id: item.device_id,
          name: item.name,
          ip_address: item.ip_address,
          type: item.type || 'device',
          zone: item.zone || 'General',
          criticality: item.criticality || 'normal',
          owner_name: item.owner_name || '',
          alert_email: item.alert_email || '',
          samples: 0,
          onlineCount: 0,
          netDownCount: 0,
          offlineCount: 0,
          slowCount: 0,
          flapCount: 0,
          latencySum: 0,
          latencySamples: 0,
          maxMs: 0,
          firstStatus: null,
          lastStatus: null,
          lastIssue: '',
          lastCheckedAt: recAt
        });
      }
      const agg = perDevice.get(item.device_id);
      agg.name = item.name || agg.name;
      agg.ip_address = item.ip_address || agg.ip_address;
      agg.zone = item.zone || agg.zone;
      agg.criticality = item.criticality || agg.criticality;
      agg.owner_name = item.owner_name || agg.owner_name;
      agg.alert_email = item.alert_email || agg.alert_email;
      agg.samples++;
      agg.lastCheckedAt = recAt;

      let st = item.status || (item.alive ? 'online' : 'net_down');
      if (!isV2File) {
        if (st === 'offline') st = 'net_down';
        else if (st === 'standby') st = 'offline';
      }
      if (agg.firstStatus === null) agg.firstStatus = st;
      if (agg.lastStatus !== null && agg.lastStatus !== st && (agg.lastStatus === 'net_down' || st === 'net_down')) {
        agg.flapCount++;
      }
      agg.lastStatus = st;

      if (st === 'online') {
        agg.onlineCount++;
        if (item.response_ms > 0) {
          agg.latencySum += item.response_ms;
          agg.latencySamples++;
          if (item.response_ms > agg.maxMs) agg.maxMs = item.response_ms;
          if (item.response_ms > slowThresholdMs) agg.slowCount++;
        }
      } else if (st === 'offline') {
        agg.offlineCount++;
      } else if (st === 'net_down') {
        agg.netDownCount++;
        if (item.issue_reason) agg.lastIssue = item.issue_reason;
      }
    }
  }

  const summary = {
    fileCount,
    lastFile,
    slowThresholdMs,
    sampleCount,
    devices: Array.from(perDevice.values())
  };
  try {
    fs.writeFileSync(summaryPath, JSON.stringify(summary));
  } catch {}
  return summary;
}

/**
 * Analyze stored raw JSON files across a date (or last N days) to identify devices
 * continuously having outages, flapping, packet/port failures, or chronic high latency.
 */
function analyzePerformance({ date = '', days = 1, slowThresholdMs = 350 } = {}) {
  const availableDates = listRawDates();
  let targetDates = [];
  if (date && isValidDateFolder(date)) {
    targetDates = [date];
  } else {
    const limit = Math.max(1, Math.min(30, parseInt(days || 1, 10)));
    targetDates = availableDates.slice(0, limit).map(d => d.date);
  }

  // Traverse chronologically oldest -> newest so flap & lastStatus order is exact across days
  const orderedDates = [...targetDates].sort();
  const perDevice = new Map();
  let totalFilesAnalyzed = 0;
  let totalSamplesAnalyzed = 0;

  for (const dStr of orderedDates) {
    const dir = path.join(getRawBaseDir(), dStr);
    if (!fs.existsSync(dir)) continue;
    const dayAgg = aggregateDateFolder(dir, slowThresholdMs);
    totalFilesAnalyzed += dayAgg.fileCount || 0;
    totalSamplesAnalyzed += dayAgg.sampleCount || 0;

    for (const d of (dayAgg.devices || [])) {
      if (!perDevice.has(d.device_id)) {
        perDevice.set(d.device_id, { ...d });
      } else {
        const agg = perDevice.get(d.device_id);
        agg.name = d.name || agg.name;
        agg.ip_address = d.ip_address || agg.ip_address;
        agg.zone = d.zone || agg.zone;
        agg.criticality = d.criticality || agg.criticality;
        agg.owner_name = d.owner_name || agg.owner_name;
        agg.alert_email = d.alert_email || agg.alert_email;
        if (agg.lastStatus !== null && d.firstStatus !== null && agg.lastStatus !== d.firstStatus && (agg.lastStatus === 'net_down' || d.firstStatus === 'net_down')) {
          agg.flapCount++;
        }
        agg.samples += d.samples;
        agg.onlineCount += d.onlineCount;
        agg.netDownCount += d.netDownCount;
        agg.offlineCount += d.offlineCount;
        agg.slowCount += d.slowCount;
        agg.flapCount += d.flapCount;
        agg.latencySum += d.latencySum;
        agg.latencySamples += d.latencySamples;
        if (d.maxMs > agg.maxMs) agg.maxMs = d.maxMs;
        if (d.lastIssue) agg.lastIssue = d.lastIssue;
        if (d.lastStatus) agg.lastStatus = d.lastStatus;
        if (d.lastCheckedAt) agg.lastCheckedAt = d.lastCheckedAt;
      }
    }
  }

  const devices = Array.from(perDevice.values()).map(d => {
    const activeSamples = Math.max(1, d.samples - d.offlineCount);
    const availabilityPct = d.samples === d.offlineCount
      ? 100
      : Number(((d.onlineCount / activeSamples) * 100).toFixed(1));
    const avgMs = d.latencySamples ? Math.round(d.latencySum / d.latencySamples) : 0;
    const failureRatePct = Number(((d.netDownCount / activeSamples) * 100).toFixed(1));
    const slowRatePct = d.onlineCount ? Number(((d.slowCount / d.onlineCount) * 100).toFixed(1)) : 0;

    // Problem score (0 = healthy, 100 = severe chronic failure)
    const critWeight = d.criticality === 'critical' ? 15 : 0;
    const rawScore = Math.round(
      Math.min(100, failureRatePct * 0.8 + d.flapCount * 8 + slowRatePct * 0.25 + (d.netDownCount > 0 ? critWeight : 0))
    );

    let healthGrade = 'HEALTHY';
    let recommendation = 'Operating normally.';
    if (d.netDownCount >= 3 && failureRatePct >= 40) {
      healthGrade = 'NEEDS_FIX';
      recommendation = `Continuous network/ping problem (${d.netDownCount}/${activeSamples} failed checks: ${d.lastIssue || 'ping unreachable'}). Inspect cable, switch port, or network interface.`;
    } else if (d.netDownCount > 0 || d.flapCount >= 2 || slowRatePct >= 40) {
      healthGrade = 'UNSTABLE';
      const reasons = [];
      if (d.netDownCount > 0) reasons.push(`${d.netDownCount} network/ping drop(s)`);
      if (d.flapCount >= 2) reasons.push(`${d.flapCount} flap(s)`);
      if (slowRatePct >= 40) reasons.push(`high latency (avg ${avgMs}ms)`);
      recommendation = `Intermittent network/ping problem (${reasons.join(', ')}). Check Wi-Fi signal, switch port, or duplex/load.`;
    }

    return {
      device_id: d.device_id,
      name: d.name,
      ip_address: d.ip_address,
      type: d.type,
      zone: d.zone,
      criticality: d.criticality,
      owner_name: d.owner_name,
      alert_email: d.alert_email,
      samples: d.samples,
      onlineCount: d.onlineCount,
      netDownCount: d.netDownCount,
      offlineCount: d.offlineCount,
      slowCount: d.slowCount,
      flapCount: d.flapCount,
      availabilityPct,
      failureRatePct,
      avgMs,
      maxMs: d.maxMs,
      problemScore: rawScore,
      healthGrade,
      lastIssue: d.lastIssue,
      recommendation,
      lastCheckedAt: d.lastCheckedAt
    };
  }).sort((a, b) => b.problemScore - a.problemScore || b.netDownCount - a.netDownCount || b.avgMs - a.avgMs);

  const needsFixCount = devices.filter(d => d.healthGrade === 'NEEDS_FIX').length;
  const unstableCount = devices.filter(d => d.healthGrade === 'UNSTABLE').length;
  const healthyCount = devices.filter(d => d.healthGrade === 'HEALTHY').length;

  return {
    baseDir: getRawBaseDir(),
    analyzedDates: targetDates,
    availableDates,
    totalFilesAnalyzed,
    totalSamplesAnalyzed,
    needsFixCount,
    unstableCount,
    healthyCount,
    devices
  };
}

module.exports = {
  getRawBaseDir,
  saveRawBatch,
  pruneOldRawFolders,
  listRawDates,
  listRawFilesForDate,
  readRawFile,
  analyzePerformance
};

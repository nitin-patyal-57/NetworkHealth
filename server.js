require('dotenv').config();
const express = require('express');
const session = require('express-session');
const os = require('os');
const path = require('path');
const cors = require('cors');
const { init, run } = require('./database');

const app = express();
const PORT = process.env.PORT || 8000;
const HOST = process.env.HOST || '0.0.0.0';
app.locals.port = PORT;

const allowedOriginsEnv = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
function isAllowedOrigin(origin) {
  if (!origin) return true;
  if (allowedOriginsEnv.includes(origin)) return true;
  try {
    const u = new URL(origin);
    const h = u.hostname.toLowerCase();
    if (h === 'localhost' || h === '127.0.0.1' || h === '::1' || h.endsWith('.local')) return true;
    if (/^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  } catch {
    return false;
  }
  return false;
}

app.use(cors({
  origin: function (origin, callback) {
    if (isAllowedOrigin(origin)) return callback(null, true);
    callback(new Error('Origin not allowed by CORS policy'));
  },
  credentials: true
}));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

app.use(session({
  secret: process.env.SESSION_SECRET || 'network-monitor-secret-change-in-production',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.COOKIE_SECURE === 'true',
    maxAge: 24 * 60 * 60 * 1000
  }
}));

app.use(express.static(path.join(__dirname, 'public')));

const authRoutes = require('./routes/auth');
app.use('/api/auth', authRoutes);

const apiRoutes = require('./routes/api');
app.use('/api', apiRoutes);

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

let monitoringTimer = null;
let lanWatcherTimer = null;

async function startMonitoring() {
  const { runMonitoringSweep, syncAttachedNetworks, getSettingsMap } = require('./scanner');

  // 1-Minute Round-Robin Health Sweep Loop (100 devices per minute -> full 800+ cycle every ~8m)
  async function monitorTick() {
    let intervalSec = 60;
    try {
      const settings = await getSettingsMap();
      intervalSec = Math.max(15, parseInt(settings.monitoring_interval || '60', 10) || 60);
      if (settings.monitoring_paused !== 'true') {
        await runMonitoringSweep({ fullSweep: false });
      }
    } catch (e) {
      console.error('Monitoring sweep error:', e.message);
    } finally {
      monitoringTimer = setTimeout(monitorTick, intervalSec * 1000);
    }
  }

  // 5-Minute LAN Interface Watcher (lightweight check for newly attached Ethernet/LAN without frequent churn)
  async function lanWatchTick() {
    try {
      const settings = await getSettingsMap();
      if (settings.monitoring_paused !== 'true') {
        await syncAttachedNetworks({ forceRescan: false });
      }
      // Keep scan_logs pruned for multi-month 24x7 uptime
      await run('DELETE FROM scan_logs WHERE scan_id NOT IN (SELECT scan_id FROM scan_logs ORDER BY scanned_at DESC LIMIT 500)');
    } catch (e) {
      console.error('LAN watcher error:', e.message);
    } finally {
      lanWatcherTimer = setTimeout(lanWatchTick, 300000);
    }
  }

  // Run initial LAN attach check 3s after boot, then every 60s
  lanWatcherTimer = setTimeout(lanWatchTick, 3000);
  monitoringTimer = setTimeout(monitorTick, 10000);
}

// Harden against transient network exceptions during 24x7 operation
process.on('uncaughtException', (err) => {
  console.error('[24x7 UncaughtException]', err.stack || err.message);
});
process.on('unhandledRejection', (reason) => {
  console.error('[24x7 UnhandledRejection]', reason);
});

function getLanUrls(port) {
  const urls = [];
  const interfaces = os.networkInterfaces();
  for (const [iface, addrs] of Object.entries(interfaces)) {
    for (const addr of addrs || []) {
      if (addr.family === 'IPv4' && !addr.internal && !addr.address.startsWith('169.254.')) {
        urls.push({ interface: iface, ip: addr.address, url: `http://${addr.address}:${port}` });
      }
    }
  }
  return urls;
}

init().then(() => {
  const server = app.listen(PORT, HOST, () => {
    const lanUrls = getLanUrls(PORT);
    console.log('================================================');
    console.log('  Company Enterprise Network Monitor (24x7)');
    console.log('================================================');
    console.log('Local access:   http://localhost:' + PORT);
    if (lanUrls.length > 0) {
      lanUrls.forEach(u => console.log(`LAN IP access:  ${u.url} (${u.interface})`));
    } else {
      console.log('LAN IP access:  http://<this-pc-ip>:' + PORT);
    }
    console.log('Bind address:   ' + HOST + ':' + PORT);
    console.log('Default login:  admin@local / admin123');
    console.log('LAN Auto-Sync:  Active (watches attached LANs)');
    console.log('================================================');
    startMonitoring();
  });

  server.on('error', (err) => {
    console.error(`[Server Listen Error] ${err.code || ''}: ${err.message}`);
    process.exit(1);
  });
}).catch(err => {
  console.error('Failed to start:', err);
  process.exit(1);
});

process.on('SIGINT', () => {
  if (monitoringTimer) clearTimeout(monitoringTimer);
  if (lanWatcherTimer) clearTimeout(lanWatcherTimer);
  process.exit(0);
});
process.on('SIGTERM', () => {
  if (monitoringTimer) clearTimeout(monitoringTimer);
  if (lanWatcherTimer) clearTimeout(lanWatcherTimer);
  process.exit(0);
});

require('dotenv').config();
const express = require('express');
const session = require('express-session');
const path = require('path');
const cors = require('cors');
const { init, run } = require('./database');

const app = express();
const PORT = process.env.PORT || 8000;
const HOST = process.env.HOST || '0.0.0.0';

app.use(cors({
  origin: function (origin, callback) {
    if (!origin) return callback(null, true);
    callback(null, origin);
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

  // 24x7 Health Sweep Loop
  async function monitorTick() {
    let intervalSec = 30;
    try {
      const settings = await getSettingsMap();
      intervalSec = Math.max(5, parseInt(settings.monitoring_interval || '30', 10) || 30);
      await runMonitoringSweep();
    } catch (e) {
      console.error('Monitoring sweep error:', e.message);
    } finally {
      monitoringTimer = setTimeout(monitorTick, intervalSec * 1000);
    }
  }

  // 24x7 Plug-and-Play LAN Attach & Periodic Discovery Loop (every 12s)
  async function lanWatchTick() {
    try {
      await syncAttachedNetworks({ forceRescan: false });
      // Keep scan_logs pruned for multi-month 24x7 uptime
      await run('DELETE FROM scan_logs WHERE scan_id NOT IN (SELECT scan_id FROM scan_logs ORDER BY scanned_at DESC LIMIT 500)');
    } catch (e) {
      console.error('LAN watcher error:', e.message);
    } finally {
      lanWatcherTimer = setTimeout(lanWatchTick, 12000);
    }
  }

  // Run initial LAN attach detection almost immediately on boot, then health sweep
  lanWatcherTimer = setTimeout(lanWatchTick, 1500);
  monitoringTimer = setTimeout(monitorTick, 5000);
}

// Harden against transient network exceptions during 24x7 operation
process.on('uncaughtException', (err) => {
  console.error('[24x7 UncaughtException]', err.stack || err.message);
});
process.on('unhandledRejection', (reason) => {
  console.error('[24x7 UnhandledRejection]', reason);
});

init().then(() => {
  app.listen(PORT, HOST, () => {
    console.log('================================================');
    console.log('  Company Enterprise Network Monitor (24x7)');
    console.log('================================================');
    console.log('Local access:   http://localhost:' + PORT);
    console.log('Network access: http://0.0.0.0:' + PORT);
    console.log('Default login:  admin@local / admin123');
    console.log('LAN Auto-Sync:  Active (watches attached LANs)');
    console.log('================================================');
  });
  startMonitoring();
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

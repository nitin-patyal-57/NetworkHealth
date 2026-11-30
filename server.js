require('dotenv').config();
const express = require('express');
const session = require('express-session');
const path = require('path');
const cors = require('cors');
const { init } = require('./database');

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

async function startMonitoring() {
  const { runMonitoringSweep, getSettingsMap } = require('./scanner');

  async function tick() {
    let intervalSec = 30;
    try {
      const settings = await getSettingsMap();
      intervalSec = Math.max(5, parseInt(settings.monitoring_interval || '30', 10) || 30);
      await runMonitoringSweep();
    } catch (e) {
      console.error('Monitoring sweep error:', e.message);
    } finally {
      monitoringTimer = setTimeout(tick, intervalSec * 1000);
    }
  }

  monitoringTimer = setTimeout(tick, 3000);
}

init().then(() => {
  app.listen(PORT, HOST, () => {
    console.log('================================================');
    console.log('  Company Enterprise Network Monitor');
    console.log('================================================');
    console.log('Local access:   http://localhost:' + PORT);
    console.log('Network access: http://0.0.0.0:' + PORT);
    console.log('Default login:  admin@local / admin123');
    console.log('================================================');
  });
  startMonitoring();
}).catch(err => {
  console.error('Failed to start:', err);
  process.exit(1);
});

process.on('SIGINT', () => {
  if (monitoringTimer) clearTimeout(monitoringTimer);
  process.exit(0);
});

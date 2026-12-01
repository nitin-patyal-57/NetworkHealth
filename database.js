const path = require('path');
const sqlite3 = require('sqlite3').verbose();

const dbPath = process.env.DB_PATH ? path.resolve(process.env.DB_PATH) : path.join(__dirname, 'data.db');
const db = new sqlite3.Database(dbPath);

function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err); else resolve(this);
    });
  });
}

function get(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err); else resolve(row);
    });
  });
}

function all(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err); else resolve(rows);
    });
  });
}

async function ensureColumn(table, column, definition) {
  const cols = await all(`PRAGMA table_info(${table})`);
  if (!cols.some(c => c.name === column)) {
    await run(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

async function init() {
  // Enable WAL mode & busy timeout so parallel checks across 500+ devices never lock SQLite
  await run('PRAGMA journal_mode = WAL');
  await run('PRAGMA busy_timeout = 8000');
  await run('PRAGMA synchronous = NORMAL');

  // Networks / Subnets / VLANs table
  await run(`
    CREATE TABLE IF NOT EXISTS networks (
      network_id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      cidr TEXT NOT NULL,
      gateway_ip TEXT DEFAULT '',
      zone TEXT DEFAULT 'General',
      vlan_id TEXT DEFAULT '',
      description TEXT DEFAULT '',
      scan_interval_mins INTEGER DEFAULT 0,
      is_active INTEGER DEFAULT 1,
      last_scanned_at TEXT DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT
    );
  `);
  await ensureColumn('networks', 'zone', "TEXT DEFAULT 'General'");
  await ensureColumn('networks', 'vlan_id', "TEXT DEFAULT ''");
  await ensureColumn('networks', 'scan_interval_mins', 'INTEGER DEFAULT 0');

  // Devices table (supports 500+ devices, production lines, escalation, maintenance, uptime SLA)
  await run(`
    CREATE TABLE IF NOT EXISTS devices (
      device_id TEXT PRIMARY KEY,
      network_id TEXT DEFAULT '',
      parent_device_id TEXT DEFAULT '',
      ip_address TEXT NOT NULL,
      name TEXT NOT NULL,
      hostname TEXT DEFAULT '',
      type TEXT DEFAULT 'device',
      zone TEXT DEFAULT 'General',
      criticality TEXT DEFAULT 'normal',
      location TEXT DEFAULT '',
      mac_address TEXT DEFAULT '',
      status TEXT DEFAULT 'unknown',
      response_ms INTEGER DEFAULT 0,
      last_packet_loss INTEGER DEFAULT 0,
      last_seen TEXT DEFAULT '',
      is_monitored INTEGER DEFAULT 1,
      owner_name TEXT DEFAULT '',
      alert_email TEXT DEFAULT '',
      escalation_email TEXT DEFAULT '',
      escalation_minutes INTEGER DEFAULT 15,
      failure_threshold INTEGER DEFAULT 2,
      consecutive_failures INTEGER DEFAULT 0,
      check_port INTEGER DEFAULT 0,
      maintenance_until TEXT DEFAULT '',
      maintenance_reason TEXT DEFAULT '',
      uptime_checks INTEGER DEFAULT 0,
      uptime_success INTEGER DEFAULT 0,
      downtime_started_at TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      pos_x REAL DEFAULT NULL,
      pos_y REAL DEFAULT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT
    );
  `);

  const deviceMigrations = [
    ['network_id', "TEXT DEFAULT ''"],
    ['parent_device_id', "TEXT DEFAULT ''"],
    ['hostname', "TEXT DEFAULT ''"],
    ['zone', "TEXT DEFAULT 'General'"],
    ['criticality', "TEXT DEFAULT 'normal'"],
    ['owner_name', "TEXT DEFAULT ''"],
    ['escalation_email', "TEXT DEFAULT ''"],
    ['escalation_minutes', 'INTEGER DEFAULT 15'],
    ['failure_threshold', 'INTEGER DEFAULT 2'],
    ['consecutive_failures', 'INTEGER DEFAULT 0'],
    ['check_port', 'INTEGER DEFAULT 0'],
    ['last_packet_loss', 'INTEGER DEFAULT 0'],
    ['maintenance_until', "TEXT DEFAULT ''"],
    ['maintenance_reason', "TEXT DEFAULT ''"],
    ['uptime_checks', 'INTEGER DEFAULT 0'],
    ['uptime_success', 'INTEGER DEFAULT 0'],
    ['downtime_started_at', "TEXT DEFAULT ''"],
    ['notes', "TEXT DEFAULT ''"],
    ['vendor', "TEXT DEFAULT ''"],
    ['http_url', "TEXT DEFAULT ''"],
    ['http_status', 'INTEGER DEFAULT 0'],
    ['snmp_enabled', 'INTEGER DEFAULT 0'],
    ['snmp_community', "TEXT DEFAULT 'public'"],
    ['snmp_sys_descr', "TEXT DEFAULT ''"],
    ['snmp_uptime_sec', 'INTEGER DEFAULT 0'],
    ['cpu_percent', 'REAL DEFAULT NULL'],
    ['ram_percent', 'REAL DEFAULT NULL'],
    ['bw_in_kbps', 'REAL DEFAULT 0'],
    ['bw_out_kbps', 'REAL DEFAULT 0'],
    ['snmp_interfaces_json', "TEXT DEFAULT ''"],
    ['alert_mode', "TEXT DEFAULT 'always'"],
    ['pos_x', 'REAL DEFAULT NULL'],
    ['pos_y', 'REAL DEFAULT NULL']
  ];
  for (const [col, def] of deviceMigrations) {
    await ensureColumn('devices', col, def);
  }

  // Indexes for 500+ device queries
  await run('CREATE INDEX IF NOT EXISTS idx_devices_network ON devices(network_id)');
  await run('CREATE INDEX IF NOT EXISTS idx_devices_zone ON devices(zone)');
  await run('CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status)');
  await run('CREATE INDEX IF NOT EXISTS idx_devices_parent ON devices(parent_device_id)');

  // Device latency & availability history
  await run(`
    CREATE TABLE IF NOT EXISTS device_metrics (
      metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id TEXT NOT NULL,
      status TEXT NOT NULL,
      response_ms INTEGER DEFAULT 0,
      recorded_at TEXT NOT NULL
    );
  `);
  await run('CREATE INDEX IF NOT EXISTS idx_metrics_device_time ON device_metrics(device_id, recorded_at DESC)');

  // Alerts table
  await run(`
    CREATE TABLE IF NOT EXISTS alerts (
      alert_id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      network_id TEXT DEFAULT '',
      alert_type TEXT NOT NULL,
      message TEXT NOT NULL,
      severity TEXT DEFAULT 'warning',
      status TEXT DEFAULT 'active',
      acknowledged INTEGER DEFAULT 0,
      acknowledged_by TEXT DEFAULT '',
      resolved_by TEXT DEFAULT '',
      escalated INTEGER DEFAULT 0,
      escalated_at TEXT DEFAULT '',
      impacted_count INTEGER DEFAULT 0,
      email_sent INTEGER DEFAULT 0,
      email_to TEXT DEFAULT '',
      email_error TEXT DEFAULT '',
      created_at TEXT NOT NULL,
      resolved_at TEXT DEFAULT '',
      FOREIGN KEY (device_id) REFERENCES devices(device_id)
    );
  `);

  const alertMigrations = [
    ['network_id', "TEXT DEFAULT ''"],
    ['acknowledged', 'INTEGER DEFAULT 0'],
    ['acknowledged_by', "TEXT DEFAULT ''"],
    ['resolved_by', "TEXT DEFAULT ''"],
    ['escalated', 'INTEGER DEFAULT 0'],
    ['escalated_at', "TEXT DEFAULT ''"],
    ['impacted_count', 'INTEGER DEFAULT 0'],
    ['email_sent', 'INTEGER DEFAULT 0'],
    ['email_to', "TEXT DEFAULT ''"],
    ['email_error', "TEXT DEFAULT ''"]
  ];
  for (const [col, def] of alertMigrations) {
    await ensureColumn('alerts', col, def);
  }
  await run('CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, created_at DESC)');

  // Global email recipients table
  await run(`
    CREATE TABLE IF NOT EXISTS email_recipients (
      recipient_id TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      name TEXT DEFAULT '',
      zone_filter TEXT DEFAULT 'all',
      alert_types TEXT DEFAULT 'all',
      is_active INTEGER DEFAULT 1,
      created_at TEXT NOT NULL
    );
  `);
  await ensureColumn('email_recipients', 'zone_filter', "TEXT DEFAULT 'all'");

  // Audit logs table
  await run(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_email TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT DEFAULT '',
      details TEXT DEFAULT '',
      created_at TEXT NOT NULL
    );
  `);

  // Settings table
  await run(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);

  // Scan logs table
  await run(`
    CREATE TABLE IF NOT EXISTS scan_logs (
      scan_id TEXT PRIMARY KEY,
      network_id TEXT DEFAULT '',
      subnet TEXT NOT NULL,
      devices_found INTEGER DEFAULT 0,
      devices_online INTEGER DEFAULT 0,
      scanned_at TEXT NOT NULL
    );
  `);
  await ensureColumn('scan_logs', 'network_id', "TEXT DEFAULT ''");

  // Users table & default Super Admin
  await run(`
    CREATE TABLE IF NOT EXISTS users (
      user_id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      full_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'Operator',
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  const existingAdmin = await get('SELECT user_id FROM users LIMIT 1');
  if (!existingAdmin) {
    const bcrypt = require('bcryptjs');
    const hash = bcrypt.hashSync('admin123', 10);
    const now = new Date().toISOString();
    await run(
      'INSERT INTO users (user_id, email, full_name, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      ['ADM-0001', 'admin@local', 'IT Administrator', 'Super Admin', hash, now]
    );
    console.log('Default admin created: admin@local / admin123');
  }

  // Enterprise default settings
  const defaultSettings = {
    'monitoring_interval': '60',
    'dashboard_refresh_seconds': '300',
    'monitoring_paused': 'false',
    'batch_size_per_minute': '100',
    'raw_data_cursor': '0',
    'raw_data_retention_days': '30',
    'ping_timeout': '1500',
    'check_concurrency': '60',
    'subnet_to_scan': '192.168.1.0/24',
    'smtp_host': '',
    'smtp_port': '587',
    'smtp_user': '',
    'smtp_pass': '',
    'smtp_from': 'network-monitor@company.local',
    'company_name': 'Company Enterprise Network',
    'alert_on_down': 'true',
    'alert_on_slow': 'true',
    'alert_on_recovery': 'true',
    'escalation_enabled': 'true',
    'default_escalation_email': '',
    'slow_threshold_ms': '350',
    'auto_discover_lan': 'true',
    'auto_rescan_minutes': '5',
    'default_snmp_community': 'public',
    'webhook_enabled': 'false',
    'webhook_url': '',
    'shift_start_hour': '9',
    'shift_end_hour': '19',
    'suppress_child_alerts': 'true'
  };
  for (const [key, value] of Object.entries(defaultSettings)) {
    const existing = await get('SELECT key FROM settings WHERE key = ?', [key]);
    if (!existing) {
      await run('INSERT INTO settings (key, value) VALUES (?, ?)', [key, value]);
    }
  }

  // One-time v2 status enum migration:
  //   'net_down' = Network Down / Ping Problem (formerly 'offline')
  //   'offline'  = Device Offline / Powered Off (formerly 'standby')
  const v2Migrated = await get("SELECT value FROM settings WHERE key = 'status_enum_v2_migrated'");
  if (!v2Migrated) {
    await run("UPDATE devices SET status = 'net_down' WHERE status = 'offline'");
    await run("UPDATE devices SET status = 'offline' WHERE status = 'standby'");
    await run("UPDATE device_metrics SET status = 'net_down' WHERE status = 'offline'");
    await run("UPDATE device_metrics SET status = 'offline' WHERE status = 'standby'");
    // Set unconfigured auto-discovered endpoints to presence mode so off PCs under an online router show as 'offline'
    await run(
      `UPDATE devices SET alert_mode = 'presence'
       WHERE criticality != 'critical'
         AND type NOT IN ('router', 'switch', 'firewall', 'server', 'plc')
         AND owner_name = '' AND alert_email = '' AND alert_mode = 'always'`
    );
    await run(
      `UPDATE devices SET status = 'offline'
       WHERE status = 'net_down' AND alert_mode = 'presence'
         AND (parent_device_id = '' OR parent_device_id IS NULL OR parent_device_id NOT IN (SELECT device_id FROM devices WHERE status = 'net_down'))`
    );
    await run("INSERT INTO settings (key, value) VALUES ('status_enum_v2_migrated', 'true') ON CONFLICT(key) DO UPDATE SET value = 'true'");
  }

  // One-time cadence update: 1-minute raw folder sweeps (60s) + 5-minute dashboard/LAN cycles (300s)
  const cadenceMigrated = await get("SELECT value FROM settings WHERE key = 'cadence_5m_dashboard_v1'");
  if (!cadenceMigrated) {
    await run("UPDATE settings SET value = '60' WHERE key = 'monitoring_interval' AND value = '30'");
    await run("INSERT INTO settings (key, value) VALUES ('dashboard_refresh_seconds', '300') ON CONFLICT(key) DO NOTHING");
    await run("INSERT INTO settings (key, value) VALUES ('cadence_5m_dashboard_v1', 'true') ON CONFLICT(key) DO UPDATE SET value = 'true'");
  }

  console.log('Enterprise database initialized (WAL mode active).');
}

module.exports = { db, run, get, all, init };

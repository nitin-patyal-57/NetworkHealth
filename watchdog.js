const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const logsDir = path.join(__dirname, 'logs');
if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir, { recursive: true });
const logFile = path.join(logsDir, 'monitor.log');

function writeLog(line) {
  const entry = `[${new Date().toISOString()}] ${line}\n`;
  process.stdout.write(entry);
  try {
    // Rotate log if > 5 MB so 24x7 disk usage stays bounded
    if (fs.existsSync(logFile) && fs.statSync(logFile).size > 5 * 1024 * 1024) {
      const backup = path.join(logsDir, 'monitor.prev.log');
      if (fs.existsSync(backup)) fs.unlinkSync(backup);
      fs.renameSync(logFile, backup);
    }
    fs.appendFileSync(logFile, entry);
  } catch {}
}

let child = null;
let stopping = false;

function startChild() {
  writeLog('Starting Network Monitor server...');
  child = spawn(process.execPath, [path.join(__dirname, 'server.js')], {
    cwd: __dirname,
    stdio: ['ignore', 'pipe', 'pipe']
  });

  child.stdout.on('data', d => writeLog(d.toString().trimEnd()));
  child.stderr.on('data', d => writeLog('[ERR] ' + d.toString().trimEnd()));

  child.on('exit', (code, signal) => {
    writeLog(`Server exited (code=${code}, signal=${signal}).`);
    if (!stopping) {
      writeLog('Restarting in 3 seconds...');
      setTimeout(startChild, 3000);
    }
  });
}

process.on('SIGINT', () => {
  stopping = true;
  if (child) child.kill('SIGINT');
  process.exit(0);
});
process.on('SIGTERM', () => {
  stopping = true;
  if (child) child.kill('SIGTERM');
  process.exit(0);
});

startChild();

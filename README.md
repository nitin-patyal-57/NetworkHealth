# Company Enterprise Network Monitor (24x7)

Self-hosted enterprise network topology mapper, 24x7 monitor, and targeted email alerting system built with Node.js, Express, and SQLite.

## Key Features
- **Plug-and-Play LAN Auto-Detection**: Automatically watches network interfaces every 12 seconds. When a LAN cable is attached to the server PC, it detects the subnet & gateway router, registers the network, scans all connected devices, and updates the dashboard automatically.
- **24x7 Self-Healing Watchdog & Boot Auto-Start**: Includes `watchdog.js` (auto-restarts on failure with rotating `logs/monitor.log`) and Windows Task Scheduler scripts (`install-24x7.ps1`) to run continuously on boot even without a logged-in desktop session.
- **Interactive Network Map & Production Zones**: Live topology map with pan/zoom, collapsible branches, search-to-focus, production line / zone health cards, SLA %, and full-screen Wallboard mode.
- **Real-Time Pop-Up Alerts & Targeted Email + Escalation**: Server-Sent Events push instant pop-up cards + optional sound/desktop alerts, route emails to each device's assigned primary person, and auto-escalate unacknowledged critical outages.
- **Diagnostics & Control**: 5-packet ping loss/jitter test, enterprise/PLC port probe (`502`, `4840`, `3389`, `80`, `443`, etc.), traceroute, Wake-on-LAN, maintenance windows, bulk CSV import/export, RBAC users, and audit logs.

## Quick Start
```powershell
npm install
npm start
```
Open `http://localhost:8000` or your PC's LAN IP (`http://<server-ip>:8000`, printed in the console on startup) with default login `admin@local` / `admin123`.

To allow other PCs on the company network to open `http://<server-ip>:8000`, run PowerShell as Administrator:
```powershell
powershell -ExecutionPolicy Bypass -File .\open-firewall.ps1
```

## Running 24x7 on a Dedicated Windows PC
1. **Manual 24x7 Watchdog:** Double-click `start-24x7.bat` or run `node watchdog.js`.
2. **Automatic on Windows Boot (Recommended):** Right-click PowerShell -> **Run as Administrator**, then run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install-24x7.ps1
   ```
   To uninstall later, run `uninstall-24x7.ps1`.

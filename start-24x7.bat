@echo off
cd /d "%~dp0"
echo Starting Company Enterprise Network Monitor in 24x7 self-healing mode...
echo Dashboard URL: http://localhost:8000
node watchdog.js

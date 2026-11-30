# Run as Administrator in PowerShell to register 24x7 auto-start on Windows boot AND allow LAN IP access on port 8000
$ErrorActionPreference = "Stop"
$TaskName = "CompanyNetworkMonitor24x7"
$RuleName = "CompanyNetworkMonitor-Port8000"
$Port = 8000
$WorkDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$NodePath = (Get-Command node).Source

# 0. Stop any older task or NetworkMonitor node processes (watchdog/server) currently holding port 8000
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
}
Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -like "*NetworkMonitor*" } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.OwningProcess -and $_.OwningProcess -ne $PID) {
    Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue
  }
}
Start-Sleep -Milliseconds 800

# 1. Open Windows Firewall for LAN IP access on TCP port 8000
Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
New-NetFirewallRule `
  -DisplayName $RuleName `
  -Direction Inbound `
  -Protocol TCP `
  -LocalPort $Port `
  -Action Allow `
  -Profile Domain,Private,Public | Out-Null

# 2. Register 24x7 Windows Scheduled Task running watchdog.js at boot
$Action = New-ScheduledTaskAction -Execute $NodePath -Argument "`"$WorkDir\watchdog.js`"" -WorkingDirectory $WorkDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Settings = New-ScheduledTaskSettingsSet `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -StartWhenAvailable `
  -RestartCount 999 `
  -RestartInterval (New-TimeSpan -Minutes 1) `
  -ExecutionTimeLimit (New-TimeSpan -Days 0)

Register-ScheduledTask `
  -TaskName $TaskName `
  -Action $Action `
  -Trigger $Trigger `
  -Settings $Settings `
  -User "SYSTEM" `
  -RunLevel Highest `
  -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName
Write-Host "Installed and started 24x7 Windows service task '$TaskName' and opened Firewall port $Port."
Write-Host "Local URL: http://localhost:$Port"
Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
  ForEach-Object { Write-Host ("LAN IP URL: http://" + $_.IPAddress + ":" + $Port + " (" + $_.InterfaceAlias + ")") }

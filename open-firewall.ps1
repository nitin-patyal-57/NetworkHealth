# Run as Administrator in PowerShell to open TCP Port 8000 for company LAN IP access
$ErrorActionPreference = "Stop"
$RuleName = "CompanyNetworkMonitor-Port8000"
$Port = 8000

New-NetFirewallRule `
  -DisplayName $RuleName `
  -Direction Inbound `
  -Protocol TCP `
  -LocalPort $Port `
  -Action Allow `
  -Profile Domain,Private,Public | Out-Null

Write-Host "Windows Firewall rule '$RuleName' added for TCP port $Port."
Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
  ForEach-Object { Write-Host ("LAN Access URL: http://" + $_.IPAddress + ":" + $Port + " (" + $_.InterfaceAlias + ")") }

$TaskName = "CompanyNetworkMonitor24x7"
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  Write-Host "Removed 24x7 scheduled task '$TaskName'."
} else {
  Write-Host "Task '$TaskName' is not installed."
}

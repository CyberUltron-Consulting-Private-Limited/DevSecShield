#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Cleanly stops and removes the ZeroShield CBOM Scan Node Windows background service (Path B).
  Use -PurgeState to also delete C:\ProgramData\ZeroShield\scan-node\state.
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\ProgramData\ZeroShield\scan-node",
    [switch]$PurgeState
)

$ErrorActionPreference = "Stop"
$TaskName = "ZeroShield-CBOM-ScanNode"

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed Scheduled Task '$TaskName'." -ForegroundColor Green
}

# Terminate any leftover python process running from the isolated venv
Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object {
    $_.ExecutablePath -like "$InstallRoot*"
} | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}

if (Test-Path $InstallRoot) {
    if ($PurgeState) {
        Remove-Item -Recurse -Force $InstallRoot
        Write-Host "Removed $InstallRoot (including state)." -ForegroundColor Yellow
    } else {
        foreach ($sub in @("app", "venv", "logs", "certs", "run-node.ps1", "node.env.json")) {
            $p = Join-Path $InstallRoot $sub
            if (Test-Path $p) { Remove-Item -Recurse -Force $p }
        }
        Write-Host "Removed runtime files; preserved enrolled state at $InstallRoot\state." -ForegroundColor Green
    }
}

#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Path B (No Docker / No Reboot): Install the ZeroShield CBOM Scan Node into an isolated
  directory (C:\ProgramData\ZeroShield\scan-node) using bundled offline wheels and register
  it as a persistent Windows background service (Scheduled Task running as SYSTEM at startup).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-windows-service.ps1 `
    -ApiUrl "https://chola-api.zeroshield.ai" `
    -RegistrationToken "zs_reg_..." `
    -NodeName "chola-scan-node" `
    -ProxyUrl "http://10.9.3.85:8080"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RegistrationToken,

    [string]$ApiUrl      = "https://chola-api.zeroshield.ai",
    [string]$NodeName    = "chola-scan-node",
    [string]$ProxyUrl    = "",
    [string]$NoProxy     = "localhost,127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    [string]$InstallRoot = "C:\ProgramData\ZeroShield\scan-node",
    [string]$NodeVersion = "1.0.10",
    [string]$NodeBuild   = "",
    [string]$CaCertPath  = "",
    [switch]$UseWindowsCaStore
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$TaskName  = "ZeroShield-CBOM-ScanNode"

if (-not $NodeBuild) {
    $buildFile = Join-Path $ScriptDir "BUILD_COMMIT.txt"
    if (Test-Path $buildFile) {
        $NodeBuild = (Get-Content -Raw $buildFile).Trim()
    } else {
        $NodeBuild = "unknown"
    }
}

function Find-Python311 {
    $candidates = @(
        "C:\Python311\python.exe",
        "C:\Program Files\Python311\python.exe",
        "$env:LocalAppData\Programs\Python\Python311\python.exe"
    )
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates = @($cmd.Source) + $candidates }

    foreach ($exe in $candidates) {
        if ($exe -and (Test-Path $exe)) {
            $ver = & $exe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
            if ($ver -eq "3.11") {
                return $exe
            }
        }
    }
    return $null
}

Write-Host "=== [1/5] Locating Python 3.11 (or installing bundled 3.11.9) ===" -ForegroundColor Cyan
$pythonExe = Find-Python311
if (-not $pythonExe) {
    $installer = Join-Path $ScriptDir "vendor\python-3.11.9-amd64.exe"
    if (-not (Test-Path $installer)) {
        throw "Python 3.11 not found and bundled installer missing at $installer"
    }
    Write-Host "Installing bundled Python 3.11.9 silently into C:\Python311..." -ForegroundColor Yellow
    Start-Process -FilePath $installer `
        -ArgumentList "/quiet", "InstallAllUsers=1", "PrependPath=1", "Include_test=0", "Include_doc=0", "Include_tcltk=0", "TargetDir=C:\Python311" `
        -Wait -NoNewWindow
    $pythonExe = "C:\Python311\python.exe"
}
Write-Host "Using Python: $pythonExe" -ForegroundColor Green

Write-Host "=== [2/5] Creating isolated runtime under $InstallRoot ===" -ForegroundColor Cyan
$appDir   = Join-Path $InstallRoot "app"
$venvDir  = Join-Path $InstallRoot "venv"
$stateDir = Join-Path $InstallRoot "state"
$logsDir  = Join-Path $InstallRoot "logs"
$certsDir = Join-Path $InstallRoot "certs"

# Stop existing task if re-installing
$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existingTask) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

New-Item -ItemType Directory -Force -Path $appDir, $stateDir, $logsDir, $certsDir | Out-Null

# Copy zs_scan_node source cleanly
$destPkg = Join-Path $appDir "zs_scan_node"
if (Test-Path $destPkg) { Remove-Item -Recurse -Force $destPkg }
Copy-Item -Recurse -Force (Join-Path $ScriptDir "zs_scan_node") $destPkg

Write-Host "=== [3/5] Installing 36 Python wheels 100% OFFLINE into isolated venv ===" -ForegroundColor Cyan
$venvPython = Join-Path $venvDir "Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    & $pythonExe -m venv $venvDir
}
& $venvPython -m pip install --no-cache-dir --no-index `
    --find-links (Join-Path $ScriptDir "wheels") `
    -r (Join-Path $ScriptDir "requirements-windows.txt")
if ($LASTEXITCODE -ne 0) {
    throw "Offline pip install failed with exit code $LASTEXITCODE"
}

Write-Host "=== [4/5] Preparing CA bundle & launcher script ===" -ForegroundColor Cyan
$sslCertEnv = ""
if ($CaCertPath -or $UseWindowsCaStore) {
    $bundlePath = Join-Path $certsDir "ca-bundle.pem"
    $pemParts = New-Object System.Collections.Generic.List[string]
    # Start with certifi's Mozilla CA bundle so public TLS certs always verify
    $certifiPath = (& $venvPython -c "import certifi; print(certifi.where())").Trim()
    if (Test-Path $certifiPath) { $pemParts.Add((Get-Content -Raw $certifiPath)) }
    if ($CaCertPath) {
        if (-not (Test-Path $CaCertPath)) { throw "CA cert not found at $CaCertPath" }
        $pemParts.Add((Get-Content -Raw $CaCertPath))
    }
    if ($UseWindowsCaStore) {
        foreach ($cert in (Get-ChildItem Cert:\LocalMachine\Root)) {
            $b64 = [Convert]::ToBase64String($cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
            $pemParts.Add("-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----")
        }
    }
    [System.IO.File]::WriteAllText($bundlePath, ($pemParts -join "`n"), (New-Object System.Text.UTF8Encoding($false)))
    $sslCertEnv = $bundlePath
}

# Store runtime config in a restricted file readable only by Administrators + SYSTEM
$envFile = Join-Path $InstallRoot "node.env.json"
$envObj = @{
    ZS_API_URL            = $ApiUrl
    ZS_REGISTRATION_TOKEN = $RegistrationToken
    ZS_NODE_NAME          = $NodeName
    ZS_STATE_DIR          = $stateDir
    ZS_NODE_VERSION       = $NodeVersion
    ZS_NODE_BUILD         = $NodeBuild
    PYTHONPATH            = $appDir
    PYTHONUNBUFFERED      = "1"
    HTTPS_PROXY           = $ProxyUrl
    HTTP_PROXY            = $ProxyUrl
    NO_PROXY              = $NoProxy
    SSL_CERT_FILE         = $sslCertEnv
}
[System.IO.File]::WriteAllText($envFile, ($envObj | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))

# Lock down ACLs on node.env.json and state directory (SYSTEM + Administrators only)
icacls $envFile /inheritance:r /grant:r "SYSTEM:(F)" "BUILTIN\Administrators:(F)" | Out-Null
icacls $stateDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)(F)" "BUILTIN\Administrators:(OI)(CI)(F)" | Out-Null

$launcherPath = Join-Path $InstallRoot "run-node.ps1"
$launcherContent = @"
`$ErrorActionPreference = "Continue"
`$cfg = Get-Content -Raw "$envFile" | ConvertFrom-Json
foreach (`$prop in `$cfg.PSObject.Properties) {
    if (`$prop.Value) {
        [Environment]::SetEnvironmentVariable(`$prop.Name, [string]`$prop.Value, "Process")
    }
}
`$logFile = Join-Path "$logsDir" "scan-node.log"
& "$venvPython" -u -m zs_scan_node >> `$logFile 2>&1
"@
[System.IO.File]::WriteAllText($launcherPath, $launcherContent, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "=== [5/5] Registering & starting background service ($TaskName) ===" -ForegroundColor Cyan
$action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$launcherPath`""
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "Waiting 5 seconds for enrollment..." -ForegroundColor Cyan
Start-Sleep -Seconds 5
$logFile = Join-Path $logsDir "scan-node.log"
if (Test-Path $logFile) {
    Write-Host "--- Recent service logs ($logFile) ---" -ForegroundColor Cyan
    Get-Content $logFile -Tail 40
} else {
    Write-Host "Log file not yet created; check Get-ScheduledTaskInfo -TaskName $TaskName" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Background service is running (no reboot needed)!" -ForegroundColor Green
Write-Host "  View live logs:  Get-Content `"$logFile`" -Wait -Tail 30"
Write-Host "  Restart node:    Stop-ScheduledTask -TaskName $TaskName; Start-ScheduledTask -TaskName $TaskName"
Write-Host "  Remove service:  powershell -ExecutionPolicy Bypass -File .\uninstall-windows-service.ps1"

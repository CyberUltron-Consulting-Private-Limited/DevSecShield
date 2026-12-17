#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Step 1 (Path A - Docker): Install Windows Server 2019 Containers feature and Docker Engine (Moby CE)
  from the bundled offline binary archive, configured with the corporate HTTP/HTTPS proxy.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\1-install-windows-docker.ps1 -ProxyUrl "http://10.9.3.85:8080"
#>
[CmdletBinding()]
param(
    [string]$ProxyUrl = "http://10.9.3.85:8080",
    [string]$NoProxy  = "localhost,127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    [string]$DockerInstallDir = "$env:ProgramFiles\Docker"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DockerZip = Join-Path $ScriptDir "vendor\docker-27.5.1.zip"

Write-Host "=== [1/4] Checking Windows Server Containers feature ===" -ForegroundColor Cyan
$feature = Get-WindowsFeature -Name Containers
if (-not $feature.Installed) {
    Write-Host "Installing Windows 'Containers' feature..." -ForegroundColor Yellow
    $result = Install-WindowsFeature -Name Containers
    if ($result.RestartNeeded -eq "Yes") {
        Write-Host ""
        Write-Host "======================================================================" -ForegroundColor Yellow
        Write-Host " REBOOT REQUIRED before Docker can start." -ForegroundColor Yellow
        Write-Host " Run:  Restart-Computer -Force" -ForegroundColor Yellow
        Write-Host " After the reboot, run THIS script again. It will install Docker then." -ForegroundColor Yellow
        Write-Host "======================================================================" -ForegroundColor Yellow
        exit 3010
    }
}
Write-Host "Windows 'Containers' feature is installed." -ForegroundColor Green

Write-Host "=== [2/4] Installing Docker Engine CE (Moby 27.5.1) ===" -ForegroundColor Cyan
if (-not (Test-Path $DockerZip)) {
    throw "Bundled Docker binary archive not found at $DockerZip"
}

New-Item -ItemType Directory -Force -Path $DockerInstallDir | Out-Null
$tmpExtract = Join-Path $env:TEMP ("docker-extract-" + [guid]::NewGuid().ToString("N"))
Expand-Archive -Path $DockerZip -DestinationPath $tmpExtract -Force

# Stop existing docker service if upgrading
$svc = Get-Service -Name docker -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq "Running") {
    Stop-Service -Name docker -Force
}

Copy-Item -Path (Join-Path $tmpExtract "docker\*") -Destination $DockerInstallDir -Force
Remove-Item -Recurse -Force $tmpExtract

# Add Docker to Machine PATH if missing
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($machinePath -notlike "*$DockerInstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$machinePath;$DockerInstallDir", "Machine")
    $env:Path = "$env:Path;$DockerInstallDir"
    Write-Host "Added $DockerInstallDir to System PATH." -ForegroundColor Green
}

Write-Host "=== [3/4] Registering Docker Windows service ===" -ForegroundColor Cyan
$dockerdExe = Join-Path $DockerInstallDir "dockerd.exe"
# dockerd rejects unknown daemon.json keys. Proxy settings belong on the service, not in daemon.json.
$dockerConfigDir = "C:\ProgramData\docker\config"
New-Item -ItemType Directory -Force -Path $dockerConfigDir | Out-Null
$daemonPath = Join-Path $dockerConfigDir "daemon.json"
[System.IO.File]::WriteAllText($daemonPath, "{}", (New-Object System.Text.UTF8Encoding($false)))

if (-not (Get-Service -Name docker -ErrorAction SilentlyContinue)) {
    & $dockerdExe --register-service
    if ($LASTEXITCODE -ne 0) { throw "dockerd --register-service failed with exit code $LASTEXITCODE" }
}

# Image pulls (mcr.microsoft.com) go through dockerd, so the proxy must be on the service itself.
if ($ProxyUrl) {
    $svcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\docker"
    $envEntries = @(
        "HTTP_PROXY=$ProxyUrl",
        "HTTPS_PROXY=$ProxyUrl",
        "NO_PROXY=$NoProxy"
    )
    New-ItemProperty -Path $svcRegPath -Name "Environment" -PropertyType MultiString -Value $envEntries -Force | Out-Null
    Write-Host "Configured proxy environment on the 'docker' Windows service." -ForegroundColor Green
}

Set-Service -Name docker -StartupType Automatic

Write-Host "=== [4/4] Starting Docker ===" -ForegroundColor Cyan
Start-Service -Name docker
& (Join-Path $DockerInstallDir "docker.exe") version
Write-Host ""
Write-Host "Docker Engine is ready. Next step:" -ForegroundColor Green
Write-Host "  powershell -ExecutionPolicy Bypass -File .\2-build-and-run-docker.ps1 -RegistrationToken '<TOKEN>'" -ForegroundColor Green

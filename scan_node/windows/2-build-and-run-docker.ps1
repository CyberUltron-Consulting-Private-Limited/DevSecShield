#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Step 2 (Path A - Docker): Build the native Windows Server 2019 ZeroShield Scan Node image
  and start the container with persistent state and corporate proxy support.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\2-build-and-run-docker.ps1 `
    -ApiUrl "https://chola-api.zeroshield.ai" `
    -RegistrationToken "zs_reg_..." `
    -NodeName "chola-scan-node" `
    -ProxyUrl "http://10.9.3.85:8080"

.EXAMPLE (if Fortinet performs TLS deep inspection with an enterprise root CA)
  powershell -ExecutionPolicy Bypass -File .\2-build-and-run-docker.ps1 `
    -RegistrationToken "zs_reg_..." -UseWindowsCaStore
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RegistrationToken,

    [string]$ApiUrl    = "https://chola-api.zeroshield.ai",
    [string]$NodeName  = "chola-scan-node",
    [string]$ProxyUrl  = "http://10.9.3.85:8080",
    [string]$NoProxy   = "localhost,127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    [string]$ImageTag  = "zeroshield/scan-node:1.0.9-win2019",
    [string]$NodeVersion = "1.0.9",
    [string]$NodeBuild   = "",
    [string]$CaCertPath  = "",
    [switch]$UseWindowsCaStore
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DockerBin = "$env:ProgramFiles\Docker\docker.exe"
if (-not (Test-Path $DockerBin)) {
    $DockerBin = "docker"
}

if (-not $NodeBuild) {
    $buildFile = Join-Path $ScriptDir "BUILD_COMMIT.txt"
    if (Test-Path $buildFile) {
        $NodeBuild = (Get-Content -Raw $buildFile).Trim()
    } else {
        $NodeBuild = "unknown"
    }
}

Write-Host "=== [1/4] Verifying Windows Docker daemon ===" -ForegroundColor Cyan
$svc = Get-Service -Name docker -ErrorAction SilentlyContinue
if (-not $svc) {
    throw "Docker service is not installed. Run 1-install-windows-docker.ps1 first."
}
if ($svc.Status -ne "Running") {
    Start-Service -Name docker
    Start-Sleep -Seconds 3
}
$osType = (& $DockerBin info --format "{{.OSType}}").Trim()
if ($osType -ne "windows") {
    throw "Expected Docker OSType=windows, got '$osType'."
}
Write-Host "Docker Engine is running (OSType=$osType)." -ForegroundColor Green

Write-Host "=== [2/4] Building Windows Server 2019 scan-node image ($ImageTag) ===" -ForegroundColor Cyan
Write-Host "Note: First run pulls mcr.microsoft.com/windows/servercore:ltsc2019 (~2.5 GB via proxy)." -ForegroundColor Yellow
Write-Host "Python 3.11.9 and all 36 Python packages install 100% offline from this folder." -ForegroundColor Gray

# Classic Windows builder is the most reliable builder on Windows Server 2019
$env:DOCKER_BUILDKIT = "0"
Push-Location $ScriptDir
try {
    & $DockerBin build `
        -f Dockerfile.windows `
        --build-arg "ZS_NODE_VERSION=$NodeVersion" `
        --build-arg "ZS_NODE_BUILD=$NodeBuild" `
        -t $ImageTag .
    if ($LASTEXITCODE -ne 0) {
        throw "docker build failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

Write-Host "=== [3/4] Preparing optional corporate CA bundle & persistent volume ===" -ForegroundColor Cyan
$certsHostDir = "C:\ProgramData\ZeroShield\scan-node\certs"
$mountCa = $false
if ($CaCertPath -or $UseWindowsCaStore) {
    New-Item -ItemType Directory -Force -Path $certsHostDir | Out-Null
    $bundlePath = Join-Path $certsHostDir "ca-bundle.pem"
    $pemParts = New-Object System.Collections.Generic.List[string]

    if ($CaCertPath) {
        if (-not (Test-Path $CaCertPath)) { throw "CA cert not found at $CaCertPath" }
        $pemParts.Add((Get-Content -Raw $CaCertPath))
    }
    # Always include Windows LocalMachine\Root so public CAs (Amazon/Let's Encrypt) stay trusted alongside custom CA
    foreach ($cert in (Get-ChildItem Cert:\LocalMachine\Root)) {
        $b64 = [Convert]::ToBase64String($cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
        $pemParts.Add("-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----")
    }
    Write-Host "Built CA bundle at $bundlePath (Windows LocalMachine\Root$(if ($CaCertPath) { ' + ' + $CaCertPath }))" -ForegroundColor Green
    [System.IO.File]::WriteAllText($bundlePath, ($pemParts -join "`n"), (New-Object System.Text.UTF8Encoding($false)))
    $mountCa = $true
}

$safeName      = ($NodeName -replace '[^a-zA-Z0-9_.-]', '-')
$containerName = "zs-scan-node-$safeName"
$volumeName    = "zs-scan-node-$safeName"

& $DockerBin volume create $volumeName | Out-Null

# Remove prior container with same name (volume preserves enrolled state)
$existing = (& $DockerBin ps -aq --filter "name=^/${containerName}$")
if ($existing) {
    Write-Host "Replacing existing container $containerName (preserving volume $volumeName)..." -ForegroundColor Yellow
    & $DockerBin rm -f $containerName | Out-Null
}

Write-Host "=== [4/4] Starting container $containerName ===" -ForegroundColor Cyan
$runArgs = @(
    "run", "-d",
    "--name", $containerName,
    "--restart", "unless-stopped",
    "-v", "${volumeName}:C:\var\lib\zs-node",
    "-e", "ZS_API_URL=$ApiUrl",
    "-e", "ZS_REGISTRATION_TOKEN=$RegistrationToken",
    "-e", "ZS_NODE_NAME=$NodeName",
    "-e", "ZS_STATE_DIR=C:\var\lib\zs-node"
)

if ($ProxyUrl) {
    $runArgs += @("-e", "HTTPS_PROXY=$ProxyUrl", "-e", "HTTP_PROXY=$ProxyUrl", "-e", "NO_PROXY=$NoProxy")
}
if ($mountCa) {
    $runArgs += @("-v", "${certsHostDir}:C:\certs:ro", "-e", "SSL_CERT_FILE=C:\certs\ca-bundle.pem")
}

$runArgs += $ImageTag

& $DockerBin @runArgs
if ($LASTEXITCODE -ne 0) {
    throw "docker run failed with exit code $LASTEXITCODE"
}

Write-Host "Waiting 5 seconds for enrollment..." -ForegroundColor Cyan
Start-Sleep -Seconds 5
& $DockerBin ps --filter "name=^/${containerName}$"
Write-Host ""
Write-Host "--- Recent container logs ---" -ForegroundColor Cyan
& $DockerBin logs --tail 40 $containerName
Write-Host ""
Write-Host "Useful commands:" -ForegroundColor Green
Write-Host "  docker logs -f $containerName"
Write-Host "  docker restart $containerName"
Write-Host "  docker ps"

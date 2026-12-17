# Installs the compiled Windows scan node. The zip contains this script and the binary.
# Nothing in the zip is Python source.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$bin = Join-Path $here "zs-scan-node.exe"
if (-not (Test-Path $bin)) { throw "Missing $bin" }
$state = if ($env:ZS_STATE_DIR) { $env:ZS_STATE_DIR } else { "C:\ProgramData\zs-node" }
New-Item -ItemType Directory -Force -Path $state | Out-Null
$env:ZS_STATE_DIR = $state
if (-not $env:ZS_NODE_VERSION) { $env:ZS_NODE_VERSION = "1.0.10" }
& $bin
exit $LASTEXITCODE

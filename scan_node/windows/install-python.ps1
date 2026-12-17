# Runs inside the Windows Server 2019 image build. The embeddable Python zip is used because the
# full python.org installer depends on the Windows Installer service, which is not usable in a
# Server Core container. get-pip.py shipped in this kit contains its own pip wheel (no PyPI).
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

New-Item -ItemType Directory -Force -Path "C:\Python311" | Out-Null
Expand-Archive -Path "C:\build\python-embed.zip" -DestinationPath "C:\Python311" -Force

$pth = Get-ChildItem "C:\Python311\python*._pth" | Select-Object -First 1
if (-not $pth) { throw "python ._pth was not in the embeddable package" }
$lines = @(Get-Content -Path $pth.FullName | ForEach-Object { $_ -replace "^#import site", "import site" })
if ($lines -notcontains "Lib\site-packages") { $lines += "Lib\site-packages" }
if ($lines -notcontains "import site") { $lines += "import site" }
Set-Content -Path $pth.FullName -Value $lines -Encoding ASCII

& "C:\Python311\python.exe" "C:\build\get-pip.py" "--no-warn-script-location"
if ($LASTEXITCODE -ne 0) { throw "get-pip.py failed with exit code $LASTEXITCODE" }

& "C:\Python311\python.exe" -m pip install --no-cache-dir --no-index --find-links="C:\build\wheels" -r "C:\build\requirements-windows.txt"
if ($LASTEXITCODE -ne 0) { throw "offline pip install failed with exit code $LASTEXITCODE" }

Remove-Item -Recurse -Force "C:\build"
New-Item -ItemType Directory -Force -Path "C:\var\lib\zs-node" | Out-Null
Write-Host "Python 3.11 and the scan-node dependencies are installed."

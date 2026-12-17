ZeroShield CBOM Scan Node — Windows Server 2019 (LTSC 2019 / Build 17763) Offline Kit
====================================================================================

Everything Python needs (Python 3.11.9 installer + all 36 win_amd64 wheels) AND Docker
Engine CE 27.5.1 (docker.exe + dockerd.exe) are bundled inside this zip.

Copy this zip to C:\zs-win2019-kit\ on 10.9.43.132, extract it, and open an
ADMINISTRATOR PowerShell inside the extracted folder.

------------------------------------------------------------------------------------
PRE-FLIGHT CHECK (takes 5 seconds)
------------------------------------------------------------------------------------
Confirm proxy reachability to ZeroShield API:

  curl.exe --ssl-no-revoke -i -x http://10.9.3.85:8080 https://chola-api.zeroshield.ai/nginx-health

Expected: HTTP/1.1 200 OK  with body: ok

------------------------------------------------------------------------------------
PATH A — NATIVE WINDOWS SERVER 2019 DOCKER CONTAINER (requires 1 reboot)
------------------------------------------------------------------------------------
Step 1: Enable Windows 'Containers' feature + install bundled Docker Engine CE 27.5.1
        with proxy http://10.9.3.85:8080:

  powershell -ExecutionPolicy Bypass -File .\1-install-windows-docker.ps1 -ProxyUrl "http://10.9.3.85:8080"

If the script prints REBOOT REQUIRED, reboot and then run the same script again
(the second run installs Docker; it does not install Docker before the reboot):

  Restart-Computer -Force
  powershell -ExecutionPolicy Bypass -File .\1-install-windows-docker.ps1 -ProxyUrl "http://10.9.3.85:8080"

Step 2: Build the Windows Server 2019 container and launch the node:
(Only pulls mcr.microsoft.com/windows/servercore:ltsc2019; Python + wheels are 100% offline.)

  powershell -ExecutionPolicy Bypass -File .\2-build-and-run-docker.ps1 `
    -ApiUrl "https://chola-api.zeroshield.ai" `
    -RegistrationToken "<PASTE_REGISTRATION_TOKEN_FROM_ZEROSHIELD_UI>" `
    -NodeName "chola-scan-node" `
    -ProxyUrl "http://10.9.3.85:8080"

Note: If Fortinet performs SSL deep inspection and logs show SSL CERTIFICATE_VERIFY_FAILED,
re-run Step 2 with -UseWindowsCaStore (or -CaCertPath "C:\path\to\fortinet-root-ca.pem").

Verify:
  docker ps
  docker logs -f zs-scan-node-chola-scan-node

------------------------------------------------------------------------------------
PATH B — ISOLATED WINDOWS BACKGROUND SERVICE (zero reboot, 100% offline, ~60 secs)
------------------------------------------------------------------------------------
Use this if you want the scan node online immediately without rebooting or pulling the
2.5 GB Windows Server Core base image:

  powershell -ExecutionPolicy Bypass -File .\install-windows-service.ps1 `
    -ApiUrl "https://chola-api.zeroshield.ai" `
    -RegistrationToken "<PASTE_REGISTRATION_TOKEN_FROM_ZEROSHIELD_UI>" `
    -NodeName "chola-scan-node" `
    -ProxyUrl "http://10.9.3.85:8080"

(Add -UseWindowsCaStore if Fortinet does SSL deep inspection.)

Verify:
  Get-Content "C:\ProgramData\ZeroShield\scan-node\logs\scan-node.log" -Wait -Tail 30

Uninstall Path B cleanly later (e.g., when switching to Path A Docker):
  powershell -ExecutionPolicy Bypass -File .\uninstall-windows-service.ps1

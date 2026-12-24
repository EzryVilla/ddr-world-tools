# One-time: installs the deploy key on the VPS (asks for the root password ONCE).
param(
  [string]$HostName = "117.55.237.82",
  [string]$User     = "root",
  [string]$Key      = "$env:USERPROFILE\.ssh\eamuse_deploy_nopass"
)
$ErrorActionPreference = "Stop"
$target = $User + "@" + $HostName

if (-not (Test-Path $Key)) {
  cmd /c "ssh-keygen -q -t ed25519 -f `"$Key`" -N `"`" -C eamuse-deploy-nopass"
}

Write-Host ("Installing public key on " + $target + " (type the server password when asked)...")
$pub = (Get-Content ($Key + ".pub") -Raw).Trim()
$remoteCmd = "mkdir -p ~/.ssh && chmod 700 ~/.ssh && grep -qxF '" + $pub + "' ~/.ssh/authorized_keys 2>/dev/null || echo '" + $pub + "' >> ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys"
ssh -o StrictHostKeyChecking=accept-new $target $remoteCmd

Write-Host "Testing key login..."
ssh -i $Key -o BatchMode=yes $target "echo KEY_AUTH_OK"
Write-Host "Done. Next: .\deploy\install-service.ps1 (one time), then .\deploy\deploy-server.ps1"

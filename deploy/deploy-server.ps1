<#
  deploy-server.ps1 - one-command deploy of asphyxia-core to the VPS over SSH (key auth).

  Usage:
    .\deploy\deploy-server.ps1                 # build + upload binary + restart
    .\deploy\deploy-server.ps1 -SkipBuild      # upload the existing linux-server-deploy\asphyxia-core
    .\deploy\deploy-server.ps1 -Plugin         # also sync plugins\mdx-3.2.3-fork (webui/data, no savedata)
    .\deploy\deploy-server.ps1 -Rollback       # restore the previous binary backup and restart

  savedata\ is NEVER touched.
#>
param(
  [string]$HostName = "117.55.237.82",
  [string]$User     = "root",
  [string]$AppDir   = "/root/asphyxia-core",
  [string]$Service  = "asphyxia",
  [string]$Key      = "$env:USERPROFILE\.ssh\eamuse_deploy_nopass",
  [switch]$SkipBuild,
  [switch]$Plugin,
  [switch]$Rollback
)

$ErrorActionPreference = "Stop"
$Root      = Split-Path -Parent $PSScriptRoot
$CoreRepo  = Join-Path $Root "asphyxia-core-fork"
$DeployDir = Join-Path $Root "linux-server-deploy"
$Bin       = Join-Path $DeployDir "asphyxia-core"
$sshOpts   = @("-i", $Key, "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes")
$Remote    = "$User@$HostName"

function Invoke-Ssh([string]$cmd) {
  & ssh @sshOpts $Remote $cmd
  if ($LASTEXITCODE -ne 0) { throw "ssh command failed: $cmd" }
}

if (-not (Test-Path $Key)) { throw "SSH key not found: $Key. Run .\deploy\setup-ssh-key.ps1 first." }

if ($Rollback) {
  Write-Host "== Rolling back to previous binary ==" -ForegroundColor Yellow
  Invoke-Ssh "cd $AppDir && ls -t asphyxia-core.bak-* | head -n 1 | xargs -I{} cp {} asphyxia-core && chmod +x asphyxia-core && systemctl restart $Service && sleep 3 && systemctl is-active $Service"
  exit 0
}

if (-not $SkipBuild) {
  Write-Host "== Build + test ==" -ForegroundColor Cyan
  Push-Location $CoreRepo
  try {
    npm run test:bpl;            if ($LASTEXITCODE) { throw "BPL tests failed" }
    npx ncc build dist/AsphyxiaCore.js -o build-env;   if ($LASTEXITCODE) { throw "ncc failed" }
    npx @yao-pkg/pkg build-env --targets node22-linux-x64 --no-bytecode --public-packages "*" --public `
      --options "no-warnings,experimental-sqlite" --output $Bin
    if ($LASTEXITCODE) { throw "pkg failed" }
  } finally { Pop-Location }
}
if (-not (Test-Path $Bin)) { throw "Binary not found: $Bin" }

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
Write-Host "== Upload ($([math]::Round((Get-Item $Bin).Length/1MB,1)) MB) ==" -ForegroundColor Cyan
& scp @sshOpts $Bin "${Remote}:$AppDir/asphyxia-core.new"
if ($LASTEXITCODE) { throw "scp failed" }

if ($Plugin) {
  Write-Host "== Sync plugin (excluding uploads/.bak) ==" -ForegroundColor Cyan
  $src = Join-Path $DeployDir "plugins\mdx-3.2.3-fork"
  & scp @sshOpts -r "$src\*" "${Remote}:$AppDir/plugins/mdx-3.2.3-fork/"
  if ($LASTEXITCODE) { throw "plugin scp failed" }
}

Write-Host "== Swap + restart ==" -ForegroundColor Cyan
Invoke-Ssh @"
set -e
cd $AppDir
[ -f asphyxia-core ] && cp asphyxia-core asphyxia-core.bak-$stamp
ls -t asphyxia-core.bak-* 2>/dev/null | tail -n +4 | xargs -r rm -f
mv -f asphyxia-core.new asphyxia-core
chmod +x asphyxia-core
if systemctl list-unit-files | grep -q '^$Service.service'; then
  systemctl restart $Service
else
  echo 'systemd service missing - run install-service.sh once (see deploy\README.md)'; exit 1
fi
sleep 4
systemctl is-active $Service
"@

Write-Host "== Health check ==" -ForegroundColor Cyan
$ok = $false
try {
  & ssh @sshOpts $Remote "systemctl is-active $Service && tail -n 8 $AppDir/log.txt"
  if ($LASTEXITCODE -eq 0) { $ok = $true }
} catch {}

if (-not $ok) {
  Write-Host "Service not healthy - rolling back" -ForegroundColor Red
  Invoke-Ssh "cd $AppDir && cp asphyxia-core.bak-$stamp asphyxia-core && systemctl restart $Service"
  exit 1
}
Write-Host "Deployed OK (backup: asphyxia-core.bak-$stamp)" -ForegroundColor Green

# One-time: converts the VPS from the manual `screen` workflow to a systemd service.
param(
  [string]$HostName = "117.55.237.82",
  [string]$User     = "root",
  [string]$Key      = "$env:USERPROFILE\.ssh\eamuse_deploy_nopass"
)
$ErrorActionPreference = "Stop"
$sshOpts = @("-i", $Key, "-o", "BatchMode=yes")
& scp @sshOpts "$PSScriptRoot\install-service.sh" "${User}@${HostName}:/root/install-service.sh"
& ssh @sshOpts "$User@$HostName" "sed -i 's/\r$//' /root/install-service.sh && bash /root/install-service.sh"

# Server deploy (SSH key auth + systemd)

Replaces the manual `killall screen; screen; ./asphyxia-core` workflow.

## One-time setup
1. `.\deploy\setup-ssh-key.ps1`   - creates `~\.ssh\eamuse_deploy` and installs it on the VPS (password asked once).
2. `.\deploy\install-service.ps1` - installs the `asphyxia` systemd service (auto-start on boot, auto-restart on crash,
   keeps running after you close the terminal) and opens ufw port 5700/tcp if ufw is active.

## Every deploy
```powershell
.\deploy\deploy-server.ps1              # test + build + upload + restart + health check (auto-rollback on failure)
.\deploy\deploy-server.ps1 -SkipBuild   # just upload the existing binary
.\deploy\deploy-server.ps1 -Plugin      # also sync plugins\mdx-3.2.3-fork (savedata is never touched)
.\deploy\deploy-server.ps1 -Rollback    # restore previous binary
```

## Useful server commands
```bash
systemctl status asphyxia
journalctl -u asphyxia -f
tail -f /root/asphyxia-core/log.txt
systemctl restart asphyxia
```
Keep the last 3 binary backups: `/root/asphyxia-core/asphyxia-core.bak-*`.
No passwords are stored anywhere; only the private key `~\.ssh\eamuse_deploy` (keep it private).

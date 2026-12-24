#!/usr/bin/env bash
# One-time setup on the VPS: replaces the manual `screen` workflow with a systemd service
# that auto-starts on boot, auto-restarts on crash, and survives closing the terminal.
set -euo pipefail

APP_DIR="/root/asphyxia-core"
SERVICE="asphyxia"

# Stop old screen-based instance(s)
killall screen 2>/dev/null || true
pkill -f "$APP_DIR/asphyxia-core" 2>/dev/null || true

chmod +x "$APP_DIR/asphyxia-core"

cat > "/etc/systemd/system/${SERVICE}.service" <<EOF
[Unit]
Description=eamuse mx (asphyxia-core)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/asphyxia-core
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE}"
systemctl restart "${SERVICE}"
sleep 3
systemctl --no-pager --full status "${SERVICE}" | head -n 15

# Open BPL relay port if ufw is active
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 5700/tcp || true
fi
echo "Service '${SERVICE}' installed. Logs: journalctl -u ${SERVICE} -f   (or ${APP_DIR}/log.txt)"

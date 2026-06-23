#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO="$(which cargo)"
SERVICE="igloo-server"
UNIT="/etc/systemd/system/${SERVICE}.service"

if [ $# -eq 0 ]; then
    echo "usage: $0 --zone <domain> [--port <port>]" >&2
    exit 1
fi

cat > "$UNIT" <<EOF
[Unit]
Description=igloo server
After=network.target

[Service]
ExecStart=$CARGO run --release --manifest-path $REPO_ROOT/Cargo.toml -p server -- $*
WorkingDirectory=$REPO_ROOT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

echo "installing unit..."
systemctl daemon-reload
systemctl enable "$SERVICE"

echo "starting service..."
systemctl restart "$SERVICE"

systemctl status "$SERVICE" --no-pager
echo ""
echo "logs: journalctl -u $SERVICE -f"

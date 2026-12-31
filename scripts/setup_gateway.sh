#!/usr/bin/env bash
# Prepare the Ubuntu gateway VM. Run from anywhere:  bash scripts/setup_gateway.sh
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
if [[ $EUID -eq 0 ]]; then
  echo "Run as your normal user (not sudo). The script asks for sudo when needed." >&2
  exit 1
fi

sudo apt-get update
sudo apt-get install -y python3-venv python3-dev build-essential libpcap0.8 iptables ethtool

sudo tee /etc/sysctl.d/99-dlp-gateway.conf >/dev/null <<'CONF'
net.ipv4.ip_forward=1
net.ipv4.conf.all.send_redirects=0
CONF
sudo sysctl --system >/dev/null
sysctl net.ipv4.ip_forward

python3 -c 'import sys; assert sys.version_info >= (3, 10), "Python 3.10+ is required"'
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

mkdir -p data && chmod 700 data
.venv/bin/python -m src.storage init --admin-user "${DLP_ADMIN_USER:-admin}"
echo "Setup complete. Continue with the firewall step in README.md."

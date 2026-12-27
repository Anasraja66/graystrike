#!/usr/bin/env bash
set -euo pipefail

# GrayStrike Hardened Ubuntu 24.04 VPS Deployment Script
# Run as root on your Hostinger KVM VPS (141.136.42.112):
#   bash deploy_vps.sh

APP_DIR="/opt/graystrike"
REPO_URL="https://github.com/Anasraja66/graystrike.git"

echo "[1/5] Installing Docker, Nginx & UFW firewall prerequisites..."
apt-get update -y
apt-get install -y docker.io docker-compose-v2 nginx ufw git openssl

systemctl enable docker
systemctl start docker

echo "[2/5] Configuring UFW firewall (SSH 22, HTTP 80, HTTPS 443 only)..."
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable

echo "[3/5] Cloning / updating GrayStrike repository..."
if [ -d "$APP_DIR/.git" ]; then
  cd "$APP_DIR"
  git fetch origin main
  git reset --hard origin/main
else
  git clone "$REPO_URL" "$APP_DIR"
  cd "$APP_DIR"
fi

if [ ! -f "$APP_DIR/.env" ]; then
  echo "[INFO] Creating starter production .env (fill SMTP_* & GRAYSTRIKE_OWNER_PASSWORD before starting)"
  RANDOM_SECRET=$(openssl rand -hex 32)
  RANDOM_PG_PW=$(openssl rand -hex 16)
  cat > "$APP_DIR/.env" <<EOF
POSTGRES_USER=graystrike
POSTGRES_PASSWORD=${RANDOM_PG_PW}
POSTGRES_DB=graystrike_prod
SECRET_KEY=${RANDOM_SECRET}
ENVIRONMENT=production
DEBUG=false
ALLOWED_ORIGINS=http://141.136.42.112,https://graystrike.co.uk
GRAYSTRIKE_OWNER_EMAIL=anasraja868@gmail.com
GRAYSTRIKE_OWNER_PASSWORD=CHANGE_ME_BEFORE_UP
GRAYSTRIKE_ENABLE_SMTP_ALERTS=1
SMTP_HOST=smtp.hostinger.com
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=
EOF
  echo ">>> Edit $APP_DIR/.env to set GRAYSTRIKE_OWNER_PASSWORD and SMTP credentials, then re-run this script."
  exit 0
fi

echo "[4/5] Building and starting Docker containers..."
docker compose up -d --build

echo "[5/5] Enabling Nginx reverse proxy..."
cp "$APP_DIR/docker/nginx.vps.conf" /etc/nginx/sites-available/graystrike
ln -sf /etc/nginx/sites-available/graystrike /etc/nginx/sites-enabled/graystrike
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx

echo "DONE! GrayStrike is live via Nginx -> http://141.136.42.112"

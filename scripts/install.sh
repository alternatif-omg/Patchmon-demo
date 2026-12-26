#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/patchmon"
CONFIG_DIR="/etc/patchmon"
DATA_DIR="/var/lib/patchmon"
CACHE_DIR="/var/cache/patchmon"
LOG_DIR="/var/log/patchmon"
SERVICE_USER="patchmon"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MODE="standalone"
HUB_URL=""
AGENT_ID=""
HUB_TOKEN=""
VERIFY_TLS="true"
INGEST_HOST=""
INGEST_PORT="8443"
WITH_SELF_SIGNED_TLS="false"
DISABLE_DOCKER="false"

usage() {
  cat <<EOF
Penggunaan:
  sudo bash scripts/install.sh [opsi]

Mode:
  (default)        Standalone: 1 server (Dashboard 127.0.0.1:8080 + scan harian)
  --hub            Server Utama Hub: Dashboard 127.0.0.1:8080 + penerima laporan agent
  --agent-only     Server Target (10+ server): Hanya scanner + kirim laporan ke Hub (0 port terbuka)

Opsi Hub (--hub):
  --ingest-host <IP>        IP VPN/internal Hub untuk menerima laporan agent
  --ingest-port <PORT>      Port penerima laporan (default: 8443)
  --with-self-signed-tls    Buat sertifikat TLS self-signed otomatis untuk jalur ingest

Opsi Agent (--agent-only):
  --hub-url <URL>           URL penerima di Hub (misal: https://10.8.0.1:8443)
  --agent-id <ID>           Nama ID unik server ini (default: hostname)
  --hub-token <TOKEN>       Kode tiket unik dari Dashboard Hub (/fleet)
  --insecure-skip-tls-verify  Gunakan jika Hub memakai self-signed TLS

Lainnya:
  --disable-docker          Nonaktifkan scan Docker & jangan masukkan user ke grup docker
  -h, --help                Tampilkan bantuan ini
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hub) MODE="hub"; shift ;;
    --agent-only) MODE="agent"; shift ;;
    --hub-url) HUB_URL="${2:-}"; shift 2 ;;
    --agent-id) AGENT_ID="${2:-}"; shift 2 ;;
    --hub-token) HUB_TOKEN="${2:-}"; shift 2 ;;
    --insecure-skip-tls-verify) VERIFY_TLS="false"; shift ;;
    --ingest-host) INGEST_HOST="${2:-}"; shift 2 ;;
    --ingest-port) INGEST_PORT="${2:-8443}"; shift 2 ;;
    --with-self-signed-tls) WITH_SELF_SIGNED_TLS="true"; shift ;;
    --disable-docker) DISABLE_DOCKER="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Argumen tidak dikenal: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "[ERROR] Jalankan installer sebagai root (sudo bash scripts/install.sh ...)." >&2
  exit 1
fi

if [[ "$MODE" == "agent" ]]; then
  if [[ -z "$HUB_URL" || -z "$HUB_TOKEN" ]]; then
    echo "[ERROR] Mode --agent-only wajib menyertakan --hub-url dan --hub-token." >&2
    exit 1
  fi
  if [[ -z "$AGENT_ID" ]]; then
    AGENT_ID="$(hostname -s)"
  fi
fi

echo "==> [1/7] Mendeteksi OS dan memeriksa Python 3.10+ (mode: ${MODE})..."
if [[ ! -f /etc/os-release ]]; then
  echo "[ERROR] /etc/os-release tidak ditemukan." >&2
  exit 1
fi
source /etc/os-release
echo "    Distro terdeteksi: ${PRETTY_NAME:-$ID}"

PYTHON_BIN="$(command -v python3 || true)"
if [[ -z "$PYTHON_BIN" ]]; then
  echo "[ERROR] python3 tidak ditemukan. Silakan pasang python3 dan python3-venv." >&2
  exit 1
fi

PY_VER="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || {
  echo "[ERROR] Dibutuhkan Python >= 3.10, terdeteksi Python ${PY_VER}." >&2
  exit 1
}

echo "==> [2/7] Membuat user sistem dan direktori..."
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

if [[ "$DISABLE_DOCKER" == "false" ]] && getent group docker >/dev/null 2>&1; then
  usermod -aG docker "$SERVICE_USER" || true
fi

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$DATA_DIR" "$CACHE_DIR" "$LOG_DIR"
chown root:"$SERVICE_USER" "$CONFIG_DIR"
chmod 750 "$CONFIG_DIR"
chown "$SERVICE_USER":"$SERVICE_USER" "$DATA_DIR" "$CACHE_DIR" "$LOG_DIR"
chmod 750 "$DATA_DIR" "$CACHE_DIR" "$LOG_DIR"

echo "==> [3/7] Menyalin aplikasi & menyiapkan Python virtualenv..."
mkdir -p "$INSTALL_DIR/app"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete --exclude '.git' --exclude '__pycache__' --exclude 'venv' --exclude '.venv' \
    "$SRC_DIR/" "$INSTALL_DIR/app/"
else
  rm -rf "$INSTALL_DIR/app"
  mkdir -p "$INSTALL_DIR/app"
  cp -r "$SRC_DIR/"* "$INSTALL_DIR/app/"
fi
chown -R root:"$SERVICE_USER" "$INSTALL_DIR"
chmod -R u=rwX,g=rX,o= "$INSTALL_DIR"

if [[ ! -d "$INSTALL_DIR/venv" ]]; then
  "$PYTHON_BIN" -m venv "$INSTALL_DIR/venv"
fi
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip wheel >/dev/null
"$INSTALL_DIR/venv/bin/pip" install --no-cache-dir "$INSTALL_DIR/app"

echo "==> [4/7] Menyiapkan konfigurasi & secrets..."
if [[ ! -f "$CONFIG_DIR/config.yaml" ]]; then
  cp "$INSTALL_DIR/app/config.example.yaml" "$CONFIG_DIR/config.yaml"
fi

TLS_CERT_PATH=""
TLS_KEY_PATH=""
if [[ "$MODE" == "hub" && "$WITH_SELF_SIGNED_TLS" == "true" ]]; then
  TLS_CERT_PATH="$CONFIG_DIR/hub-ingest.crt"
  TLS_KEY_PATH="$CONFIG_DIR/hub-ingest.key"
  SAN_LINE="IP:127.0.0.1"
  if [[ -n "$INGEST_HOST" ]]; then
    SAN_LINE="${SAN_LINE},IP:${INGEST_HOST}"
  fi
  openssl req -x509 -newkey rsa:2048 -nodes -days 1825 \
    -keyout "$TLS_KEY_PATH" -out "$TLS_CERT_PATH" \
    -subj "/CN=patchmon-hub-ingest" \
    -addext "subjectAltName=${SAN_LINE}" >/dev/null 2>&1
  chown root:"$SERVICE_USER" "$TLS_CERT_PATH" "$TLS_KEY_PATH"
  chmod 640 "$TLS_CERT_PATH" "$TLS_KEY_PATH"
fi

"$INSTALL_DIR/venv/bin/python" - "$CONFIG_DIR/config.yaml" "$MODE" "$HUB_URL" "$AGENT_ID" "$VERIFY_TLS" "$INGEST_HOST" "$INGEST_PORT" "$TLS_CERT_PATH" "$TLS_KEY_PATH" "$DISABLE_DOCKER" <<'PYEOF'
import sys, yaml
cfg_path, mode, hub_url, agent_id, verify_tls, ing_host, ing_port, tls_cert, tls_key, dis_docker = sys.argv[1:]
with open(cfg_path, "r", encoding="utf-8") as f:
    data = yaml.safe_load(f) or {}

if dis_docker == "true":
    data.setdefault("scanner", {})["enable_docker"] = False

hm = data.setdefault("hub_mode", {})
hm["role"] = mode
if mode == "agent":
    hm["enabled"] = True
    hm["hub_url"] = hub_url
    hm["agent_id"] = agent_id
    hm["verify_tls"] = (verify_tls.lower() == "true")
elif mode == "hub":
    hm["enabled"] = False
    hm["ingest_host"] = ing_host
    hm["ingest_port"] = int(ing_port)
    hm["ingest_tls_cert"] = tls_cert
    hm["ingest_tls_key"] = tls_key
else:
    hm["enabled"] = False

with open(cfg_path, "w", encoding="utf-8") as f:
    yaml.safe_dump(data, f, sort_keys=False, allow_unicode=True)
PYEOF
chown root:"$SERVICE_USER" "$CONFIG_DIR/config.yaml"
chmod 640 "$CONFIG_DIR/config.yaml"

if [[ ! -f "$CONFIG_DIR/secrets.env" ]]; then
  SESSION_SECRET="$(openssl rand -hex 32)"
  cat > "$CONFIG_DIR/secrets.env" <<EOF
PATCHMON_SESSION_SECRET="${SESSION_SECRET}"
PATCHMON_TELEGRAM_BOT_TOKEN=""
PATCHMON_SMTP_PASSWORD=""
PATCHMON_NVD_API_KEY=""
PATCHMON_HUB_API_TOKEN=""
EOF
fi

if [[ "$MODE" == "agent" && -n "$HUB_TOKEN" ]]; then
  "$INSTALL_DIR/venv/bin/python" - "$CONFIG_DIR/secrets.env" "$HUB_TOKEN" <<'PYEOF'
import sys
env_path, token = sys.argv[1:]
with open(env_path, "r", encoding="utf-8") as f:
    lines = [l for l in f.read().splitlines() if not l.startswith("PATCHMON_HUB_API_TOKEN=")]
lines.append(f'PATCHMON_HUB_API_TOKEN="{token}"')
with open(env_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
PYEOF
fi
chown root:"$SERVICE_USER" "$CONFIG_DIR/secrets.env"
chmod 640 "$CONFIG_DIR/secrets.env"

echo "==> [5/7] Inisialisasi database SQLite..."
sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/patchmon" db-init --config "$CONFIG_DIR/config.yaml"

ADMIN_PASS=""
if [[ "$MODE" != "agent" ]]; then
  ADMIN_PASS="${PATCHMON_ADMIN_PASSWORD:-admin123}"
  if sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/patchmon" user-exists --username admin --config "$CONFIG_DIR/config.yaml"; then
    echo "    User 'admin' sudah ada (password tidak diubah)."
    ADMIN_PASS="(gunakan password yang sudah dibuat sebelumnya)"
  else
    sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/patchmon" create-user \
      --username admin --password "$ADMIN_PASS" --config "$CONFIG_DIR/config.yaml"
  fi
fi

echo "==> [6/7] Memasang unit systemd..."
cp "$INSTALL_DIR/app/scripts/systemd/"*.service /etc/systemd/system/
cp "$INSTALL_DIR/app/scripts/systemd/"*.timer /etc/systemd/system/
systemctl daemon-reload

if [[ "$MODE" == "agent" ]]; then
  systemctl disable --now patchmon-web.service 2>/dev/null || true
else
  systemctl enable --now patchmon-web.service
fi
systemctl enable --now patchmon-scan.timer

echo "==> [7/7] Menjalankan scan awal (background)..."
systemctl start --no-block patchmon-scan.service

echo ""
echo "=================================================================="
echo " Instalasi patchmon SELESAI (Mode: ${MODE})"
echo "=================================================================="
if [[ "$MODE" == "agent" ]]; then
  echo " Status Web UI   : NON-AKTIF (--agent-only, 0 port masuk terbuka)"
  echo " Target Hub URL  : ${HUB_URL}"
  echo " Agent ID        : ${AGENT_ID}"
  echo " Scan Harian     : Aktif via patchmon-scan.timer"
else
  echo " Dashboard bind  : http://127.0.0.1:8080 (PRIVAT, tidak publik)"
  echo " Login awal      : admin / ${ADMIN_PASS}"
  if [[ "$MODE" == "hub" && -n "$INGEST_HOST" ]]; then
    echo " Hub Ingest      : ${INGEST_HOST}:${INGEST_PORT} (khusus terima laporan agent)"
  fi
  echo ""
  echo " Cara akses dari komputer lokal:"
  echo "   ssh -N -L 8080:127.0.0.1:8080 <user>@<ip-server>"
  echo "   Lalu buka browser ke: http://127.0.0.1:8080"
fi
echo " Konfigurasi     : ${CONFIG_DIR}/config.yaml"
echo " Secrets         : ${CONFIG_DIR}/secrets.env"
echo "=================================================================="

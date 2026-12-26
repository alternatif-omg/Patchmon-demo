#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${PATCHMON_DATA_DIR:-/data}"
CACHE_DIR="${PATCHMON_CACHE_DIR:-$DATA_DIR/cache}"
DB_PATH="${PATCHMON_DB_PATH:-$DATA_DIR/patchmon.db}"
CONFIG_PATH="${PATCHMON_CONFIG:-/etc/patchmon/config.yaml}"

mkdir -p /etc/patchmon "$DATA_DIR" "$CACHE_DIR"

# Support both short env names (HUB, TOKEN, ID, PASS) and full PATCHMON_* names
HUB_URL="${HUB:-${PATCHMON_HUB_URL:-}}"
HUB_TOKEN="${TOKEN:-${PATCHMON_HUB_TOKEN:-${PATCHMON_HUB_API_TOKEN:-}}}"
AGENT_ID="${ID:-${PATCHMON_AGENT_ID:-}}"
ADMIN_PASS_ENV="${PASS:-${PATCHMON_ADMIN_PASSWORD:-}}"

# Auto-detect mode: if HUB_URL is provided -> agent, otherwise -> hub (unless explicitly set)
if [[ -n "${PATCHMON_MODE:-}" ]]; then
  MODE="$PATCHMON_MODE"
elif [[ -n "$HUB_URL" ]]; then
  MODE="agent"
else
  MODE="hub"
fi

# Auto-detect host root mount (-v /:/host:ro)
HOST_ROOT="${PATCHMON_HOST_ROOT:-}"
if [[ -z "$HOST_ROOT" && -f "/host/etc/os-release" ]]; then
  HOST_ROOT="/host"
fi
export PATCHMON_HOST_ROOT="$HOST_ROOT"

# Auto-detect real hostname from mounted host if available
if [[ -z "${PATCHMON_HOST_HOSTNAME:-}" && -n "$HOST_ROOT" && -f "$HOST_ROOT/etc/hostname" ]]; then
  export PATCHMON_HOST_HOSTNAME="$(tr -d ' \t\r\n' < "$HOST_ROOT/etc/hostname")"
fi
if [[ -z "$AGENT_ID" && -n "${PATCHMON_HOST_HOSTNAME:-}" ]]; then
  AGENT_ID="$PATCHMON_HOST_HOSTNAME"
fi

# Persist session secret across container restarts
if [[ -z "${PATCHMON_SESSION_SECRET:-}" ]]; then
  if [[ ! -f "$DATA_DIR/session.secret" ]]; then
    openssl rand -hex 32 > "$DATA_DIR/session.secret"
    chmod 600 "$DATA_DIR/session.secret"
  fi
  export PATCHMON_SESSION_SECRET="$(cat "$DATA_DIR/session.secret")"
fi

# Generate self-signed TLS cert for Hub ingest if enabled (default true in hub mode)
TLS_CERT="${PATCHMON_INGEST_TLS_CERT:-}"
TLS_KEY="${PATCHMON_INGEST_TLS_KEY:-}"
if [[ "$MODE" == "hub" && "${PATCHMON_HUB_TLS:-true}" == "true" && -z "$TLS_CERT" ]]; then
  TLS_CERT="$DATA_DIR/hub-ingest.crt"
  TLS_KEY="$DATA_DIR/hub-ingest.key"
  if [[ ! -f "$TLS_CERT" || ! -f "$TLS_KEY" ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 1825 \
      -keyout "$TLS_KEY" -out "$TLS_CERT" \
      -subj "/CN=patchmon-hub-ingest" \
      -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
    chmod 600 "$TLS_KEY"
  fi
fi

# Default verify_tls=false when connecting to private IP self-signed https unless overridden
VERIFY_TLS="${PATCHMON_HUB_VERIFY_TLS:-}"
if [[ -z "$VERIFY_TLS" ]]; then
  if [[ "$HUB_URL" =~ ^https://[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    VERIFY_TLS="false"
  else
    VERIFY_TLS="true"
  fi
fi

python3 - "/app/config.example.yaml" "$CONFIG_PATH" "$MODE" "$DB_PATH" "$CACHE_DIR" "$HOST_ROOT" "$HUB_URL" "$AGENT_ID" "$VERIFY_TLS" "$TLS_CERT" "$TLS_KEY" <<'PYEOF'
import os, sys, yaml

src, dst, mode, db_path, cache_dir, host_root, hub_url, agent_id, verify_tls, tls_cert, tls_key = sys.argv[1:]
src_path = dst if os.path.exists(dst) else src
with open(src_path, "r", encoding="utf-8") as f:
    data = yaml.safe_load(f) or {}

data.setdefault("database", {})["path"] = db_path
data.setdefault("feeds", {})["cache_dir"] = cache_dir

sc = data.setdefault("scanner", {})
if host_root:
    sc["host_root"] = host_root
if os.environ.get("PATCHMON_DISABLE_DOCKER", "").lower() in {"1", "true", "yes"}:
    sc["enable_docker"] = False

hm = data.setdefault("hub_mode", {})
hm["role"] = mode
if mode == "agent":
    hm["enabled"] = True
    if hub_url:
        hm["hub_url"] = hub_url
    if agent_id:
        hm["agent_id"] = agent_id
    hm["verify_tls"] = (verify_tls.lower() in {"1", "true", "yes"})
    if os.environ.get("PATCHMON_SEND_RAW_INVENTORY", "true").lower() in {"1", "true", "yes"}:
        hm["send_raw_inventory"] = True
    else:
        hm["send_raw_inventory"] = False
elif mode == "hub":
    hm["enabled"] = False
    if not str(hm.get("ingest_host") or "").strip():
        hm["ingest_host"] = os.environ.get("PATCHMON_INGEST_HOST", "0.0.0.0")
    if not hm.get("ingest_port"):
        hm["ingest_port"] = int(os.environ.get("PATCHMON_INGEST_PORT", "8443"))
    hm["ingest_tls_cert"] = tls_cert
    hm["ingest_tls_key"] = tls_key
else:
    hm["enabled"] = False

with open(dst, "w", encoding="utf-8") as f:
    yaml.safe_dump(data, f, sort_keys=False, allow_unicode=True)
PYEOF

patchmon db-init --config "$CONFIG_PATH"

if [[ "$MODE" == "agent" ]]; then
  if [[ -z "$HUB_URL" || -z "$HUB_TOKEN" ]]; then
    echo "[ERROR] Mode agent wajib menyertakan -e HUB=... dan -e TOKEN=..." >&2
    exit 1
  fi
  export PATCHMON_HUB_API_TOKEN="$HUB_TOKEN"
  INTERVAL_HOURS="${PATCHMON_SCAN_INTERVAL_HOURS:-24}"
  SLEEP_SECS=$(( INTERVAL_HOURS * 3600 ))

  trap 'exit 0' TERM INT
  echo "[patchmon-agent] Aktif (ID: ${AGENT_ID:-auto}, Hub: ${HUB_URL}, interval: ${INTERVAL_HOURS}j, heartbeat: 60s)..."
  exec patchmon agent-loop --config "$CONFIG_PATH" --interval-hours "$INTERVAL_HOURS" --poll-seconds 60
fi

if ! patchmon user-exists --username admin --config "$CONFIG_PATH"; then
  ADMIN_PASS="${ADMIN_PASS_ENV:-admin123}"
  patchmon create-user --username admin --password "$ADMIN_PASS" --config "$CONFIG_PATH"
  echo "=================================================================="
  echo " patchmon (${MODE}) siap!"
  echo " Password awal : ${ADMIN_PASS} (segera ganti setelah login!)"
  echo "=================================================================="
fi

if [[ "$MODE" == "standalone" || -n "$HOST_ROOT" ]]; then
  INTERVAL_HOURS="${PATCHMON_SCAN_INTERVAL_HOURS:-24}"
  SLEEP_SECS=$(( INTERVAL_HOURS * 3600 ))
  (
    while true; do
      patchmon scan --trigger scheduled --config "$CONFIG_PATH" || true
      sleep "$SLEEP_SECS"
    done
  ) &
fi

export PATCHMON_ALLOW_NON_LOOPBACK=1
exec patchmon serve --host 0.0.0.0 --port 8080 --config "$CONFIG_PATH"

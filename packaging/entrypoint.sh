#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf 'gph-entrypoint: %s\n' "$1" >&2
  exit 1
}

DB_PATH="${GPH_DB_PATH:-/data/vault.db}"
DATA_DIR="$(dirname "$DB_PATH")"
HOST="${GPH_HOST:-0.0.0.0}"
PORT="${GPH_PORT:-8443}"
PYTHON="${GPH_PYTHON:-/opt/venv/bin/python}"

[ -x "$PYTHON" ] || fail "Python runtime not found at $PYTHON"
mkdir -p "$DATA_DIR" || fail "cannot create data directory $DATA_DIR"

INSECURE=0
case "${GPH_INSECURE_MCP:-0}" in
  1|true|TRUE|yes|YES|on|ON) INSECURE=1 ;;
esac

if [ "$INSECURE" = "1" ]; then
  export GPH_SECURE_COOKIES=0
  printf 'gph-entrypoint: GPH_INSECURE_MCP=1 - starting PLAIN HTTP hub with MCP authentication DISABLED on %s:%s (LAN-only, not for untrusted networks)\n' "$HOST" "$PORT" >&2
  exec "$PYTHON" -m uvicorn \
    --factory password_hub.app:create_full_app_from_env \
    --host "$HOST" \
    --port "$PORT" \
    --no-access-log
fi

case "${GPH_SECURE_COOKIES:-1}" in
  0|false|FALSE|no|NO|off|OFF)
    fail "GPH_SECURE_COOKIES=0 is not allowed in the packaged HTTPS container" ;;
esac
export GPH_SECURE_COOKIES=1

if [ -n "${GPH_TLS_CERT_PATH:-}" ] || [ -n "${GPH_TLS_KEY_PATH:-}" ]; then
  if [ -z "${GPH_TLS_CERT_PATH:-}" ] || [ -z "${GPH_TLS_KEY_PATH:-}" ]; then
    fail "GPH_TLS_CERT_PATH and GPH_TLS_KEY_PATH must be set together"
  fi
  [ -f "$GPH_TLS_CERT_PATH" ] || fail "TLS certificate file does not exist"
  [ -f "$GPH_TLS_KEY_PATH" ] || fail "TLS private key file does not exist"
fi

if [ -n "${GPH_KEY_FILE_PATH:-}" ] && [ -e "$GPH_KEY_FILE_PATH" ]; then
  [ -f "$GPH_KEY_FILE_PATH" ] || fail "key-file path is not a regular file"
  MODE="$(stat -c '%a' "$GPH_KEY_FILE_PATH" 2>/dev/null || true)"
  [ "$MODE" = "600" ] || fail "key file must have mode 0600 (found ${MODE:-unknown})"
fi

TLS_PATHS="$("$PYTHON" - <<'PY'
import os
from pathlib import Path
from password_hub.tls import ensure_tls

db_path = Path(os.environ.get("GPH_DB_PATH", "/data/vault.db"))
cert = os.environ.get("GPH_TLS_CERT_PATH") or None
key = os.environ.get("GPH_TLS_KEY_PATH") or None
hostname = os.environ.get("GPH_TLS_HOSTNAME", "localhost").strip() or "localhost"
tls = ensure_tls(db_path.parent, cert_path=cert, key_path=key, hostname=hostname)
print(tls.cert_path)
print(tls.key_path)
PY
)" || fail "TLS material validation/generation failed"

{
  IFS= read -r CERT_PATH
  IFS= read -r KEY_PATH
} <<< "$TLS_PATHS"
[ -n "$CERT_PATH" ] && [ -n "$KEY_PATH" ] || fail "TLS paths were not resolved"

printf 'gph-entrypoint: starting HTTPS hub on %s:%s (locked by default)\n' "$HOST" "$PORT" >&2
exec "$PYTHON" -m uvicorn \
  --factory password_hub.app:create_full_app_from_env \
  --host "$HOST" \
  --port "$PORT" \
  --ssl-certfile "$CERT_PATH" \
  --ssl-keyfile "$KEY_PATH" \
  --no-access-log

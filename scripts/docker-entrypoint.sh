#!/usr/bin/env bash
# Unified container entrypoint for Burnish.
#
# Modes:
#   1) Zero-config all-in-one (default when no args or `standalone`):
#        docker run -p 8080:8080 burnish:latest
#      Auto-generates persistent internal TLS certs + clean infrastructure-only
#      `burnish.yaml` under /var/lib/burnish (0 hardcoded schemas/shard ranges),
#      bootstraps initial `admin` IAM user (`BURNISH_ADMIN_PASSWORD` or one-time
#      random password printed on first boot), and runs a single `burnish serve`
#      process with in-process HTTP/JSON API + Admin Console (`DirectHttpBridge`)
#      on :8080.
#      When `BURNISH_CONFIG` points to a user-mounted config file, skips internal
#      cert/config generation and preserves all fields in that config unless
#      explicitly overridden by user-provided env vars.
#
#   2) Direct production commands (zero wrapper overhead via `exec`):
#        serve /etc/burnish/burnish.yaml
#        serve --env
#        http /etc/burnish/http-gateway.json --console-dir /usr/share/burnish/console --require-auth
#        admin / admin-reset-password / remote / import / build-info / ...
set -euo pipefail

BURNISH_BIN="${BURNISH_BIN:-/usr/local/bin/burnish}"
BURNISH_HTTP_BIN="${BURNISH_HTTP_BIN:-/usr/local/bin/burnish-http}"

if [ "$#" -gt 0 ]; then
  case "$1" in
    standalone)
      shift
      ;;
    http)
      shift
      exec "$BURNISH_HTTP_BIN" "$@"
      ;;
    up|serve|admin|admin-reset-password|remote|import|build-info|create|index|search|position-search|binary-values|json-values|aggregate|histogram|ranges|stats|terms-stats|terms|highlight|offsets|explain|knn|hybrid|check|delete|delete-query|info|optimize)
      exec "$BURNISH_BIN" "$@"
      ;;
    *)
      exec "$@"
      ;;
  esac
fi

HOME_DIR="${BURNISH_HOME:-/var/lib/burnish}"
DATA_DIR="${BURNISH_DATA_DIR:-$HOME_DIR/data}"
TLS_DIR="${BURNISH_TLS_DIR:-$HOME_DIR/tls}"
NODE_CFG="${BURNISH_CONFIG:-$HOME_DIR/burnish.yaml}"
CONSOLE_DIR="${BURNISH_CONSOLE_DIR:-/usr/share/burnish/console}"

CLUSTER_NAME="${BURNISH_CLUSTER_NAME:-burnish}"
NODE_ID="${BURNISH_NODE_ID:-1}"

HTTP_PORT="${BURNISH_HTTP_PORT:-8080}"
NATIVE_PORT="${BURNISH_NATIVE_PORT:-9000}"
PEER_PORT="${BURNISH_PEER_PORT:-9101}"
METRICS_PORT="${BURNISH_METRICS_PORT:-9100}"

CPU_WORKERS="${BURNISH_CPU_WORKERS:-2}"
MEMORY_LIMIT="${BURNISH_MEMORY_LIMIT:-512Mi}"
DISK_LIMIT="${BURNISH_DISK_LIMIT:-2Gi}"
SECURITY_ENABLED="${BURNISH_SECURITY_ENABLED:-true}"

validate_uint() {
  case "$2" in
    ''|*[!0-9]*) echo "[burnish] Invalid $1='$2' (expected positive integer)" >&2; exit 2 ;;
  esac
  if [ "$2" -le 0 ]; then
    echo "[burnish] Invalid $1='$2' (must be > 0)" >&2
    exit 2
  fi
}

validate_port() {
  validate_uint "$1" "$2"
  if [ "$2" -gt 65535 ]; then
    echo "[burnish] Invalid $1='$2' (must be <= 65535)" >&2
    exit 2
  fi
}

# Safely emit a YAML double-quoted scalar, rejecting control chars / newlines.
yaml_quote_dq() {
  local name="$1"
  local val="$2"
  case "$val" in
    *$'\n'*|*$'\r'*|*[[:cntrl:]]*)
      echo "[burnish] Invalid $name (control characters/newlines are not allowed)" >&2
      exit 2
      ;;
  esac
  val="${val//\\/\\\\}"
  val="${val//\"/\\\"}"
  printf '"%s"' "$val"
}

validate_port "BURNISH_HTTP_PORT" "$HTTP_PORT"
validate_port "BURNISH_NATIVE_PORT" "$NATIVE_PORT"
validate_port "BURNISH_PEER_PORT" "$PEER_PORT"
validate_port "BURNISH_METRICS_PORT" "$METRICS_PORT"
validate_uint "BURNISH_CPU_WORKERS" "$CPU_WORKERS"

case "$NODE_ID" in
  auto|AUTO) NODE_ID="auto" ;;
  *) validate_uint "BURNISH_NODE_ID" "$NODE_ID" ;;
esac

case "$SECURITY_ENABLED" in
  true|TRUE|1) SECURITY_ENABLED="true" ;;
  false|FALSE|0) SECURITY_ENABLED="false" ;;
  *) echo "[burnish] Invalid BURNISH_SECURITY_ENABLED='$SECURITY_ENABLED' (expected true or false)" >&2; exit 2 ;;
esac

# Enforce paired custom TLS certificate/key env vars.
if { [ -n "${BURNISH_TLS_CERT:-}" ] && [ -z "${BURNISH_TLS_KEY:-}" ]; } ||
   { [ -z "${BURNISH_TLS_CERT:-}" ] && [ -n "${BURNISH_TLS_KEY:-}" ]; }; then
  echo "[burnish] BURNISH_TLS_CERT and BURNISH_TLS_KEY must be set together." >&2
  exit 2
fi

if [ -n "${BURNISH_CONFIG:-}" ]; then
  # Custom mounted config mode: never auto-generate certs or clobber config fields
  # with standalone defaults. Only translate explicitly provided shorthand env vars.
  if [ -n "${BURNISH_NATIVE_PORT:-}" ] && [ -z "${BURNISH_NETWORK_NATIVE:-}" ]; then
    export BURNISH_NETWORK_NATIVE="0.0.0.0:${NATIVE_PORT}"
  fi
  if [ -n "${BURNISH_PEER_PORT:-}" ] && [ -z "${BURNISH_NETWORK_PEER:-}" ]; then
    export BURNISH_NETWORK_PEER="0.0.0.0:${PEER_PORT}"
  fi
  if [ -n "${BURNISH_METRICS_PORT:-}" ] && [ -z "${BURNISH_NETWORK_METRICS:-}" ]; then
    export BURNISH_NETWORK_METRICS="0.0.0.0:${METRICS_PORT}"
  fi
  if [ -n "${BURNISH_HTTP_PORT:-}" ] && [ -z "${BURNISH_NETWORK_HTTP:-}" ]; then
    export BURNISH_NETWORK_HTTP="0.0.0.0:${HTTP_PORT}"
  fi
  if [ "${BURNISH_NO_CONSOLE:-0}" = "1" ]; then
    export BURNISH_CONSOLE_DIR="none"
  fi
  if [ -n "${BURNISH_SECURITY_ENABLED:-}" ] && [ -z "${BURNISH_HTTP_REQUIRE_AUTH:-}" ]; then
    export BURNISH_HTTP_REQUIRE_AUTH="${SECURITY_ENABLED}"
  fi
  exec "$BURNISH_BIN" serve "$NODE_CFG"
fi

mkdir -p "$DATA_DIR" "$TLS_DIR"
chmod 0700 "$TLS_DIR" 2>/dev/null || true

# 1. Generate internal CA + node certificate once unless user supplied custom TLS paths.
TLS_CERT="${BURNISH_TLS_CERT:-$TLS_DIR/node.pem}"
TLS_KEY="${BURNISH_TLS_KEY:-$TLS_DIR/node-key.pem}"
TLS_CA="${BURNISH_TLS_CA:-}"

if [ -z "${BURNISH_TLS_CERT:-}" ] && [ -z "${BURNISH_TLS_KEY:-}" ]; then
  if [ ! -f "$TLS_DIR/ca.pem" ] || [ ! -f "$TLS_DIR/node.pem" ] || [ ! -f "$TLS_DIR/node-key.pem" ]; then
    echo "[burnish] Initializing internal TLS certificates in $TLS_DIR..."
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -subj "/CN=burnish-standalone-ca" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -keyout "$TLS_DIR/ca-key.pem" -out "$TLS_DIR/ca.pem" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
      -addext "extendedKeyUsage=serverAuth,clientAuth" \
      -keyout "$TLS_DIR/node-key.pem" -out "$TLS_DIR/node.csr" 2>/dev/null
    openssl x509 -req -in "$TLS_DIR/node.csr" -CA "$TLS_DIR/ca.pem" -CAkey "$TLS_DIR/ca-key.pem" -CAcreateserial \
      -days 3650 -copy_extensions copyall -out "$TLS_DIR/node.pem" 2>/dev/null
    rm -f "$TLS_DIR/node.csr" "$TLS_DIR/ca-key.pem" "$TLS_DIR/ca.srl"
    chmod 0600 "$TLS_DIR/node-key.pem"
    chmod 0644 "$TLS_DIR/ca.pem" "$TLS_DIR/node.pem"
  fi
fi

EFFECTIVE_CONSOLE_DIR="none"
if [ "${BURNISH_NO_CONSOLE:-0}" != "1" ] && [ -f "$CONSOLE_DIR/index.html" ]; then
  EFFECTIVE_CONSOLE_DIR="$CONSOLE_DIR"
fi

# Auto-discover bundled Burnish tokenizer plugins (`libburnish_*.so`) unless caller
# explicitly set `BURNISH_TOKENIZER_PLUGINS` (use `none` to disable bundled plugins).
PLUGIN_DIR="${BURNISH_PLUGIN_DIR:-/usr/local/lib/burnish/plugins}"
EFFECTIVE_TOKENIZER_PLUGINS="${BURNISH_TOKENIZER_PLUGINS:-}"
if [ -z "${BURNISH_TOKENIZER_PLUGINS+x}" ] && [ -d "$PLUGIN_DIR" ]; then
  FOUND_PLUGINS=""
  for p in "$PLUGIN_DIR"/libburnish_*.so; do
    [ -f "$p" ] || continue
    if [ -n "$FOUND_PLUGINS" ]; then
      FOUND_PLUGINS="${FOUND_PLUGINS},${p}"
    else
      FOUND_PLUGINS="${p}"
    fi
  done
  EFFECTIVE_TOKENIZER_PLUGINS="$FOUND_PLUGINS"
fi

# 2. Generate clean infrastructure-only burnish.yaml once on first boot.
if [ ! -f "$NODE_CFG" ]; then
  Q_CLUSTER_NAME="$(yaml_quote_dq "BURNISH_CLUSTER_NAME" "$CLUSTER_NAME")"
  Q_DATA_DIR="$(yaml_quote_dq "BURNISH_DATA_DIR" "$DATA_DIR")"
  Q_MEMORY_LIMIT="$(yaml_quote_dq "BURNISH_MEMORY_LIMIT" "$MEMORY_LIMIT")"
  Q_DISK_LIMIT="$(yaml_quote_dq "BURNISH_DISK_LIMIT" "$DISK_LIMIT")"
  Q_TLS_CERT="$(yaml_quote_dq "BURNISH_TLS_CERT" "$TLS_CERT")"
  Q_TLS_KEY="$(yaml_quote_dq "BURNISH_TLS_KEY" "$TLS_KEY")"
  TLS_CA_LINE=""
  if [ -n "$TLS_CA" ]; then
    Q_TLS_CA="$(yaml_quote_dq "BURNISH_TLS_CA" "$TLS_CA")"
    TLS_CA_LINE="    ca: ${Q_TLS_CA}"$'\n'
  fi
  CONSOLE_YAML_LINE=""
  if [ "$EFFECTIVE_CONSOLE_DIR" != "none" ]; then
    Q_CONSOLE_DIR="$(yaml_quote_dq "BURNISH_CONSOLE_DIR" "$EFFECTIVE_CONSOLE_DIR")"
    CONSOLE_YAML_LINE="  http_console_dir: ${Q_CONSOLE_DIR}"$'\n'
  fi
  PLUGINS_YAML_BLOCK=""
  if [ -n "$EFFECTIVE_TOKENIZER_PLUGINS" ] && [ "$EFFECTIVE_TOKENIZER_PLUGINS" != "none" ] && [ "$EFFECTIVE_TOKENIZER_PLUGINS" != "off" ]; then
    PLUGINS_YAML_BLOCK="tokenizer_plugins:"$'\n'
    IFS=',' read -r -a _tok_arr <<< "$EFFECTIVE_TOKENIZER_PLUGINS"
    for _tp in "${_tok_arr[@]}"; do
      _tp="${_tp#"${_tp%%[![:space:]]*}"}"
      _tp="${_tp%"${_tp##*[![:space:]]}"}"
      [ -n "$_tp" ] || continue
      Q_TP="$(yaml_quote_dq "BURNISH_TOKENIZER_PLUGINS" "$_tp")"
      PLUGINS_YAML_BLOCK="${PLUGINS_YAML_BLOCK}  - ${Q_TP}"$'\n'
    done
  fi
  cat > "$NODE_CFG.tmp" <<EOF
cluster:
  name: ${Q_CLUSTER_NAME}

node:
  id: "${NODE_ID}"
  data_dir: ${Q_DATA_DIR}

network:
  native: "0.0.0.0:${NATIVE_PORT}"
  peer: "0.0.0.0:${PEER_PORT}"
  metrics: "0.0.0.0:${METRICS_PORT}"
  http: "0.0.0.0:${HTTP_PORT}"
  http_workers: ${CPU_WORKERS}
  http_require_auth: ${SECURITY_ENABLED}
${CONSOLE_YAML_LINE}
resources:
  cpu_workers: ${CPU_WORKERS}
  memory_limit: ${Q_MEMORY_LIMIT}
  disk_limit: ${Q_DISK_LIMIT}

security:
  enabled: ${SECURITY_ENABLED}
  tls:
    cert: ${Q_TLS_CERT}
    key: ${Q_TLS_KEY}
${TLS_CA_LINE}
logging:
  slow_query_ms: 500
  slow_write_ms: 500
  redact_sensitive: true
${PLUGINS_YAML_BLOCK}
EOF
  mv -f "$NODE_CFG.tmp" "$NODE_CFG"
  echo "[burnish] Generated infrastructure config at $NODE_CFG (empty cluster; manage collections via Console or /v1/collections)."
fi

# 3. Export canonical `BURNISH_*` overrides so restarts with an existing auto-generated
#    `$NODE_CFG` honor updated port/auth/TLS/console env vars without overwriting any
#    canonical `BURNISH_NETWORK_*` / `BURNISH_HTTP_*` env var set directly by the caller.
export BURNISH_NETWORK_NATIVE="${BURNISH_NETWORK_NATIVE:-0.0.0.0:${NATIVE_PORT}}"
export BURNISH_NETWORK_PEER="${BURNISH_NETWORK_PEER:-0.0.0.0:${PEER_PORT}}"
export BURNISH_NETWORK_METRICS="${BURNISH_NETWORK_METRICS:-0.0.0.0:${METRICS_PORT}}"
export BURNISH_NETWORK_HTTP="${BURNISH_NETWORK_HTTP:-0.0.0.0:${HTTP_PORT}}"
export BURNISH_HTTP_WORKERS="${BURNISH_HTTP_WORKERS:-${CPU_WORKERS}}"
export BURNISH_HTTP_REQUIRE_AUTH="${BURNISH_HTTP_REQUIRE_AUTH:-${SECURITY_ENABLED}}"
export BURNISH_CONSOLE_DIR="${EFFECTIVE_CONSOLE_DIR}"
export BURNISH_SECURITY_ENABLED="${SECURITY_ENABLED}"
export BURNISH_TLS_CERT="${TLS_CERT}"
export BURNISH_TLS_KEY="${TLS_KEY}"
if [ -n "$TLS_CA" ]; then
  export BURNISH_TLS_CA="${TLS_CA}"
fi
if [ -n "$EFFECTIVE_TOKENIZER_PLUGINS" ]; then
  export BURNISH_TOKENIZER_PLUGINS="${EFFECTIVE_TOKENIZER_PLUGINS}"
fi

cat <<EOF

====================================================================
  Starting Burnish standalone node (in-process HTTP DirectHttpBridge)
  Admin Console : http://127.0.0.1:$HTTP_PORT/
  OpenAPI 3.1   : http://127.0.0.1:$HTTP_PORT/openapi.json
  HTTP API      : http://127.0.0.1:$HTTP_PORT/v1/collections
  Health        : http://127.0.0.1:$HTTP_PORT/readyz
  Metrics       : http://127.0.0.1:$METRICS_PORT/metrics
  IAM Auth      : $SECURITY_ENABLED (user: admin)
  Data Dir      : $DATA_DIR
  Plugins       : ${EFFECTIVE_TOKENIZER_PLUGINS:-none}
====================================================================
EOF

exec "$BURNISH_BIN" serve "$NODE_CFG"

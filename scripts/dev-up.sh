#!/usr/bin/env sh
# One-command local Burnish single-node + in-process HTTP Gateway + Playground launcher.
#
# Usage:
#   ./scripts/dev-up.sh [--profile quickstart|rag-acl] [--seed] [--http-port 8080] [--data-dir <path>] [--keep-data]
#
# Resolves `burnish` from ./zig-out/bin first, then installed PATH/prefix.
# Runs a single `burnish serve` process using in-process `DirectHttpBridge`
# (zero sidecar gateway process, zero loopback TLS hop) and stops cleanly on Ctrl+C / SIGTERM.

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

PROFILE="quickstart"
SEED=0
HTTP_PORT="8080"
NATIVE_PORT="18942"
PEER_PORT="18943"
METRICS_PORT="19100"
DATA_DIR=""
KEEP_DATA=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile)
      PROFILE="${2:?--profile requires quickstart or rag-acl}"
      shift 2
      ;;
    --seed)
      SEED=1
      shift
      ;;
    --http-port)
      HTTP_PORT="${2:?--http-port requires port}"
      shift 2
      ;;
    --native-port)
      NATIVE_PORT="${2:?--native-port requires port}"
      shift 2
      ;;
    --peer-port)
      PEER_PORT="${2:?--peer-port requires port}"
      shift 2
      ;;
    --metrics-port)
      METRICS_PORT="${2:?--metrics-port requires port}"
      shift 2
      ;;
    --data-dir)
      DATA_DIR="${2:?--data-dir requires path}"
      KEEP_DATA=1
      shift 2
      ;;
    --keep-data)
      KEEP_DATA=1
      shift
      ;;
    -h|--help)
      sed -n '2,10p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

case "$PROFILE" in
  quickstart)
    TEMPLATE_CFG="$REPO_ROOT/examples/quickstart/node.json"
    ;;
  rag-acl)
    TEMPLATE_CFG="$REPO_ROOT/examples/rag-acl/node.json"
    ;;
  *)
    echo "Unsupported --profile '$PROFILE' (expected quickstart or rag-acl)" >&2
    exit 2
    ;;
esac

if [ ! -f "$TEMPLATE_CFG" ]; then
  echo "Profile config not found: $TEMPLATE_CFG" >&2
  exit 1
fi

find_bin() {
  name="$1"
  if [ -x "$REPO_ROOT/zig-out/bin/$name" ]; then
    printf '%s\n' "$REPO_ROOT/zig-out/bin/$name"
  elif [ -x "$REPO_ROOT/bin/$name" ]; then
    printf '%s\n' "$REPO_ROOT/bin/$name"
  elif [ -x "$REPO_ROOT/../../bin/$name" ]; then
    printf '%s\n' "$REPO_ROOT/../../bin/$name"
  elif command -v "$name" >/dev/null 2>&1; then
    command -v "$name"
  else
    return 1
  fi
}

BURNISH_BIN="$(find_bin burnish || true)"

if [ -z "$BURNISH_BIN" ]; then
  if [ -f "$REPO_ROOT/build.zig" ] && command -v zig >/dev/null 2>&1; then
    echo "[dev-up] Binary not built yet — running 'zig build native-server -Doptimize=ReleaseFast'..." >&2
    (cd "$REPO_ROOT" && zig build native-server -Doptimize=ReleaseFast)
    BURNISH_BIN="$REPO_ROOT/zig-out/bin/burnish"
  else
    echo "Could not find 'burnish'. Build with 'zig build native-server' or install a release archive." >&2
    exit 1
  fi
fi

TLS_CERT="$REPO_ROOT/testdata/client-tls/localhost.pem"
TLS_KEY="$REPO_ROOT/testdata/client-tls/localhost-key.pem"
if [ ! -f "$TLS_CERT" ] || [ ! -f "$TLS_KEY" ]; then
  echo "Local dev TLS fixtures not found under $REPO_ROOT/testdata/client-tls/" >&2
  exit 1
fi

validate_port() {
  case "$2" in
    ''|*[!0-9]*) echo "Invalid $1: '$2' (expected integer 1..65535)" >&2; exit 2 ;;
  esac
  if [ "$2" -lt 1 ] || [ "$2" -gt 65535 ]; then
    echo "Invalid $1: '$2' (expected integer 1..65535)" >&2
    exit 2
  fi
}

validate_port "--http-port" "$HTTP_PORT"
validate_port "--native-port" "$NATIVE_PORT"
validate_port "--peer-port" "$PEER_PORT"
validate_port "--metrics-port" "$METRICS_PORT"

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/burnish-dev-up.XXXXXX")"
SERVER_PID=""
DRAIN_PID=""

cleanup() {
  trap - INT TERM EXIT
  if [ -n "$SERVER_PID" ]; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [ -n "$DRAIN_PID" ]; then
    wait "$DRAIN_PID" 2>/dev/null || true
  fi
  if [ "$KEEP_DATA" -eq 0 ]; then
    rm -rf "$WORK_TMP"
  else
    rm -f "$WORK_TMP/node.json" "$WORK_TMP/server.log" "$WORK_TMP/server.fifo"
    rmdir "$WORK_TMP" 2>/dev/null || true
  fi
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT

if [ -z "$DATA_DIR" ]; then
  DATA_DIR="$WORK_TMP/data"
fi
mkdir -p "$DATA_DIR"

RUNTIME_CFG="$WORK_TMP/node.json"
BRN_DATA_DIR="$DATA_DIR" \
BRN_TLS_CERT="$TLS_CERT" \
BRN_TLS_KEY="$TLS_KEY" \
BRN_PEER_PORT="$PEER_PORT" \
BRN_METRICS_PORT="$METRICS_PORT" \
BRN_NATIVE_PORT="$NATIVE_PORT" \
awk '
function json_escape(s,    out, i, c) {
  out = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "\\") out = out "\\\\"
    else if (c == "\"") out = out "\\\""
    else if (c == "\t") out = out "\\t"
    else if (c == "\r") out = out "\\r"
    else if (c == "\n") out = out "\\n"
    else out = out c
  }
  return out
}
function replace_lit(line, needle, repl,    pos) {
  pos = index(line, needle)
  if (pos > 0) {
    return substr(line, 1, pos - 1) repl substr(line, pos + length(needle))
  }
  return line
}
BEGIN {
  d = "\"" json_escape(ENVIRON["BRN_DATA_DIR"]) "\""
  c = "\"" json_escape(ENVIRON["BRN_TLS_CERT"]) "\""
  k = "\"" json_escape(ENVIRON["BRN_TLS_KEY"]) "\""
  pp = "\"port\": " ENVIRON["BRN_PEER_PORT"]
  mp = "\"port\": " ENVIRON["BRN_METRICS_PORT"]
  np = "\"port\": " ENVIRON["BRN_NATIVE_PORT"]
  creds_depth = 0
}
function count_brackets(s,    i, ch, delta) {
  delta = 0
  for (i = 1; i <= length(s); i++) {
    ch = substr(s, i, 1)
    if (ch == "[") delta++
    else if (ch == "]") delta--
  }
  return delta
}
{
  # Loopback-only local dev launcher runs unauthenticated Playground/HTTP on 127.0.0.1.
  if (creds_depth > 0) {
    creds_depth += count_brackets($0)
    next
  }
  if ($0 ~ /^[[:space:]]*"credentials"[[:space:]]*:[[:space:]]*\[/) {
    print "  \"credentials\": [],"
    creds_depth = count_brackets($0)
    next
  }
  $0 = replace_lit($0, "\".work/quickstart-node\"", d)
  $0 = replace_lit($0, "\".work/rag-acl-node\"", d)
  if (index($0, "\"port\": 18943")) {
    $0 = replace_lit($0, "\"port\": 18943", pp)
  } else if (index($0, "\"port\": 19100")) {
    $0 = replace_lit($0, "\"port\": 19100", mp)
  } else if (index($0, "\"port\": 18942")) {
    $0 = replace_lit($0, "\"port\": 18942", np)
  }
  $0 = replace_lit($0, "\"testdata/client-tls/localhost.pem\"", c)
  $0 = replace_lit($0, "\"testdata/client-tls/localhost-key.pem\"", k)
  print
}
' "$TEMPLATE_CFG" > "$RUNTIME_CFG"

FIFO="$WORK_TMP/server.fifo"
mkfifo "$FIFO"

echo "[dev-up] Starting single-process burnish ($PROFILE) on http=127.0.0.1:$HTTP_PORT native=127.0.0.1:$NATIVE_PORT metrics=127.0.0.1:$METRICS_PORT..."
BURNISH_NETWORK_HTTP="127.0.0.1:$HTTP_PORT" \
BURNISH_HTTP_WORKERS="2" \
BURNISH_CONSOLE_DIR="none" \
  "$BURNISH_BIN" serve "$RUNTIME_CFG" >"$FIFO" 2>&1 &
SERVER_PID=$!

READY=0
exec 3<"$FIFO"
while IFS= read -r line <&3; do
  printf '%s\n' "$line" >>"$WORK_TMP/server.log"
  case "$line" in
    *"ready node=1"*"http="*)
      READY=1
      break
      ;;
  esac
done

if [ "$READY" -ne 1 ]; then
  exec 3<&-
  echo "[dev-up] burnish exited unexpectedly before becoming ready:" >&2
  cat "$WORK_TMP/server.log" >&2
  exit 1
fi

# Keep draining server output into server.log so burnish never blocks on the FIFO.
cat <&3 >>"$WORK_TMP/server.log" &
DRAIN_PID=$!
exec 3<&-

if [ "$SEED" -eq 1 ]; then
  if [ "$PROFILE" = "rag-acl" ] && command -v node >/dev/null 2>&1; then
    node "$REPO_ROOT/examples/rag-acl/demo.mjs" --seed-only --url "http://127.0.0.1:$HTTP_PORT"
  elif [ "$PROFILE" = "quickstart" ] && command -v curl >/dev/null 2>&1; then
    curl -fsS -X POST "http://127.0.0.1:$HTTP_PORT/v1/bulk" \
      -H 'Content-Type: application/json' \
      -d '{"kinds":["author","article"],"items":[{"op":"put","kind":"author","key":"ada","fields":{"name":"Ada Lovelace","rating":98}},{"op":"put","kind":"article","key":"art-1","fields":{"title":"burnish distributed search engine","views":500},"references":{"by_author":[{"kind":"author","key":"ada"}]}}]}' >/dev/null
    echo "[dev-up] Seeded quickstart author/article sample docs."
  fi
fi

cat <<EOF

Burnish local stack is ready! (single process)
  Profile    : $PROFILE
  Playground : http://127.0.0.1:$HTTP_PORT/
  HTTP API   : http://127.0.0.1:$HTTP_PORT/v1/search
  Native TLS : 127.0.0.1:$NATIVE_PORT
  Metrics    : http://127.0.0.1:$METRICS_PORT/metrics
  Data dir   : $DATA_DIR

Next steps:
  - MCP server : BURNISH_HTTP_URL=http://127.0.0.1:$HTTP_PORT node $REPO_ROOT/tools/mcp/burnish-mcp.mjs
  - ACL demo   : BURNISH_HTTP_URL=http://127.0.0.1:$HTTP_PORT node $REPO_ROOT/examples/rag-acl/demo.mjs
  - Stop stack : Ctrl+C
EOF

wait "$SERVER_PID"

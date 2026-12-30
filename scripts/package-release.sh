#!/usr/bin/env sh
# Package prebuilt Burnish release artifacts (`burnish`, `burnish-http`,
# `libburnish_client`, bundled `bmo-ko` tokenizer plugin, Admin Console SPA,
# MCP server, Quickstart/RAG-ACL demos, headers, and licenses).
#
# Supported targets:
#   - darwin-arm64  (macOS Apple Silicon)
#   - linux-x86_64  (Linux x86_64)
#   - linux-arm64   (Linux aarch64)
#
# Usage:
#   ./scripts/package-release.sh [--version 0.2.4] [--target darwin-arm64] [--out-dir dist]
#                                [--skip-build] [--skip-ui] [--skip-bmo-ko]

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

VERSION=""
TARGET=""
OUT_DIR="$REPO_ROOT/dist"
SKIP_BUILD=0
SKIP_UI=0
SKIP_BMO_KO=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2:?--version requires value}"
      shift 2
      ;;
    --target)
      TARGET="${2:?--target requires value}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires path}"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --skip-ui)
      SKIP_UI=1
      shift
      ;;
    --skip-bmo-ko)
      SKIP_BMO_KO=1
      shift
      ;;
    -h|--help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$VERSION" ]; then
  VERSION="$(sed -n 's/^[[:space:]]*\.version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO_ROOT/build.zig.zon" | head -n 1)"
fi
VERSION="${VERSION#v}"
if [ -z "$VERSION" ]; then
  echo "Could not determine Burnish version from build.zig.zon (pass --version)." >&2
  exit 1
fi

detect_host_target() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"
  case "$os_raw" in
    Darwin) os_tag="darwin" ;;
    Linux)  os_tag="linux" ;;
    *) echo "Unsupported OS: $os_raw" >&2; exit 1 ;;
  esac
  case "$arch_raw" in
    arm64|aarch64) arch_tag="arm64" ;;
    x86_64|amd64)  arch_tag="x86_64" ;;
    *) echo "Unsupported arch: $arch_raw" >&2; exit 1 ;;
  esac
  printf '%s-%s\n' "$os_tag" "$arch_tag"
}

if [ -z "$TARGET" ]; then
  TARGET="$(detect_host_target)"
fi

case "$TARGET" in
  darwin-arm64)
    ZIG_TARGET="aarch64-macos"
    LIB_EXT="dylib"
    ;;
  linux-x86_64)
    ZIG_TARGET="x86_64-linux-gnu"
    LIB_EXT="so"
    ;;
  linux-arm64)
    ZIG_TARGET="aarch64-linux-gnu"
    LIB_EXT="so"
    ;;
  *)
    echo "Unsupported --target '$TARGET' (expected darwin-arm64, linux-x86_64, or linux-arm64)" >&2
    exit 2
    ;;
esac

HOST_TARGET="$(detect_host_target)"

if [ "$SKIP_BUILD" -eq 0 ]; then
  if [ "$TARGET" = "$HOST_TARGET" ]; then
    (cd "$REPO_ROOT" && zig build -Doptimize=ReleaseFast -Dstrip=true)
    if [ "$SKIP_BMO_KO" -eq 0 ] && [ -f "$REPO_ROOT/plugins/bmo-ko/build.zig" ]; then
      echo "[package] Building bundled bmo-ko tokenizer plugin..."
      (cd "$REPO_ROOT/plugins/bmo-ko" && zig build -Doptimize=ReleaseFast)
    fi
  else
    echo "[package] Cross-building target=$ZIG_TARGET (requires target OpenSSL 3 pkg-config sysroot)..."
    (cd "$REPO_ROOT" && zig build -Doptimize=ReleaseFast -Dstrip=true -Dtarget="$ZIG_TARGET")
    if [ "$SKIP_BMO_KO" -eq 0 ] && [ -f "$REPO_ROOT/plugins/bmo-ko/build.zig" ]; then
      (cd "$REPO_ROOT/plugins/bmo-ko" && zig build -Doptimize=ReleaseFast -Dtarget="$ZIG_TARGET")
    fi
  fi
fi

if [ "$SKIP_BUILD" -eq 0 ] && [ "$SKIP_UI" -eq 0 ] && [ -f "$REPO_ROOT/ui/package.json" ]; then
  if command -v npm >/dev/null 2>&1; then
    echo "[package] Building Admin Console UI (ui/dist)..."
    (cd "$REPO_ROOT/ui" && npm ci --no-audit --no-fund && npm run build)
  else
    echo "[package] WARNING: npm not found; skipping Admin Console UI build (pass --skip-ui to silence)." >&2
  fi
fi

ZIG_OUT="$REPO_ROOT/zig-out"
for req in \
  "$ZIG_OUT/bin/burnish" \
  "$ZIG_OUT/bin/burnish-http" \
  "$ZIG_OUT/lib/libburnish_client.$LIB_EXT" \
  "$ZIG_OUT/include/burnish_client.h" \
  "$ZIG_OUT/share/licenses/burnish/LICENSE" \
  "$ZIG_OUT/share/licenses/burnish/THIRD_PARTY_NOTICES.md"
do
  if [ ! -f "$req" ]; then
    echo "Missing build artifact: $req" >&2
    exit 1
  fi
done

STAGE_PARENT="$(mktemp -d "${TMPDIR:-/tmp}/burnish-pkg.XXXXXX")"
cleanup() {
  trap - INT TERM EXIT
  rm -rf "$STAGE_PARENT"
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT

PKG_NAME="burnish-${VERSION}-${TARGET}"
STAGE="$STAGE_PARENT/$PKG_NAME"
mkdir -p \
  "$STAGE/bin" \
  "$STAGE/lib" \
  "$STAGE/include" \
  "$STAGE/share/licenses" \
  "$STAGE/scripts" \
  "$STAGE/tools/mcp" \
  "$STAGE/examples/quickstart" \
  "$STAGE/examples/rag-acl" \
  "$STAGE/testdata/client-tls" \
  "$STAGE/docs"

cp "$ZIG_OUT/bin/burnish" "$STAGE/bin/"
cp "$ZIG_OUT/bin/burnish-http" "$STAGE/bin/"
cp "$ZIG_OUT/lib/libburnish_client.$LIB_EXT" "$STAGE/lib/"
cp "$ZIG_OUT/include/burnish_client.h" "$STAGE/include/"
[ -f "$ZIG_OUT/include/burnish_plugin.h" ] && cp "$ZIG_OUT/include/burnish_plugin.h" "$STAGE/include/"
[ -f "$ZIG_OUT/include/wimble_tokenizer_plugin.h" ] && cp "$ZIG_OUT/include/wimble_tokenizer_plugin.h" "$STAGE/include/"
cp -R "$ZIG_OUT/share/licenses/burnish" "$STAGE/share/licenses/burnish"

BMO_OUT="$REPO_ROOT/plugins/bmo-ko/zig-out/lib"
if [ "$SKIP_BMO_KO" -eq 0 ] && [ -f "$BMO_OUT/libburnish_bmo_ko.$LIB_EXT" ] && [ -f "$BMO_OUT/libbmo.$LIB_EXT" ]; then
  mkdir -p "$STAGE/lib/burnish/plugins"
  cp "$BMO_OUT/libburnish_bmo_ko.$LIB_EXT" "$BMO_OUT/libbmo.$LIB_EXT" "$STAGE/lib/burnish/plugins/"
fi

if [ "$SKIP_UI" -eq 0 ] && [ -d "$REPO_ROOT/ui/dist" ]; then
  mkdir -p "$STAGE/share/burnish"
  cp -R "$REPO_ROOT/ui/dist" "$STAGE/share/burnish/console"
fi
cp "$REPO_ROOT/scripts/dev-up.sh" "$REPO_ROOT/scripts/install.sh" "$STAGE/scripts/"
cp "$REPO_ROOT/tools/mcp/burnish-mcp.mjs" "$REPO_ROOT/tools/mcp/package.json" "$REPO_ROOT/tools/mcp/README.md" "$STAGE/tools/mcp/"
cp "$REPO_ROOT/examples/quickstart/node.json" "$STAGE/examples/quickstart/"
cp "$REPO_ROOT/examples/rag-acl/node.json" "$REPO_ROOT/examples/rag-acl/demo.mjs" "$STAGE/examples/rag-acl/"
cp "$REPO_ROOT/testdata/client-tls/localhost.pem" "$REPO_ROOT/testdata/client-tls/localhost-key.pem" "$STAGE/testdata/client-tls/"
cp "$REPO_ROOT/docs/QUICKSTART.md" "$REPO_ROOT/docs/RUN.md" "$STAGE/docs/"
chmod +x "$STAGE/bin/burnish" "$STAGE/bin/burnish-http" "$STAGE/scripts/dev-up.sh" "$STAGE/scripts/install.sh" "$STAGE/tools/mcp/burnish-mcp.mjs" "$STAGE/examples/rag-acl/demo.mjs"

mkdir -p "$OUT_DIR"
ARCHIVE="$OUT_DIR/${PKG_NAME}.tar.gz"
tar -C "$STAGE_PARENT" -czf "$ARCHIVE" "$PKG_NAME"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$(dirname -- "$1")" && sha256sum "$(basename -- "$1")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$(dirname -- "$1")" && shasum -a 256 "$(basename -- "$1")")
  else
    echo "Neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

SUM_FILE="$OUT_DIR/${PKG_NAME}.tar.gz.sha256"
sha256_file "$ARCHIVE" > "$SUM_FILE"

echo "Packaged: $ARCHIVE"
cat "$SUM_FILE"

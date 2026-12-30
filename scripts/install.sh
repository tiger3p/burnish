#!/usr/bin/env sh
# Install prebuilt Burnish binaries (`burnish`, `burnish-http`, `burnish-mcp`,
# `libburnish_client`, bundled `bmo-ko` plugin, Admin Console SPA, headers, and licenses).
#
# Supported platforms:
#   - macOS arm64  (darwin-arm64)
#   - Linux x86_64 (linux-x86_64)
#   - Linux arm64  (linux-arm64)
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/tiger3p/burnish/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/tiger3p/burnish/main/scripts/install.sh | sh -s -- --version 0.2.5
#   ./scripts/install.sh --from-archive dist/burnish-0.2.5-darwin-arm64.tar.gz --prefix ~/.local
#
# Options:
#   --prefix <dir>          Install prefix (default: $HOME/.local)
#   --version <ver>         Release version (default: latest GitHub Release)
#   --repo <owner/name>     GitHub repository (default: tiger3p/burnish)
#   --base-url <url>        Base download URL override (default: GitHub Release download URL)
#   --from-archive <path>   Install from a local .tar.gz archive (verifies sibling .sha256 if present)
#   --sha256 <hex>          Expected SHA-256 digest (optional override)

set -eu

PREFIX="${BURNISH_PREFIX:-$HOME/.local}"
REPO="${BURNISH_GITHUB_REPO:-tiger3p/burnish}"
VERSION="${BURNISH_VERSION:-latest}"
BASE_URL="${BURNISH_RELEASE_URL:-}"
FROM_ARCHIVE=""
EXPECTED_SHA256=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      PREFIX="${2:?--prefix requires path}"
      shift 2
      ;;
    --version)
      VERSION="${2:?--version requires value}"
      shift 2
      ;;
    --repo)
      REPO="${2:?--repo requires owner/name}"
      shift 2
      ;;
    --base-url)
      BASE_URL="${2:?--base-url requires url}"
      shift 2
      ;;
    --from-archive)
      FROM_ARCHIVE="${2:?--from-archive requires path}"
      shift 2
      ;;
    --sha256)
      EXPECTED_SHA256="${2:?--sha256 requires hex}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,23p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

detect_target() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"
  case "$os_raw" in
    Darwin) os_tag="darwin" ;;
    Linux)  os_tag="linux" ;;
    *) echo "Unsupported OS: $os_raw (supported: macOS arm64, Linux x86_64/arm64)" >&2; exit 1 ;;
  esac
  case "$arch_raw" in
    arm64|aarch64) arch_tag="arm64" ;;
    x86_64|amd64)  arch_tag="x86_64" ;;
    *) echo "Unsupported architecture: $arch_raw (supported: arm64, x86_64)" >&2; exit 1 ;;
  esac
  target="${os_tag}-${arch_tag}"
  case "$target" in
    darwin-arm64|linux-x86_64|linux-arm64) printf '%s\n' "$target" ;;
    *) echo "Unsupported platform '$target' (supported: darwin-arm64, linux-x86_64, linux-arm64)" >&2; exit 1 ;;
  esac
}

resolve_latest_version() {
  # Follow GitHub's canonical `/releases/latest` HTTP redirect first (zero API rate-limit),
  # then fall back to the REST API if needed.
  eff_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
  case "$eff_url" in
    */releases/tag/v*)
      ver="${eff_url##*/releases/tag/v}"
      ver="${ver%%[?#]*}"
      if [ -n "$ver" ]; then
        printf '%s\n' "$ver"
        return 0
      fi
      ;;
    */releases/tag/*)
      ver="${eff_url##*/releases/tag/}"
      ver="${ver%%[?#]*}"
      if [ -n "$ver" ]; then
        printf '%s\n' "$ver"
        return 0
      fi
      ;;
  esac
  api_tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  api_tag="${api_tag#v}"
  if [ -n "$api_tag" ]; then
    printf '%s\n' "$api_tag"
    return 0
  fi
  echo "Could not resolve latest Burnish release from https://github.com/${REPO}/releases (pass --version <ver>)." >&2
  exit 1
}

compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Neither sha256sum nor shasum found for archive verification." >&2
    exit 1
  fi
}

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/burnish-install.XXXXXX")"
cleanup() {
  trap - INT TERM EXIT
  rm -rf "$WORK_DIR"
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT

TARGET="$(detect_target)"
ARCHIVE_PATH=""
SHA_PATH=""
MUST_VERIFY=0
if [ -n "$EXPECTED_SHA256" ]; then
  MUST_VERIFY=1
fi

if [ -n "$FROM_ARCHIVE" ]; then
  if [ ! -f "$FROM_ARCHIVE" ]; then
    echo "Archive not found: $FROM_ARCHIVE" >&2
    exit 1
  fi
  ARCHIVE_PATH="$FROM_ARCHIVE"
  if [ -z "$EXPECTED_SHA256" ] && [ -f "${FROM_ARCHIVE}.sha256" ]; then
    SHA_PATH="${FROM_ARCHIVE}.sha256"
    MUST_VERIFY=1
  fi
else
  if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ]; then
    VERSION="$(resolve_latest_version)"
  else
    VERSION="${VERSION#v}"
  fi
  if [ -z "$BASE_URL" ]; then
    BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"
  fi
  MUST_VERIFY=1
  ARCHIVE_NAME="burnish-${VERSION}-${TARGET}.tar.gz"
  ARCHIVE_PATH="$WORK_DIR/$ARCHIVE_NAME"
  SHA_PATH="$WORK_DIR/${ARCHIVE_NAME}.sha256"
  echo "[install] Downloading ${BASE_URL%/}/${ARCHIVE_NAME}..."
  curl -fsSL "${BASE_URL%/}/${ARCHIVE_NAME}" -o "$ARCHIVE_PATH"
  if [ -z "$EXPECTED_SHA256" ]; then
    curl -fsSL "${BASE_URL%/}/${ARCHIVE_NAME}.sha256" -o "$SHA_PATH"
  fi
fi

if [ -z "$EXPECTED_SHA256" ] && [ -n "$SHA_PATH" ]; then
  EXPECTED_SHA256="$(awk 'NR==1 { print $1; exit }' "$SHA_PATH")"
fi

if [ "$MUST_VERIFY" -eq 1 ]; then
  EXPECTED_SHA256="$(printf '%s' "$EXPECTED_SHA256" | tr 'A-F' 'a-f')"
  case "$EXPECTED_SHA256" in
    *[!0-9a-f]*|'')
      echo "Invalid or empty SHA-256 digest (fail-closed): '$EXPECTED_SHA256'" >&2
      exit 1
      ;;
  esac
  if [ "${#EXPECTED_SHA256}" -ne 64 ]; then
    echo "Malformed SHA-256 digest length (${#EXPECTED_SHA256}, expected 64): '$EXPECTED_SHA256'" >&2
    exit 1
  fi
  ACTUAL_SHA256="$(compute_sha256 "$ARCHIVE_PATH" | tr 'A-F' 'a-f')"
  if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
    echo "SHA-256 mismatch for $ARCHIVE_PATH!" >&2
    echo "  expected: $EXPECTED_SHA256" >&2
    echo "  actual  : $ACTUAL_SHA256" >&2
    exit 1
  fi
  echo "[install] Verified SHA-256 ($ACTUAL_SHA256)"
fi

EXTRACT_DIR="$WORK_DIR/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

PKG_ROOT=""
for d in "$EXTRACT_DIR"/*; do
  if [ -d "$d" ]; then
    PKG_ROOT="$d"
    break
  fi
done
if [ -z "$PKG_ROOT" ] || [ ! -x "$PKG_ROOT/bin/burnish" ]; then
  echo "Invalid Burnish release archive layout." >&2
  exit 1
fi

mkdir -p "$PREFIX"
PREFIX="$(CDPATH= cd -- "$PREFIX" && pwd)"
SHARE_DIR="$PREFIX/share/burnish"
LICENSE_DIR="$PREFIX/share/licenses/burnish"
mkdir -p "$PREFIX/bin" "$PREFIX/lib" "$PREFIX/include" "$SHARE_DIR" "$PREFIX/share/licenses"

cp "$PKG_ROOT/bin/burnish" "$PREFIX/bin/burnish"
cp "$PKG_ROOT/bin/burnish-http" "$PREFIX/bin/burnish-http"
cp "$PKG_ROOT/lib/"libburnish_client.* "$PREFIX/lib/"
if [ -d "$PKG_ROOT/lib/burnish/plugins" ]; then
  rm -rf "$PREFIX/lib/burnish/plugins"
  mkdir -p "$PREFIX/lib/burnish"
  cp -R "$PKG_ROOT/lib/burnish/plugins" "$PREFIX/lib/burnish/plugins"
fi
cp "$PKG_ROOT/include/burnish_client.h" "$PREFIX/include/burnish_client.h"
[ -f "$PKG_ROOT/include/burnish_plugin.h" ] && cp "$PKG_ROOT/include/burnish_plugin.h" "$PREFIX/include/burnish_plugin.h"
[ -f "$PKG_ROOT/include/wimble_tokenizer_plugin.h" ] && cp "$PKG_ROOT/include/wimble_tokenizer_plugin.h" "$PREFIX/include/wimble_tokenizer_plugin.h"

rm -rf "$SHARE_DIR/console" "$SHARE_DIR/tools" "$SHARE_DIR/examples" "$SHARE_DIR/scripts" "$SHARE_DIR/testdata" "$SHARE_DIR/docs" "$LICENSE_DIR"
if [ -d "$PKG_ROOT/share/burnish/console" ]; then
  cp -R "$PKG_ROOT/share/burnish/console" "$SHARE_DIR/console"
fi
[ -d "$PKG_ROOT/tools" ] && cp -R "$PKG_ROOT/tools" "$SHARE_DIR/tools"
[ -d "$PKG_ROOT/examples" ] && cp -R "$PKG_ROOT/examples" "$SHARE_DIR/examples"
[ -d "$PKG_ROOT/scripts" ] && cp -R "$PKG_ROOT/scripts" "$SHARE_DIR/scripts"
[ -d "$PKG_ROOT/testdata" ] && cp -R "$PKG_ROOT/testdata" "$SHARE_DIR/testdata"
[ -d "$PKG_ROOT/docs" ] && cp -R "$PKG_ROOT/docs" "$SHARE_DIR/docs"
if [ -d "$PKG_ROOT/share/licenses/burnish" ]; then
  cp -R "$PKG_ROOT/share/licenses/burnish" "$LICENSE_DIR"
elif [ -d "$PKG_ROOT/licenses" ]; then
  cp -R "$PKG_ROOT/licenses" "$LICENSE_DIR"
fi

# Create relocatable, injection-safe thin wrappers in $PREFIX/bin
cat > "$PREFIX/bin/burnish-mcp" <<'EOF'
#!/usr/bin/env sh
BIN_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec node "$BIN_DIR/../share/burnish/tools/mcp/burnish-mcp.mjs" "$@"
EOF
cat > "$PREFIX/bin/burnish-dev-up" <<'EOF'
#!/usr/bin/env sh
BIN_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PATH="$BIN_DIR:$PATH"
export PATH
exec "$BIN_DIR/../share/burnish/scripts/dev-up.sh" "$@"
EOF
chmod +x "$PREFIX/bin/burnish" "$PREFIX/bin/burnish-http" "$PREFIX/bin/burnish-mcp" "$PREFIX/bin/burnish-dev-up"

cat <<EOF

Installed Burnish ($TARGET) into $PREFIX:
  - $PREFIX/bin/burnish
  - $PREFIX/bin/burnish-http
  - $PREFIX/bin/burnish-mcp
  - $PREFIX/lib/libburnish_client.*
  - $PREFIX/include/burnish_client.h
  - $SHARE_DIR/{console,tools,examples,docs}
  - $LICENSE_DIR/

Ensure '$PREFIX/bin' is on your PATH, then start a local node + REST API + Admin Console:
  burnish up
EOF
if [ "$TARGET" = "darwin-arm64" ] && [ ! -f "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib" ]; then
  echo ""
  echo "Note: macOS prebuilt binaries require OpenSSL 3 (brew install openssl@3)."
fi

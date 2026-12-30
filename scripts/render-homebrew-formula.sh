#!/usr/bin/env sh
# Render a deterministic Homebrew formula (`Formula/burnish.rb`) from verified
# release SHA-256 digests (`darwin-arm64`, `linux-x86_64`, `linux-arm64`).
#
# Usage:
#   ./scripts/render-homebrew-formula.sh \
#     --version 0.2.2 \
#     --darwin-arm64-sha256 <hex> \
#     --linux-x86_64-sha256 <hex> \
#     --linux-arm64-sha256 <hex> \
#     [--repo tiger3p/burnish] \
#     [--output Formula/burnish.rb]

set -eu

VERSION=""
REPO="tiger3p/burnish"
SHA_DARWIN_ARM64=""
SHA_LINUX_X86_64=""
SHA_LINUX_ARM64=""
OUTPUT=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2:?--version requires value}"
      shift 2
      ;;
    --repo)
      REPO="${2:?--repo requires owner/name}"
      shift 2
      ;;
    --darwin-arm64-sha256)
      SHA_DARWIN_ARM64="${2:?--darwin-arm64-sha256 requires hex}"
      shift 2
      ;;
    --linux-x86_64-sha256)
      SHA_LINUX_X86_64="${2:?--linux-x86_64-sha256 requires hex}"
      shift 2
      ;;
    --linux-arm64-sha256)
      SHA_LINUX_ARM64="${2:?--linux-arm64-sha256 requires hex}"
      shift 2
      ;;
    --output)
      OUTPUT="${2:?--output requires path}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

VERSION="${VERSION#v}"
if [ -z "$VERSION" ]; then
  echo "--version is required" >&2
  exit 2
fi

check_sha() {
  name="$1"
  val="$(printf '%s' "$2" | tr 'A-F' 'a-f')"
  case "$val" in
    *[!0-9a-f]*|'')
      echo "Invalid $name: '$val'" >&2
      exit 1
      ;;
  esac
  if [ "${#val}" -ne 64 ]; then
    echo "Invalid $name length (${#val}, expected 64)" >&2
    exit 1
  fi
  printf '%s' "$val"
}

SHA_DARWIN_ARM64="$(check_sha --darwin-arm64-sha256 "$SHA_DARWIN_ARM64")"
SHA_LINUX_X86_64="$(check_sha --linux-x86_64-sha256 "$SHA_LINUX_X86_64")"
SHA_LINUX_ARM64="$(check_sha --linux-arm64-sha256 "$SHA_LINUX_ARM64")"

render() {
  cat <<EOF
class Burnish < Formula
  desc "Distributed Multi-Raft search, vector, and dynamic relational join engine"
  homepage "https://github.com/${REPO}"
  version "${VERSION}"
  license "PolyForm-Shield-1.0.0"

  depends_on "openssl@3"

  on_macos do
    on_arm do
      url "https://github.com/${REPO}/releases/download/v${VERSION}/burnish-${VERSION}-darwin-arm64.tar.gz"
      sha256 "${SHA_DARWIN_ARM64}"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/${REPO}/releases/download/v${VERSION}/burnish-${VERSION}-linux-x86_64.tar.gz"
      sha256 "${SHA_LINUX_X86_64}"
    end
    on_arm do
      url "https://github.com/${REPO}/releases/download/v${VERSION}/burnish-${VERSION}-linux-arm64.tar.gz"
      sha256 "${SHA_LINUX_ARM64}"
    end
  end

  def install
    bin.install "bin/burnish", "bin/burnish-http"
    lib.install Dir["lib/libburnish_client.*"]
    if Dir.exist?("lib/burnish/plugins")
      (lib/"burnish/plugins").install Dir["lib/burnish/plugins/*"]
    end
    include.install Dir["include/*.h"]

    pkgshare.install "share/burnish/console" if Dir.exist?("share/burnish/console")
    pkgshare.install "tools" if Dir.exist?("tools")
    pkgshare.install "examples" if Dir.exist?("examples")
    pkgshare.install "docs" if Dir.exist?("docs")
    if Dir.exist?("share/licenses/burnish")
      (share/"licenses/burnish").install Dir["share/licenses/burnish/*"]
    end

    if (pkgshare/"tools/mcp/burnish-mcp.mjs").exist?
      (bin/"burnish-mcp").write <<~SH
        #!/usr/bin/env sh
        exec node "#{pkgshare}/tools/mcp/burnish-mcp.mjs" "\$@"
      SH
      chmod 0755, bin/"burnish-mcp"
    end
  end

  def post_install
    (var/"burnish").mkpath
    (var/"log").mkpath
  end

  service do
    run [opt_bin/"burnish", "up", var/"burnish"]
    keep_alive true
    working_dir var/"burnish"
    log_path var/"log/burnish.log"
    error_log_path var/"log/burnish.log"
  end

  test do
    info = shell_output("#{bin}/burnish build-info")
    assert_match "zig_version", info
    system "#{bin}/burnish", "up", testpath/"db", "--prepare-only"
    assert_predicate testpath/"db/burnish.yaml", :exist?
    assert_predicate testpath/"db/client.json", :exist?
    assert_predicate testpath/"db/tls/node-key.pem", :exist?
  end
end
EOF
}

if [ -n "$OUTPUT" ]; then
  mkdir -p "$(dirname -- "$OUTPUT")"
  render > "$OUTPUT"
else
  render
fi

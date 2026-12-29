# Isolated Linux verification container for Burnish (`ZS-300` / `[GA-LINUX-0]`).
# Provides pinned Zig toolchain (cryptographically verified via minisign),
# OpenSSL 3 (`libssl-dev` + `pkg-config`, plus optional `amd64` multiarch headers
# for native-speed `x86_64-linux-gnu` cross-compile checks), Python 3, Node.js 22.17.0,
# and `iproute2`/`iptables` for Linux kernel & Chaos verification.
FROM ubuntu:24.04

ARG TARGETARCH
ARG ZIG_VERSION=0.17.1
ARG ZIG_MINISIGN_PUBKEY="RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U"
ARG NODE_VERSION=22.17.0
ARG NODE_SHA256_ARM64=140aee84be6774f5fb3f404be72adbe8420b523f824de82daeb5ab218dab7b18
ARG NODE_SHA256_AMD64=325c0f1261e0c61bcae369a1274028e9cfb7ab7949c05512c5b1e630f7e80e12

ENV DEBIAN_FRONTEND=noninteractive

# Base toolchain, OpenSSL 3, Python 3, networking Chaos utilities, and minisign.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      xz-utils \
      pkg-config \
      libssl-dev \
      python3 \
      iproute2 \
      iptables \
      build-essential \
      file \
      git \
      minisign \
    && rm -rf /var/lib/apt/lists/*

# Enable amd64 multiarch `libssl-dev:amd64` on arm64 hosts so `x86_64-linux-gnu`
# cross-compilation (including OpenSSL 3 pkg-config and zstd amd64 ASM) runs natively.
RUN set -eux; \
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    if [ "${ARCH}" = "arm64" ]; then \
      dpkg --add-architecture amd64; \
      sed -i 's/^Types: deb$/Types: deb\nArchitectures: arm64/' /etc/apt/sources.list.d/ubuntu.sources; \
      printf '\nTypes: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble noble-updates\nComponents: main universe\nArchitectures: amd64\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n' \
        >> /etc/apt/sources.list.d/ubuntu.sources; \
      printf '\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: noble-security\nComponents: main universe\nArchitectures: amd64\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n' \
        >> /etc/apt/sources.list.d/ubuntu.sources; \
      apt-get update; \
      apt-get install -y --no-install-recommends libssl-dev:amd64; \
      rm -rf /var/lib/apt/lists/*; \
    fi

# Install Node.js 22 LTS with pinned SHA-256 verification.
RUN set -eux; \
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${ARCH}" in \
      arm64) NODE_ARCH="arm64"; NODE_SHA="${NODE_SHA256_ARM64}" ;; \
      amd64) NODE_ARCH="x64";   NODE_SHA="${NODE_SHA256_AMD64}" ;; \
      *) echo "Unsupported ARCH=${ARCH}" >&2; exit 1 ;; \
    esac; \
    TARBALL="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/${TARBALL}" -o "/tmp/${TARBALL}"; \
    echo "${NODE_SHA}  /tmp/${TARBALL}" | sha256sum -c -; \
    tar -xJf "/tmp/${TARBALL}" -C /usr/local --strip-components=1; \
    rm -f "/tmp/${TARBALL}"; \
    node --version

# Install pinned Zig toolchain from official builds or official community mirrors,
# strictly verified with Zig's minisign release public key, signed filename binding,
# and post-extraction version assertion (preventing downgrade/substitution attacks).
RUN set -eux; \
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${ARCH}" in \
      arm64) ZIG_ARCH="aarch64" ;; \
      amd64) ZIG_ARCH="x86_64" ;; \
      *) echo "Unsupported ARCH=${ARCH}" >&2; exit 1 ;; \
    esac; \
    TARBALL="zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz"; \
    case "${ZIG_VERSION}" in \
      *-dev.*) OFFICIAL_BASE="https://ziglang.org/builds" ;; \
      *) OFFICIAL_BASE="https://ziglang.org/download/${ZIG_VERSION}" ;; \
    esac; \
    MIRRORS="${OFFICIAL_BASE} https://zig.mirror.mschae23.de/zig"; \
    if EXTRA="$(curl -fsSL --max-time 10 https://ziglang.org/download/community-mirrors.txt 2>/dev/null | tr -d '\r' || true)"; then \
      MIRRORS="${MIRRORS} ${EXTRA}"; \
    fi; \
    DOWNLOADED=0; \
    for BASE in ${MIRRORS}; do \
      BASE="${BASE%/}"; \
      if curl -fsSL --max-time 60 "${BASE}/${TARBALL}" -o "/tmp/${TARBALL}" \
         && curl -fsSL --max-time 20 "${BASE}/${TARBALL}.minisig" -o "/tmp/${TARBALL}.minisig"; then \
        if VERIFY_OUT="$(minisign -Vm "/tmp/${TARBALL}" -P "${ZIG_MINISIGN_PUBKEY}")" \
           && printf '%s\n' "${VERIFY_OUT}" | awk -v target="file:${TARBALL}" '{ for (i=1; i<=NF; i++) if ($i == target) ok=1 } END { exit !ok }'; then \
          DOWNLOADED=1; \
          break; \
        fi; \
        rm -f "/tmp/${TARBALL}" "/tmp/${TARBALL}.minisig"; \
      fi; \
    done; \
    test "${DOWNLOADED}" -eq 1; \
    mkdir -p /opt/zig; \
    tar -xJf "/tmp/${TARBALL}" -C /opt/zig --strip-components=1; \
    rm -f "/tmp/${TARBALL}" "/tmp/${TARBALL}.minisig"; \
    ln -sf /opt/zig/zig /usr/local/bin/zig; \
    test "$(zig version)" = "${ZIG_VERSION}"

ENV ZIG_GLOBAL_CACHE_DIR=/zig-global-cache
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /workspace

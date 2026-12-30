# Production multi-stage image for Burnish (`burnish`, `burnish-http`,
# `libburnish_client.so`, and prebuilt Admin Console SPA — zero Node.js at runtime).
#
# Quickstart (zero config, all-in-one node + HTTP API + Admin Console):
#   docker build -t burnish:latest .
#   docker run --rm -p 8080:8080 -e BURNISH_ADMIN_PASSWORD='ChangeMe!2026' burnish:latest
#
# Stage 1: Build separated TypeScript + React + Vite Admin Console SPA (`ui/dist`).
FROM --platform=$BUILDPLATFORM node:22-alpine AS ui-builder

WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run build

# Stage 2a: Minisign-verified pinned Zig base image (shared by core builder & bmo-ko plugin builder).
FROM ubuntu:24.04 AS zig-base

ARG TARGETARCH
ARG ZIG_VERSION=0.17.1
ARG ZIG_MINISIGN_PUBKEY="RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      xz-utils \
      pkg-config \
      libssl-dev \
      build-essential \
      minisign \
    && rm -rf /var/lib/apt/lists/*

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
    MIRRORS="${OFFICIAL_BASE} https://fs.liujiacai.net/zigbuilds https://zig.vortan.dev/zig https://zig.mirror.mschae23.de/zig https://pkg.alexrp.com/zig https://zig.tilok.dev"; \
    if EXTRA="$(curl -fsSL --connect-timeout 5 --max-time 10 https://ziglang.org/download/community-mirrors.txt 2>/dev/null | tr -d '\r' || true)"; then \
      MIRRORS="${MIRRORS} ${EXTRA}"; \
    fi; \
    DOWNLOADED=0; \
    for BASE in ${MIRRORS}; do \
      BASE="${BASE%/}"; \
      if curl -fsSL --connect-timeout 8 --max-time 15 "${BASE}/${TARBALL}.minisig" -o "/tmp/${TARBALL}.minisig" \
         && curl -fsSL --connect-timeout 10 --speed-limit 50000 --speed-time 20 --max-time 300 "${BASE}/${TARBALL}" -o "/tmp/${TARBALL}"; then \
        if VERIFY_OUT="$(minisign -Vm "/tmp/${TARBALL}" -P "${ZIG_MINISIGN_PUBKEY}")" \
           && printf '%s\n' "${VERIFY_OUT}" | awk -v target="file:${TARBALL}" '{ for (i=1;i<=NF;i++) if ($i == target) ok=1 } END { exit !ok }'; then \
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

ENV ZIG_GLOBAL_CACHE_DIR=/tmp/zig-global-cache

# Stage 2b: Core Burnish builder (`burnish`, `burnish-http`, `libburnish_client.so`).
# Narrow COPY ensures edits to `ui/`, `plugins/`, `docs/`, or `scripts/` never bust this cache.
FROM zig-base AS builder
WORKDIR /src
COPY build.zig build.zig.zon LICENSE LICENSING.md THIRD_PARTY_NOTICES.md ./
# Pre-fetch `wimble` and `zstd` via curl + extracted directory `zig fetch` before copying `src/`:
# avoids Zig 0.17.1 `ResolvConfParseFailed` on Docker Desktop's `/etc/resolv.conf`
# and its local-tarball double-nesting bug, while caching the dependency layer across source edits.
RUN set -eux; \
    WIMBLE_COMMIT="$(sed -n 's/.*tiger3p\/wimble#\([0-9a-f]\{40\}\).*/\1/p' build.zig.zon)"; \
    WIMBLE_HASH="$(sed -n 's/^[[:space:]]*\.hash[[:space:]]*=[[:space:]]*"\(wimble-[^"]*\)".*/\1/p' build.zig.zon)"; \
    test -n "${WIMBLE_COMMIT}" && test -n "${WIMBLE_HASH}"; \
    curl -fsSL --connect-timeout 10 --max-time 120 "https://github.com/tiger3p/wimble/archive/${WIMBLE_COMMIT}.tar.gz" -o /tmp/wimble.tar.gz; \
    mkdir -p /tmp/wimble; \
    tar -xzf /tmp/wimble.tar.gz -C /tmp/wimble --strip-components=1; \
    test "$(zig fetch /tmp/wimble)" = "${WIMBLE_HASH}"; \
    rm -rf /tmp/wimble /tmp/wimble.tar.gz; \
    ZSTD_URL="$(sed -n 's/^[[:space:]]*\.url[[:space:]]*=[[:space:]]*"\([^"]*zstd[^"]*\)".*/\1/p' build.zig.zon)"; \
    ZSTD_HASH="$(awk -F'"' '$0 ~ /\.zstd/ { in_blk=1 } in_blk && /\.hash/ { print $2; exit }' build.zig.zon)"; \
    test -n "${ZSTD_URL}" && test -n "${ZSTD_HASH}"; \
    curl -fsSL --connect-timeout 10 --max-time 120 "${ZSTD_URL}" -o /tmp/zstd.tar.gz; \
    mkdir -p /tmp/zstd; \
    tar -xzf /tmp/zstd.tar.gz -C /tmp/zstd --strip-components=1; \
    test "$(zig fetch /tmp/zstd)" = "${ZSTD_HASH}"; \
    rm -rf /tmp/zstd /tmp/zstd.tar.gz
COPY LICENSES ./LICENSES
COPY include ./include
COPY src ./src

ARG ZIG_OPTIMIZE=ReleaseFast
ARG ZIG_STRIP=true
ARG ZIG_JOBS=1
RUN zig build -j"${ZIG_JOBS}" -Doptimize="${ZIG_OPTIMIZE}" -Dstrip="${ZIG_STRIP}" --prefix /out

# Stage 2c: Optional bundled `bmo-ko` external tokenizer plugin (`libburnish_bmo_ko.so` + `libbmo.so`).
# Independent stage so `src/` edits never re-download or rebuild the Korean model plugin.
# Set `--build-arg WITH_BMO_KO=false` to build a minimal image without Korean morphological models.
FROM zig-base AS bmo-plugin-builder
ARG TARGETARCH
ARG ZIG_OPTIMIZE=ReleaseFast
ARG ZIG_JOBS=1
ARG WITH_BMO_KO=true
WORKDIR /plugin
COPY plugins/bmo-ko ./
RUN set -eux; \
    mkdir -p /out/lib/burnish/plugins; \
    if [ "${WITH_BMO_KO}" = "true" ]; then \
      ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
      case "${ARCH}" in \
        arm64) BMO_DEP_KEY="bmo_linux_arm64" ;; \
        amd64) BMO_DEP_KEY="bmo_linux_x86_64" ;; \
        *) echo "Unsupported ARCH=${ARCH} for bmo-ko" >&2; exit 1 ;; \
      esac; \
      BMO_COMMIT="$(sed -n 's/.*tiger3p\/bmo-ko#\([0-9a-f]\{40\}\).*/\1/p' build.zig.zon)"; \
      BMO_PKG_HASH="$(sed -n 's/^[[:space:]]*\.hash[[:space:]]*=[[:space:]]*"\(bmo_ko-[^"]*\)".*/\1/p' build.zig.zon)"; \
      test -n "${BMO_COMMIT}" && test -n "${BMO_PKG_HASH}"; \
      curl -fsSL --connect-timeout 10 --max-time 120 "https://github.com/tiger3p/bmo-ko/archive/${BMO_COMMIT}.tar.gz" -o /tmp/bmo-ko.tar.gz; \
      mkdir -p /tmp/bmo-ko; \
      tar -xzf /tmp/bmo-ko.tar.gz -C /tmp/bmo-ko --strip-components=1; \
      test "$(zig fetch /tmp/bmo-ko)" = "${BMO_PKG_HASH}"; \
      for KEY in "${BMO_DEP_KEY}" "bmo_models"; do \
        DEP_URL="$(awk -F'"' -v k=".${KEY}" '$0 ~ k { in_blk=1 } in_blk && /\.url/ { print $2; exit }' /tmp/bmo-ko/build.zig.zon)"; \
        DEP_HASH="$(awk -F'"' -v k=".${KEY}" '$0 ~ k { in_blk=1 } in_blk && /\.hash/ { print $2; exit }' /tmp/bmo-ko/build.zig.zon)"; \
        test -n "${DEP_URL}" && test -n "${DEP_HASH}"; \
        curl -fsSL --connect-timeout 10 --max-time 180 "${DEP_URL}" -o "/tmp/${KEY}.tar.gz"; \
        mkdir -p "/tmp/${KEY}"; \
        tar -xzf "/tmp/${KEY}.tar.gz" -C "/tmp/${KEY}"; \
        test "$(zig fetch "/tmp/${KEY}")" = "${DEP_HASH}"; \
        rm -rf "/tmp/${KEY}" "/tmp/${KEY}.tar.gz"; \
      done; \
      rm -rf /tmp/bmo-ko /tmp/bmo-ko.tar.gz; \
      zig build -j"${ZIG_JOBS}" -Doptimize="${ZIG_OPTIMIZE}" --prefix /tmp/bmo-out; \
      cp -a /tmp/bmo-out/lib/libburnish_bmo_ko.so /tmp/bmo-out/lib/libbmo.so /out/lib/burnish/plugins/; \
      rm -rf /tmp/bmo-out; \
    fi

# Stage 3: Minimal non-root runtime image (OpenSSL 3 + CA certificates + static SPA — 0 Node.js).
FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    BURNISH_CONSOLE_DIR=/usr/share/burnish/console

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      libssl3t64 \
      openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 65532 -r burnish \
    && useradd -u 65532 -g 65532 -r -d /var/lib/burnish -s /usr/sbin/nologin burnish \
    && install -d -m 0700 -o 65532 -g 65532 /var/lib/burnish /etc/burnish \
    && install -d -m 0755 /usr/share/burnish/console

COPY --from=builder /out/bin/burnish /usr/local/bin/burnish
COPY --from=builder /out/bin/burnish-http /usr/local/bin/burnish-http
COPY --from=builder /out/lib/libburnish_client.so /usr/local/lib/libburnish_client.so
COPY --from=bmo-plugin-builder /out/lib/burnish/plugins/ /usr/local/lib/burnish/plugins/
COPY --from=builder /out/include/ /usr/local/include/
COPY --from=builder /out/share/ /usr/local/share/
COPY --from=ui-builder /ui/dist/ /usr/share/burnish/console/
COPY scripts/docker-entrypoint.sh /usr/local/bin/burnish-entrypoint

RUN chmod 0755 /usr/local/bin/burnish-entrypoint && ldconfig

WORKDIR /var/lib/burnish
USER 65532:65532

EXPOSE 8080 9000 9100 9101

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=12 \
  CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/${BURNISH_HTTP_PORT:-8080} && printf 'GET /readyz HTTP/1.0\\r\\n\\r\\n' >&3 && head -n1 <&3 | grep -q '200'"]

ENTRYPOINT ["/usr/local/bin/burnish-entrypoint"]
CMD ["standalone"]

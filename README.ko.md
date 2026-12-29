<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/burnish/burnish-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/burnish/burnish-logo-light.svg">
    <img alt="Burnish" src="assets/brand/burnish/burnish-logo-light.svg" height="44">
  </picture>
</p>

[![CI](https://github.com/tiger3p/burnish/actions/workflows/ci.yml/badge.svg)](https://github.com/tiger3p/burnish/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20%2B%20PolyForm--Shield--1.0.0-blue.svg)](LICENSING.md)
[![Zig](https://img.shields.io/badge/zig-0.17.1-f7a41d.svg)](mise.toml)

[English](README.md) | **한국어**

**Burnish**는 순수 Zig 검색 커널 [**Wimble**](https://github.com/tiger3p/wimble) 위에 구축한 분산 Multi-Raft 검색·엔티티 엔진입니다.

하나의 HLC 스냅샷 안에서 전문 검색, Dense/Sparse 벡터 검색, 샤드 경계를 넘는 다중 홉 관계 조인, 인-엔진 리랭커 플러그인, 1-RTT 재귀 하이드레이션까지 한 번에 처리합니다. JVM 힙 튜닝이나 3~4개 DB 동기화 파이프라인 없이 단일 네이티브 바이너리로 동작합니다.

*(분산 서버가 아니라 단일 샤드 임베디드 Zig 검색 라이브러리만 필요하다면 [Wimble](https://github.com/tiger3p/wimble)을 바로 쓰시면 됩니다.)*

---

## 왜 만들었는가

실제 서비스의 검색 요구는 단순한 “평면 JSON 문서 검색”으로 끝나지 않는 경우가 많습니다.
- 커머스에서는 `상품 → 판매자 → 브랜드 → 정책`을 실시간으로 조인해 필터링해야 하고,
- RAG나 기억 시스템에서는 `사용자 → 그룹 → 문서 → 청크` 권한 조인, Dense/Sparse 벡터, 전문 검색, 커스텀 리랭킹을 같은 시점(스냅샷)에서 일관되게 처리해야 합니다.

기존 스택으로 이걸 풀려면 Elasticsearch + 벡터 DB + 그래프/관계형 DB + 별도 리랭커 서버를 이어 붙이고, 비정규화 재색인 폭풍과 저장소 간 불일치를 감수해야 합니다.

Burnish는 **Multi-Raft 내구성**, **HLC 스냅샷 격리**, **분산 `DenseReverse CSR` 다중 홉 조인**, **Wimble의 순수 Zig 색인·벡터 커널**을 하나의 엔진과 내장 Admin Console로 묶기 위해 만들었습니다.

---

## 지원 범위

| 영역 | 지원 기능 |
| --- | --- |
| **합의·내구성** | 순수 Zig Meta-Raft + 샤드별 Shard-Raft, 공유 세그먼트 WAL(`SharedWal`), HLC(Hybrid Logical Clock), Closed Timestamp, 크래시 복구, `BRIMAGE7` Warm Restart, 온라인 샤드 분할·병합 |
| **검색·벡터·컬럼** | 전역 정확한 BM25, Block-Max WAND, Dense HNSW(`FP32`/`scalar8`/`binary`) + Sparse WAND + 하이브리드 RRF, 선언적 스코어/감쇠 수식, 타입 컬럼·집계, 원자적 숫자 `PATCH inc`, 본문 재토큰화·HNSW 재구축 없는 Wimble COW `ValueImage` 컬럼 전용 `PATCH` |
| **동적 관계·조인** | 샤드 경계를 넘는 N-홉 조인(`DenseReverse CSR`), `OR(BM25, relation)` 및 관계 스코어 축약, 1-RTT 재귀 `include` 하이드레이션, 타깃 미존재 및 삭제 후 재생성 자동 재연결 |
| **플러그인·다국어 분석** | C ABI v1 인-엔진 쿼리/리랭커 플러그인([`include/burnish_plugin.h`](include/burnish_plugin.h)), C ABI v1 외부 토크나이저 플러그인([`include/wimble_tokenizer_plugin.h`](include/wimble_tokenizer_plugin.h)), 옵션 한국어 `bmo-ko` 플러그인 번들(`plugins/bmo-ko/`), Wimble 내장 다국어 분석 파이프라인 |
| **운영·보안** | 무설정 기동 + 내장 React/TS Admin Console, 네이티브 TLS/mTLS + IAM/RBAC, 저장 암호화(XChaCha20-Poly1305), 콘텐츠 주소화 증분 백업, Prometheus `/metrics` · `/livez` · `/readyz` |
| **클라이언트·배포** | 네이티브 TLS Zig SDK(`burnish_client`), 독립 REST/JSON 게이트웨이(`burnish-http`), `libburnish_client` C ABI + Python/TypeScript 바인딩, MCP 서버(`tools/mcp/`), Docker, 3노드 Compose, Kubernetes Helm, systemd |

내부 계층 구조와 경계는 [`ARCHITECTURE.md`](ARCHITECTURE.md)에 정리되어 있습니다.

---

## 현재 한계 (`v0.1.0`)

프로덕션에 도입하기 전에 아래 사항을 먼저 확인해 주세요.

- **포맷·API 변경 가능성**: `v1.0.0` 전까지는 온디스크 포맷(`BRWAL`, `BRBODY`, `BRIMAGE`, `BRCSR`), 와이어 프로토콜, HTTP/DSL 스펙이 바뀔 수 있습니다.
- **초대규모 실전 검증**: 단일 노드, 루프백 다노드, 결정론적 Raft 시뮬레이션(`test-raft-dst`), 위키·관계·벡터 벤치마크는 지속적으로 검증하지만, 물리 다노드 LAN 클러스터와 1억 건 이상 디스크 I/O 구간은 더 많은 현장 검증이 필요합니다.
- **빌드 요구사항**: **Zig `0.17.1`**([`mise.toml`](mise.toml))과 **OpenSSL 3**가 필요합니다.
- **라이선스 경계**: 클라이언트 SDK·와이어 프로토콜·C ABI·바인딩·플러그인·Wimble은 **MIT**, Burnish 분산 서버·CLI·HTTP 게이트웨이·Admin Console은 **PolyForm-Shield-1.0.0**입니다(내부 서비스나 자사 SaaS 백엔드로는 규모 제한 없이 무료; Burnish 자체를 경쟁 DBaaS/검색 제품으로 판매할 때만 별도 상용 라이선스 필요 — [`LICENSING.md`](LICENSING.md)).

---

## 시작하기 (Docker)

### 단일 컨테이너 실행 (노드 + HTTP API + Admin Console)

```sh
docker build -t burnish:latest .
docker run --rm -p 8080:8080 \
  -e BURNISH_ADMIN_PASSWORD='ChangeMe!2026' \
  burnish:latest
```

브라우저에서 **`http://127.0.0.1:8080/`**을 열어 `admin` / `ChangeMe!2026`으로 로그인하면 컬렉션 생성, 색인, 검색, 샤드 모니터링을 바로 할 수 있습니다.

*(옵션 `bmo-ko` 한국어 모델 번들을 빼고 가벼운 이미지를 만들려면: `docker build --build-arg WITH_BMO_KO=false -t burnish:latest .`)*

### 3노드 HA Multi-Raft 클러스터

```sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' docker compose up -d --build
```

### HTTP API 맛보기

```sh
# 1. 인증 토큰 발급
TOKEN=$(curl -sS -X POST http://127.0.0.1:8080/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"ChangeMe!2026"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

# 2. 컬렉션 생성
curl -sS -X POST http://127.0.0.1:8080/v1/collections \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{
    "name": "articles",
    "fields": [
      {"name": "title", "type": "text", "indexed": true, "stored": true},
      {"name": "views", "type": "u64", "fast": true, "filter_index": true, "stored": true}
    ]
  }'

# 3. 문서 삽입 및 원자적 `PATCH inc` (본문 재색인 없는 컬럼 전용 COW 업데이트)
curl -sS -X PUT http://127.0.0.1:8080/v1/collections/articles/docs/a1 \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"fields":{"title":"Distributed Multi-Raft search in Zig","views":10}}'

curl -sS -X PATCH http://127.0.0.1:8080/v1/collections/articles/docs/a1 \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"inc":{"views":1}}'

# 4. 검색
curl -sS -X POST http://127.0.0.1:8080/v1/collections/articles/search \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"query":{"match":{"field":"title","text":"zig"}},"source":true}'
```

---

## 소스에서 빌드와 테스트

**Zig `0.17.1`**과 **OpenSSL 3**(`pkg-config`, `libssl`, `libcrypto`)이 필요합니다.

```sh
# burnish, burnish-http, libburnish_client 빌드 (zig-out/)
zig build

# 단위 및 아키텍처 가드 테스트
zig build test-product-unit --summary all

# 클라이언트 SDK, 프로토콜, HTTP 게이트웨이, C ABI 테스트
zig build test-client --summary all

# 라이브 다노드·HTTP 게이트웨이·플러그인 E2E 테스트
zig build test-product-e2e --summary all

# Multi-Raft + SharedWal + HLC 결정론적 시뮬레이션
zig build test-raft-dst -Dseeds=100 -Dhost-seeds=32
```

---

## 문서

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — 전체 계층 구조, Multi-Raft/HLC, Wimble 통합, 디렉토리 맵
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — 단일 Docker, 3노드 Compose, Helm, Admin Console 가이드
- [`docs/RUN.md`](docs/RUN.md) — `burnish.yaml` 설정, TLS, IAM, 백업, 암호화, Prometheus 메트릭
- [`docs/design/query-dsl.md`](docs/design/query-dsl.md) — 전문·벡터·관계 조인·스코어링·집계 쿼리 DSL
- [`docs/architecture/multiraft.md`](docs/architecture/multiraft.md) — Multi-Raft 합의 및 샤드 수명주기
- [`docs/contracts/client.md`](docs/contracts/client.md) · [`bindings/`](bindings/) — 네이티브 프로토콜, C ABI, Python, TypeScript 클라이언트
- [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

---

## 라이선스

클라이언트/서버 아키텍처 경계와 동일한 이중 라이선스를 적용하며, 역참조 금지는 `src/product/architecture_guard_test.zig`로 자동 검증합니다.

- **MIT**: `src/runtime/`, `src/protocol/`, `src/net/`, `src/sdk/`, `src/client.zig`, `src/c_client/`, `include/`, `bindings/`, `plugins/bmo-ko/` 및 외부 [`tiger3p/wimble`](https://github.com/tiger3p/wimble) 커널
- **PolyForm-Shield-1.0.0**: `src/product/`, `src/cli/`, `src/http_gateway/`, `ui/`

상세 고지는 [`LICENSING.md`](LICENSING.md), [`LICENSE`](LICENSE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)를 참고하세요.

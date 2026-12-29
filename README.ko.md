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

**Burnish**는 순수 Zig 검색 커널 [**Wimble**](https://github.com/tiger3p/wimble) 위에 구축한 분산 Multi-Raft 검색·벡터·다중 홉 관계 조인 엔진입니다.

하나의 HLC 스냅샷 안에서 전문 검색, Dense/Sparse 벡터, 샤드 경계를 넘는 동적 관계 조인, 인-엔진 리랭커 플러그인, 1-RTT 재귀 하이드레이션, 내장 Admin Console을 단일 네이티브 바이너리로 제공합니다.

*(분산 서버가 아니라 단일 샤드 임베디드 Zig 검색 라이브러리만 필요하다면 [Wimble](https://github.com/tiger3p/wimble)을 바로 쓰시면 됩니다.)*

---

## 쿼리 1방, 스냅샷 1개, 동기화 파이프라인 0

샤드 여러 개에 나뉘어 저장된 실제 RAG 권한 그래프를 생각해 봅시다.

```text
user ──member_of──▶ group ◀──allowed_groups── document ◀──in_document── chunk
```

Burnish에서는 **`POST /v1/search` 1번**으로 **3-홉 분산 ACL 조인** + **전역 BM25 & Dense HNSW RRF 하이브리드 검색** + **부모 문서 1-RTT `include` 하이드레이션**을 모두 같은 HLC 스냅샷에서 끝냅니다.

```json
{
  "kinds": ["chunk"],
  "filter": {
    "relation": {
      "field": "in_document", "direction": "outgoing", "targets": ["document"],
      "where": {
        "relation": {
          "field": "allowed_groups", "direction": "outgoing", "targets": ["group"],
          "where": {
            "relation": {
              "field": "member_of", "direction": "incoming", "targets": ["user"],
              "where": { "term": { "field": "handle", "value": "alice" } }
            }
          }
        }
      }
    }
  },
  "retrieve": {
    "branches": [
      { "lexical": { "match": { "field": "text", "text": "storage forecast" } }, "size": 20 },
      { "vector": { "field": "embedding", "nearest": { "dense": [0.12, 0.88, -0.31, 0.05] } }, "size": 20 }
    ],
    "fuse": { "rrf": 60.0 },
    "size": 20
  },
  "include": {
    "doc": { "field": "in_document", "targets": ["document"], "limit": 1, "source": ["title", "classification"] }
  },
  "mode": "fresh",
  "source": true,
  "limit": 10
}
```

Alice의 소속 그룹을 추가하거나 회수할 때는 `PATCH /v1/entities/user/alice` **단 1건**만 보내면 됩니다. 수만 개의 `chunk`를 재색인할 필요가 없고, 다음 `mode: "fresh"` 검색에 즉시 반영됩니다. 실행 가능한 전체 데모는 [`examples/rag-acl/demo.mjs`](examples/rag-acl/demo.mjs)에 있습니다.

---

## 다른 분산 엔진들과 무엇이 다른가

Burnish는 Elasticsearch를 그대로 흉내 내는 복제품이 아닙니다. 각 엔진과의 차이를 정리하면 이렇습니다.

| 기준 | Burnish | Elasticsearch / OpenSearch | Qdrant | Vespa |
| --- | --- | --- | --- | --- |
| **런타임·메모리** | 단일 네이티브 Zig 바이너리, JVM 없음 | JVM 클러스터 (힙·GC 튜닝 필요) | 네이티브 Rust 바이너리 | 대규모 Java/C++ 분산 스택 |
| **분산 동적 관계 조인** | 샤드 경계 넘는 N-홉 `DenseReverse CSR` 조인, `OR(BM25, rel)`, 1-RTT `include`, 타깃 삭제·재생성 재연결 | 비정규화 재색인 또는 동일 샤드 Parent-Child 라우팅 제약 | 페이로드 필터링 중심 (다중 홉 조인 없음) | 글로벌 부모 문서·텐서 기반 |
| **일관성·스냅샷** | Multi-Raft 쿼럼 + HLC 스냅샷 격리 + 전역 정확한 BM25 | Primary-Backup 복제, 기본 샤드 로컬 BM25 | Raft 메타데이터 + 비동기 샤드 복제 | 콘텐츠 클러스터 버킷 동기화 |
| **부분 갱신** | 원자적 숫자 `PATCH inc` + Wimble COW `ValueImage` (재토큰화 0 · HNSW 재구축 0) | 업데이트 시 문서 전체 재색인 | 페이로드 수정 + 벡터 세그먼트 | 부분 문서 업데이트 지원 |
| **인-엔진 확장** | C ABI v1 리랭커/쿼리 플러그인 + C ABI v1 다국어 토크나이저 플러그인 | Painless / Java 플러그인 | 스코어 수식 / REST | Java/C++ 서처 · ONNX 모델 |

**Burnish가 맞지 않는 경우**:
- 주 목적이 로그·메트릭 수집이고 Kibana/Beats 생태계 호환이 중요하다면 **Elasticsearch / OpenSearch / Quickwit**이 훨씬 성숙합니다.
- 서버나 Raft 없이 프로세스 내부에 단일 샤드 검색만 붙이고 싶다면 **[Wimble](https://github.com/tiger3p/wimble)**을 직접 임베드하는 게 맞습니다.

---

## 일관성 및 내구성 모델

- **Multi-Raft 합의**: 각 노드가 `Meta-Raft`(토폴로지·컬렉션·스키마·IAM)와 샤드별 `Shard-Raft` 그룹을 하나의 세그먼트 `SharedWal` 위에서 구동합니다.
- **HLC 스냅샷 격리**: 쿼리는 `"nrt"`(비블로킹 Closed Timestamp 읽기), `"fresh"`(리더 최신 HLC 배리어), `{"at_least": ...}`(Read-Your-Writes 토큰) 중 선택하며, 어휘 통계·벡터·관계·집계·커서 페이징이 모두 단일 시점에서 일관되게 실행됩니다.
- **단일 정본(Single-SSOT) 저장 & 빠른 재시작**: 원문은 `BodyStore`(`BRBODY02`, 선택적 XChaCha20-Poly1305 저장 암호화)에만 1회 저장하고 Wimble 세그먼트 중복 저장을 제거했습니다. `BRIMAGE7` 체크포인트로 빠르게 Warm Restart하며 비정상 종료 시 WAL을 재생합니다.
- **온라인 탄력성 & 오류 격리**: 온라인 샤드 분할/병합, 대량 적재 시 $O(N^2)$ HNSW 재구축을 막는 4:1 기하 LSM 벡터 컴팩션, 그리고 잘못된 단건 문서 입력을 샤드 펜싱 없이 HTTP `400`으로 격리합니다.

---

## 시작하기

### 1. 단일 컨테이너 실행 (노드 + HTTP API + Admin Console)

```sh
docker build -t burnish:latest .
docker run --rm -p 8080:8080 \
  -e BURNISH_ADMIN_PASSWORD='ChangeMe!2026' \
  burnish:latest
```

브라우저에서 **`http://127.0.0.1:8080/`**을 열고 `admin` / `ChangeMe!2026`으로 로그인하면 바로 쓸 수 있습니다.

*(옵션 `bmo-ko` 한국어 형태소 모델 번들을 빼고 가벼운 이미지를 만들려면: `docker build --build-arg WITH_BMO_KO=false -t burnish:latest .`)*

### 2. 3노드 HA Multi-Raft 클러스터

```sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' docker compose up -d --build
```

### 3. 컬렉션 생성 · 색인 · 원자적 `PATCH inc` · 검색

```sh
# 로그인 후 토큰 발급
TOKEN=$(curl -sS -X POST http://127.0.0.1:8080/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"ChangeMe!2026"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

# 컬렉션 생성
curl -sS -X PUT http://127.0.0.1:8080/v1/collections/articles \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{
    "fields": [
      {"name": "title", "type": "text", "indexed": true, "stored": true},
      {"name": "views", "type": "u64", "fast": true, "filter_index": true, "stored": true}
    ]
  }'

# 문서 삽입
curl -sS -X PUT http://127.0.0.1:8080/v1/entities/articles/a1 \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"fields":{"title":"Distributed Multi-Raft search in Zig","views":10}}'

# 원자적 숫자 증감 (COW ValueImage 경로 — 본문 재토큰화 0)
curl -sS -X PATCH http://127.0.0.1:8080/v1/entities/articles/a1 \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"inc":{"views":1}}'

# 검색
curl -sS -X POST http://127.0.0.1:8080/v1/search \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"kinds":["articles"],"query":{"match":{"field":"title","text":"zig"}},"source":true}'
```

---

## 클라이언트 · 플러그인 · 배포

| 분류 | 저장소 포함 구성 |
| --- | --- |
| **클라이언트 SDK · 바인딩** | 네이티브 TLS Zig SDK(`src/client.zig`), C ABI(`libburnish_client`, [`include/burnish_client.h`](include/burnish_client.h)), [Python](bindings/python/), [TypeScript](bindings/typescript/) |
| **게이트웨이 · AI 도구** | 독립 REST/JSON 게이트웨이(`burnish-http`), 내장 React/TS Admin Console(`ui/`), MCP 서버([`tools/mcp/`](tools/mcp/)) |
| **플러그인 ABI** | 인-엔진 C ABI v1 쿼리/리랭커 플러그인([`include/burnish_plugin.h`](include/burnish_plugin.h)), C ABI v1 외부 토크나이저 플러그인([`include/wimble_tokenizer_plugin.h`](include/wimble_tokenizer_plugin.h)), 옵션 한국어 `bmo-ko` 플러그인([`plugins/bmo-ko/`](plugins/bmo-ko/)) |
| **배포 매니페스트** | [`Dockerfile`](Dockerfile), 3노드 [`docker-compose.yml`](docker-compose.yml), Kubernetes Helm 차트([`deploy/helm/burnish/`](deploy/helm/burnish/)), systemd 유닛([`deploy/systemd/`](deploy/systemd/)) |

---

## 현재 한계 (`v0.1.0`)

- **포맷·API 변경 가능성**: `v1.0.0` 전까지는 온디스크 포맷(`BRWAL`, `BRBODY`, `BRIMAGE`, `BRCSR`), 와이어 프레임, HTTP/DSL 스펙이 바뀔 수 있습니다.
- **초대규모 실전 검증**: 단일 노드, 루프백 다노드, 결정론적 Raft 시뮬레이션(`test-raft-dst`), 위키·관계·벡터 벤치마크는 지속적으로 검증하지만, 대규모 물리 LAN 클러스터와 1억 건 이상 디스크 I/O 구간은 현장 경험이 더 필요합니다.
- **빌드 요구사항**: **Zig `0.17.1`**([`mise.toml`](mise.toml))과 **OpenSSL 3**가 필요합니다.

---

## 소스에서 빌드와 테스트

```sh
zig build                                    # burnish, burnish-http, libburnish_client 빌드
zig build test-product-unit --summary all    # 단위 및 아키텍처 가드 테스트
zig build test-client --summary all          # 네이티브 SDK, HTTP 게이트웨이, C ABI 테스트
zig build test-product-e2e --summary all     # 라이브 다노드·HTTP·C 플러그인 E2E 테스트
zig build test-raft-dst -Dseeds=100 -Dhost-seeds=32
```

---

## 문서

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — 시스템 계층, Multi-Raft/HLC, Wimble 통합, 디렉토리 맵
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · [`docs/RUN.md`](docs/RUN.md) — 클러스터 기동, `burnish.yaml`, TLS, IAM, 백업, 암호화, 메트릭
- [`docs/design/query-dsl.md`](docs/design/query-dsl.md) — Query DSL v2 (전문·벡터·하이브리드·관계 조인·스코어링·집계)
- [`docs/architecture/multiraft.md`](docs/architecture/multiraft.md) · [`docs/contracts/client.md`](docs/contracts/client.md)
- [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

---

## 라이선스

클라이언트/서버 아키텍처 경계와 동일한 이중 라이선스를 적용하며, 역참조 금지는 `src/product/architecture_guard_test.zig`로 자동 검증합니다.

- **MIT**: `src/runtime/`, `src/protocol/`, `src/net/`, `src/sdk/`, `src/client.zig`, `src/c_client/`, `include/`, `bindings/`, `plugins/bmo-ko/` 및 외부 [`tiger3p/wimble`](https://github.com/tiger3p/wimble) 커널
- **PolyForm-Shield-1.0.0**: `src/product/`, `src/cli/`, `src/http_gateway/`, `ui/` (내부 서비스 및 자사 SaaS 백엔드 용도로는 규모 제한 없이 무료; Burnish 자체를 경쟁 DBaaS/검색 제품으로 판매할 때만 별도 상용 라이선스 필요)

상세 내용은 [`LICENSING.md`](LICENSING.md), [`LICENSE`](LICENSE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)를 참고하세요.

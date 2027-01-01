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

**Burnish**는 순수 Zig 검색 커널 [**Wimble**](https://github.com/tiger3p/wimble) 위에 만든 분산 Multi-Raft 검색·벡터·다중 홉 관계 조인 엔진입니다.

하나의 HLC 스냅샷 안에서 전문 검색, Dense/Sparse/멀티벡터, 샤드 경계를 넘는 동적 관계 조인, 인-엔진 리랭커 플러그인, 1-RTT 재귀 하이드레이션, 내장 React Admin Console 및 Query Playground를 단일 네이티브 바이너리로 제공합니다.

*(분산 서버 없이 Python · CLI · MCP · C · Zig에서 쓰는 단일 샤드 임베디드 검색 엔진만 필요하시면 [Wimble](https://github.com/tiger3p/wimble)을 바로 사용하실 수 있습니다.)*

---

## 예시: 하나의 요청으로 관계와 검색 함께 처리하기

샤드 여러 개에 나뉘어 저장된 RAG 권한 그래프를 예로 들어 보겠습니다.

```text
user ──member_of──▶ group ◀──allowed_groups── document ◀──in_document── chunk
```

Burnish에서는 `POST /v1/search` 한 번으로 3-홉 분산 ACL 조인, 전역 BM25와 Dense HNSW의 RRF 하이브리드 검색, 부모 문서 `include` 하이드레이션을 같은 HLC 스냅샷에서 함께 처리합니다.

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

Alice의 소속 그룹을 바꾸거나 권한을 회수할 때는 `PATCH /v1/entities/user/alice` 한 건만 보내면 됩니다. `chunk` 문서를 다시 색인할 필요가 없고, 다음 `mode: "fresh"` 검색에 바로 반영됩니다. 직접 실행해 볼 수 있는 전체 데모는 [`examples/rag-acl/demo.mjs`](examples/rag-acl/demo.mjs)에 있습니다.

---

## 벤치마크 요약

**Burnish `v0.3.1`** 기준 실측(`ReleaseFast`, Apple M1 16 GiB, 로컬 NVMe, `st_blocks` 실제 디스크 블록 계측, 세 엔진 대칭 라이브/재시작 RSS, 독립 오라클 검증).

| 워크로드 | Burnish `v0.3.1` | 비교 엔진 |
| --- | ---: | ---: |
| 3홉 RAG ACL 분산 조인 (`rag_acl_3hop`, 4샤드, `c1 p50`) | **984 us** (`2,807 QPS`) | ES 9.5.6 앱 세미조인 `2,233 us` · ES 비정규화 `572 us` |
| 동적 허브 변경 / 권한 회수 (재색인 없음) | **6.53 ms / 10.04 ms** (`1`건 쓰기, 재색인 `0`건) | ES 비정규화 `756.6 ms` (`12,337`건) / `99.5 ms` (`500`건) |
| HTTP 전문 검색 (`term_med_science`, 위키 127K, 4샤드) | **421 us / 7,837 QPS** | ES 9.5.6 `740 us / 5,261 QPS` |
| 적재 직후 RSS (`batch_4s`, 위키 127K, 원문 1.75 GB) | **469 MiB** | ES 9.5.6 `2,322 MiB` |
| 밀집 벡터 INT8 (`25K × 768d`, `ef=64` / `sel_50` 필터 R@10) | **414 us** · R@10 `1.000` · `sel_50` **`0.974`** (RSS `233 / 126 MiB`) | Qdrant 1.21.0 `288 us` · `0.995` · `sel_50` `0.835` (`497 / 370 MiB`) |
| 집계 (`terms_med_card` / `date_histogram_month`, 10만 건) | **824 us / 554 us** | ES 9.5.6 `5,800 us / 1,505 us` |
| 3노드 `RF=3` `SIGKILL` WAL 복구 / 리더 장애 전환 | **444 ms** (유실 0, 기동 포함) / **14.8 ms** 쓰기 재개 | - |

**비교 엔진이 앞서는 구간**: 정적 비정규화 단일 읽기(`rag_acl_3hop` `572 us`)·단일 샤드 Parent-Child 트리(ES), 대량 적재 중 동시 검색 꼬리 `p99`(`162 ms` vs ES `39.5 ms`), 비필터 벡터 그래프 빌드 및 단건 지연(Qdrant `6.8~7.4 s` / `288~368 us`). 전체 실측 표와 조건·한계는 [`docs/benchmarks.ko.md`](docs/benchmarks.ko.md)에 있습니다.

---

## 설계 초점과 범위

Burnish는 전문 검색, 벡터, 동적 엔티티 관계가 쓰기와 동시에 일관되게 동작해야 하는 워크로드에 집중합니다.

- **단일 네이티브 Zig 바이너리**: 개발용 단일 노드부터 고가용성 Multi-Raft 클러스터까지 같은 바이너리로 실행하며, 내장 React Admin Console과 Query Playground가 기본 포함됩니다.
- **샤드 경계를 넘는 동적 관계**: 고정 홉 `DenseReverse CSR` 조인, `OR(BM25, relation)`, 관계 스코어 축약, 1-RTT 재귀 `include`, 타깃 삭제 후 재생성 자동 재연결을 지원합니다.
- **통합 검색과 경량 부분 갱신**: 전역 BM25, Dense HNSW(`FP32` / `scalar8` / `binary`), Sparse WAND, MUVERA 멀티벡터(`multi_dense`, 정확한 SIMD MaxSim 리스코어링 포함), 하이브리드 RRF, 원자적 숫자 `PATCH inc`, 그리고 본문 재토큰화나 HNSW 재구축 없는 Wimble COW `ValueImage` 컬럼 전용 `PATCH`를 제공합니다.
- **인-엔진 확장성**: C ABI v1 리랭커/쿼리 플러그인과 C ABI v1 외부 다국어 토크나이저 플러그인을 지원합니다.

의도적으로 다루지 않는 영역:
- 가변 깊이 재귀 그래프 탐색(`1..*` 최단경로, 사이클, PageRank). Burnish는 고정 홉 관계 DAG 조인만 다룹니다.
- 로그·메트릭 수집 파이프라인과 대시보드 스택.
- 서버 없는 프로세스 내 단일 샤드 임베디드 검색. 이 용도는 [Wimble](https://github.com/tiger3p/wimble)을 바로 사용하시면 됩니다.

---

## 일관성과 저장 구조

- **Multi-Raft 합의**: 각 노드가 `Meta-Raft`(토폴로지, 컬렉션, 스키마, IAM)와 샤드별 `Shard-Raft` 그룹을 하나의 세그먼트 `SharedWal` 위에서 구동합니다.
- **HLC 스냅샷 격리**: 쿼리는 `"nrt"`(Closed Timestamp 읽기), `"fresh"`(리더 최신 HLC 배리어), `{"at_least": ...}`(Read-Your-Writes 토큰) 중 선택하며, 어휘 통계, 벡터, 관계, 집계, 커서 페이징이 모두 단일 시점에서 일관되게 실행됩니다.
- **단일 저장과 빠른 재시작**: 원문은 `BodyStore`(`BRBODY02`, 선택적 XChaCha20-Poly1305 저장 암호화)에만 한 번 저장하고 Wimble 세그먼트 중복 저장을 줄였습니다. `BRIMAGE7` 체크포인트로 Warm Restart하며 비정상 종료 시 WAL을 재생합니다.
- **온라인 탄력성과 오류 격리**: 온라인 샤드 분할/병합, 대량 적재 시 4:1 기하 LSM 밀집 벡터 컴팩션, 잘못된 단건 입력을 샤드 잠김 없이 HTTP `400`으로 거절하는 격리 경로를 포함합니다.

---

## 시작하기

### 1. 한 줄 설치 후 바로 실행 (macOS · Linux)

**Homebrew (`macOS arm64`, `Linux x86_64 / arm64`):**

```sh
brew install tiger3p/tap/burnish
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' burnish up
```

*(Homebrew가 서드파티 Tap 신뢰 확인을 요구하면 `brew trust tiger3p/tap`을 한 번 실행해 주세요. 백그라운드 서비스로는 `brew services start burnish`로 띄울 수 있습니다.)*

**셸 설치 스크립트 (`~/.local`):**

```sh
curl -fsSL https://raw.githubusercontent.com/tiger3p/burnish/main/scripts/install.sh | sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' ~/.local/bin/burnish up
```

*(Linux 바이너리는 시스템 `libssl3`로 바로 실행되며, macOS 바이너리는 `brew install openssl@3`가 필요합니다.)*

**컨테이너 (`Docker`, 프리빌트 `amd64` / `arm64` 이미지):**

```sh
docker run --rm -p 8080:8080 \
  -e BURNISH_ADMIN_PASSWORD='ChangeMe!2026' \
  ghcr.io/tiger3p/burnish:latest
```

**Python 클라이언트 (`burnish-client`, `libburnish_client` 내장 프리빌트 휠):**

```sh
pip install burnish-client
```

**MCP 서버 (`burnish-mcp`, Claude · Cursor 연동):**

```sh
npx -y burnish-mcp
```

`burnish up`은 `./burnish-data` 폴더에 네이티브 TLS SDK/클러스터 포트(`127.0.0.1:9000`)용 자체 ECDSA P-256 인증서·`client.json`과 `burnish.yaml`을 자동으로 준비하고, 노드·번들 `bmo-ko` 한국어 플러그인·로컬 REST API·내장 React **Admin Console & Query Playground**(**`http://127.0.0.1:8080/`**, `admin` / `ChangeMe!2026`)를 한 프로세스로 띄웁니다(로컬 무인증 HTTP 실험은 `burnish up --no-auth`). 내장 콘솔에서 컬렉션·스키마 탐색, 인터랙티브 JSON Query Playground, 클러스터 상태, IAM 관리를 바로 사용할 수 있습니다.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/console-playground-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/console-playground-light.png">
    <img alt="3홉 RAG ACL 하이브리드 쿼리를 실행 중인 Burnish 내장 Admin Console 및 Query Playground" src="assets/console-playground-light.png" width="100%">
  </picture>
</p>

### 2. Python SDK로 바로 연결 (`burnish-client`)

`burnish up` 실행 후 자동 생성된 `./burnish-data/client.json`을 통해 네이티브 TLS 프로토콜로 바로 붙을 수 있습니다([`bindings/python/README.md`](bindings/python/README.md) 참고):

```python
from burnish_client import Client

with Client.from_client_json("burnish-data") as client:
    client.put("notes", "n1", {"fields": {"title": "Distributed Multi-Raft search in Zig"}})
    doc = client.get_entity("notes", "n1")
    hits = client.search({
        "kinds": ["notes"],
        "retrieve": {"lexical": {"match": {"field": "title", "text": "zig"}}},
        "mode": "fresh",
    })
```

### 3. 또는 REST(`curl`)로 컬렉션 생성 · 색인 · 원자적 증감 · 검색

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

# 원자적 숫자 증감 (컬럼 전용 COW ValueImage 경로)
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

### 4. 3노드 HA Multi-Raft 클러스터

```sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' docker compose up -d --build
```

---

## 클라이언트 · 플러그인 · 배포

| 분류 | 저장소 포함 구성 |
| --- | --- |
| **클라이언트 SDK · 바인딩** | 네이티브 TLS Zig SDK(`src/client.zig`), C ABI(`libburnish_client`, [`include/burnish_client.h`](include/burnish_client.h)), [Python](bindings/python/), [TypeScript](bindings/typescript/) |
| **게이트웨이 · 도구** | 독립 REST/JSON 게이트웨이(`burnish-http`), 내장 React/TS Admin Console & Query Playground(`ui/`), MCP 서버([`tools/mcp/`](tools/mcp/)) |
| **플러그인 ABI** | 인-엔진 C ABI v1 쿼리/리랭커 플러그인([`include/burnish_plugin.h`](include/burnish_plugin.h)), C ABI v1 외부 토크나이저 플러그인([`include/wimble_tokenizer_plugin.h`](include/wimble_tokenizer_plugin.h)), 옵션 한국어 `bmo-ko` 플러그인([`plugins/bmo-ko/`](plugins/bmo-ko/)) |
| **배포 매니페스트** | [`Dockerfile`](Dockerfile), 3노드 [`docker-compose.yml`](docker-compose.yml), Kubernetes Helm 차트([`deploy/helm/burnish/`](deploy/helm/burnish/)), systemd 유닛([`deploy/systemd/`](deploy/systemd/)) |

---

## 현재 범위와 한계 (`v0.3.1`)

- **포맷·API 변경 가능성**: `v1.0.0` 전까지는 온디스크 포맷(`BRWAL`, `BRBODY`, `BRIMAGE`, `BRCSR`), 와이어 프레임, HTTP/DSL 스펙이 바뀔 수 있습니다.
- **메모리 상주 관계 그래프와 조인 예산 경계**: 밀리초 단위 지연을 위해 활성 역방향 관계 CSR 인덱스는 RAM 상주형으로 동작하며, 단일 홉 100만 키(`max_sip_keys`)를 넘는 슈퍼노드 팬아웃은 예산 가드(`QueryTooComplex`)로 Fail-closed 처리됩니다. `BREAT002` 저장 암호화 모드에서는 `BodyStore`, `WAL`, `BRBLK003` 맵과 모든 Wimble 세그먼트·컬럼·COW 오버레이·공간·필터 인덱스·벡터 파일(`.vector`, `.hnsw`, `.vextra` — Dense HNSW, 양자화, Sparse, MUVERA 멀티벡터 포함)이 익명 `mmap` 0바이트(`max_anon_map_bytes = 1` 검증)로 유한 64 KiB AEAD 청크 캐시를 통해 페이징됩니다. 평문 벡터 필드도 `vector_index.on_disk = true`로 온디스크 블록 페이징을 선택할 수 있으며, 1억 건 이상 순수 디스크 전용 ANN 그래프는 현재 비대상입니다.
- **네이티브 플러그인 신뢰 경계**: C ABI 쿼리/리랭커·토크나이저 플러그인은 핫패스 성능을 위해 인-프로세스(`dlopen`)로 실행됩니다. 운영자가 검증한 신뢰 바이너리만 로드해야 합니다([`SECURITY.md`](SECURITY.md) 참고).
- **대규모 실전 검증**: 단일 노드, 루프백 다노드, 결정론적 Raft 시뮬레이션(`test-raft-dst`), 위키·관계·벡터 벤치마크는 지속적으로 검증하고 있지만([`docs/benchmarks.ko.md`](docs/benchmarks.ko.md)), 물리적으로 분리된 대규모 LAN 클러스터는 현장 경험이 더 필요합니다.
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

## 문서와 벤치마크

- [`docs/benchmarks.ko.md`](docs/benchmarks.ko.md) ([English](docs/benchmarks.md)): 전문 검색, 동적 관계 조인, Multi-Raft, 벡터, 집계 실측과 뒤처지는 구간, 아직 측정하지 못한 범위
- [`ARCHITECTURE.md`](ARCHITECTURE.md): 시스템 계층, Multi-Raft/HLC, Wimble 통합, 디렉토리 맵
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · [`docs/RUN.md`](docs/RUN.md): 클러스터 기동, `burnish.yaml`, TLS, IAM, 백업, 암호화, 메트릭
- [`docs/design/query-dsl.md`](docs/design/query-dsl.md): Query DSL (전문·벡터·하이브리드·관계 조인·스코어링·집계)
- [`docs/architecture/multiraft.md`](docs/architecture/multiraft.md) · [`docs/contracts/client.md`](docs/contracts/client.md)
- [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

피드백, 이슈 제보, PR 모두 환영합니다. [`CONTRIBUTING.md`](CONTRIBUTING.md)를 참고해 주세요.

*개발 참고: 이 프로젝트는 AI 코딩 도구의 도움을 받아 개발했으며, 설계 판단과 테스트·벤치마크 검증은 작성자가 직접 검토하고 실행했습니다.*

---

## 라이선스

클라이언트/서버 아키텍처 경계와 동일한 이중 라이선스를 적용하며, 역참조 금지는 `src/product/architecture_guard_test.zig`로 자동 검증합니다.

- **MIT**: `src/runtime/`, `src/protocol/`, `src/net/`, `src/sdk/`, `src/client.zig`, `src/c_client/`, `include/`, `bindings/`, `plugins/bmo-ko/` 및 외부 [`tiger3p/wimble`](https://github.com/tiger3p/wimble) 커널
- **PolyForm-Shield-1.0.0**: `src/product/`, `src/cli/`, `src/http_gateway/`, `ui/` (내부 서비스 및 자사 SaaS 백엔드 용도로는 규모 제한 없이 무료이며, Burnish 자체를 경쟁 DBaaS/검색 제품으로 판매할 때만 별도 상용 라이선스가 필요합니다)

상세 내용은 [`LICENSING.md`](LICENSING.md), [`LICENSE`](LICENSE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)를 참고해 주세요.

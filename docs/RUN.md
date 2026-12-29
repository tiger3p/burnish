# 제품 host와 네이티브 SDK 실행

문서 ID: `RUN` · 소유 범위: 실행 명령, 배포 입력, 클라이언트 구성과 종료 절차.

제품 서버는 TLS 네이티브 프로토콜을 제공한다. CLI의 `remote` 명령은 공식 Zig SDK를 사용한다. 입력 파일과 표준 출력의 JSON은 CLI의 표기법이며 네트워크 요청은 [typed 바이너리 프로토콜](design/client-protocol.md)이다. 내구 성공·재시도·검색 시점은 [제품 요구](product/requirements.md)와 [단일 Multi-Raft 아키텍처](architecture/multiraft.md)가 정의한다.

## 빌드와 서버 실행

Zig 버전은 프로젝트 toolchain을 사용한다. native 실행물과 SDK에는 OpenSSL 3.x의 `ssl`·`crypto` 라이브러리와 pkg-config 정보가 필요하다. embedded `wimble` 모듈은 이 의존성을 갖지 않는다.

```sh
mise exec -- zig build
# 권장: 인프라 전용 burnish.yaml (컬렉션·샤드 범위 없이 빈 클러스터로 기동)
./zig-out/bin/burnish serve examples/product/burnish.yaml
# 또는 환경변수 전용 기동 (K8s / Docker)
BURNISH_TLS_CERT=... BURNISH_TLS_KEY=... ./zig-out/bin/burnish serve --env
# 기존 레거시 JSON 설정도 100% 하위 호환 유지
./zig-out/bin/burnish serve examples/product/node.json
```

`ready node=1 native=127.0.0.1:9000 metrics=127.0.0.1:9100`는 `Meta-Raft`·로컬 `Shard-Raft` 기동과 리더 선출을 마치고 외부 접수를 연 상태다(`network.metrics` 또는 `metrics_bind`를 설정하면 `metrics=...` 주소도 함께 출력한다). 컬렉션이 0개인 빈 클러스터로 기동해도 `readyz`·`get_routes`(빈 목록)·빈 `search`(`count: 0, hits: []`)가 정상 동작한다.

예시는 `.work/burnish-yaml-example`(또는 `.work/service-example`)에 저장한다. 같은 디렉터리로 재시작하면 `SharedWal`·`meta.ckpt`·`shard.ckpt`·`BRIMAGE7`/`BRCSR002`에서 상태와 검색 색인을 복구한다. 두 프로세스는 같은 데이터 디렉터리를 동시에 열 수 없다. 설정 파일(`.yaml`/`.yml`/`.json`)은 **엄격 파싱**(알 수 없는 키·중복 키·탭 들여쓰기 즉시 거절)으로 검증하며 `BURNISH_*` 환경변수로 각 항목을 오버라이드할 수 있다(`BURNISH_CONFIG`로 기본 설정 경로 지정 가능).

예시의 `testdata/client-tls` 인증서와 공개된 private key는 로컬 개발 fixture다. 운영 배포는 자체 서버 인증서·private key·신뢰 CA(`peer_tls` 포함)를 명시한다. SDK는 CA와 TLS 서버 이름을 확인하며 검증 실패 시 다른 전송으로 전환하지 않는다. 암호화된 private key에 대해 서버가 터미널 암호 입력을 요청하지 않는다.

## SDK CLI 호출

서버 예시의 안정 client identity는 `local-example`, token은 `local-example-token`이다. 서버는 token SHA-256을 구성하며 client 파일은 실제 token을 가진다. 운영 credential 파일의 접근 권한은 해당 애플리케이션이 관리한다.

```sh
./zig-out/bin/burnish remote examples/product/client.json put menu example create-menu-example examples/product/put.json
./zig-out/bin/burnish remote examples/product/client.json patch menu example change-menu-price examples/product/patch.json
./zig-out/bin/burnish remote examples/product/client.json search examples/product/search.json
./zig-out/bin/burnish remote examples/product/client.json delete menu example delete-menu-example
```

PUT/PATCH는 `kind key request_identity input_file`, DELETE는 `kind key request_identity`를 받는다. 조건은 뒤에 `--revision <64자리 hex>`, `--incarnation <64자리 hex>`, `--schema <64자리 hex>`, `--existence any|missing|present`로 지정한다. SDK 애플리케이션은 같은 필드를 `MutationHeader`로 전달한다.

같은 명령을 재관측할 때 identity·조건·원본을 유지한다. 새 변경에는 새 identity를 사용한다. `Applied`의 version은 검색 포함 조건으로 사용할 수 있으며 쓰기 응답 자체가 검색 공개를 기다리지는 않는다. `Rejected`는 원래 조건 판정이다. transport/관측 실패와 `outcome_unknown`은 내구 거절이 아니며 원래 identity로 해소한다.

출력은 SDK의 typed mutation/search/failure 결과를 JSON으로 표현한다. 조건 거절·관측 실패·통신 실패는 비정상 종료 코드다. 검색 결과는 `view`, `cut`, 정확한 `count`, `hits`를 포함한다. hit는 `kind`, `key`, `score`를 가진다. 부분 hit만 받은 상태를 성공으로 반환하지 않는다.

## 검색 입력

[search.json](../examples/product/search.json)은 다음 형태다.

```json
{"query":{"match_all":{}},"mode":{"fresh":{}},"limit":10}
```

정확한 색인 term 검색은 `{"query":{"term":{"field":"title","value":"메뉴"}},"limit":10}`이다. `term.value`는 검색 시 재분석하지 않는다. mode 생략/`{"nrt":{}}`는 마지막 완성 공개 시점, `{"fresh":{}}`는 해당 요청의 safe cut까지, `{"at_least":{"domain":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"sequence":1}}`은 해당 write version 이상을 읽는다. version의 domain은 쓰기 응답과 같아야 한다.

`limit`은 필수이며 0이면 hit 없이 count를 구한다. `kinds` 생략은 권한 있는 전체 종류다. SDK는 서버가 광고한 capability만 호출하며 입력 상한·자원 부족·공개 불가를 명시적 오류로 처리한다. 일반 query·관계 검색·페이지의 의미는 검색 계약이 소유한다.

## 서버 구성의 책임 (`burnish.yaml` 및 레거시 JSON 엄격 스키마)

권장 `burnish.yaml`([examples/product/burnish.yaml](../examples/product/burnish.yaml))은 해당 노드의 정적 인프라 바인딩만 소유하며 초기 테이블(`sources`)·64비트 샤드 해시 구간을 포함하지 않는다.

| `burnish.yaml` 섹션 | 주요 키 및 대응 환경변수(`BURNISH_*`) |
|---|---|
| `cluster` | `name`(미지정 `domain` 자동 파생), `domain`(32-hex/16B), `seeds`(`"1=host:9101"` 또는 StatefulSet 호스트명; 자기 자신 자동 제외), `voters`(미지정 시 `seeds` 기반 자동 도출). 환경변수: `BURNISH_CLUSTER_{NAME,DOMAIN,SEEDS,VOTERS}` |
| `node` | `id`(양의 정수 또는 `auto` — K8s StatefulSet `HOSTNAME` 끝 번호 `+ 1` 자동 추론, 기본 `1`), `data_dir`. 환경변수: `BURNISH_NODE_ID`, `BURNISH_DATA_DIR` |
| `network` | `native`, `peer`, `metrics`(`"0.0.0.0:9000"`·`"[::]:9000"` 형식), 선택 `ingress.{connections,call_budget,frame_bytes,input_bytes,response_bytes,handshake_ms,drain_ms}`. 환경변수: `BURNISH_NETWORK_{NATIVE,PEER,METRICS}` |
| `resources` | `cpu_workers`, `memory_limit`(`2Gi`·`512Mi` 단위; `data 25% / control 15% / native 60%` 자동 분배), 선택 `data_heap`/`control_heap`/`native_heap`, `disk_limit`, `disk_warn_percent`, `disk_flood_percent`, `wal_segment_size`, `body_part_size`, `checkpoint_wal_size`, `shutdown_ms`. 환경변수: `BURNISH_{CPU_WORKERS,MEMORY_LIMIT,DATA_HEAP,CONTROL_HEAP,NATIVE_HEAP,DISK_LIMIT,DISK_WARN_PERCENT,DISK_FLOOD_PERCENT}` |
| `security` | `enabled`(초기 `admin` 부트스트랩 활성화; `BURNISH_SECURITY_ENABLED`), `tls.{cert,key,ca,server_name,certificate_bytes}`(`ca` 지정 시 `peer_tls` 자동 활성화), 선택 `peer_tls`, 선택 break-glass `credentials`(`token_sha256` 64-hex 또는 로드 시 SHA-256 해시되는 `token`), `encryption_key_file`, `encryption_cipher`. 환경변수: `BURNISH_SECURITY_ENABLED`, `BURNISH_ADMIN_PASSWORD`, `BURNISH_TLS_{CERT,KEY,CA,SERVER_NAME}`, `BURNISH_PEER_TLS_*`, `BURNISH_ENCRYPTION_{KEY,KEY_FILE,CIPHER}` |
| `logging` | `audit_path`, `obs_path`, `slow_query_ms`, `slow_write_ms`, `slow_query_us`, `slow_write_us`, `redact_sensitive`. 환경변수: `BURNISH_{AUDIT_LOG_PATH,OBS_LOG_PATH,SLOW_QUERY_MS,SLOW_WRITE_MS,SLOW_QUERY_US,SLOW_WRITE_US,REDACT_SENSITIVE}` |
| 최상위 선택 | `plugins`, `tokenizer_plugins`, `gbdt_models`, `host_resources` |

레거시 `node.json` 하위 호환 필드:

| 구성 | 소유하는 배포 입력 |
|---|---|
| `directory` | node 전용 `wal/`·`shards/`·`meta.ckpt` 경로 |
| `journal` | `identity` (`domain`, `node`), 선택 `voters`(Group 0 Meta-Raft), `wal_segment_bytes`, 선택 `wal_disk_bytes`·`artifact_disk_bytes` |
| `peer_listen`, `peers`, `peer_tls` | 내부 mTLS `PeerRpc` 리슨 주소·상대 노드 주소 목록·클러스터 전용 mTLS 인증서/키/CA |
| `sources` | `scope`(shard_id)·`node`·`kind`·`range`(u64 hash 범위)·선택 `voters`(RF voter 집합)·`fields`·`analyzers`·`references`·선택 원격 `endpoint` |
| `credentials` | 안정 `client` identity·`token_sha256`·최소권한 `permissions`(`read`/`write`/`admin`)·선택 `kinds` 범위 |
| `ingress` | 외부 TLS 리슨 주소·인증서/키·연결/call 예산·frame/input/response 한도·handshake/drain 종료 상한 |
| `cpu_workers`, `*_heap_bytes` | CPU 워커 수와 `data_heap_bytes`·`control_heap_bytes`·`native_heap_bytes` 풀 예산 |
| `body_part_bytes`, `checkpoint_wal_bytes` | `BodyStore` 파트 롤 크기와 자동 백그라운드 체크포인트 WAL 임계치 |
| `disk_limit_bytes`, `disk_warn_percent`, `disk_flood_percent` | 노드 디스크 상한(기본 4GiB 또는 `journal.*_disk_bytes + read.runtime.files.disk` 합산)과 2단계 워터마크(기본 경고 85% / 읽기전용 flood-stage 92%) |
| `metrics_bind` | 선택 운영 HTTP 리스너(`GET /metrics`, `GET /livez`, `GET /readyz`, `GET /healthz`; loopback 전용 admin 인증 `POST /admin/reload`, `POST /admin/recover-fenced`) |
| `audit_log_path` | 선택 `0o600` append-only JSONL 보안 감사 로그 경로 |
| `obs_log_path`, `slow_query_ms`, `slow_write_ms`, `slow_log_redact_sensitive` | 선택 `0o600` 논블로킹 JSONL 운영/슬로우 로그 경로, 검색·쓰기 임계치(`0`=비활성), 쿼리 리터럴·벡터·키 마스킹(기본 `true`) |
| `encryption_key_file`, `encryption_cipher` | 선택 256비트 마스터 KEK 파일 경로(`0o600`, 원시 32바이트 또는 64자리 hex; 환경변수 `BURNISH_ENCRYPTION_KEY` 대체 가능) 및 AEAD 알고리즘(`xchacha20-poly1305` 기본 / `aes-256-gcm`). 활성화 시 `SharedWal`(`BRWALSG1`)·`BodyStore`(`BRBODY02`)·Core 세그먼트(`BREAT002`)·체크포인트(`BREAT001`)·백업을 저장 암호화하며 `encryption.key`(`BRKEYS01`) 멀티키 링으로 온라인 키 로테이션을 지원 |
| `plugins`, `tokenizer_plugins`, `gbdt_models` | 선택 C ABI 유사도/랭킹 플러그인·외부 토크나이저 플러그인·내장 GBDT 모델 |
| `host_resources` | 선택 물리 호스트 자원 상한 검증 입력(`limits`, `processes`) |

외부 endpoint는 `{"host":"127.0.0.1","port":18942,"server_name":"localhost"}`다. listen IP는 `{"ip4":{"bytes":[127,0,0,1],"port":18942}}` 형태다. `domain`과 `token_sha256`은 고정 길이 바이트 배열이며 `range.last`의 u64 최대값 `18446744073709551615`를 부동소수점으로 반올림해 생성하지 않는다.

## 디스크 워터마크·운영 리로드·Fenced 샤드 복구

- **2단계 디스크 워터마크**: 데이터 디렉터리 실사용량과 `fstatvfs(2)` 파일시스템 여유 공간을 주기적으로 감시한다. 경고(`disk_warn_percent`, 기본 85%) 진입 시 백그라운드 체크포인트·WAL/Body 회수를 선제 가동하고, `flood_stage`(`disk_flood_percent`, 기본 92% 또는 `ENOSPC` 감지) 진입 시 신규 `PUT`/`PATCH`/`ingest`를 `Code.resource_exhausted`로 안전 거절한다. 이때 검색(`read`), `DELETE`, 체크포인트, WAL/Body 회수는 계속 허용되며 사용량이 임계치 아래로 내려오면 자동으로 정상 쓰기를 재개한다.
- **무중단 보안·로그 리로드**: `SIGHUP` 또는 loopback `metrics_bind`의 admin 인증 `POST /admin/reload`로 설정 파일을 엄격 재파싱하여 credential·ingress TLS·peer mTLS·감사 로그(`audit_log_path`)·관측/슬로우 로그(`obs_log_path` 및 임계치/마스킹 정책)를 2단계 prepare-then-commit으로 원자적 교체한다.
- **관측성 프로브·히스토그램·Trace ID**: `GET /livez`는 프로세스 치명 실패가 없는 한 드레인·쿼럼 상실 중에도 `200 OK`를 유지하고, `GET /readyz`(`GET /healthz` 하위 호환)는 드레인·쿼럼 상실·fenced 샤드 발생 시 즉시 `503`을 반환한다(`flood_stage`에서는 읽기·`DELETE` 수용을 위해 `200` 유지). `GET /metrics`는 검색·조인·쓰기·`SharedWal` fsync·Peer-RPC의 lock-free 지연 히스토그램(`_bucket`/`_sum`/`_count`)과 워터마크·리더 이양·백업·fenced 지표를 노출하며, W3C `traceparent`·`X-Request-Id`가 HTTP 게이트웨이(`burnish-http`) → 네이티브 `Open.observation` → 슬로우 로그까지 일관 전파된다.
- **Fenced 샤드 복구**: 치명적 적용 오류로 fence된 로컬 샤드는 `/metrics`(`burnish_fenced_shards`, `burnish_shard_fenced`)와 `/healthz`(`ready: false`, `fenced_shards`)에 즉시 노출된다. loopback `metrics_bind`의 admin 인증 `POST /admin/recover-fenced`(또는 `ClusterNode.recoverFencedShard`)는 필요 시 리더십을 인계한 뒤 정상 리더로부터 `BRSHDW02`(`schema + BRSHDSB1 + BRSHDREV`) 스냅샷을 끌어와 원자적으로 재설치·체크포인트·언펜스한다.

## 종료와 물리 호스트의 자원 배정

`SIGINT`/`SIGTERM`은 신규 접수를 닫고 연결된 SDK에 wire `Drain`을 송신한 뒤 다중 voter 그룹 리더십을 1-RTT `TimeoutNow`로 인계하고 종료한다. `--diagnostics`는 종료 시 계측을 출력하고 `--admission-plan`은 프로세스 자원 보고(`resources`)와 호스트 검증 요약(`host`)을 JSON으로 출력한다.

`host_resources`를 설정한 경우 `serve` 기동과 `--admission-plan` 모두에서 다음 계약을 엄격 검증하며 위반 시 즉시 실패한다.
- `limits`: 양의 `memory_bytes`·`disk_bytes`와 선택 `outside_memory_bytes`·`outside_disk_bytes`.
- `processes`: 이 물리 호스트에서 실행할 각 프로세스의 `--admission-plan` `resources` 목록(중복 `(domain, node)` 금지).
- 현재 노드 자신의 항목이 `processes`에 포함되어야 하며, 선언한 `accounted_memory_bytes`·`disk_bytes`가 실제 계산값보다 작게 축소되어 있으면(`HostProcessUnderstated`) 기동을 거절한다.
- `outside_* + sum(processes.*)`가 `limits.memory_bytes` 또는 `limits.disk_bytes`를 초과하면(`HostResourcesExceeded`) 기동을 거절한다.

`examples/product/node.json`은 단일 노드 로컬 예시(호스트 1GiB 메모리·1GiB 디스크 envelope)이며, 성능 실행기(`tools/performance/`)는 `--host-limits=<JSON 파일>`으로 각 노드의 `--admission-plan`을 수집·검증한 뒤에만 프로세스를 기동한다.

## HTTP/HTTPS API 게이트웨이 (`burnish-http`)

`burnish-http`는 `burnish_client` SDK만을 소비하는 독립 실행형 HTTP/1.1·HTTPS 게이트웨이다(`src/core/`·`src/product/` 무의존).

- **Keep-Alive & HTTPS**: 유휴 연결을 `acceptLoop` `poll()`에서 다중화해 소수 워커로도 대규모 지속 연결을 기아 없이 수용한다(`--keep-alive-ms`, `--max-requests-per-conn`, `--max-connections`). `--tls-cert`·`--tls-key`(또는 JSON `tls_cert_file`·`tls_key_file`)를 지정하면 OpenSSL 3 기반 HTTPS로 기동하며 `ready https=<addr>`를 출력한다.
- **압축 & CORS**: `Accept-Encoding` 품질 가중치(`q=`)에 따라 임계치(`--min-compress-bytes`, 기본 `256`B) 이상 응답을 `zstd` 또는 `gzip`으로 압축하고 `Vary: Accept-Encoding`을 설정한다. `--cors-origin`(`*` 또는 명시적 allowlist) 설정 시 `OPTIONS` Preflight(`204 No Content`)와 `Vary: Origin`을 처리한다.
- **클라이언트 인증·통합 IAM/RBAC·웹 세션·레이트 리밋·접근 로그·프로브**: `Meta-Raft` 통합 IAM 원장(`Users` Argon2id, 불변 기본 5역할 `superadmin`/`operator`/`schema_admin`/`security_admin`/`viewer` + 커스텀 7비트 클러스터 권한 + `kind` 패턴(`*`/`exact`/`prefix-*`)×액션(`read`/`write`/`delete`/`by_query`) 규칙, Scoped API Keys `brn_<id>_<secret>`)을 지원한다. `burnish-http --require-auth`는 `POST /v1/auth/login`(`HttpOnly; SameSite=Strict` HMAC 서명 쿠키 + CSRF 토큰, IP당 로그인 레이트 리밋)·`POST /v1/auth/logout`·`GET /v1/auth/me`, `Authorization: Bearer brn_...` API 키(네이티브 TLS 프로토콜 직접 인증 및 전 노드 즉시 폐기 포함), `/v1/security/{roles,users,api-keys}` CRUD를 제공하며 네이티브 `Open.act_as` Impersonation으로 `ClusterNode`의 라이브 RBAC·감사 로그(`user:<name>`/`apikey:<id>`)와 일관 연동한다. 정적 `auth_tokens` 바인딩(상수 시간 SHA-256 검증)도 하위 호환 유지한다. 초기 부트스트랩(`security.enabled: true` 또는 `BURNISH_ADMIN_PASSWORD`)과 긴급 복구 CLI(`burnish admin-reset-password <config|--env> --password <pw>|--password-file <path>`)를 지원하며, 마지막 활성 `superadmin` 삭제/비활성화는 `409`로 차단한다. 64-샤드 토큰 버킷(`--rate-limit-rps`, `--rate-limit-burst`) 초과 시 `429 Too Many Requests`(`Retry-After`)를 반환한다(`GET /livez`·`/readyz`·`/healthz`는 인증·레이트 리밋 면제). `X-Request-Id` 및 W3C `traceparent` 검증/생성/응답 에코/상위 SDK 전파, `burnish_http_request_duration_seconds` 지연 히스토그램, `0o600` 논블로킹 JSONL 접근 로그(`--access-log` / `access_log_path`, `SIGHUP` 무중단 reopen 지원, 비밀값 무노출)를 제공한다.
- **런타임 컬렉션·분석 API**: `PUT /v1/collections/{kind}`(`shards`·`replicas`·`fields`/`analyzers`/`references`/`default_ttl_ms` JSON으로 `[0, u64_max]` 자동 N분할·균등 voter 배치·원자 생성, `admin` 필수), `GET /v1/collections`·`GET /v1/collections/{kind}`(권한 있는 컬렉션 스키마·샤드 배치·문서 수 조회, `read` 필수), `PATCH /v1/collections/{kind}`(현재 라이브 스키마 기반 무중단 온라인 스키마 진화, `definition_hex` 불필요, `admin` 필수), `DELETE /v1/collections/{kind}`(원자 제거 + 전 voter 샤드 언마운트·디스크 회수, `admin` 필수), `POST /v1/analyze`(내장 분석기·인라인 분석기·라이브 `kind+field` 토큰화·위치·오프셋 검증, `read` 필수).
- **통합 관측·작업·백업·로그·OpenAPI·DSL 진단 API**: `GET /v1/admin/cluster`(`cluster.monitor` 필수, 피어 리프 RPC로 전 노드 Alive·CPU·메모리 3풀·디스크 워터마크·검색/쓰기 p50/p95 지연과 전 샤드 리더/복제본/문서 수/fenced 상태를 1회 통합 조회하며 일부 노드 중단 시 `yellow`로 정상 저하 응답), `GET /v1/admin/jobs`(`cluster.monitor` 필수, `MetaState` 7종 비동기 작업 통합 조회), `GET /v1/admin/backups?repo=<path>`(`cluster.backup` 필수, `BRBCK001` 매니페스트 목록·체인 조회), `GET /v1/admin/logs/audit?limit=N`·`GET /v1/admin/logs/slow?limit=N`(`audit.read` 필수, 고정 `128 KiB` 인메모리 링버퍼 기반 클러스터 전체 최근 감사·슬로우 쿼리/쓰기 JSON 조회), `GET /openapi.json`(공개 OpenAPI 3.1.0 명세). `POST /v1/search`·`/_delete_by_query`·`/_update_by_query`의 잘못된 DSL은 HTTP `400`에 `path`와 `detail`(허용 키·기대 타입)을 함께 반환한다.
- **웹 관리 콘솔 (`--console-dir`, `ui/`)**: 프런트엔드는 Zig 바이너리 및 `zig build`와 완전히 분리된 TypeScript + React + Vite SPA(`ui/`)로 구축된다. `cd ui && npm ci && npm run build`로 `ui/dist` 정적 에셋을 생성한 뒤 `burnish-http <config.json> --console-dir ui/dist`(또는 JSON `console_dir`)로 기동하면 런타임 Node.js 없이 동일 포트에서 6개 운영 화면(로그인, 클러스터 오버뷰, 컬렉션·스키마·분석기 랩, 데이터·쿼리 워크벤치, 백그라운드 작업·백업·토폴로지, 사용자·역할·API 키·암호화·감사/슬로우 로그)을 서빙한다. 정적 서빙 계층은 경로 탈출(`..`/`%2e`·심볼릭 링크)을 차단하고, HTML에 `Cache-Control: no-store`·`Content-Security-Policy(script-src 'self')`를 부여하며, `/v1/*`·`/metrics`·`/openapi.json`·프로브 경로는 절대 SPA 폴백으로 삼키지 않는다(`--console-dir` 생략 시 기존 경량 Playground 폴백 유지).
- **관리 API (`admin` 권한 필수)**: `/v1/admin/{schema,layout,membership,owner,backup,restore}` 엔드포인트(`POST` 시작, `POST /v1/admin/backup/verify` 무결성 검증, `POST /v1/admin/encryption/rotate` 온라인 DEK 로테이션, `GET /{id}?wait_terminal=true|false` 조회, `DELETE /v1/admin/{schema|layout}/{id}` 또는 `POST /v1/admin/{schema|layout}/cancel` 취소)를 제공한다.
- **데이터 수명주기 API (`read` + `write` 권한 필수)**: `POST /v1/_delete_by_query`, `POST /v1/_update_by_query`, `GET /v1/_by_query/{id}?wait_terminal=true|false`, `POST /v1/_by_query/{id}/_cancel`(`DELETE /v1/_by_query/{id}`) 및 문서별 `ttl_ms` / `expires_at_ms`(또는 스키마 `default_ttl_ms`) 자동 만료를 지원한다.

## 클러스터 일관 HLC 온라인 백업·증분 스냅샷·복원 (`BRBCK001`)

도메인 전역 `admin` 권한(`kinds` 미제한)으로 서비스 무중단 상태에서 `MetaState`와 전 샤드의 공통 `backup_ts`(HLC) 스냅샷을 콘텐츠 주소화 저장소(`manifests/<id>.brbck`, `blobs/sha256/<2-hex>/<64-hex>.blob`)에 백업하고 복원한다.

- **2단계 HLC 컷 고정 & 4 MiB 청크 증분 중복 제거**: 코디네이터가 전 샤드의 스냅샷 퇴거를 일시 동결한 뒤 쿼럼 배리어로 `closed_ts >= backup_ts`를 보장하고 각 샤드의 정확히 일치하는 `Generation`을 고정한다. `BRBODY02` 불변 블록과 세그먼트 파일은 4 MiB 청크 SHA-256(암호화 시 결정적 HKDF AEAD + HMAC-SHA256)으로 저장되어 `--parent <id_hex>` 증분 백업 시 변경되지 않은 청크 업로드를 생략한다.
- **무결성 검증 & 전체/선택 `kind` 복원**: `backup verify` 및 `restore run` 실행 전 매니페스트 서명·전체 블롭 해시/AEAD 태그를 fail-closed로 검증하여 1바이트 손상이나 키 불일치 시 클러스터 상태를 변경하지 않고 즉시 거절한다. 빈 클러스터 전체 복원과 라이브 클러스터 선택 `--kind` 복원을 모두 지원하며, 복원 직후 `incarnation` 단조 증가 보장(`applied_index` 워터마크 점프)과 교차 샤드 양방향 역방향 CSR(`BRSHDREV`) 자동 재구축을 수행한다.

```sh
./zig-out/bin/burnish admin admin-client.json backup create --repo /mnt/backup/burnish --wait --json
./zig-out/bin/burnish admin admin-client.json backup create --repo /mnt/backup/burnish --parent <prev_id_hex> --wait --json
./zig-out/bin/burnish admin admin-client.json backup verify --repo /mnt/backup/burnish --json
./zig-out/bin/burnish admin admin-client.json restore run --repo /mnt/backup/burnish --yes --wait --json
./zig-out/bin/burnish admin admin-client.json restore run --repo /mnt/backup/burnish --kind article --yes --wait --json
```

### 원격 오브젝트 스토리지(S3 · R2 · GCS) 증분 백업·복구 레시피

`BRBCK001` 저장소는 불변 콘텐츠 주소화 청크(`blobs/sha256/<2-hex>/<64-hex>.blob`)와 시점 매니페스트(`manifests/<id>.brbck`, `latest`, 암호화 시 `repo.key`) 구조이므로 별도 클라우드 바이너리 없이 표준 `aws s3 sync` 또는 `rclone`으로 S3·Cloudflare R2·GCS에 증분 복제할 수 있다.

> **업로드 순서 계약**: 전송 중단 시 불완전한 매니페스트가 먼저 노출되지 않도록 항상 불변 `blobs/`와 `repo.key`를 먼저 동기화한 뒤 `manifests/`와 `latest`를 올린다. 복원 시에는 내려받은 로컬 스테이징 경로에서 반드시 `backup verify`(전체 해시/AEAD 서명 fail-closed 검증)를 통과한 뒤 `restore run`을 실행한다.

**`aws s3` (AWS S3 / S3 호환 R2·MinIO):**

```sh
# 1. 로컬 스테이징에 온라인 증분 백업 생성 (첫 실행은 --parent 생략)
./zig-out/bin/burnish admin admin-client.json backup create \
  --repo /mnt/backup/burnish --parent <prev_id_hex> --wait --json

# 2. 불변 블롭 먼저 업로드(기존 4 MiB 청크는 자동 건너뜀) -> 매니페스트/latest 게시
aws s3 sync /mnt/backup/burnish/blobs s3://my-bucket/burnish/blobs --size-only
[ -f /mnt/backup/burnish/repo.key ] && aws s3 cp /mnt/backup/burnish/repo.key s3://my-bucket/burnish/repo.key
aws s3 sync /mnt/backup/burnish/manifests s3://my-bucket/burnish/manifests
aws s3 cp /mnt/backup/burnish/latest s3://my-bucket/burnish/latest

# 3. 재해 복구: 내려받기 -> fail-closed 무결성 검증 -> 클러스터 복원
aws s3 sync s3://my-bucket/burnish /mnt/restore/burnish
./zig-out/bin/burnish admin admin-client.json backup verify --repo /mnt/restore/burnish --json
./zig-out/bin/burnish admin admin-client.json restore run --repo /mnt/restore/burnish --yes --wait --json
```

**`rclone` (GCS · Cloudflare R2 · S3 멀티클라우드):**

```sh
# 1. 불변 블롭 우선 복사(--ignore-existing으로 변경 없는 4 MiB 청크 재전송 생략) -> 매니페스트/latest 게시
rclone copy /mnt/backup/burnish/blobs remote:my-bucket/burnish/blobs --ignore-existing --transfers 16
[ -f /mnt/backup/burnish/repo.key ] && rclone copyto /mnt/backup/burnish/repo.key remote:my-bucket/burnish/repo.key
rclone copy /mnt/backup/burnish/manifests remote:my-bucket/burnish/manifests
rclone copyto /mnt/backup/burnish/latest remote:my-bucket/burnish/latest

# 2. 재해 복구: 내려받기 -> 무결성 검증 -> 복원
rclone copy remote:my-bucket/burnish /mnt/restore/burnish --transfers 16
./zig-out/bin/burnish admin admin-client.json backup verify --repo /mnt/restore/burnish --json
./zig-out/bin/burnish admin admin-client.json restore run --repo /mnt/restore/burnish --yes --wait --json
```

## 운영 관리 CLI (`burnish admin`)

`burnish admin <client.json> <subcommand>`는 공식 네이티브 TLS SDK(`sdk.Client`)만으로 모든 컨트롤 플레인 작업을 터미널과 자동화 스크립트에서 수행한다(`credential` 또는 `credential_file` 지원).

```sh
./zig-out/bin/burnish admin admin-client.json status --json
./zig-out/bin/burnish admin admin-client.json routes --kind article --json
./zig-out/bin/burnish admin admin-client.json schema apply schema-v2.json --wait --json
./zig-out/bin/burnish admin admin-client.json layout split --source-scope 101 --left-scope 201 --left-nodes 1,2,3 --right-scope 202 --right-nodes 2,3,4 --expected auto --yes --wait
./zig-out/bin/burnish admin admin-client.json owner transfer --scope 201 --node 2 --endpoint 127.0.0.1:18943 --wait
./zig-out/bin/burnish admin admin-client.json membership add 4 --voters 1,2,3 --yes --wait
./zig-out/bin/burnish admin admin-client.json ingest cancel <id_hex> --epoch 1 --yes
./zig-out/bin/burnish admin admin-client.json by-query delete delete-spec.json --yes --wait --json
./zig-out/bin/burnish admin admin-client.json by-query update update-spec.json --yes --wait --json
./zig-out/bin/burnish admin admin-client.json by-query get <id_hex> --wait --json
./zig-out/bin/burnish admin admin-client.json by-query cancel <id_hex> --yes --json
./zig-out/bin/burnish admin admin-client.json encryption rotate --cipher aes-256-gcm --yes --json
```

- **공통 플래그**: `--json`(단일 라인 기계 판독 JSON 출력), `--wait`(서버 조건 알림 기반 완료 대기), `--timeout-ms <ms>`(핸드셰이크·RPC 데드라인 상한), `--id <32-hex>`(멱등 태스크 ID), `--yes`/`--confirm`(토폴로지·멤버십·필드 삭제·취소 작업 확인 필수).
- **결정적 종료 코드**: `0`(성공), `1`(런타임/전송 오류), `2`(인자/설정 오류 또는 `--yes` 누락), `3`(인증/RBAC 권한 거부), `4`(타임아웃 초과), `5`(컨트롤 플레인 거절·충돌·미존재).

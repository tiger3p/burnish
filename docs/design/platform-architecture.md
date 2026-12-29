# 제품 운영 플랫폼·설정·보안·관리 콘솔 아키텍처

문서 ID: `DESIGN-PLATFORM` · 층위: 설계 · 선행 정의: [ARCH-MULTIRAFT](../architecture/multiraft.md), [CONTRACT-CLIENT](../contracts/client.md), [DESIGN-CLIENT-PROTOCOL](client-protocol.md)

## 1. 핵심 경계 원칙 (Industry Standard Separation)

Elasticsearch · Qdrant · Redpanda · CockroachDB · ClickHouse의 공통 운영 원칙에 따라, **정적 노드 인프라 설정**과 **동적 클러스터 상태(컬렉션·샤드·유저/권한)** 및 **웹 UI 표현 계층**을 엄격히 분리한다.

```text
[브라우저 / CLI / SDK / MCP]
   │  (정적 SPA 로드 + /v1/* JSON, HttpOnly 세션 쿠키 또는 Bearer API Key)
   ▼
[ui/ — TypeScript + React + Vite SPA]            ← Zig 코드 0줄, 빌드 시 정적 dist/만 생성
   │  (`--console-dir` 정적 서빙, 런타임 Node 0)
   ▼
[burnish-http (Zig, 순수 burnish_client 소비자)] ← REST API + 세션 쿠키 + 정적 서빙
   │  (네이티브 TLS + Impersonation 신원 전파)
   ▼
[burnish (Zig, Multi-Raft 제품 계층)]            ← Meta-Raft 정본(컬렉션·배치·IAM·Jobs) + 최종 RBAC/감사
   │
   ▼
[tiger3p/wimble (100% 순수 Zig 검색 커널)]         ← 외부 패키지·C 의존 0 불변 경계
```

### 불변 경계
1. **Wimble 커널 경계 유지**: 설정 파일, HTTP, IAM, 웹 콘솔 관련 코드는 외부 `wimble` 커널에 넣지 않는다.
2. **`http_gateway → sdk` 단방향 유지**: 스키마 JSON→`BRSCHM02` 컴파일, RBAC 최종 판정, 감사 로그 기록은 모두 클러스터(`src/product/`)가 단일 정본으로 수행한다.
3. **UI는 운영 표면일 뿐 보안 경계가 아니다**: 프론트엔드는 `/v1/auth/me`로 메뉴·버튼만 숨기며, 모든 권한 검사와 감사 로그는 Zig 엔진이 최종 강제한다.
4. **`zig build`의 Node.js 무의존**: `ui/`가 없어도 `zig build`·테스트·운영 바이너리는 100% 독립 빌드된다.

---

## 2. 노드 설정 (`burnish.yaml` + 환경변수) 및 빈 클러스터 기동

### 소유 분리
- **노드 설정 파일(`burnish.yaml`)에 남는 것**: 해당 물리/컨테이너 노드의 **정적 인프라 바인딩**만 둔다.
  - `cluster.name`, `cluster.domain`(선택, 미지정 시 `cluster.name` 기반 결정적/영속 생성), `cluster.seeds`
  - `node.id`(K8s StatefulSet 호스트명 끝 숫자 자동 추론 지원), `node.data_dir`
  - `network.{native,peer,metrics,http}` (`"0.0.0.0:9000"` 문자열 형식)
  - `resources.{cpu_workers,memory_limit,disk_limit}` (`2Gi`·`512Mi` 단위 지원; `memory_limit`으로부터 `data/control/native` 3풀 자동 비율 산출, 명시 오버라이드 허용)
  - `security.{enabled,tls.{cert,key,ca},encryption_key_file,encryption_cipher}`
  - `logging.{audit_path,obs_path,slow_query_ms,slow_write_ms,redact_sensitive}`
- **설정 파일에서 제거되는 것**:
  - 초기 테이블/스키마(`sources`) — 빈 클러스터(`0` 컬렉션)로 기동한 뒤 런타임 API로 생성한다.
  - 64비트 샤드 해시 구간(`range.first`/`range.last`) — 내부 구현 세부사항으로 사람이 수동 입력하지 않는다.
  - 개별 운영 사용자/토큰 목록 — 런타임 `Meta-Raft` IAM 원장이 소유한다(기존 `.json` 설정 및 break-glass 정적 `credentials`는 하위 호환 유지).
- **파서 규율**: 외부 C 라이브러리(`libyaml`) 없이 순수 Zig 엄격 YAML 서브셋 파서로 구현하며, 알 수 없는 키와 중복 키를 즉시 거절한다. 모든 키는 `BURNISH_*` 환경변수로 오버라이드 가능하다.

---

## 3. 런타임 컬렉션 API 및 자동 샤드 배치

| 메서드 · 경로 | 권한 | 동작 |
|---|---|---|
| `PUT /v1/collections/{kind}` | `schema.manage` | JSON 스키마 + `shards`(기본 1) + `replicas`(기본 `min(3, live_nodes)`)로 신규 컬렉션 생성 |
| `GET /v1/collections` | `schema.read` | 전체 컬렉션 목록·필드·참조·샤드 배치·문서 수 요약 조회 |
| `GET /v1/collections/{kind}` | `schema.read` | 단일 컬렉션 상세 스키마(`fields`, `analyzers`, `references`, `default_ttl_ms`) 및 샤드 상태 조회 |
| `PATCH /v1/collections/{kind}` | `schema.manage` | 현재 라이브 스키마(`old`)를 서버가 자동 조회해 JSON 변경 스펙으로 온라인 스키마 진화 실행(`definition_hex` 불필요) |
| `DELETE /v1/collections/{kind}` | `schema.manage` | 컬렉션 삭제(`MetaState` 스키마·배치 원자 제거 + 전 voter 샤드 언마운트·디스크 회수) |
| `POST /v1/analyze` | `schema.read` | 텍스트와 컬렉션/필드(또는 분석기 스펙)를 입력받아 실제 토큰·위치·오프셋 반환 |

### 자동 샤드 분할·배치 계약
- `shards = N` 요청 시 `[0, u64_max]`를 빈틈·겹침 없이 `N`등분(`isExactFullCoverage` 불변식 충족)하고, 단조 증가 `shard_id`를 할당한다.
- `replicas = R` 요청 시 `MetaState.nodes`의 활성 노드 중 `R`개를 라운드로빈 균등 선택해 voter 집합을 구성하고, 기존 `cluster_rebalance.pushBundleToNode`로 빈 `BRSHDW02` 샤드를 스테이징한 뒤 `Meta-Raft`에 원자 커밋한다.
- 벤치마크·데모·앱 모두 빈 서버 기동 후 `PUT /v1/collections/{kind}`로 테이블을 생성한다.

---

## 4. 통합 IAM / RBAC (`Meta-Raft` 원장 · 웹 로그인 · Impersonation)

### 권한 모델 (직교 2계층)
1. **클러스터 운영 권한 (7비트)**:
   - `cluster.monitor`: 노드·샤드·메트릭·라우트·작업 목록 읽기
   - `schema.read`: 컬렉션/스키마 조회 및 `POST /v1/analyze`
   - `schema.manage`: 컬렉션 생성·스키마 변경·삭제
   - `cluster.topology`: 샤드 split/merge/rebalance, 리더 이양, 멤버십 변경, fenced 복구
   - `cluster.backup`: 백업 목록/생성/검증, 복원 실행
   - `cluster.security`: Users · Roles · API Keys 관리, 저장 암호화 키 로테이션
   - `audit.read`: 감사 로그 · 슬로우 쿼리 로그 열람
2. **데이터(`kind`) 권한 (Kind별 규칙 목록)**:
   - Role의 `kinds` 배열 각 항목이 `{ pattern, actions: [read, write, delete, by_query] }`를 정의한다(`*` 및 접두사 `logs-*` 지원).
   - 운영 권한(`cluster.monitor`, `cluster.backup`, `cluster.topology`)은 고객 문서 `read` 권한을 암묵 부여하지 않는다.
3. **기본 내장 역할(Built-in 5종)**:
   - `superadmin` · `operator` · `schema_admin` · `security_admin` · `viewer` (+ 커스텀 Role CRUD).

### 주체(Principal) 및 안전 불변식
- **`MetaState(Group 0)` 단일 정본**: `RoleRecord`, `UserRecord`(Argon2id 해시 + 랜덤 솔트), `ApiKeyRecord`(prefix + SHA-256 + 만료일 + 폐기 플래그)를 Raft 합의·스냅샷·`BRBCK001` 백업에 통합한다.
- **락-프리 핫패스**: `Meta-Raft`가 IAM 변경을 적용할 때 `Gateway.Configuration`의 원자적 refcounted `IamSnapshot`을 즉시 교체해 재시작 없이 전 노드에 반영한다.
- **권한 상승·자가 잠금 차단**: API Key는 발급자 본인 권한의 부분집합으로만 발급(평문은 발급 응답 1회만 노출)하며, 마지막 활성 `superadmin`은 삭제·비활성화할 수 없다.
- **웹 로그인 & Impersonation**:
  - `POST /v1/auth/login` → 서명 `HttpOnly; SameSite=Strict` 세션 쿠키 + CSRF 토큰 발급, `POST /v1/auth/logout`, `GET /v1/auth/me`.
  - 로그인/API Key로 식별된 실제 주체(`user:<name>` / `apikey:<prefix>`)가 네이티브 프로토콜로 전파되어 엔진 최종 RBAC 판정과 `audit_log.principal`에 일관 기록된다.
  - Role 바인딩은 추후 OIDC/JWT 그룹 매핑(`oidc_group:<name>`) 확장을 위해 `principal_type` 필드를 열어둔다.
- **초기 부트스트랩**: `security.enabled: true` 첫 기동 시 `BURNISH_ADMIN_PASSWORD`가 있으면 적용, 없으면 안전한 랜덤 비밀번호를 1회 생성해 콘솔에 출력한다. 분실 시 `burnish admin-reset-password`로 로컬 복구한다.

---

## 5. 통합 관측 · 작업(Jobs) · 백업 목록 · 로그 API

| 엔드포인트 | 권한 | 소유 데이터 / 동작 |
|---|---|---|
| `GET /v1/admin/cluster` | `cluster.monitor` | 피어 RPC로 전 노드의 Alive·CPU·메모리 3풀·디스크 워터마크·지연 히스토그램과 전 샤드 리더/팔로워/문서수/fenced 상태를 1회 통합 반환 |
| `GET /v1/admin/jobs` | `cluster.monitor` | `MetaState`의 7종 비동기 작업(schema/layout/membership/owner/backup/restore/by-query) 통합 목록·상태·진행 정보 |
| `GET /v1/admin/backups` | `cluster.backup` | `BRBCK001` 저장소의 매니페스트 목록·HLC 시점·크기·부모 체인 |
| `GET /v1/admin/logs/audit` | `audit.read` | `AuditLog` 고정 메모리 링버퍼의 최근 N건 JSON 반환 |
| `GET /v1/admin/logs/slow` | `audit.read` | `ObsLog` 고정 메모리 링버퍼의 최근 N건 슬로우 쿼리/쓰기 JSON 반환 |
| `GET /openapi.json` | public | HTTP REST API OpenAPI 3.1 명세 |

---

## 6. Admin Console (`ui/`) 및 원터치 통합 배포

- **프론트엔드(`ui/`)**: TypeScript + React + Vite SPA. `burnish-http --console-dir <path>`가 정적 파일만 서빙한다(경로 탐색 차단, SPA fallback, `--console-dir` 미지정 시 기존 경량 Playground 폴백).
- **6개 핵심 화면**:
  1. **Login & Profile** (ID/PW · API Key 로그인, `/v1/auth/me` 기반 권한별 메뉴 필터링)
  2. **Cluster Overview** (전 노드 리소스·지연 p50/p95·샤드 리더 분포·Fenced 원클릭 복구)
  3. **Collections & Analyzer Lab** (스키마 생성/수정/삭제, 참조 관계 그래프, 한국어/ngram 토큰 뷰어)
  4. **Data Browser & Query Workbench** (`_source` 테이블/상세 편집, 스키마 인식 쿼리 에디터, Highlight/`explain` 점수 분해, 멀티홉 조인 템플릿)
  5. **Operations** (통합 Jobs 목록/취소, Topology Split/Merge/Rebalance/Owner, Backup & Restore)
  6. **Security & Audit** (Users · Roles 권한 매트릭스 · API Keys · 암호화 키 로테이션 · Audit/Slow 로그 뷰어)
- **통일된 배포 모델**:
  - `Dockerfile` 멀티스테이지(`node`로 `ui/dist` 빌드 + `zig`로 바이너리 빌드 → 최종 런타임엔 Node 0).
  - 단일 `docker run -p 8080:8080`, 물리 3노드(`cluster-init` / env 기반), `docker compose`, K8s Helm 모두 동일한 `burnish.yaml` + 빈 클러스터 기동 + 내장 Admin Console을 사용한다.

---

## 7. 명시적 비범위 (과잉 방지)

- Kibana식 범용 BI 대시보드 빌더·차트 저장소·Spaces/Tenants·Alerting·SIEM·ML 플러그인.
- Zig 서버 내부의 풀 OIDC/SAML/LDAP 프로바이더 구현(추후 게이트웨이 앞단 표준 JWT/JWKS 검증기 또는 외부 프록시로 확장).
- 별도 상시 실행 BFF(Node/Go) 관리 서버 프로세스 추가.
- 앱 최종 사용자(수십만~수백만 End-User)를 DB `Users`에 저장하는 안티패턴(최종 사용자 ACL은 Burnish Multi-Hop Relation Join으로 해결).

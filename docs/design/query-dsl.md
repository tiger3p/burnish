# Burnish Query DSL v2 및 분산 쿼리 실행 설계

문서 ID: `DESIGN-QUERY-DSL` · 층위: 구현 설계

소유 범위: Burnish의 단일 정본 JSON Query DSL v2 문법, 4개 직교 대수(`Pipeline` · `Predicate` · `Expression` · `Retrieve`)의 의미론과 컴파일 규칙, 외부 네이티브 프로토콜의 확장 framing, Wimble Core와의 순수 단일 샤드 경계, 분산 HLC 실행·집계·조인·벡터·중첩 JSON·적재 정상화 계약.

선행 정의:
- 제품 요구: [제품 계약](../product/requirements.md)
- 외부 프로토콜: [DESIGN-CLIENT-PROTOCOL](client-protocol.md)
- Zig SDK 경계: [DESIGN-ZIG-SDK](zig-sdk.md)
- 근거 및 비용 판정: [EVIDENCE-METHOD](../evidence/METHOD.md)

---

## 1. 설계 철학과 불변 계약

Burnish Query DSL v2는 와이어 IR(`values.Plan`, `relations.Plan`, `positions.Query`, `json_nested`)의 정수 인덱스 조립 구조를 사용자 표면에서 완전히 제거하고, **4개의 직교 빌딩블록**으로 전체 검색·벡터·관계·집계 기능을 통일한다.

1. **Schema-First 단일 태그 규칙**: 모든 연산자는 `{ "<verb>": <spec> }` 단일 키 객체로 표현하며, 사용자 필드명은 항상 값(`"field": "title"`)으로만 등장한다. Elasticsearch의 동적 키 맵(`{"term": {"title": "a"}}`)을 금지해 JSON Schema·OpenAPI·TypeScript·정적 진단 경로의 모호함을 0으로 유지한다.
2. **선언적 외부, 비재귀 평면 DAG 내부**: [src/sdk/dsl.zig](../../src/sdk/dsl.zig) 단일 SSOT 컴파일러가 선언적·재귀적 JSON을 검증·컴파일해 기존의 안전한 비재귀 바이너리 DAG([query.zig](../../src/protocol/search/query.zig), [values.zig](../../src/protocol/search/values.zig), [relations.zig](../../src/protocol/search/relations.zig), [window.zig](../../src/protocol/search/window.zig))로 하강한다. `dsl.zig`는 `src/core/`·`src/product/`를 import하지 않는다.
3. **모집단과 후보 탐색의 정직한 분리**: `query` + `filter`(+ `relation` 세미조인)가 정확한 모집단(`count`, `aggs`, `suggest`)을 결정한다. `retrieve`(ANN/하이브리드/다단계 `prefetch`/리랭크/MMR)는 그 모집단 안에서 Top-K 후보와 기본 점수를 산출하며, `{"var": "score"}`는 `score`·`sort`에서만 허용하고 `filter`·`aggs`·`select`에서는 컴파일 시점에 거부한다(최종 점수는 각 히트의 최상위 `score` 필드로 항상 반환된다).
4. **동일 HLC 스냅샷 격리**: 본 검색, 다중 홉 `relation`, `include` 하이드레이션, `json_nested inner_hits`, 분산 집계 및 커서 페이징은 모두 단일 `read_ts`에서 실행된다.
5. **명시적 비대상 경계 (2가지)**:
   - 가변 깊이 재귀 경로 탐색(`1..*` 최단경로·사이클·PPR) 및 그래프 DB화 — 고정 홉 DAG와 저수준 조인(`relation`·`include`)만 제공한다.
   - 튜링완전 런타임 스크립트(`Painless`급 루프·임의 문자열 파싱) — 안전한 선언적 `Expression` AST와 코어의 bounded 산술 바이트코드([script/program.zig](../../src/core/script/program.zig)) 및 외부/GBDT `rerank` 모델만 제공한다.

---

## 2. 4개 직교 빌딩블록 문법 (단일 정본)

구버전 와이어 노출 문법(`analytics` 래퍼, 정수 인덱스 `field:0`/`stage:0`/`slot:0`/`computed:0`, 중복 `_source` 별칭)은 단일 정본 원칙에 따라 제거하고 아래 4개 블록으로 통일한다.

### 2.1 Pipeline (최상위 검색 요청)

요청 키는 실제 실행 순서와 비용 경계를 그대로 따른다.

```text
Scope      : kinds, mode ("nrt" | "fresh" | {"at_least": {"domain": hex32, "sequence": u64}})
Bindings   : let          (이름 → Expression | RelationReduction 맵)
Population : query, filter, similarity (lexical BM25 전용 옵션)
Retrieval  : retrieve     (단일 vector | 다중 branches+fuse | 다단계 prefetch | rerank | mmr)
Ranking    : score, sort, collapse, min_score
Summary    : aggs, suggest, exact_count
Output     : source, select, include, highlight, explain, offset, limit, page
```

- `kinds`: 생략 시 권한 범위 내 전체 컬렉션.
- `offset` vs `page`: `offset`은 얕은 페이지 이동용(`offset + limit <= 10_000` 상한 가드), `page`는 동일 HLC 스냅샷의 깊은 커서 페이징용이다. `offset > 0`과 `page != null`의 동시 지정은 오류(`InvalidDsl`)다.
- `min_score`: 유한 실수. `retrieve` 브랜치별 `score_threshold`와 최상위 `min_score`를 모두 지원한다. 최상위 `min_score`는 최종 점수(융합·리랭크·`score` 수식 반영 후) 기준으로 적용하며, `exact_count`/`aggs` 모집단 정확성 계약을 깨지 않도록 히트 필터링 의미를 문서·응답에 일관되게 유지한다(브랜치 `score_threshold`는 융합 전 해당 브랜치 후보에서 제거).

### 2.2 Predicate (조건 대수 — 모든 조건 위치 공통)

`query`, `filter`, `relation.where`, `include.where`, `json_nested.where`, `retrieve`의 `lexical`, `aggs`의 `filters`가 모두 동일한 `Predicate` 문법을 사용한다.

| 분류 | 연산자 | 핵심 필드 |
|---|---|---|
| 기본 | `"match_all"`, `"match_none"` | 단위 문자열 |
| 자연어 (분석) | `match` | `field`, `text`, `operator` (`"or"`\|`"and"`), `minimum_should_match?`, `fuzziness?`, `prefix_length?`, `synonyms?` (`bool`, 기본 `true`), `boost?` |
| 자연어 구문 | `match_phrase` | `field`, `text`, `slop?` (기본 `0`), `synonyms?`, `boost?` |
| 다중 필드 자연어 | `multi_match` | `fields` (`["title^3", "body"]`), `text`, `type` (`"best_fields"`\|`"most_fields"`\|`"cross_fields"`), `tie_breaker?`, `operator?`, `minimum_should_match?`, `fuzziness?`, `synonyms?` |
| 쿼리 문자열 | `query_string` | `text`, `fields?`, `default_operator?` (`"or"`\|`"and"`), `tie_breaker?`, `synonyms?`, `fuzzy_max_expansions?` |
| 정확·집합·존재 | `term`, `terms`, `exists` | `term`: `{field, value}` · `terms`: `{field, values: [...]}` · `exists`: `"field"` 또는 `{field}` |
| 개방/폐쇄 범위 | `range` | `field`, `gt?`, `gte?`, `lt?`, `lte?`, `type?` (생략 시 서버 `Schema`에서 자동 추론; 숫자·날짜·IP·문자열·포인트 지원) |
| 사전 확장 | `prefix`, `wildcard`, `fuzzy`, `regex` | `field`, `text`, `limit?`, `rewrite?`, `max_edits?`, `prefix_length?`, `transpositions?`, `case_insensitive?` |
| 위치 대수 (재귀) | `positions` | `field`, `scoring?` (`"span"`\|`{"interval": {pivot, exponent}}`), `root`: 재귀 노드 (`term`, `analyzed`, `pattern`, `or`, `near`, `phrase`, `repeating`, `filter`, `position_range`, `excluding`, `containing`, `within`, `relation`, `at_least`, `field_mask`, `extend`, `none`) |
| 공간 · IP | `geo_box`, `geo_distance`, `geo_polygons`, `geo_shape`, `ip_range`, `point_range` | 기존 공간·IP 스펙 유지 (단일 태그 통일) |
| JSON | `json_path`, `json_nested` | `json_nested`: `{field, path?, where: <Predicate>, inner_hits?: {name?, size?, offset?, sort?, source?}}` — 구 `musts/shoulds` 평면 배열 제거, `Predicate` 재귀 문법 사용 |
| 표현식 비교 | `cmp` | `{op: "eq"\|"ne"\|"lt"\|"le"\|"gt"\|"ge", left: <Expr>, right: <Expr>}` — 양변 모두 임의 `Expression` 허용 (`Binding vs Binding` 정공법) |
| 논리 조합 | `and`, `or`, `not`, `bool`, `dis_max`, `boost`, `constant_score` | `and`/`or`: `[<Predicate>, ...]`, `not`: `<Predicate>`, `bool`: `{must?, filter?, should?, must_not?, minimum_should_match?}` |
| 분산 관계 세미조인 | `relation` | `{as?, field, direction? ("outgoing"\|"incoming"), targets? (string[] 또는 생략=다형성), where?: <Predicate>, let?: {...}}` — `and`/`or`/`not`/`bool` 내부 어디서나 로컬 조건과 자유롭게 조합 가능 (`OR(로컬, 관계)` 포함) |

### 2.3 Expression (값 대수 — 모든 값·수식 위치 공통)

`let`, `score`, `sort`, `select`, `aggs`, `collapse`, `cmp`가 모두 동일한 `Expression` 문법을 사용한다.

- **리터럴**: 일반 JSON 원시값(`42`, `3.14`, `"active"`, `true`, `null`).
- **필드 참조**: `{"field": "price"}` 또는 고급 투영 `{"field": "meta", "type?": "...", "selector?": "min"|"max"|"middle_min"|"middle_max", "json?": {"path": [...], "type": "..."}, "spatial?": ...}`. `type` 생략 시 와이어에 `Kind.auto`를 기록하고 서버가 `Schema`에서 자동 해석한다.
- **이름 참조**: `{"let": "recency"}` (`let`에 정의된 재사용 식), `{"var": "score"}` (기본/융합 점수 — `score`·`sort` 전용; 최종 히트 점수는 응답 `hit.score`에 항상 포함된다).
- **관계 축약 참조**:
  - 기존 명명된 `relation` 스테이지 재사용: `{"rel": "author", "reduce": "max", "field": "reputation", "population?": "targets"|"paths", "where?": <Predicate>}`
  - 독립 좌측 조인(필터 강제 없음): `{"rel": {"field": "cited_by", "direction": "incoming", "targets": ["articles"], "where?": <Predicate>}, "reduce": "count"}`
- **연산자**:
  - 다항 산술(컴파일러가 좌결합 이항 DAG로 하강): `add`, `sub`, `mul`, `div`, `min`, `max`, `coalesce` (`[<Expr>, <Expr>, ...]`)
  - 단항 수학: `neg`, `abs`, `ln`, `log10`, `log1p`, `exp`, `sqrt`
  - 랭킹 함수: `decay: {curve: "exp"|"gauss"|"linear", of: <Expr>, origin, scale, offset?, decay?}`, `clamp: {of: <Expr>, min, max}`, `if: {when: {op, left, right}, then: <Expr>, else: <Expr>}`

### 2.4 Retrieve (탐색·융합·리스코어·다양성 대수)

기존 분리돼 있던 `vector`와 `window`를 하나의 재귀 가능한 `retrieve` 대수로 통합한다.

- **단일 리프**:
  - `{"lexical": <Predicate>, "similarity?": {...}, "size?": u32, "weight?": f32, "score_threshold?": f32}`
  - `{"vector": {"field": "...", "nearest"|"recommend_best_score"|"recommend_sum_scores"|"context"|"discover"|"feedback": ..., "nav?": {"mode": "automatic"|"exact"|"ann", "ef_search?": u32, "visit_limit?": u32}, "score_threshold?": f32}, "size?": u32, "weight?": f32}`
- **다중 브랜치 융합**:
  - `{"fuse": "dbsf" | {"rrf": f32}, "branches": [<Retrieve>, ...], "size": u32}`
- **다단계 `prefetch` 리스코어 (최대 깊이 4)**:
  - `{"prefetch": [<Retrieve>, ...] | <Retrieve>, "rescore": {"vector": {...}, "missing?": "drop"|"zero"}, "size": u32}`
- **후처리 단계 (조합 가능)**:
  - `"rerank": [{"name": "...", "version?": u64, "context?": "...", "keep": u32, "features": [...]}]`
  - `"mmr": {"field": "embedding", "lambda": 0.5, "candidates?": 100}`

### 2.5 명명된 맵: `aggs`, `select`, `suggest`, `include`

- **`aggs`**: `{ "<name>": { "<agg_type>": {...}, "aggs?": { ... }, "pipelines?": { ... } } }`
  - 지원 타입(Wimble Core 100% 개통): `count`, `sum`, `min`, `max`, `avg`, `stats` (`extended?`, `script?`), `scripted_metric`, `cardinality` (`mode`: `"hll"`\|`"exact"`, `precision?`), `percentiles` (`percents`, `mode`: `"tdigest"`\|`"exact"`, `compression?`), `top_hits` (`size`, `offset?`, `sort?`, `source?`, `fields?`), `terms` (`size?`, `order?`, `metric_order?`), `multi_terms`, `composite` (`size`, `sources`, `after?`), `facet` (`root?`, `depth?`, `encoding?`), `ranges`, `filters`, `histogram`, `date_histogram` (`fixed_interval?` | `calendar_interval?`, `time_zone?`, `offset?`, `hard_bounds?`, `extended_bounds?`, `min_doc_count?`), `nested` (`field`, `path`, `where?`).
  - `pipelines`: `sum_bucket`, `avg_bucket`, `min_bucket`, `max_bucket`, `cumulative_sum`, `derivative`, `moving_average`.
- **`select`**: `{ "<name>": <Expr> }` → 히트별 `values: { "<name>": scalar }`로 반환.
- **`suggest`**: `{ "<name>": { "field", "text", "mode?": "prefix"|"fuzzy"|"fuzzy_prefix", "size?", "max_edits?", "prefix_length?", "transpositions?" } }`.
- **`include`** (저수준 동일 HLC 1-RTT 조인 하이드레이션, 재귀 최대 깊이 4):
  ```json
  "include": {
    "author": {
      "field": "author_id",
      "direction": "outgoing",
      "targets": ["users"],
      "where": { "term": { "field": "active", "value": true } },
      "limit": 1,
      "source": ["name", "reputation"],
      "include": {
        "org": { "field": "org_id", "targets": ["orgs"], "source": ["name"] }
      }
    }
  }
  ```
  - **응답 형태 (정규화 테이블 + 히트별 링크)**:
    - 최상위: `"included": { "<kind>": { "<key>": { "source": {...}, "links?": {...} } } }`
    - 각 히트: `"links": { "<alias>": [ { "kind": "...", "key": "..." }, ... ] }`
    - 여러 히트가 동일한 허브 엔티티(예: 동일 조직/작성자)를 참조해도 본문 전송 중복이 0이며, 다중 홉 다이아몬드 참조도 깔끔하게 표현된다.

---

## 3. 외부·내부 바이너리 와이어 확장 설계

기존 N-1 프레이밍([methods.zig](../../src/protocol/client/methods.zig))을 깨뜨리지 않으면서 향후 확장에도 덧붙임 해킹이 생기지 않도록 **단일 자기서술 TLV 확장 트레일러**를 도입한다.

### 3.1 `Search` / `SearchResult` TLV 트레일러 (`0xFE`)
- 기존 필수/선택 트레일러(`source`, `highlight`, `explain`, `exact_count=false` 마커 `0x02`) 뒤에 **단일 마커 `0xFE`**로 시작하는 확장 블록을 선택적으로 붙인다(미사용 시 0바이트, 기존 N-1 바이트열 100% 보존).
- 확장 블록 구조: `[count: u16]` 뒤에 오름차순 `ext_id: u16` 목록 `[ext_id: u16, payload_len: u32, payload]`:
  - `Search` 확장 ID:
    - `1`: `SearchOptionsExt { min_score: ?f32, offset: u32 }`
    - `2`: `IncludePlan` (재귀적 `include` 명세)
    - `3`: `AggTreePlan` (Wimble Core 12종 + 중첩 `children` + `pipelines` + `nested agg`)
    - `4`: `NestedInnerHitsPlan` (`json_nested inner_hits` 명세)
    - `5`: `RetrievePipelineExt` (다단계 `prefetch` 리스코어 + `mmr` + 브랜치별 `score_threshold`)
    - `6`: `ResponseNamesMeta` (`select`·`aggs` 이름 매핑 — 서버가 `SearchResult` 확장 ID `4`로 에코)
  - `SearchResult` 확장 ID:
    - `1`: `IncludedTable` (`included[kind][key]` + 히트별 `links`)
    - `2`: `AggTreeResults` (명명된 중첩 집계·파이프라인·`composite` 커서 결과)
    - `3`: `NestedInnerHitsResults` (히트별 `inner_hits[name]`)
    - `4`: `ResponseNamesMeta` (`select`/`aggs` 이름 매핑 — SDK가 로컬로 보유할 수도 있음)

### 3.2 `protocol/search/` 추가 태그 (비파괴적 enum 확장)
- [query.zig](../../src/protocol/search/query.zig):
  - `Node` 추가 태그: `analyzed_match = 23`, `analyzed_phrase = 24`, `multi_match = 25`, `query_string = 26`, `terms = 27`, `range = 28` (개방/폐쇄 + 스키마 자동 추론), `blended_terms = 29`, `relation_ref = 30` (분산 실행기가 `membership_slot`으로 치환), `membership_slot = 31` (내부 샤드 RPC 전용).
  - `Boolean`: `filter: []const u32 = &.{}` 추가.
- [positions.zig](../../src/protocol/search/positions.zig):
  - `Node` 추가 태그: `analyzed = 16`, `pattern = 17`, `at_least = 18`.
- [values.zig](../../src/protocol/search/values.zig):
  - `Kind`: `auto = 0` 추가 (서버 `Schema` 해석 단계에서 구체 타입으로 확정).
  - `Predicate`: `compare_bindings = 6` (`left: Binding, right: Binding, op: ConditionOp`).
- [relations.zig](../../src/protocol/search/relations.zig):
  - `Stage`: `target_kinds: []const []const u8 = &.{}` 추가 (`target_kind == ""` & `target_kinds.len == 0`이면 스키마 기반 다형성 자동 확장).
  - `Plan`: 임의 `relation_ref`가 가리킬 수 있는 명명된 조건 엔트리(`named_roots` 또는 `conditions[]` 인덱스 직접 참조) 지원.

---

## 4. Wimble Core 경계 변경 (100% 순수 Zig · 단일 샤드 한정)

`src/core/`에는 분산·라우팅·프로토콜·HTTP 개념을 단 1줄도 넣지 않는다. 단일 샤드 커널 본연의 5가지 좁고 깔끔한 개선만 수행한다.

1. **`PreparedMembership` AST 임베딩 허용** ([prepare/context.zig](../../src/core/query/prepare/context.zig), [reader.zig](../../src/core/index/read/reader.zig)):
   - `PrepareInputs`에 `allow_embedded_membership: bool = false`를 추가해 기존 `reader.prepare()`의 엄격 거절 테스트를 보존하면서, `reader.prepareWith` 호출 시 `BooleanNode.{musts,shoulds,must_nots}` 내부의 `Node.prepared_membership`를 스냅샷 해시 검증 + 다중 retain/release 수명으로 안전하게 허용한다.
   - `Node.constant_terms` 역시 사전 검증된 `terms` 집합 최적화로 열거나 `Boolean.shoulds` + `constant_score`로 안전 하강한다.
2. **양변 표현식 비교 `Predicate.compare_bindings`** ([frame/model.zig](../../src/core/query/frame/model.zig), `owner.zig`, `collect.zig`):
   - `Expression.conditional`이 이미 쓰는 `compare_mode: enum { float, integer, exact }`를 공용 헬퍼로 추출해 `Predicate.compare_bindings`에 적용하고, `left`/`right` 양쪽 `.computed`를 `eager_expr`에 등록한다.
3. **수집기 `min_score` 지원** ([vector/search.zig](../../src/core/vector/search.zig), `score_topk.zig`, `frame/model.zig`, `frame/collect.zig`):
   - `ScoreTopK`와 `Frame.CollectRequest`에 `min_score: ?f32 = null`을 추가해 Block-Max WAND / Sparse WAND 상한 프루닝과 자연스럽게 결합한다.
4. **집계 부분 상태(Partial State) 추출·병합 API** ([aggregation/tree.zig](../../src/core/aggregation/tree.zig), `numeric.zig`, `tdigest.zig`, `cardinality.zig`, `hll.zig`):
   - 코어 내부에 이미 있는 `segment_partials` 상태를 포인터 없는 순수 값 구조체(`PartialTree`)로 export/merge/finalize하는 공개 API를 제공한다(`stats`의 `mean/m2/correction`, `tdigest` 센트로이드, HLL precision 4..14 통일, `scripted_metric` 상태, `histogram` 희소 인덱스 맵).
5. **`ZJS3` 매칭 스코프 수집 & 스코프 범위 이터레이터** ([json/nested.zig](../../src/core/json/nested.zig), `json/source.zig`):
   - 기존 고속 단락 평가 경로는 그대로 두고, `collectMatches()`로 매칭된 객체 스코프의 `(ordinal, event_start, event_end)`를 수집하는 메서드와, `json/source.zig`의 서브슬라이스 `[event_start..event_end]` 스코프 이터레이터를 추가한다.

---

## 5. 분산 실행·자원·실패 경계

| 영역 | 실행 규칙 | 자원 상한 및 실패 처리 |
|---|---|---|
| **자연어 하강** | 코디네이터가 `root_kinds` 각 kind의 `*Schema`로 `analyzed_*`/`query_string`/`positions.analyzed`를 `logical.Query`로 하강한 뒤 Phase 1 `gatherKindCorpusStats` 실행. 동일 하강 결과를 `highlight`/`explain`/관계 스테이지까지 일관 전달 | `matchText`가 `.string`/`.json`을 거절하므로 스키마 필드 타입별 분기 처리. 미존재 필드는 `.match_none` |
| **`OR(로컬, 관계)`** | 쿼리 AST의 `relation_ref`를 코디네이터가 먼저 `KeySet`으로 평가(`OR`/`NOT` 하위 관계에는 루트 SIP 푸시 금지, 빈 결과 단락 금지) → 샤드별 `membership_sets[slot]`으로 분배(`op=2`/`op=5`) → 코어 `Node.prepared_membership`로 1패스 실행 | 부정 관계(`NOT relation`)가 `OR` 안에 들어올 때도 `work_units`·`workspace_bytes`·`max_keys` 예산으로 폭주 차단 |
| **다형성 `relation`** | 명시적 `targets: [...]` 또는 생략 시 `Schema.Reference.target_kind` → 미지정이면 권한 내 스키마 중 `where` 필드를 보유한 kind로 프루닝. 다중 홉 연쇄 시 중간 결과는 `(kind, key)`별로 분리 보존 | 최대 팬아웃 kind 수 상한(기본 32) 및 모든 대상 kind를 `all_kinds`·RBAC·`PageStore` 스냅샷 커버리지에 포함 |
| **`include` 하이드레이션** | 최종 Top-K 히트(`<= limit`)에 대해 `BREBDY01` 참조 추출 또는 `op=7` 1-RTT 룩업 → 대상 `(kind, key)` 중복 제거 후 `op=9` 1-RTT 병렬 하이드레이션(로컬 호출 스레드 실행, `work_exec.progress` 투입 금지) | `tolerate_missing_and_ttl = true`로 댕글링·삭제·TTL 만료 대상을 `StaleSnapshot` 오류 없이 생략. 깊이 상한 4, 홉당 `limit` 상한 100, 총 포함 엔티티 수 상한 1,000 |
| **분산 집계 트리** | 샤드별 `Core.aggregateTreePartial` 실행(단, `top_hits`는 샤드에서 `(kind, key, score, sort_values, fields)`를 물질화) → 코디네이터에서 재귀 병합 → `histogram.enumerate()`(달력/타임존)·`metric_order`·`Pipeline.Prepared.run()`을 코디네이터에서 단 1회 최종 실행 | `composite`는 HLC 스냅샷 커서 기반 2-pass `streaming_composite`로 분산 실행. `max_buckets`/`max_nodes`/`max_bytes` 예산 엄수 |
| **다단계 `prefetch` & MMR** | 1단 `op=5` 후보 수집 → 전역 융합 → `op=6` `materializeShardWindow` 내부에서 소유 샤드의 `Part`·`Address`로 추가 RTT 없이 `vscoring.score(vrow)` 정확 리스코어. MMR은 `Feature.vector`를 기존 `op=6`로 회수해 코디네이터에서 정규화 후 탐욕 선택 | `prefetch` 깊이 상한 4, `mmr.candidates` 상한 256, `workspace_bytes`/`work_units` 계상 |
| **Ingest 정상화** | [cluster_ingest.zig](../../src/product/cluster/cluster_ingest.zig)에서 샤드 분배 시 원본 페이지 오프셋 보존, `ItemOutcome`을 유한 버퍼/페이지 응답 `results[]`에 정확히 기록, `get_ingest(from, wait_for_terminal)` 실제 동작. HTTP `/v1/bulk`는 `op: "delete"`에 `KindActions.delete` RBAC 적용·`append_slots` 파이프라이닝·항목별 진단 반환 | `IngestSessionState` 결과 버퍼 메모리 상한 유지(대형 스트리밍 적재에서 OOM 방지). UI/CLI는 `/v1/ingest/{begin,append,seal}` 청크 스트리밍으로 4 MiB 게이트웨이 한도 우회 |

---

## 6. 단계별 구현 매핑 (Vikunja 트래킹 기준)

- **Phase 1**: 분산 쿼리 코어 개통 & 관계·기본기 완성 (자연어 4종 + 동의어, `positions` 3종, `OR(로컬, 관계)`, 다형성 `relation`, 동일 HLC `include`, `.auto`·`terms`·개방형 `range`·`boolean.filter`·`min_score`·`offset`·`compare_bindings`)
- **Phase 2**: Burnish Query DSL v2 단일 정본 전면 교체 (`dsl.zig` + OpenAPI + SDK/CLI + MCP + Admin Console)
- **Phase 3**: Wimble 코어 집계 엔진 100% 분산 개통 (12종 집계 + 중첩 `sub-aggs` + 달력/타임존 + `t-digest` + `composite` + 7종 `pipeline aggs` + 안전 바이트코드 `scripted_metric`)
- **Phase 4**: JSON 중첩 완성(`json_nested inner_hits` + `ZJS3` 중첩 집계) & 고급 벡터 파이프라인(다단계 `prefetch` 리스코어 + MMR)
- **Phase 5**: Ingest 정상화(`results[]`·RBAC·`/v1/bulk` 파이프라이닝) + Admin Console CSV/TSV/JSONL 스트리밍 업로더 + `burnish import` CLI

# Burnish 성능 벤치마크 스위트

## 벤치마크 스위트 (P2–P5, 독립 오라클 검증)

공용 유틸리티는 [bench_common.py](bench_common.py)에 통합되어 있으며 저장소 루트를 자동 탐색합니다(기본 결과 경로: `$TMPDIR/burnish-bench/*.json`, `--out`으로 재정의 가능). 측정 요약과 한계는 [docs/benchmarks.ko.md](../../docs/benchmarks.ko.md)([English](../../docs/benchmarks.md))에 정리되어 있습니다.

- **P1 순수 코어**: 단일 샤드 Wimble 코어 벤치마크(`p1_core/`, `embedded-wiki/`)는 [`tiger3p/wimble`](https://github.com/tiger3p/wimble) 저장소의 `benchmarks/`로 분리되어 있습니다.
- **P2 범용 HTTP (`p2_http/`)**: `run_p2.py` + `http_loadgen.rs` (`--burnish-only`, `--smoke`, `--out`). Burnish vs Elasticsearch 9.5.6.
- **P3 동적 관계 및 분산 조인 (`p3_relations/`)**: `run_p3.py` (1·2·3·5·10홉 트리, 다대다·Zipf·순환·동시 변경 + 독립 그래프 오라클).
- **P4 분산·장애·복구·장기 부하 (`p4_distributed/`)**: `run_p4.py` (1노드 RF=1 vs 3노드 RF=3, SIGTERM/SIGKILL 복구, 45초 혼합 드리프트).
- **P5 벡터·하이브리드·집계 (`p5_vec_hybrid_agg/`)**: `run_p5.py` + `vec_prep.rs` (`--fair-1seg`, `--only p5_1,p5_2,p5_3`). Burnish vs ES 9.5.6 vs Qdrant.
- **실시간 클러스터 멀티-Raft 검증 (`live_cluster_bench.zig`)**: `zig build live-cluster-bench`로 빌드되는 4/10노드 라이브 Multi-Raft 부하·페일오버 검증기.

---

## 레거시 SDK 부하·정답·자원 평가 (`.mjs` 하네스)

관계 비교 결과와 측정 기준은 [벤치마크](../../docs/benchmarks.ko.md)를 참고한다. `node tools/performance/relation-comparison.mjs <새 디렉터리> <fanout>`이 100k 엔티티를 고정한 입력을 생성한다. fanout10/50은 각각1M/4.6M edge다. 생성된 `scenario.json`을 기존 `run.mjs --scenario=... --rate=10 --duration=62 --warmup=0`에 전달한다. 나머지 host/resource/binary/watchdog 인자는 해당 회차 manifest에 기록한다.

*(참고: 순수 단일 샤드 Wimble 코어 벤치마크인 `p1_core/`와 `embedded-wiki/`는 [`tiger3p/wimble`](https://github.com/tiger3p/wimble) 저장소의 `benchmarks/`로 분리되어 있습니다.)*

ES adapter는 `node tools/performance/compare-relations-elasticsearch.mjs <scenario.json> <새 결과 디렉터리> <공식 client module> <CA> <password file> [full|ingest-only]`다. parent/child join이 아니라 keyword reference와 PIT·애플리케이션 semijoin이며 추가 RPC와 클라이언트 비용을 포함한다. 초기화할 새 전용 ES 데이터 디렉터리에서 실행한다. `report-relations.mjs <Zig 결과> <ES 결과> <출력 JSON>`은 고정된 정적400회와 변경200회를 분리해 집계한다. 초기 적재에 실패한 회차는 성공 조회 비교표를 만들지 않는다. 제품 코드·Core는 변경하지 않는다.

외부 제품의 공통 적재 baseline은 `compare-elasticsearch.mjs`를 사용한다. 이 driver는 100k text/value·사본1·종류별8shard의 좁은 비교용이며 관계 입력을 거부한다. 전체 관계 제품의 속도나 검색 부하를 대신하지 않는다. 실행 조건·판정 규칙은 [벤치마크](../../docs/benchmarks.ko.md)를 따른다.

공식 Elasticsearch9.5.6 macOS ARM archive를 SHA512 검증 후 별도 작업 디렉터리에 푼다. fixture 전용 `path.data`와 `path.logs`, loopback HTTPS19200·PEM 인증서·file realm의 `comparison` 사용자를 준비한다. bundled JDK와 `-Xms2g -Xmx2g`로 실행한다. fixture 전용 `zscompare-a/b/c`가 없는 상태에서 호출하며 기존 index를 자동 삭제하지 않는다. high disk watermark는 기존 시험의30GiB 여유를 지키는 절대 bytes로 명시한다.

```sh
npm install --prefix .work/comparison/client --save-exact --no-audit --no-fund @elastic/elasticsearch@9.5.0
node tools/performance/compare-elasticsearch.mjs \
  .work/comparison/seed-fields-only.jsonl /tmp/es-fields-result \
  .work/comparison/client/node_modules/@elastic/elasticsearch/index.js \
  testdata/client-tls/localhost.pem .work/comparison/password
```

마지막 인자는 비공개 fixture password 파일이다. 평문 비밀번호를 Git·명령행 인자로 전달하지 않는다. 공통 seed는 기준 mutation의 `body.references`를 빈 객체로 바꾸고 종류 정의의 references를 비운 입력이다. text/value·순서는 보존하고 변환 입력 hash를 양쪽 manifest에 기록한다. SDK 의존성은 비교 도구에만 설치하며 제품 runtime 의존성에 추가하지 않는다.

자원 비교에서는 단일 서버 PID를 nodes info로 얻어 `ps` RSS를 1초 간격으로 수집한다. summary의 `resource_window`와 `resources`가 적재 경계와 원시 표본을 보존한다. 서버 CPU는 nodes stats의 전후 누적 차이며 stats timestamp 차이와 적재 시간을 함께 기록해 관측 구간 차이를 드러낸다. JVM heap·non-heap·virtual size를 RSS로 대체하지 않는다. Burnish도 같은 1초 RSS 표본을 수집하며 `diagnostics.json`의 `observed_at_ms`로 before-ingest→initial-visible 구간만 선택한다. 표본 최고 RSS는 정확한 순간 최대가 아니며 시작 전/종료 후의 작업을 합산하지 않는다.

공통 fields-only 100k의 적재 중 검색은 Burnish `--overlap-search-rate=200 --overlap-search-active=16 --inflight=80 --seed-mode=set`, ES `COMPARISON_SEARCH_RATE=200 COMPARISON_SEARCH_ACTIVE=16`으로 실행한다. Zig SDK는80 call에서 검색16을 예약하고 적재64를 유지한다. 별도 query producer가 seed 시작부터 initial fresh까지 `body:w0000042`·NRT·top10·exact count를 실행한다. ES는 같은 조건의 `dfs_query_then_fetch`·`_source:false`·partial 결과 금지를 사용한다. 고정 fixture의 최종 정답은2343건이다. 이 모드는 임의 schema의 범용 부하 생성기가 아니다.

검색은 예정 도착 시각을 유지하며, outstanding 상한이면 ClientCapacity를 표본에 남긴다. 성공 percentile과 실패/미전송 수를 반드시 함께 보고한다. Zig 원본은 `samples.jsonl.overlap.json`, ES는 summary의 `overlap`이다. `due_ns→completed_ns`는 발송 지연을 포함하고 `started_ns→completed_ns`는 호출 처리 지연이다. 양쪽 타이머 오차도 원시 시각에 남는다. 적재 완료 뒤 늦게 끝난 요청도 삭제하지 않는다. 적재 시간이 다르면 검색 건수도 다르므로 CPU 총량을 같은 작업량의 효율로 나누어 해석하지 않는다. 적재 중 건수는 각 제품의 당시 공개 상태이므로 서로 같은 시점의 정답이라고 가정하지 않는다. 최종 입력·검색 정답은 기존 oracle로 판정한다.

공식 Zig SDK가 모든 제품 요청을 보낸다. Node 도구는 입력 생성, 배포·프로세스 관리, 수집과 독립 검산을 맡는다. 실제 제품 목표와 데이터 의미는 [워크로드](../../docs/product/workloads.md)·[기준 데이터](../../docs/product/dataset.md), 플랫폼 아키텍처와 관측 계약은 [플랫폼 아키텍처](../../docs/design/platform-architecture.md)가 정의한다.

## 실행

```sh
mise exec -- zig build native-server performance-client -Doptimize=ReleaseFast
node tools/performance/workload.mjs .work/performance/input 1000 130 online-mixed
node tools/performance/run.mjs \
  --host-limits=/absolute/path/host-limits.json \
  --scenario=.work/performance/input/workload.json --seed-mode=set \
  --rate=65 --warmup=0 --duration=2 --shards=1 --inflight=8 \
  --oracle-every=1 --watchdog-seconds=45
```

기본 출력은 저장소 밖의 OS 임시 디렉터리 `burnish-performance/<시각>-native-<profile>`에 생성하며 실제 경로는 결과의 `output`에 기록한다. `--out=/absolute/path`로 명시할 때도 성능 비교는 IDE가 감시하는 작업 트리 밖에서 수행한다. 많은 DB·trace 파일 생성과 IDE의 Git/파일 인덱싱이 겹치면 서버가 사용하는 CPU·메모리·파일 시스템 조건이 바뀐다. 재사용할 결과·원본 trace는 실행 종료 후 보존 위치로 옮긴다. 임시 디렉터리의 자동 정리와 별개로 필요한 근거를 남긴다.

실행 전 `burnish build-info`에서 실행 파일의 실제 최적화 모드·Zig 버전·아키텍처를 읽어 manifest의 `binary_build`에 기록한다. 기본 기대 모드는 제품 성능 기준인 `ReleaseFast`다. 다른 모드로 진단할 때는 `--optimize=ReleaseSafe`처럼 명시한다. 모드가 다르거나 빌드 정보를 읽을 수 없으면 서버를 기동하지 않는다. SDK 실행 파일의 모드는 기존 `driver.layout.build`로 별도 보존한다.

host-limits 파일은 `memory_bytes`, `disk_bytes`, `outside_memory_bytes`를 명시한다. 서버가 실제 호스트 전체 envelope를 계산·검사한 뒤 기동한다. 가용 공간은 30GiB 이상이어야 한다. `--watchdog-seconds`는 전체 부하 프로세스의 강제 종료 상한이며 성능 합격 기준이 아니다. 집합 적재와 fresh 완료 확인은 이 전체 실행 예산의 남은 시간을 사용하고, 관측 구간의 일반 요청 deadline과 구별한다. 출력 디렉터리는 새로 생성하며 기존 회차를 덮어쓰지 않는다.

실패 회차는 부하 프로세스를 중단한 뒤 서버를 종료하기 전에 `failure-before-stop` snapshot을 한 번 수집한다. `summary.failure_capture`는 실제 수집 구간과 완료·오류를 기록한다. 이 시점의 적용 건수는 watchdog 정각의 완료 건수가 아니며, 종료까지 진행한 작업을 목표 시간 안의 처리량으로 계산하지 않는다. 같은 shutdown deadline 안의 quiescent 최종 진단은 이후 회수·프로세스 계수를 보존한다. 실패 전 상태와 종료 후 상태는 각각의 관측으로 해석한다.

기준 fixture(`fixture.mjs`)는 프로세스당 기본 힙 예산을 `data_heap_bytes: 1 GiB`, `control_heap_bytes: 256 MiB`, `native_heap_bytes: 2 GiB`, 디스크 계정을 `wal_disk_bytes: 256 MiB`, `artifact_disk_bytes: 2 GiB`, `read.runtime.files.disk: 1 GiB`(합계 `3.25 GiB`/프로세스, 4노드 합계 `13 GiB`)로 선언한다. 실제 디스크 사용량과 전체 상한은 별도로 보고한다.

프로세스별 자원 회계와 호스트 전체 입장 검사는 `burnish serve <config> --admission-plan`이 실제 설정으로 산출하며(`host-resources.mjs`), 진단 출력(`serve_metrics.zig`)은 `process`, `clock_pair`, `multi_raft`, `heap_charges`, `snapshot` 계수를 기록한다. CLI/TLS·allocator 등 외부 비용은 `outside_memory_bytes` 안에서 확보해야 하며, `host-resources.json`에는 배포 전후 호스트 전체 swap counter를 남긴다(다른 앱의 사용량 포함).

생성기의 인자는 출력 디렉터리·엔티티 수·예정 요청 수·프로파일이다. 엔티티 수는 기준 A/B/C 비율을 유지하는 100의 배수이고 입력 순열을 보존해야 한다. 기본 전체 입력은 100,000개다. `online-mixed`의 26개 요청 주기는 값 변경 2·관계 변경 2·전문 10·값 검색 8·혼합 2·1홉 1·2홉 1이며 650/s에서 정본 도착률과 같다. `capabilities`는 전문·값·혼합·1/2/일반 홉·집계를 분리 발행하는 기능 회차다. `dense-mixed`는 정본의 128차원 벡터 생성식과 전문 200·값 200·벡터 50·혼합 50/s의 비율을 사용한다. `ranking-capabilities`는 dense exact·ANN·값 필터+벡터·sparse IDF·multi-vector·RRF·provider·model을 나눈다. 축소 capability의 1/2홉은 각 시작 종류가 실제 존재하는 category에서 시작한다. 정상 10만/100만 부하의 판정으로 대체하지 않는다.

예정 입력 수는 `rate * (warmup + duration)`과 같아야 한다. 정식 온라인 회차는 준비 60초·관측 600초다. 도구는 결과 ledger의 실제 자료형 크기와 SDK heap/stack으로 1GiB 입력 예산을 먼저 확인한다. `--oracle-every`를 생략하면 결과 보관 예산과 응답 크기에서 간격을 계산하며, 질의군마다 독립 ordinal로 선택한다. 너무 큰 명시적 표본은 입장 전에 거절한다.

`--seed-mode=single`은 같은 JSONL 입력을 단건 PUT으로 보낸다. `set`은 `BeginIngest→typed AppendIngest pages→항목별 내구 결과→SealIngest`를 사용한다. 페이지 크기는 서버 입력 한도 안의 실제 인코딩 bytes로 결정하고 페이지를 N개의 온라인 SDK 호출로 분해하지 않는다. 입력은 append 접수 receipt 뒤 계속 공급하며 페이지마다 source 처리를 기다리지 않는다. 실제 capacity receipt일 때만 이미 접수된 항목 전체의 terminal 완료 통지로 공간 반환을 확인하고 같은 페이지를 다시 제출한다. 입력을 Seal한 뒤 bounded 결과 cursor로 개별 내구 결과를 수집한다. 고정 시간 polling을 하지 않는다. 내구 결과와 마지막 fresh 공개 확인을 구별한다.

`--nodes=1|4`는 비교용 배치 두 개다. 4노드 배치(`peers.mjs`)는 Meta-Raft 4 voter(19..22)와 샤드별 Multi-Raft voter 그룹(기본 3 voter/샤드, `--fixture-envelope`의 `read_copies`로 조정)으로 구성되며, 모든 노드가 `ready`를 보고한 뒤 계측을 시작한다. `--fixture-envelope=<JSON 파일>`로 프로세스별 `data_heap_bytes`, `control_heap_bytes`, `native_heap_bytes`를 명시할 수 있다. 선언한 전체 예산은 호스트 preflight를 통과해야 하며 비교 회차는 같은 값을 사용한다. 이 입력은 제품 기본값을 바꾸지 않는다. 같은 파일의 선택적 `input_bytes`는 기존 ingress의 요청 입장 상한을 지정한다. 내부 page 처리량을 고정 문서 수로 바꾸는 값이 아니며 Gateway 입력·journal payload·실제 workspace 검사는 그대로 적용한다. 입력 상한을 바꾼 회차는 그 조건과 접수 page·적용·공개 시간을 함께 보고한다. 한 머신에서 여러 프로세스를 실행한 비용 회차이며 독립 장비 확장성이나 장애 도메인의 증명이 아니다. 이 수를 제품의 배포 제한으로 사용하지 않는다.

`wal_disk_bytes`는 압력 재현에 사용할 기존 WAL 용량 한도이며, 필요 시 `--fixture-envelope`에 선택적 `wal_segment_bytes`·`checkpoint_wal_bytes`를 함께 명시해 세그먼트 회전과 체크포인트 임계치를 제어할 수 있다. 작은 입력에서 checkpoint·회수의 포화 전이를 재현하려면 이 한도만 낮추고 다른 자원을 유지한다. 이런 회차는 대규모 처리량 합격을 판정하지 않는다. Multi-Raft 노드에서는 체크포인트와 WAL 회수가 항상 활성화되어 있으며, 종료 진단의 `multi_raft` 카운터(`checkpoints_written`, `wal_segments`, `wal_unlinked_segments`)로 실제 진척을 확인한다.

벡터/순위 회차는 `mise exec -- zig build performance-server performance-client -Doptimize=ReleaseFast`로 명시적 embedding 실행물을 만들고 `--bin=zig-out/bin/burnish-evaluation`을 지정한다. 이 실행물은 CLI와 같은 Node·저장·전송·수명 경로에 순수 fixture callback만 공급한다. 제품 기본 CLI의 callback 목록은 비어 있다. `fixture-live@1`은 `frequency + DF/(N+1)`, `fixture-price@1`은 `current_score + price/100000 + dense[0]`이다. callback 수명·feature 공급과 전역 rank는 제품 구현을 그대로 사용하고 oracle는 이 공식을 독립 계산한다.

sparse capability 입력은 문서마다 1,024개 dimension 중 16개와 명시한 f32 weight, multi-vector는 8차원 두 행이다. 이들은 기능 비교 입력이며 정본 dense 128차원 부하와 구분한다. ANN 비교는 K=10·ef_search=64를 요청하고 실제 ANN/exact/fallback·방문량과 exact 기준 recall을 보고한다. ef·branch size·model keep는 질의 입력이며 서버의 큐/스레드 상한이 아니다. 현재 ANN-only 응답에는 원래 거리 점수가 노출되지 않아 RRF 점수·eligibility·recall을 검산하며 거리 점수를 직접 검산했다고 보고하지 않는다. exact branch의 hybrid와 model은 후보·순위·점수를 모두 검산한다.

`--page-probe=true`는 관측 구간 뒤 공개 SDK로 exhaustive·고정 window·model 페이지의 first→변경→fresh→next→동일 sequence replay→close→stale을 실행한다. query 시점 E·페이지 순서·다음 페이지의 독립 정답을 검산하고 이 통신/IO를 온라인 SLO에 섞지 않는다. 페이지 lifetime은 해당 회차의 요청 deadline이며 만료는 성공으로 숨기지 않는다.

집합 입력 producer는 SDK의 owned `IngestPage`와 `IngestSequence`를 사용한다. 서버가 알린 append_slots와 SDK Call capacity의 최솟값까지 불변 페이지를 제출하며, 각 관측자의 실제 Closed를 합류한 뒤 재사용한다. canonical chain은 서버 소유다. capacity는 이미 수락한 입력의 실제 terminal 진척 뒤 같은 Request로 재개한다. 입력 byte 한도·개별 결과·최종 fresh 확인은 유지한다. 서버와 SDK가 함께 바뀐 회차를 서버 단독 최적화로 보고하지 않으며 manifest의 두 binary SHA를 비교한다.

## 책임과 입력

| 모듈 | 책임 |
|---|---|
| `workload.mjs` | 재현 가능한 데이터·예정 연산 생성, 스트리밍 JSONL 출력 |
| `source.zig` | 한 줄의 fixture를 owned typed SDK 입력으로 변환. 전체 데이터 payload를 메모리에 적재하지 않음 |
| `vectors.mjs` | 정본 dense 입력과 독립 벡터/IDF 점수 공식 |
| `pages.zig`·`resolve.zig` | 별도 페이지 수명 회차와 불확실 쓰기의 종료 후 결과 조회 |
| `ingest.zig` | bounded 집합 페이지, receipt·항목 결과 cursor·완료 소유 |
| `load.zig` | 예정 도착, 비동기 입장·결과·실제 closed, 입력 ordinal과 버전 기록 |
| `plan.mjs`·`fixture.mjs`·`peers.mjs` | 실행 입력과 실제 배포의 자원 preflight·수명 |
| `outcomes.mjs` | 원시 요청 지연·미제출·실패·정확한 SLO threshold |
| `oracle.mjs` | 확정 version 순으로 재생하고 선택 E에서 독립 scan·관계 탐색·정렬·집계 |
| `profile.mjs`·`artifacts.mjs` | Xcode stack/source/TID·누락과 회차 산출물 checksum |
| `resources.mjs` | boot별 OS CPU·최대 RSS와 동시 RSS 표본의 구별 |
| `run.mjs` | 한 회차의 실행·수집·검산과 산출물 관리 |

JSONL은 오프라인 도구 입력이며 서버의 업무 프로토콜이 아니다. 각 행은 `family`와 `mutation` 또는 `search` 하나를 가진다. mutation은 operation·entity key·identity·선택적 existence/incarnation/revision·body다. search는 공개 SDK의 typed Search 자료형이다. void union은 `{ "match_all": {} }`처럼 표현한다. kind는 UTF-8 이름이고 entity key는 byte 배열이다. body의 바이너리 값은 `{ "$bytes": [0, 255] }`로 표시하며 일반 배열과 구별한다. `$bytes`는 이 fixture 형식의 예약 표기다.

query 표본은 SDK Result 참조만 제한된 예산으로 보관하고 결과의 JSON 출력·정렬·검산은 부하 종료 뒤 실행한다. 바이너리 키와 value는 결과 파일에서 byte 배열로 보존한다. scalar integer의 범위가 JS의 정확한 숫자 범위를 넘는 사용자 정의 oracle는 별도의 정확한 표현을 요구한다. 기본 생성 입력의 수치는 그 범위 안이다. 지원되지 않은 oracle 연산을 count만 맞는 성공으로 바꾸지 않는다.

## 결과와 판정

- `manifest.json`: 소스·서버/SDK hash·입력 hash·배치·OS·도착 일정·계측 모드·예산.
- `samples.jsonl`: 모든 실제 발행 시도의 예정/시작/제출/결과/closed·오류·불확실 여부·write_version/선택 cut. 미제출은 제출 시각 0이다. `record_scope=ingest_item`은 개별 SDK Call이 아니며 completed/closed는 해당 항목의 GetIngest 결과 관측 시각이다. 온라인 Call의 실제 Closed와 구별한다.
- `samples.jsonl.results`: 사전 선택된 검색의 전체 typed 결과.
- `samples.jsonl.pages`: 선택적 페이지 수명 회차의 입력·실제 결과.
- `artifacts.json`: 필수 파일 누락·complete/partial, 입력/산출물 및 trace·dSYM 내부 파일의 SHA256. DB 작업 디렉터리는 대상에서 제외.
- `correctness.json`: 독립 E 재생의 표본·질의군 coverage·불일치/누락. 미해소 쓰기나 선택 결과 유실은 incomplete/fail이다.
- `summary.json`: 초기 적재의 첫 제출→내구 결과 관측→fresh 공개 구간과 질의군별 API/예정 지연·tail 표본 수·실패/미제출·정확한 threshold 계수. 원시 결과가 없으면 null이며 0으로 취급하지 않는다.
- `diagnostics.json`·`peers.json`: 각 프로세스의 전후 단계·배치·복구·할당·공개 자료. 물리 replica의 실행 수를 고유 논리 작업 수로 합산하지 않는다.
- `resources.json`·`resource-summary.json`: 동시 RSS 표본, OS 누적 CPU와 lifetime 최대 RSS. 각 process peak의 합은 동시 최대의 보수적 상한이다. orchestrator/SDK driver의 CPU·peak RSS와 1GiB 도구 예산도 별도 기록한다.
- 서버·SDK·profiler 로그: 실패에서도 가능한 자료를 보존한다.

실패·unknown·미제출을 지연 목표의 분모에서 제외하지 않는다. 모든 표본의 예정 시각을 유지하며, 이미 deadline이 지난 일을 몰아서 제출하지 않는다. 성공 표본 분위수는 유한 표본의 nearest-rank다. 표본 100개 미만의 p99는 tail 표본 수 0으로 표시하며 정식 평가로 해석하지 않는다. 측정 경계는 예정 구간과 실제 응답 배출까지 구별하고, 출력·검산 시간을 처리 시간에 더하지 않는다.

불확실한 단건 변경은 부하 종료 뒤 같은 입력·identity/digest로 공개 SDK lookup을 한 번 수행한다. 원래 실패·지연을 성공으로 고쳐 쓰지 않고 resolution·resolved_version·resolved_ns에 별도 기록한다. 미해소·조회 실패는 oracle incomplete로 남고 고정 시간 재조회는 하지 않는다. 집합 intake의 미해소 결과는 별도 ingest receipt 범위로 판정한다.

ledger는 SDK의 terminal `status`도 보존한다. `not_accepted`·`rejected`는 효과 없이 재생하며 실패·지연 분모에는 남긴다. 같은 `resource_exhausted` 코드라도 `observation_failed`이면 미적용으로 추정하지 않는다. 정답 표본의 실패·유실은 성공 응답의 불일치와 구별해 그대로 출력한다.

Oracle는 frozen 입력의 byte offset/length와 실제 mutation 영수증만 version 순으로 정렬하며, 재생할 본문은 한 행씩 읽는다. 결과/입력 전체의 이중 사본을 유지하지 않는다. 같은 activation version의 여러 항목도 적용한다. 집합 항목의 RequestKey는 ingest ordinal 범위이며 단건 API의 client identity 범위와 구별한다. 초기·최종 fresh의 전체 엔티티 count도 선택 E의 oracle에 대조한다. 응답 도착 순서나 연속 version 전체를 성공 변경으로 가정하지 않는다. 종류·논리 필드가 다른 corpus를 합치지 않는다. 정상 검색의 결과 eligibility와 점수 corpus를 구별한다. reference는 대상의 같은 E 생존을 확인하고 삭제·재생성에 따른 논리 키 연결을 계산한다.

## Xcode와 상세 수집

`--instrument='Time Profiler|File Activity|System Trace'`와 `--instrument-seconds=N`을 함께 지정한다. `--instrument-node=ID`로 관측 프로세스를 고른다. 전 노드의 가벼운 자원 자료와 해당 노드의 trace를 함께 해석한다. 하나의 trace를 모든 replica의 비용으로 외삽하지 않는다.

같은 호스트의 서버 사이에서 작업 경합을 비교할 때는 `--instrument-node=all`을 사용한다. xctrace는 시스템 전체를 기록하며 `profiler.json.targets`에 그 회차의 서버 PID와 node를 보존한다. Time Profiler 요약은 이 PID들의 표본만 포함한다. 다른 프로세스의 행에서도 ID/ref 사전을 먼저 해석하고 그 뒤 표본을 제외한다. `observed_pids`와 `missing_pids`로 대상 누락을 확인한다. backtrace가 없는 sentinel 행은 PID를 판별할 수 없으므로 `missing_stacks`는 export 전체 범위다. 이 모드도 전체 실행 시간을 CPU 시간으로 바꾸거나 표본 수를 호출 수로 해석하지 않는다. 같은 호스트의 awake clock과 실제 signpost를 사용해 요청 구간을 대응한다.

`DEVELOPER_DIR` 기본값은 `/Applications/Xcode.app/Contents/Developer`다. 동일 서버 실행물에서 만든 dSYM과 binary UUID·Xcode 버전·대상 PID를 `profiler.json`에 보존한다. xctrace의 실제 수집 시작을 확인한 뒤 부하를 시작한다. Points of Interest를 함께 수집하고 실제 marker·PID·TID·ordinal과 제품 awake 시각의 오차 구간을 `clock-map.json`에 기록한다. 두 개 이상의 서로 다른 anchor가 없으면 계측은 incomplete다. trace 회차의 지연은 비계측 회차와 합치지 않는다. `--sample=N`은 별도의 macOS stack 표본이다. Time Profiler export는 `profile.mjs`가 thread별 표본·함수·소스 행과 미해결 symbol을 요약한다. File Activity export는 `trace_summary.mjs`가 호출 수·성공 전달 bytes·오류와 syscall elapsed를 요약하며 elapsed를 CPU나 정확한 wall-time 비율로 부르지 않는다.

진단에서 노드가 예기치 않게 종료되면 loader를 종료하고 이미 확보한 stdout/stderr·최종 owner 진단을 회수한다. 이를 늦은 적재나 부하 watchdog만의 실패로 바꾸지 않는다. profiler가 시작을 완료하지 못하거나 종료에 응답하지 않을 때도 기존 유한 자식 종료 절차로 합류한다. debugger 빌드는 `-Ddebugger=true`로 원래 error trace와 frame pointer를 보존한다. Allocations의 malloc/VM 표본과 Budget quota 거절의 요청 bytes는 별도 근거다.

`--instrument-phase=online`은 적재와 첫 fresh 검사 뒤 부하 발생기가 pipe에서 대기하도록 한다. Xcode recording 시작을 확인하면 pipe 완료로 온라인 도착 clock을 시작한다. 고정 지연·폴링은 없고 rate·inflight·deadline은 그대로다. 이 모드의 profiler 준비 시간은 예정 온라인 도착 전에 있으며, 적재 직후 온라인 성능의 무계측 비교 대신 온라인 CPU 경로 진단에 사용한다. 기본 `seed` 수집과 `--instrument-delay-seconds`는 기존 의미를 유지한다.

`--instrument-window-seconds=N`은 xctrace의 마지막 N초만 보존한다. `--instrument-phase=seed`로 적재 전부터 기록하고 전체 부하 종료 뒤 멈추면, 검색 직전에 profiler 준비를 기다리지 않고 첫 온라인 요청과 그 직전 작업을 수집할 수 있다. 이 모드에서는 중간 전체 snapshot을 생략하고 부하 종료 뒤 두 clock anchor를 수집한다. 실제 남은 marker와 계산 구간을 확인하며, 수집한 지연을 비계측 성능 판정으로 사용하지 않는다.

Xcode 수집 시 실행물을 빌드한 object cache를 dSYM 생성까지 유지한다. `dsymutil`의 UUID가 실행물과 같아도 object 누락 시 함수명만 있고 제품 소스 줄 정보가 없을 수 있다. 수집기는 object 누락을 기록하고 적재 전에 중단한다. 장기 보관할 실행물은 완전한 dSYM도 함께 보존하며 다른 UUID의 dSYM으로 원본 trace를 해석하지 않는다.

텍스트와 관계 조합 비교 기준은 [벤치마크](../../docs/benchmarks.ko.md)를 참고한다. `node tools/performance/relation-text.mjs <관계 scenario.json> <새 디렉터리> <군별 표본 수>`가 텍스트 위치·Boolean·구문·prefix·관계 분기와 1~10홉 입력을 생성한다. 출력 requests와 `rate * duration`을 일치시킨다. 최초 1표본은 오류 판별용이고 분위수 성능 판정으로 사용하지 않는다. `--dsym=<보관 dSYM 경로>`는 UUID가 일치하는 기존 심벌로 Xcode를 실행하며 기본 동작은 현재 빌드 캐시에서 dsymutil로 생성한다.

생성된 text scenario를 입력으로 같은 명령의 마지막 인자에 `checks`를 주면 `cluster`·`updates`·`extra` 하위 시나리오를 만든다. `cluster`는 `--nodes=4`, `extra`는 `--page-probe=true`로 실행한다. rate1에서 duration은 각각6·30·4다. 이들은 정답·수명 진단이며 적은 표본의 지연을 꼬리 성능 목표로 판정하지 않는다.

ES 서버 내부 조인 비교 결과는 [벤치마크](../../docs/benchmarks.ko.md)를 참고한다. `node tools/performance/native-join.mjs <새 디렉터리> 20`이 100,000문서·99,000관계의 깊이10 단일 부모 트리와 1,540질의를 생성한다. 두 엔진 모두 출력 `fixture/scenario.json`을 사용한다. 기존 다대다 fixture를 ES parent/child에 그대로 표현한 것으로 해석하지 않는다.

```sh
node tools/performance/compare-native-joins-elasticsearch.mjs \
  /tmp/native-tree/fixture/scenario.json /tmp/es-native-result \
  .work/comparison/client/node_modules/@elastic/elasticsearch/index.js \
  testdata/client-tls/localhost.pem .work/comparison/password
```

이 어댑터는 `zsnative-tree`라는 새 index를 생성한다. 기존 index가 있으면 실패하며 임의 삭제하지 않는다. ES data/log 설정은 macOS `/tmp` 별칭 대신 실제 `/private/tmp` 경로를 사용해 entitlement 경로 불일치를 피한다. 원래 애플리케이션 semijoin 어댑터와 구별하며 RPC는 각 검색당1회다. `call`은 실제 호출 시작→응답, `submission_lag`는 예정→시작, `scheduled`는 예정→응답이다. SDK 결과와 비교할 때도 같은 시각 경계를 사용한다.

### 동일 저장 데이터의 읽기 전용 비교

진단 클라이언트 설정의 `reuse_seed: true`는 이미 적재한 서버에 `scenario` 검색만 수행한다. seed 입력 파일은 fixture 식별과 질의 입력 선택을 위해 지정하되 적재하지 않는다. 초기 fresh 검색의 전체 문서 수가 CLI의 seed 수와 일치해야 시작하며, 쓰기 항목과 overlap 적재는 거부한다. 서버 설정·저장 경로를 그대로 재사용하고 공개 cut·문서 수·질의 결과를 회차마다 확인한다. 재시작에 따른 view 식별자 변화와 논리 데이터 변경을 구분한다. 이 모드는 적재 성능이나 적재 직후의 RAM 상태를 평가하지 않는다.

원인 비교에서는 같은 클라이언트·질의 순서·요청률·워밍업으로 변경 전/후의 실행 순서를 교차한다. 매 회차의 p95를 보존하며 평균 p95를 전체 표본 p95로 표시하지 않는다. 성능 회차와 Xcode/사건 계측 회차를 분리한다.

### 위키 원본 기반 시험 데이터

[위키 변환·적재 도구](../wiki/README.md)는 날짜 고정 원본을 문서/관계 공통 파일로 만들고 기존 Zig SDK로 적재한다. 전처리 시간과 엔진 적재·검색 반영 시간을 분리한다.

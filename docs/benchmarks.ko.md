# Burnish 벤치마크

[English](benchmarks.md) | **한국어**

**Burnish `v0.3.1`**의 HTTP/JSON 전문 검색, 동적 관계 조인, 3노드 Multi-Raft 분산 복제, 벡터, 집계 성능을 튜닝된 비교 엔진과 같은 조건에서 측정한 기록입니다. 모든 시나리오는 독립 오라클로 정답 일치를 확인했습니다.

벤치마크 실행 스크립트와 검증기는 [`tools/performance/`](../tools/performance/)에 있습니다.

## 측정 환경과 방법

- **장비**: Apple M1 (8코어: 성능 4 + 효율 4), 16 GiB RAM, macOS, 로컬 NVMe SSD, 유휴 상태에서 순차 실행
- **빌드**: Burnish `v0.3.1` (`82b5158`, Zig `0.17.1`, `ReleaseFast`)
- **비교 엔진**:
  - **Elasticsearch `9.5.6`** (공식 문서 기준으로 refresh 주기, bulk 크기, 샤드 구성, 힙 `-Xms2g -Xmx2g`를 정상 튜닝)
  - **Qdrant `1.21.0`** (공식 벌크 적재 절차 적용: 업서트 중 `indexing_threshold=0` 설정 후 활성화하고 `status == "green"` 및 `indexed_vectors_count == n_docs` 완료까지 대기)
- **디스크와 RSS 계측 기준**:
  - 디스크 사용량은 논리 파일 크기가 아닌 실제 할당 블록(`st_blocks * 512`, `du`와 동일) 기준으로 측정해 사전 할당된 희소 WAL 파일 부풀림을 배제했습니다.
  - P5 벡터 측정에서는 세 엔진 모두에 대해 색인 직후 **라이브 RSS**와 동일한 정상 재시작 후 **재시작 후 RSS**를 모두 대칭 계측해 함께 보고합니다.
- **프로토콜 동등성**: 동일한 HTTP/1.1 Keep-Alive JSON 경로, 동일한 컴파일된 Rust 부하 생성기(`http_loadgen.rs`), 동일한 원문 데이터를 사용합니다.

---

## 1. 전문 색인과 HTTP 검색 (영문 위키백과 실기사 127,284건, 원문 1.75 GB)

- **스키마 및 가시성 참고**: 숫자 필드(`text_bytes`, `updated_at`)는 Burnish가 `fast: true, filter_index: true`(10진 문자열 역색인 `indexed: false`), Elasticsearch가 기본 `long`(BKD 트리 + docvalues)을 사용합니다. `nrt_4s`는 양쪽 모두 동일한 `8 MiB` 벌크 배치를 사용하며, `all_visible_ms`는 Burnish가 100 ms 간격 NRT 건수 폴링, Elasticsearch가 동기 `_refresh` 호출로 완료 시점을 잽니다. Burnish는 21개 질의군 모두 `oracle_errors = 0`이며, Elasticsearch는 유니코드 `whitespace` 토크나이저 차이로 `history`에서 2건(`36,918` vs ASCII 공백 오라클 `36,916`, `0.005%`) 차이가 납니다.

| 항목 (별도 표기 외 4샤드, `c1 p50`) | Burnish `v0.3.1` | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| 일괄 적재 (`batch_4s`, `all_visible_ms`) | 21,990 ms | 31,196 ms |
| NRT 지속 적재 (`nrt_4s`, 동일 `8 MiB` 배치) | 21,493 ms | 30,143 ms |
| 적재·50 QPS 검색 혼합 (`적재 / p50 / p99`) | 21.4 s / 1.77 ms / 162.0 ms | 31.5 s / 4.89 ms / 39.5 ms |
| 종료 후 디스크 (`st_blocks`, `batch_4s` / `batch_1s`) | 1,732 MiB / 1,645 MiB | 1,740 MiB / 1,707 MiB |
| 적재 직후 RSS (`batch_4s` / `batch_1s`) | 469 MiB / 482 MiB | 2,322 MiB / 2,439 MiB |
| `empty_result` | 178 us | 266 us |
| `term_low_quantum` | 395 us | 1,591 us |
| `term_med_science` (`c1` / `c32 QPS`) | 421 us / 7,837 QPS | 740 us / 5,261 QPS |
| `term_high_history_wand` (`c1` / `c32 QPS`) | 531 us / 6,728 QPS | 646 us / 4,252 QPS |
| `and_united_states` | 871 us | 1,846 us |
| `and_world_war_century` / `and_us_mil_hist` | 942 us / 1,130 us | 830 us / 928 us |
| `or_4term_exact` / `or_4term_wand` | 1,061 us / 1,054 us | 1,611 us / 812 us |
| `sort_tb_desc` (`c1` / `c16 QPS`) | 565 us / 6,331 QPS | 1,275 us / 2,615 QPS |
| `prefix_scien` | 615 us | 1,214 us |
| `phrase0` / `phrase2_united_states` | 2,706 us / 2,742 us | 2,581 us / 2,871 us |
| `fuzzy1_histry` | 1,444 us | 5,725 us |
| `range_and_term` | 584 us | 1,670 us |
| `fetch_top10_source` (4샤드) | 1,225 us | 1,039 us |

---

## 2. 동적 관계와 샤드 간 분산 조인

독립 Python 그래프 탐색 오라클 기준으로 질의 12종과 변경 4종 모두 100% 일치했습니다(`oracle_errors = 0`). 읽기·쓰기 트레이드오프를 투명하게 드러내기 위해 **ES 비정규화(단일 인덱스 정적 읽기)**와 **ES 애플리케이션 세미조인(정규화 다중 RPC)** 수치를 함께 배치했습니다.

| 시나리오 (`burnish_4s`, `c1 p50` / `c16 QPS`) | Burnish `v0.3.1` (독립 샤딩) | ES 9.5.6 (Parent-Child / 비정규화) | ES 9.5.6 (앱 세미조인) |
| --- | ---: | ---: | ---: |
| 정적 트리 `1-hop` | 893 us / 2,927 QPS | 1,138 us / 3,805 QPS (Parent-Child 동일 샤드) | - |
| 정적 트리 `2~10 hop` | 1,060~1,612 us | 479~1,017 us (Parent-Child 동일 샤드) | - |
| 정적 트리 `and_not_branch` | 1,131 us / 2,267 QPS | 512 us / 5,630 QPS (Parent-Child 동일 샤드) | - |
| 다대다 `ecom_3hop_selective` | 1,320 us / 1,958 QPS | 1,502 us / 3,058 QPS (비정규화) | 7,309 us / 648 QPS |
| 다대다 `ecom_3hop_hub` | 1,061 us / 2,796 QPS | 1,013 us / 4,717 QPS (비정규화) | 3,774 us / 865 QPS |
| `rag_acl_3hop` (user → group → doc → chunk) | 984 us / 2,807 QPS | 572 us / 10,506 QPS (비정규화) | 2,233 us / 1,296 QPS |
| `org_branch_and_not` | 1,359 us / 2,132 QPS | - | 3,008 us / 1,009 QPS |
| `cyclic_2hop` / `cyclic_3hop` | 2,251 us / 2,563 us | - | 6,003 us / 18,852 us |
| 허브 속성 변경 (`6,628`건 영향) | 6.53 ms (`1`건 쓰기, 재색인 `0`건) | 756.6 ms (`12,337`건 재색인) | - |
| 권한 회수 (`410`건 청크 영향) | 10.04 ms (`1`건 쓰기, 노출 `0`건) | 99.5 ms (`500`건 재색인) | - |
| 타깃 삭제 후 재생성 자동 재연결 | `50 → 0 → 50` (자식 재작성 `0`건) | - | - |

권한·관계가 거의 바뀌지 않아 미리 펼쳐 저장할 수 있는 환경에서는 비정규화 Elasticsearch 단일 읽기(`rag_acl_3hop` `572 us / 10.5K QPS`)가 더 빠릅니다. Burnish는 허브 속성이나 ACL이 수시로 바뀌어 대량 재색인이나 다중 RPC 앱 세미조인을 감당하기 어려운 실시간 관계 워크로드에 맞춰 설계되었습니다.

---

## 3. 분산 Multi-Raft (`RF=3`, 로컬 루프백 3노드)와 복구

영문 위키백과 20,000건·4샤드 기준 검증 결과입니다. 단일 8코어 16 GiB 노트북에 JVM 3개를 함께 띄우면 호스트 CPU/RAM 경합이 심해지고 복구 시간에 JVM 콜드 부팅(~8~10초)이 섞여 왜곡되므로, 단일 장비 기준 3노드 타 엔진 비교 수치는 의도적으로 제외했습니다. 다노드 엔진 간 비교는 물리적으로 분리된 호스트에서 측정해야 합니다.

| 항목 (Burnish `v0.3.1`, 20,000건) | 1노드 (`RF=1`) | 3노드 루프백 (`RF=3`) |
| --- | ---: | ---: |
| 벌크 적재 (`durable_ms`) | 1,813 ms | 4,708 ms |
| 적재 직후 합산 RSS / 디스크 (`st_blocks`) | 308 MiB / 236 MiB | 860 MiB / 709 MiB |
| 단건 `PUT` 지연 (`p50` / `p99`) | 4.90 ms / 6.95 ms | 11.78 ms / 41.31 ms |
| 읽기 처리량 (`c8`, `science`, `nrt` / `fresh`) | 11,762 / 11,133 QPS | 11,242 / 5,051 QPS |
| 정상 `SIGTERM` 재시작 (프로세스 기동 포함, 20,100건) | 434 ms | 460 ms |
| `SIGKILL` WAL 재생 복구 (프로세스 기동 포함, 20,200건, 유실 0) | 438 ms | 444 ms |
| 리더 `SIGKILL` 장애 전환 (쓰기 재개 / 재합류, 장애 중 `50/50` 쓰기, `20,250`건 검증) | - | 14.8 ms / 118.3 ms |

---

## 4. 밀집 벡터 (`25K × 768차원`, 합성 클러스터 동일 조건)

세 엔진 모두 1세그먼트 기준(`--fair-1seg`)으로 맞춘 뒤 동일한 64-클러스터 합성 가우시안 768차원 데이터셋(원본 벡터 `~73 MiB`, RAM 완전 상주)에서 Exact 전수 탐색 Top-10 기준으로 Recall@10을 측정했습니다. 합성 분포이고 전체가 RAM에 올라가는 조건이므로, 이 Recall@10 수치를 대규모 실제 임베딩·디스크 바운드 구간으로 바로 일반화할 수는 없습니다.

| 엔진 (`--fair-1seg`) | 빌드 시간 | RSS (라이브 / 재시작 후) | 디스크 (`st_blocks`) | `ef=32` R@10 / `p50` / `c8 QPS` | `ef=64` R@10 / `p50` / `c8 QPS` | `sel_50` 필터드 R@10 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Burnish `v0.3.1` FP32 | 14.85 s | 296 / 107 MiB | 151 MiB | 0.980 / 435 us / 6,688 | 1.000 / 460 us / 6,797 | 0.968 |
| ES 9.5.6 FP32 | 14.28 s | 1,663 / 2,475 MiB | 75 MiB | 0.975 / 3,586 us / 1,102 | 0.993 / 2,950 us / 1,671 | 0.931 |
| Qdrant 1.21.0 FP32 | 7.41 s | 478 / 352 MiB | 223 MiB | 0.971 / 343 us / 7,832 | 0.998 / 368 us / 7,573 | 0.812 |
| Burnish `v0.3.1` INT8 | 11.01 s | 233 / 126 MiB | 170 MiB | 0.988 / 414 us / 7,138 | 1.000 / 414 us / 6,892 | 0.974 |
| ES 9.5.6 INT8 | 15.14 s | 2,045 / 2,466 MiB | 94 MiB | 0.922 / 4,718 us / 1,170 | 0.936 / 3,309 us / 1,397 | 0.900 |
| Qdrant 1.21.0 INT8 | 6.77 s | 497 / 370 MiB | 241 MiB | 0.970 / 317 us / 9,380 | 0.995 / 288 us / 9,427 | 0.835 |

---

## 5. 집계 (문서 100,000건)

독립 정확 오라클로 합계·최소/최대·버킷 수·백분위를 검증했습니다(`cardinality_hll`은 각 엔진 기본 HyperLogLog 정밀도인 ES `precision_threshold=3000`과 Burnish 기본 HLL 레지스터 정밀도 기준입니다).

| 집계 (`c1 p50` / `c8 QPS`) | Burnish `v0.3.1` | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| `terms_low_card` | 561 us / 4,191 QPS | 1,741 us / 1,876 QPS |
| `terms_med_card` | 824 us / 2,035 QPS | 5,800 us / 253 QPS |
| `composite_cat_region` | 755 us / 2,437 QPS | 1,547 us / 1,537 QPS |
| `date_histogram_month` | 554 us / 4,097 QPS | 1,505 us / 1,479 QPS |
| `cardinality_hll` | 1,134 us / 1,390 QPS | 1,275 us / 1,225 QPS |
| `stats_price` / `histogram_price` | 705 us / 778 us | 2,138 us / 1,606 us |
| `percentiles_price` | 3,070 us / 449 QPS | 3,203 us / 424 QPS |
| `terms_high_card` (2만 버킷, 기본 정확 집계) | 3,254 us / 401 QPS | - |
| `terms_high_card` (2만 버킷, `shard_size=40` 근사) | 782 us / 2,661 QPS | 1,575 us / 1,439 QPS |

---

## 아직 뒤처지는 영역

- **전용 벡터 DB 대비 HNSW 빌드와 비필터 단건 지연**: 1세그먼트 기준 Qdrant `1.21.0`이 그래프 빌드(`6.77~7.41 s` vs `11.01~14.85 s`)와 비필터 단건 지연·처리량(`288~368 us / 7.6~9.4K QPS` vs `414~460 us / 6.8~6.9K QPS`)에서 더 빠릅니다. 같은 실험에서 Burnish는 라이브 RSS가 1.6~2.1배(재시작 후 2.9~3.3배), 실제 디스크(`st_blocks`)가 1.4~1.5배(`151~170 MiB` vs `223~241 MiB`) 적고 `sel_50` 필터드 Recall(`0.968~0.974` vs `0.812~0.835`)이 높습니다. 벡터 디스크 용량은 Elasticsearch(`75~94 MiB`)가 가장 작습니다.
- **대량 적재 중 동시 검색 꼬리 지연 (`mixed_4s` p99)**: 50 QPS 동시 검색이 겹치는 일괄 적재에서 Burnish가 총 적재 시간(`21.4 s` vs `31.5 s`)과 중앙값 검색 지연(`1.77 ms` vs `4.89 ms`)은 빠르지만, 동기 세그먼트 플러시/커밋 구간에서 꼬리 `p99`(`162.0 ms` vs `39.5 ms`)가 더 높게 튑니다.
- **원문 조회 및 일부 텍스트 질의**: 4샤드 기준으로 `fetch_top10_source`(`1,039 us` vs `1,225 us`), `phrase0`(`2,581 us` vs `2,706 us`), `and_world_war_century`(`830 us` vs `942 us`), `and_us_mil_hist`(`928 us` vs `1,130 us`), `or_4term_wand`(`812 us` vs `1,054 us`)는 Elasticsearch가 더 빠릅니다.
- **기본 정확 고카디널리티 Terms 집계**: Burnish는 기본적으로 2만 버킷 전체를 정확하게 합산하므로(`3,254 us`), Elasticsearch의 기본 근사 컷(`shard_size=40`, `1,673 us`)보다 느립니다. Burnish에서도 `shard_size=40`을 명시하면 `782 us`로 줄어들고 응답에 `other_docs_exact=false`를 함께 반환합니다.
- **단일 샤드 고정 정적 트리 및 정적 비정규화 읽기**: 문서를 `routing=root_id`로 한 샤드에 몰아둘 수 있거나 허브·권한 변경이 드물어 미리 펼쳐 저장할 수 있는 경우, Elasticsearch Parent-Child(`0.48~1.02 ms`)와 비정규화 단일 읽기(`rag_acl_3hop` `572 us / 10.5K QPS`)가 Burnish의 분산 관계 조인(`0.98~1.61 ms`)보다 빠릅니다.

## 아직 측정하지 못한 범위

위 수치는 16 GiB RAM 단일 macOS 장비에서 잰 결과입니다. 아래 조건은 별도 장비에서 추가로 검증해야 합니다.

- **100만~1억 건 규모와 디스크 I/O 구간**: 인덱스가 RAM을 크게 넘어 스토리지 I/O가 병목이 되는 구간
- **Linux `cgroup v2` 자원 격리**: `memory.max`, `cpu.max` 상한과 Cold Page Cache 초기화 조건(`epoll`/`io_uring`/`fdatasync`)
- **물리적으로 분리된 3노드 이상 LAN 클러스터**: 루프백이 아닌 실제 네트워크 RTT·지연·분단 주입(`tc netem`) 및 다중 호스트 엔진 간 비교
- **대규모 실제 임베딩(100만~1천만 개)**: 25K 합성 클러스터 벡터를 넘어서는 메모리와 빌드 확장성
- **장시간 혼합 부하(6~24시간)**: 메모리 증가, 병합 부채, WAL·CSR 누적 비용

## 로컬 재현

P2~P5 실행 스크립트와 오라클은 [`tools/performance/`](../tools/performance/) (`p2_http/`, `p3_relations/`, `p4_distributed/`, `p5_vec_hybrid_agg/`)에 있습니다. 준비와 실행 방법은 [`tools/performance/README.md`](../tools/performance/README.md)를 참고하세요.

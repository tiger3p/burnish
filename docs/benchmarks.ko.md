# Burnish 벤치마크

[English](benchmarks.md) | **한국어**

Burnish의 HTTP/JSON 전문 검색, 동적 관계 조인, 3노드 Multi-Raft 분산 복제, 벡터, 집계 성능을 튜닝된 비교 엔진과 같은 조건에서 측정한 기록입니다. 모든 시나리오는 독립 오라클로 정답 일치를 확인했습니다(`oracle_errors = 0`).

벤치마크 실행 스크립트와 검증기는 [`tools/performance/`](../tools/performance/)에 있습니다.

## 측정 환경과 기준

- **장비**: Apple M1 (8코어: 성능 4 + 효율 4), 16 GiB RAM, macOS, 로컬 NVMe SSD, 유휴 상태에서 순차 실행
- **빌드**: `ReleaseFast`
- **측정 커밋**: `ed80cb9d` (Zig `0.17.1` 전환, 컬럼 전용 COW `ValueImage` `PATCH`, 4:1 기하 밀집 벡터 컴팩션, `v0.1.0` 저장소 분리 직전 기준입니다. `v0.1.0` 재측정이 끝나면 이 문서를 갱신할 예정입니다)
- **비교 엔진**: Elasticsearch `9.5.6` (공식 문서 기준으로 refresh 주기, bulk 크기, 샤드 구성을 정상 튜닝), Qdrant `1.20.4`
- **동등 조건**: 동일한 HTTP/JSON 경로, 동일한 부하 생성기, 동일한 원문과 질의 의미

---

## 1. 전문 색인과 HTTP 검색 (영문 위키백과 실기사 127,284건, 원문 1.75 GB)

| 항목 (별도 표기 외 4샤드, `c1 p50`) | Burnish | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| 일괄 적재 (`all_visible_ms`) | 21,781 ms | 29,575 ms |
| NRT 지속 적재 (`all_visible_ms`) | 24,037 ms | 31,384 ms |
| 적재·검색 혼합 (`적재 / p50 / p99`) | 20.8 s / 1.65 ms / 26.25 ms | 31.8 s / 4.70 ms / 35.2 ms |
| 종료 후 디스크 (`batch_4s` / `batch_1s`) | 1,734 MiB / 1,588 MiB | 1,740 MiB / 1,706 MiB |
| 적재 직후 RSS (`batch_4s` / `batch_1s`) | 518 MiB / 471 MiB | 1,977 MiB / 2,051 MiB |
| `empty_result` | 180 us | 261 us |
| `term_low_quantum` | 376 us | 1,623 us |
| `term_med_science` (`c1` / `c32 QPS`) | 392 us / 8,712 QPS | 711 us / 5,786 QPS |
| `term_high_history_wand` (`c1` / `c32 QPS`) | 487 us / 7,230 QPS | 607 us / 4,279 QPS |
| `and_united_states` | 841 us | 1,687 us |
| `or_4term_exact` / `or_4term_wand` | 1,000 us / 981 us | 1,498 us / 776 us |
| `sort_tb_desc` (`c1` / `c16 QPS`) | 551 us / 6,816 QPS | 1,292 us / 2,677 QPS |
| `prefix_scien` | 598 us | 1,390 us |
| `phrase0` / `phrase2_united_states` | 2,675 us / 2,677 us | 2,372 us / 2,751 us |
| `fuzzy1_histry` | 3,559 us | 3,348 us |
| `fetch_top10_source` (4샤드) | 1,198 us | 978 us |

---

## 2. 동적 관계와 샤드 간 분산 조인

독립 Python 그래프 탐색 오라클 기준으로 질의 12종과 변경 4종 모두 100% 일치했습니다.

| 시나리오 (`burnish_4s`, `c1 p50` / `c16 QPS`) | Burnish (독립 샤딩) | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| 정적 트리 `1-hop` | 884 us / 2,554 QPS | 1,065 us / 3,581 QPS (Parent-Child 동일 샤드) |
| 정적 트리 `2~10 hop` | 1,090~1,555 us | 480~950 us (Parent-Child 동일 샤드) |
| 정적 트리 `and_not_branch` | 1,146 us / 2,130 QPS | 479 us (Parent-Child 동일 샤드) |
| 다대다 `ecom_3hop_selective` | 1,425 us / 1,689 QPS | 6,252 us / 558 QPS (애플리케이션 세미조인) |
| 다대다 `ecom_3hop_hub` | 1,173 us / 2,099 QPS | 3,651 us / 1,164 QPS (애플리케이션 세미조인) |
| `rag_acl_3hop` (user → group → doc → chunk) | 965 us / 2,995 QPS | 1,862 us / 1,348 QPS (애플리케이션 세미조인) |
| `cyclic_2hop` / `cyclic_3hop` | 1,350~2,260 us | 3,010~18,100 us (애플리케이션 세미조인) |
| 허브 속성 변경 / 권한 회수 | 7.45 ms / 10.18 ms (재색인 0건) | 697 ms (12,337건 재색인, 비정규화 기준) |

---

## 3. 분산 Multi-Raft (`RF=3`, 로컬 루프백 3노드)와 복구

| 항목 | Burnish (3노드 `RF=3`) | Elasticsearch 9.5.6 (3노드 `RF=3`) |
| --- | ---: | ---: |
| 벌크 적재 | 5.13 s | 12.11 s |
| 읽기 처리량 (`c8`) | 9,598 QPS (`nrt`) / 4,762 QPS (`fresh`) | 1,053 QPS (NRT) |
| `SIGKILL` WAL 복구 (20,250건, 유실 0) | 455 ms | 10,860 ms (단일 노드 재시작) |
| 리더 장애 전환 쓰기 재개 / 재합류 | 14.1 ms / 100.4 ms | - |

---

## 4. 밀집 벡터 (`25K × 768차원`, 1세그먼트 클러스터 동일 조건)

세 엔진 모두 1세그먼트로 맞춘 뒤 같은 768차원 클러스터 분포(`--fair-1seg`)에서 측정했고, Exact 전수 탐색 Top-10 기준으로 Recall@10을 계산했습니다.

| 엔진 (1세그먼트) | 빌드 시간 | RSS | 디스크 | `ef=32` Recall@10 / `p50` / `c8 QPS` | `ef=64` Recall@10 / `p50` / `c8 QPS` | `sel_50` 필터드 Recall@10 |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| Burnish FP32 | 11.54 s | 106.6 MiB | 151.2 MiB | 0.984 / 496 us / 7,172 | 1.000 / 448 us / 7,146 | 0.969 |
| ES 9.5.6 FP32 | 13.57 s | 1,722.7 MiB | 74.8 MiB | 0.975 / 3,011 us / 1,736 | 0.993 / 2,362 us / 1,618 | 0.931 |
| Qdrant 1.20.4 FP32 | 9.13 s | 898.6 MiB | 2,203.9 MiB | 0.976 / 361 us / 8,169 | 0.994 / 405 us / 7,672 | 0.836 |
| Burnish INT8 | 10.84 s | 125.4 MiB | 169.9 MiB | 0.985 / 413 us / 7,956 | 1.000 / 399 us / 8,008 | 0.973 |
| ES 9.5.6 INT8 | 14.06 s | 2,416.9 MiB | 93.5 MiB | 0.922 / 4,211 us / 1,674 | 0.936 / 2,337 us / 1,654 | 0.900 |
| Qdrant 1.20.4 INT8 | 7.74 s | 968.9 MiB | 2,278.6 MiB | 0.970 / 338 us / 8,065 | 0.997 / 254 us / 8,412 | 0.788 |

---

## 5. 집계 (문서 100,000건)

| 집계 (`c1 p50` / `c8 QPS`) | Burnish | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| `terms_low_card` | 377 us / 6,480 QPS | 1,279 us / 3,866 QPS |
| `terms_med_card` | 703 us / 2,896 QPS | 5,985 us / 249 QPS |
| `composite_cat_region` | 484 us / 5,198 QPS | 2,163 us / 1,196 QPS |
| `date_histogram_month` | 546 us / 4,385 QPS | 1,307 us / 1,950 QPS |
| `cardinality_hll` | 847 us / 2,290 QPS | 1,537 us / 1,145 QPS |
| `stats_price` / `histogram_price` | 691 us / 706 us | 1,298 us / 1,573 us |
| `percentiles_price` | 3,068 us / 449 QPS | 4,859 us / 466 QPS |
| `terms_high_card` (2만 버킷, 기본 정확 집계) | 2,843 us / 515 QPS | - |
| `terms_high_card` (2만 버킷, `shard_size=40` 근사) | 621 us / 3,670 QPS | 1,671 us / 1,440 QPS |

---

## 아직 뒤처지는 영역

- **전용 벡터 DB 대비 HNSW 빌드와 단건 지연**: 1세그먼트 기준 Qdrant가 그래프 빌드(`7.74~9.13 s` vs `10.84~11.54 s`)와 `ef=64` INT8 단건 지연(`254 us` vs `399 us`)에서 더 빠릅니다. 대신 같은 실험에서 Burnish는 메모리를 약 8배, 디스크를 약 13배 덜 사용했습니다.
- **원문 조회 및 일부 텍스트 질의**: 4샤드 기준으로 `fetch_top10_source`(`978 us` vs `1,198 us`), `phrase0`(`2,372 us` vs `2,675 us`), `or_4term_wand`(`776 us` vs `981 us`), `fuzzy1`(`3,348 us` vs `3,559 us`)는 Elasticsearch가 소폭 빠릅니다.
- **기본 정확 고카디널리티 Terms 집계**: Burnish는 기본적으로 2만 버킷 전체를 정확하게 합산하므로(`2,843 us`), Elasticsearch의 기본 근사 컷(`shard_size=40`, `1,671 us`)보다 느립니다. Burnish에서도 `shard_size=40`을 명시하면 `621 us`로 줄어들고 응답에 `other_docs_exact=false`를 함께 반환합니다.
- **단일 샤드 고정 정적 부모-자식 트리**: 모든 부모·자식 문서를 `routing=root_id`로 한 샤드에 몰아둘 수 있는 정적 트리에서는 Elasticsearch Parent-Child(`0.48~0.95 ms`)가 Burnish의 독립 샤드 분산 조인(`1.09~1.56 ms`)보다 빠릅니다.

## 아직 측정하지 못한 범위

위 수치는 16 GiB RAM 단일 macOS 장비에서 잰 결과입니다. 아래 조건은 별도 장비에서 추가로 검증해야 합니다.

- **100만~1억 건 규모와 디스크 I/O 구간**: 인덱스가 RAM을 크게 넘어 스토리지 I/O가 병목이 되는 구간
- **Linux `cgroup v2` 자원 격리**: `memory.max`, `cpu.max` 상한과 Cold Page Cache 초기화 조건(`epoll`/`io_uring`/`fdatasync`)
- **물리적으로 분리된 3노드 이상 LAN 클러스터**: 루프백이 아닌 실제 네트워크 RTT와 지연·분단 주입(`tc netem`)
- **대규모 768차원 이상 벡터(100만~1천만 개)**: 25K 규모를 넘어서는 메모리와 빌드 확장성
- **장시간 혼합 부하(6~24시간)**: 메모리 증가, 병합 부채, WAL·CSR 누적 비용

## 로컬 재현

P2~P5 실행 스크립트와 오라클은 [`tools/performance/`](../tools/performance/) (`p2_http/`, `p3_relations/`, `p4_distributed/`, `p5_vec_hybrid_agg/`)에 있습니다. 준비와 실행 방법은 [`tools/performance/README.md`](../tools/performance/README.md)를 참고하세요.

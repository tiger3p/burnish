# 단일 Multi-Raft 아키텍처

문서 ID: `ARCH-MULTIRAFT` · 층위: 아키텍처

소유 범위: 합의·WAL·샤드 소유권·HLC 스냅샷 공개·단일 본문 저장의 최종 실행 구조. 선행 정의는 [제품 요구](../product/requirements.md), [검색용 reference](../product/relations.md), [장애 모델](../product/failures.md)을 따른다.

## 1. 불변 경계

- **`wimble` (`tiger3p/wimble` 외부 패키지)**: 단일 샤드 임베디드 검색·색인·압축·벡터 커널만 소유한다(100% 순수 Zig, C 의존성 0).
- **단일 엔진 원칙**: 합의 엔진은 노드당 **`RaftHost` 1개**, 내구 로그는 노드당 **`SharedWal(BRWAL005)` 1개**, 문서 원본 본문은 샤드당 **`BodyStore` 1벌**만 존재한다. 구 단일-Raft·이중 WAL·전역 스칼라 `cut: u64`·전 노드 비투표 러너·`.meta` 데이터 폴백을 두지 않는다.

## 2. 합의와 WAL (`RaftHost` + `SharedWal`)

| 그룹 | 마운트 범위 | 소유 책임 | 금지 사항 |
|---|---|---|---|
| **Group 0 (`Meta-Raft`)** | 제어 투표자 (`3` 또는 `5`노드) | 노드 등록, 세션 수명, 스키마 정의, 샤드 배치(`shard -> RF voters`), 벌크 세션 열기/확정 메타 | **모든 데이터 페이로드 금지** (`error.DataOnMetaGroupForbidden`) |
| **Group `s` (`Shard-Raft`)** | 샤드 `s` 소유 `RF`(기본 `3`)개 노드만 | 샤드 `s`의 모든 데이터 쓰기(단건 `PUT`/`PATCH`/`DELETE`, 샤드 분할 배치, 샤드 분할 벌크 `ingest` 페이지) | 타 노드 비투표 러너 강제 복제 금지 |

- **단일 `SharedWal(BRWAL005)`**: `Group 0`과 로컬 소유 `Shard-Raft`들의 동시 제안을 1회 `F_FULLFSYNC` 그룹 커밋으로 기록한다.
- **즉시 세그먼트 절단**: 각 그룹의 `checkpoint_index`가 전진하면 세그먼트 내 모든 그룹의 최대 인덱스가 `<= checkpoint_index`인 64 MiB 세그먼트를 O(1)로 즉시 `unlink`한다.
- **유계 메모리 로그**: `RaftHost`는 커밋·적용 직후 인메모리 페이로드를 퇴거하며, 뒤처진 팔로워는 `SharedWal` 디스크 읽기 또는 샤드 체크포인트 스냅샷 스트리밍으로 복구한다.

## 3. 샤드 소유자 (`ShardEngine`)와 단일 저장소

소유 노드에서 각 샤드 `s`는 독립 `ShardEngine` 하나가 전부 책임진다.

1. **`ShardState`**: 논리 키 → `(incarnation, entity_revision, BodyRef, ref_hash)`, CAS 검증, 요청 멱등성 결과, 관계 엣지 변경.
2. **`BodyStore` (샤드당 zstd 1벌)**: 문서 원본 본문을 zstd 블록 파일로 1벌만 저장하고 12B `BodyRef(part_id, offset, len)`로 참조한다. `ShardState`와 `Core` 어느 쪽도 본문을 중복 복사하지 않는다.
3. **검색 색인 (`Core` + `BRBLK003` + `BRCSR002` + `BRIMAGE7`)**: 샤드 로컬 불변 세대 스냅샷을 `hlc_ts`로 버전 관리하며 독립 체크포인트·O(1) 빠른 재시작을 수행한다.

## 4. HLC 스냅샷 격리와 분산 검색·조인

- **쓰기 시각 (`HLC`)**: 각 `Shard-Raft` 리더는 커밋마다 단조 `hlc_ts`를 기록하고, 응답 `write_version`에 `(hlc, shard, seq)`를 반환한다.
- **`ClosedTimestamp`**: 각 샤드 리더는 커밋마다 + 유휴 시 최대 `<= 50ms` 주기로 `closed_ts(s)`를 전진시켜 팔로워 및 클러스터 하트비트에 전파한다.
- **조회 모드 (전역 `Publisher` 배리어 0)**:
  - **기본 NRT**: `read_ts = min_s(known_closed_ts(s))` — 추가 합의 왕복 없이 각 샤드 소유 3노드 중 1대에서 즉시 실행.
  - **`fresh`**: `read_ts = hlc.now()` — 필요한 각 샤드 소유 노드가 로컬에서 `closed_ts(s) >= read_ts` 및 로컬 반영을 대기한 뒤 실행(Meta-Raft 쓰기 0).
  - **`at_least(v)`**: `read_ts = v.hlc` (+ 대상 샤드 `seq >= v.seq`) 대기 후 실행.
- **정확한 전역 통계 & 다중 홉 조인**: 모든 샤드가 동일 `read_ts` 스냅샷에서 생존 문서 통계를 2-phase 합산해 전역 BM25/TF-IDF/Sparse IDF를 계산하고, `DenseReverse` CSR + `LocalRefGuard` + 분산 `RefLookup`으로 다중 홉·순환·dangling target·삭제 후 재생성 재연결 조인을 실행한다.

## 5. Gateway 쓰기 라우팅

- 단건 `PUT`/`PATCH`/`DELETE`: 대상 키의 샤드 리더로 직결.
- 다중 샤드 배치 및 벌크 `ingest.append`: Gateway가 대상 샤드별로 분할해 각 `Shard-Raft` 리더로 병렬 제출한다(제품 계약상 엔티티/샤드 단위 원자성, 범용 2PC 비요구).

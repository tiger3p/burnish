# 기준 데이터와 질의 집합

문서 ID: `PROD-DATASET` · 층위: 제품 요구의 평가 입력

소유 범위: 설계 비교·제품 성능 판정에 사용하는 합성 데이터와 질의의 재현 규칙. 실제 고객 데이터의 분포를 대표한다고 주장하지 않는다. [제품 개념](concepts.md)과 [제품 계약](requirements.md)을 전제로 하며, 실행 환경·도착률·시간·목표는 [워크로드](workloads.md)가 소유한다.

수치는 비교 입력을 고정하기 위한 fixture 값이다. 서버의 큐 크기·스레드 수·배치 임계값·최대 홉 수로 옮기지 않는다. 입력 분포를 바꾸는 회차는 별도 프로파일로 기록한다.

## 엔티티와 관계

기준 집합은 A 10,000개, B 30,000개, C 60,000개로 구성한다. 전역 ordinal `g`는 A가 0~9,999, B가 10,000~39,999, C가 40,000~99,999다. 엔티티 키는 종류와 종류 내부 0 기반 ordinal의 조합이다. 기준 fixture의 entity_kind는 ASCII A/B/C 한 byte, canonical key는 ordinal의 unsigned u64 big-endian 8 bytes다. 이는 bytes 사전식 tie가 ordinal 순서와 같도록 고정한 재현 encoding이며 제품 key를 숫자로 제한하지 않는다. wire의 Blob 안에 이 key bytes를 그대로 넣고 일반 integer little-endian codec와 혼동하지 않는다. reference는 대상 논리 키를 저장한다. 재생성 실험은 같은 키의 서로 다른 incarnation과 E별 mapping을 별도로 기록한다.

관계의 화살표는 자식에서 참조 대상으로 향한다. 다음 식의 나머지 연산은 음수가 없는 정수 연산이다.

| 관계 | 입력 생성 | edge 수·의미 |
|---|---|---|
| B→A | B의 ordinal `b`마다 `j=0..9`, A ordinal `(b + 1009*j) mod 10000` | 300,000. 모두 reference |
| C→B | C의 ordinal `c`마다 `j=0..9`, B ordinal `(c + 3001*j) mod 30000` | 600,000. 모두 reference |
| C→A | 모든 C에 A ordinal `c mod 10000`; `c<40000`이면 추가 A ordinal `(c+5003) mod 10000` | 100,000. 모두 reference |

총 1,000,000개의 저장 reference다. 같은 자식·관계 종류 안에서 중복 대상을 만들지 않는다. 기본 입력의 모든 target은 최종 입력 집합에 존재한다. 이는 기본 성능 fixture의 조건이며 제품의 target 존재 제약이 아니다. 기본 입력은 아직 없는 부모를 참조하는 항목도 포함하도록 엔티티 순서를 `g(i)=(7919*i+17) mod 100000`으로 섞는다. 이 수식은 전체 ordinal의 순열이며, 부모 먼저 입력하는 API를 전제하지 않는다.

## 필드와 payload

| 필드 | 생성 규칙·목적 |
|---|---|
| `title` | 아래 토큰 생성식의 앞 8개를 ASCII 공백으로 연결. 71 bytes |
| `body` | 96개 토큰을 ASCII 공백으로 연결. 863 bytes |
| `price` | signed 64-bit, `(37*g) mod 100000` |
| `stock` | signed 64-bit, `(13*g) mod 1000` |
| `status` | `g mod 4` |
| `category` | `g mod 1000` |
| `updated_at` | 정수 논리 값 `g`. 실제 벽시계 값과 구분 |

토큰 `t`는 `w`와 7자리 0 채움 십진수 `((17*g+31*t) mod 4096)`를 붙인 8-byte 문자열이다. 분석기는 Core의 `whitespace` 의미를 사용한다. 언어별 형태소 분석 비용은 별도 입력으로 비교한다. fixture는 입력 bytes·분석 토큰 수를 함께 기록한다. 필드의 값 폭은 wire 포맷의 실제 bytes를 뜻하지 않는다.

기본 전문·관계 프로파일 `text-relations`는 벡터 필드를 포함하지 않는다. 벡터 지원·지연 판정에는 같은 엔티티·관계·텍스트에 모든 엔티티의 dense f32 128차원 벡터를 추가한 `dense-relations`를 사용한다. 384차원은 차원 민감도 비교다. 두 프로파일의 적재·검색 결과를 따로 보고하며, 벡터 없는 회차로 벡터 성능을 통과 처리하지 않는다.

벡터 입력은 seed `0x6a09e667f3bcc909`, 차원 `d`, 전역 ordinal `g`, 차원 ordinal `j`를 사용한다. unsigned 64-bit의 wraparound 연산으로 다음 함수를 정의한다.

```text
mix(x):
  z = x + 0x9e3779b97f4a7c15
  z = (z xor (z >> 30)) * 0xbf58476d1ce4e5b9
  z = (z xor (z >> 27)) * 0x94d049bb133111eb
  return z xor (z >> 31)

h = mix(seed xor (g*d+j))
u[j] = float64(int64(h >> 48) - 32768) / 32768
vector[j] = float32(u[j] / sqrt(sum(u[k]*u[k], k ascending)))
```

정규화의 합산은 float64로 차원 순서대로 수행한다. 영벡터가 나오면 첫 성분을 1로 한다. raw vector 용량은 `entity_count * d * 4` bytes이며, 검색 구조·복제·allocator 비용은 별도로 센다. 질의 벡터는 같은 생성식에 데이터 범위 밖 ordinal `100000+query_ordinal`을 사용한다.

## 질의 집합

일반 검색의 기본 성능 회차는 A·B·C 전체를 검색한다. 종류를 선택하는 검색도 제품 기능으로 유지하고 별도 비용 회차로 구분한다. 1/2홉은 아래에 명시한 B/C 시작 집합을 사용한다. 3홉 fixture는 일반 실행의 사례이며 지원 최대 홉이 아니다.

모든 질의는 결과 엔티티의 키를 중복 제거하고, 그 시점의 값·관계·생존·검색 자료를 사용한다. 기본 K는 10, 페이지 비교는 동일 시점의 다음 10개다. tie는 제품의 확정된 정렬 계약으로 판정하며 순서가 같은 점수를 손실로 계산하지 않는다.

| 질의군 | 선택 조건·결과 | 확인할 비용·정답 |
|---|---|---|
| 전문 | `body` 토큰 `w%07d(q mod 4096)`, K=10 | 전체 모집단 exact count, 점수·동점 |
| 값 | `category=q mod 1000`, `status=q mod 4`의 각 단독/조합 조건을 교대로 사용, `price` 정렬 | 선택도·빈 결과·범위/정렬·페이지 |
| 벡터 | cosine K=10, `status=q mod 4` 필터를 교대로 적용 | exact 결과를 oracle로 한 ANN recall·필터 eligibility |
| 혼합 | 전문 조건+값 필터, 또는 벡터+값 필터를 교대로 사용 | 필터 전/후 TopK 혼동 없이 동일 시점 결과 |
| 1홉 | B 중 `category=q mod 1000`인 시작 집합에서 B→A 탐색, 같은 A가 `status=q mod 4`와 `price<50000`을 함께 만족하는 B 반환 | 같은 대상 AND, 중복 경로 제거, B exact count |
| 2홉 | C 중 `category=q mod 1000`인 시작 집합에서 C→B→A 탐색. 같은 경로의 B `stock>100`, A `status=q mod 4` 조건을 만족하는 C 반환 | 동일 시점 다단계 실행, 경로와 결과 중복 구분 |
| 일반 홉 | A 최대 10개를 고정해 A←B←C→A의 3홉, 중간 경로와 종점 중복 별도 집계 | 실행기가 1/2홉에 특화되지 않았는지 판정 |

`q`는 질의군별 0 기반 요청 ordinal이다. 1/2홉의 시작 필터는 해당 종류에서 각각 30/60개를 고르므로, 홉 수만 같고 시작 집합이 전혀 다른 시험을 같은 지연 목표로 비교하지 않는다. 전체 시작 집합·역방향·큰 fanout은 별도의 확대 회차로 보고한다. 일반 홉 검사는 지원·예산 의미 판정이며 기존 1/2홉 수치 목표를 자동 확장하지 않는다.

벡터 프로파일은 ANN recall@10이 0.95 이상인 운전점을 비교한다. 이는 이 평가 입력의 비교 조건이며 모든 데이터에 대한 ANN 보장이 아니다. exact 모드와 ANN 모드의 지연을 분리한다. 후보 budget·검색 파라미터·실제 recall을 함께 기록하며 정확도를 낮춰 지연을 통과 처리하지 않는다. 전문·관계 count와 집계의 exact 요구에는 ANN 근사 허용을 적용하지 않는다.

## 대상 부재와 삭제 판정

별도 기능 fixture는 기본 A 범위 밖의 `A:10000`을 target 식별자로 사용한다. source가 target보다 먼저 들어왔을 때 reference 저장·source 자체 검색·join 미연결을 확인한다. target 생성 뒤에는 그 변경을 포함하는 같은 E의 연결을 확인한다. target 삭제 뒤에도 source와 reference는 남고 join은 미연결이어야 한다.

다른 source들이 같은 target을 참조한 상태에서 target 삭제와 신규 연결을 교차한다. 모든 source의 실패나 자동 삭제를 기대하지 않으며 journal 순서와 선택한 E에서 정확한 생존·reference를 계산한다. source 삭제/재생성·CAS·ACK 유실은 별도로 확인한다. target을 같은 키로 재생성하면 이를 포함한 E에서 기존 reference가 새 incarnation에 연결돼야 한다. 이전 E의 snapshot은 이전 target을 계속 읽는다. source의 오래된 incarnation을 대상으로 한 변경은 재생성 source에 적용하지 않는다. 기능 변형을 기본 10만/100만 성능 회차로 합산하지 않는다.

## 분포와 충돌 변형

| 프로파일 | 기준 입력에서 바꾸는 조건 | 비교 목적 |
|---|---|---|
| `uniform` | 위 기본 식 그대로 | 기본 비용·회차 간 비교 |
| `hot-parent` | B→A의 `j=0` reference는 유지. `j=1`은 A0, 단 `j=0` target이 A0이면 A1. `j=2..9`는 기본 식에서 시작해 이미 선택한 대상이면 ordinal을 1씩 늘려 첫 미사용 대상을 선택 | 같은 target 집중·조회/파생 reverse 편중·부모 예약 없는 쓰기 비용 |
| `external-parents` | A를 사전 적재·공개하고 B/C와 관계를 timed input으로 제출 | 내부 참조와 기존 데이터 참조의 차이. 전체 10만 엔티티 적재 회차와 구분 |
| `hot-key` | 온라인 변경 절반을 각 엔티티 종류의 앞 1%에 균등 배분, 나머지 절반을 전체에 균등 배분 | 같은 키 병합·순서·대기·공정성 |
| `lifecycle` | 고정된 별도 키 집합에서 부모 삭제/연결·동일 키 재생성·CAS·ACK 유실을 교차 실행 | 성능 평균에 숨기지 않는 생명주기·재시도 판정 |

초기 적재·일반 온라인 지연 프로파일의 삭제·재생성 비율은 0%다. lifecycle은 처리량 평균용 혼합 비율 대신 부모 삭제/연결, 삭제/재생성, ACK 유실/재시도 각각의 순서가 명시된 판정 사례로 구성한다. 같은 키의 CAS 충돌과 retry는 명령 결과 수와 실제 반영 횟수를 함께 검증한다. 일반 성능 회차는 결과를 예측할 수 있는 변경을 사용하고, 의도한 실패·삭제와 미연결의 영향은 별도 회차로 센다. 실패를 제거해 성공한 일부만 빠르게 보이게 보고하지 않는다.

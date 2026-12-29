# 외부 네이티브 프로토콜

문서 ID: `DESIGN-CLIENT-PROTOCOL` · 층위: 구현 설계

소유 범위: 외부 frame·method·값 encoding·협상·TLS·typed 서버 접점. 선행 정의는 [클라이언트 계약](../contracts/client.md)과 [클라이언트 자원 정책](../policies/client-flow.md)이다. 내구 identity와 journal/source bytes는 [내부 프로토콜](protocol.md)이 소유한다. 아래는 구현할 공개 경계이며 현재 실행 명령의 제공 범위는 [실행 안내](../RUN.md)가 설명한다.

현재 frame major는 2이며 이 형식 하나만 지원한다. 다른 major는 body 처리 전에 거절한다. Append 입력은 handle·page·first·불변 mutation 목록이고, 이전 page digest는 공개 입력에 포함하지 않는다. 내부 canonical page chain은 서버가 계속 검사한다. Progress는 append_slots를 u32로 전달한다. 각 메시지의 내구·순서 의미는 [집합 적재 계약](../contracts/ingestion.md)이 소유한다.

## 1. 선택과 범위

수신 admission과 제품 실행 슬롯은 별도 수명이다. Session이 승인한 Call은 입력 버퍼·deadline·취소 상태를 소유한다. Dispatcher 실행 슬롯이 원격 정리나 결과 회수를 마치는 동안 새 Call은 Dispatcher의 FIFO에 머물며 body를 복사하거나 worker credit·검색 세대를 취득하지 않는다. 대기 descriptor는 기존 data heap에서 할당한다. 보유 Call 수는 listener의 연결·call budget과 data heap에 제한되며 별도 무제한 대기열이나 새 용량 설정을 두지 않는다. 실행 슬롯의 reclaim 완료가 다음 Call을 시작한다. 대기 중 취소·연결 종료는 해당 항목을 제거하고 terminal/finished를 전달하며 Dispatcher 종료는 대기 목록을 먼저 배출한다. 네트워크 결과 완료만으로 backend 실행 슬롯을 조기에 재사용하지 않는다.

외부 전용 listener의 persistent TCP 위에 TLS와 multiplexed frame을 사용한다. frame은 요청별 식별자를 가지며 결과는 요청 간 순서와 무관하게 반환한다. TCP의 패킷 순서·유실에 따른 연결 단위 head-of-line은 남는다. 큰 적재와 짧은 검색은 같은 예산을 분배한 별도 연결을 사용할 수 있다.

운영 protocol은 아래 하나다. QUIC·gRPC·HTTP/2 engine·protobuf runtime·범용 actor runtime을 제품 의존성으로 도입하지 않는다. 이유와 대안은 [코드 연구](../evidence/client-protocol-code-audit.md)가 소유한다. HTTP/JSON wrapper가 같은 binary frame 안에 들어가는 구현은 이 설계를 충족하지 않는다.

외부와 내부 peer는 별도 protocol magic·method namespace·인증·listener를 가진다. 외부 frame을 내부 `BRWIRE02`로 중계하지 않는다. 내부 frame의 header/body hash와 peer MAC을 외부 TLS frame에 중복 추가하지 않는다. source 효과/WAL의 무결성 digest는 그대로 유지한다.

## 2. TLS·인증·기동

TLS backend는 **OpenSSL 3.x의 좁은 C ABI binding**을 사용한다. 지원하는 3.x 패치 revision을 배포 manifest에 고정하고 보안 갱신한다. 실행·메시지·codec·SDK는 Zig이며 외부 언어 runtime/code generator는 없다. TLS 직접 작성은 인증서·record·암호 협상의 별도 보안 구현을 만드는 비용 때문에 선택하지 않는다. Core 임베디드 module은 TLS와 링크하지 않는다.

`net/tls`는 context/connection의 생성·검증·nonblocking handshake/read/write/shutdown만 제공한다. SDK와 listener가 이 작은 모듈을 공유한다. `net/channel`은 그 위의 유한 byte 송수신·실제 전송 완료만 제공하며 method/frame을 해석하지 않는다. `protocol/client/assembler`가 header 승인 뒤 조각을 결합하고 connection owner가 stream/credit을 판단한다. SSL 객체는 연결 reactor 한 실행 주체가 직렬 사용하며 스레드 간 동시 SSL 호출을 하지 않는다. 직접 nonblocking fd BIO를 사용해 무제한 memory BIO queue를 만들지 않는다. 전용 Reactor thread는 SIGPIPE를 block해 library의 socket write 실패를 오류로 해소하며 호스트 프로세스의 signal disposition이나 다른 thread는 바꾸지 않는다. WANT_READ/WANT_WRITE는 readiness 등록이며 sleep 재호출이 아니다. write 재개에는 OpenSSL이 요구하는 동일 입력/길이의 borrow를 완료까지 유지한다.

TLS 1.2 이상, SDK의 CA chain·DNS/IP endpoint 검증·SNI, 서버 인증서/private key를 필수 설정으로 한다. 검증 실패 시 plaintext/다른 미검증 주소로 fallback하지 않는다. mutation의 TLS early data는 사용하지 않는다. TLS 완료 뒤 Hello→Welcome→Authenticate→Authenticated를 수행하고 사용자 method를 연다. 서버 credential은 기존 SHA-256 token 검증·안정 client identity 발급을 재사용한다. 인증 실패·미지원 major·서버 domain 불일치는 사용자 작업 전에 종료한다.

OpenSSL 내부 heap은 Zig allocator 한도 안이라고 주장하지 않는다. context/certificate의 고정 비용과 동시 handshake·연결별 record/TLS 비용을 process envelope에 별도 계정한다. 연결/handshake 수·최대 인증서 목록·send fragment·입력 record·deadline을 제한한다. 구현 인수에서 대상 build의 실제 peak/RSS를 대조하고 운영 메모리 여유를 둔다. 전역 `CRYPTO_set_mem_functions`로 호스트 애플리케이션의 TLS allocator를 바꾸지 않는다. backend ABI/패키징·cross compile은 SDK 배포 비용에 포함한다.

## 3. Frame

헤더는 정확히 24 bytes이며 모든 정수는 little-endian이다. C/Zig struct 메모리를 그대로 전송하지 않는다.

| offset | 크기 | 필드 |
|---|---:|---|
| 0 | 4 | magic: `BRC\0` |
| 4 | 2 | protocol major: 현재 형식 |
| 6 | 1 | frame kind |
| 7 | 1 | flags: 초기 형식은 0 |
| 8 | 8 | StreamId: 연결 제어는 0, 호출은 1부터 증가 |
| 16 | 4 | 방향별 해당 stream frame sequence: 0부터 증가 |
| 20 | 4 | payload bytes |

24와 필드 폭은 wire layout의 값이며 queue/batch 정책 상수가 아니다. 실제 body 한도는 Welcome·수신 credit·method 입력 한도의 최소다. uint32 최대 길이를 allocation 허용량으로 쓰지 않는다. 길이 덧셈·sequence overflow·미지원 flags/kind·범위 밖 stream은 frame을 할당하기 전에 판정한다. stream/counter가 소진되면 신규 접수를 닫고 재접속한다.

Client만 양수 StreamId를 발급한다. 한 writer가 OpenCall들을 증가 순서로 내보내고 stream 내부 frame 순서를 유지한다. 서로 다른 stream의 chunks는 교차할 수 있다. 각 방향 sequence는 kind와 무관하게 증가하며 누락/반복을 허용하지 않는다. 연결 오류는 해당 연결의 관측을 닫는다. 내용 오류는 가능하면 해당 stream End로 해소하며 제어 여유조차 없으면 연결을 닫는다. Hello/인증·Credit·Route·Drain은 stream 0을 사용하고 Credit은 대상 StreamId를 payload에 담는다. Call의 Open/Ready/입력/결과/취소/종료는 해당 양수 stream을 사용한다. stream 0도 방향별 sequence를 유지한다.

| kind | 값 | payload |
|---|---:|---|
| Hello / Welcome | 1 / 2 | 아래 협상 record |
| Authenticate / Authenticated | 3 / 4 | credential / stable principal binding·권한 revision |
| OpenCall / Ready | 5 / 6 | method·deadline·선언·예약 permit / 입력 credit |
| InputChunk / FinishInput | 7 / 8 | 연속 입력 bytes / 입력 전체 길이·완결 정보 |
| ResultChunk / End | 9 / 10 | method별 결과 조각 / 최종 status·작은 결과 metadata |
| Credit | 11 | 방향·대상 stream·반환/발급 byte 수·permit binding |
| Cancel / InputClosed | 12 / 13 | 관측 취소 reason / client 입력 종료 경계 |
| Route / Drain | 14 / 15 | topology projection / 신규 접수 종료·기존 관측 배출 |

Hello는 `supported_major, optional_features, required_features, expected_domain?, receive_frame_cap, receive_bytes, active_calls`다. Welcome은 `selected_major, features, domain, server_id, connection_nonce, receive_frame_cap, receive_bytes, active_calls, source_route_revision`을 반환한다. 값은 양단의 local reservation과 결합해 축소하며 상대 선언만으로 더 크게 할당하지 않는다. minor 숫자로 동작을 추측하지 않고 capability를 명시한다. 필수 기능이 없으면 UnsupportedCapability이며 임의 기능 축소가 없다. TLS와 인증 전 Hello/control 입력에도 작은 별도 admission과 deadline이 있다.

제어 payload의 공통 record는 `(field_id:u16, length:u32, bytes)`의 오름차순 목록이다. 최상위 frame 길이로 record 끝을 결정한다. 중복 field·잔여 bytes·필수 field 누락은 오류다. 모르는 field의 최상위 bit가 1이면 필수 확장으로 거절하며 0이면 length 안에서 건너뛴다. 필드 번호는 각 record 선언의 순서대로 1부터 고정하고 재사용하지 않는다. 한 field를 생략했을 때의 기본값은 그 record에 명시한 optional 의미뿐이다. 임의 기본 timeout/조건을 만들지 않는다.

작은 제어 record의 필드 순서는 다음과 같다. 모든 정수는 little endian이다.

| record | 필드 1부터의 타입·의미 |
|---|---|
| Authenticate | `credential:Blob` — 빈 credential은 오류 |
| Authenticated | `stable_client:Blob, credential_revision:[32]u8` |
| Ready | `reserved_input_bytes:u64` |
| Credit | `direction:u8, target_stream:u64, bytes:u64, permit?:Blob` — direction은 입력 1·결과 2 |
| Cancel | `reason:Code:u16` |
| Drain | `last_admitted_stream:u64, reason:Code:u16` |

permit의 Blob 내용은 `ordinal:u64, input_bytes:u64, response_bytes:u64`의 24 bytes다. ordinal은 0을 쓰지 않으며 발급한 인증 연결 안에서 한 번만 소비한다. permit를 포함한 Credit은 입력 방향·target stream 0이고, bytes 0으로 permit만 발급할 수 있다. 일반 byte Credit은 bytes가 양수다. 입력 credit의 합은 아직 받지 않은 선언 입력을 넘지 않으며, 반환되는 결과 credit은 실제 소비한 결과 공간을 넘지 않는다. permit의 숫자가 실제 예약 자체를 만들지는 않는다. 발급자는 해당 backing과 terminal 자원을 먼저 확보한다.

FinishInput과 InputClosed는 payload가 없다. 완결 원자 입력은 선언한 bytes를 모두 받은 뒤 FinishInput으로 끝난다. Cancel은 관측 종료 요청이며 wire 상태를 회수하지 않는다. 서버가 일찍 End를 보내더라도 이미 허용해 송신 중인 입력 prefix를 수신·배출하고, FinishInput 또는 InputClosed 경계까지 유지한다. End와 입력 경계가 모두 끝나고 실제 송신·decode·업무 borrow가 해제돼야 descriptor를 재사용한다. StreamId 자체는 재사용하지 않는다.

선택적 `observation` capability는 bit 17이다. OpenCall의 field 7은 협상된 경우에만 보내는 관측 context이며 encoding·소유권은 [계측 설계](observation.md#자료형과-전달)를 따른다. 이 값은 업무 입력 digest·retry identity·authorization에 포함하지 않는다. malformed context는 해당 Open의 encoding 오류이고, 유효하지만 node가 추적하지 않는 context는 업무 실행을 바꾸지 않는다. 제어 frame 최대 크기·예약에는 실제 context bytes를 포함한다.

## 4. Method와 typed 입력

OpenCall의 공통 필드는 `method:u16, remaining_deadline_ns:u64, request_identity?:Blob, declared_input_bytes:u64, response_window_bytes:u64, prepaid_permit?:Blob, observation?:ObservationContext`이다. 시간은 수신 측 monotonic clock에 한 번 결합하고 SDK는 재접속에 남은 시간을 사용한다. wall-clock 시각을 비교하지 않는다. 단건 명령 입력은 완결 길이를 선언한다. ingest의 전체 길이를 모르면 page별 완결 길이를 선언하는 stream을 사용한다.

| method | 값 | 완결 입력 → 결과 | 의미 정본 |
|---|---:|---|---|
| Mutate | 1 | domain·EntityKey·operation·존재/incarnation/revision/schema 조건·body → 원래 outcome·write_version·entity metadata | 변경 계약 |
| LookupRequest | 2 | RequestKey·원본 digest·원래 변경 입력 proof → 원래 terminal/미결정 관측 | 요청 해소 설계 |
| Search | 3 | corpus·query tree·mode·limit·projection/order/aggregate/page 선택 → view/cut·count·hits·집계·page token | 검색 계약/실행 설계 |
| NextPage / ClosePage | 4 / 5 | token·page sequence / token → 동일 페이지 결과 / 해제 접수 결과 | 검색 계약 |
| BeginIngest | 6 | IngestId·kind 집합 → 서버가 schema를 고정한 durable session receipt | 적재 계약 |
| AppendIngest | 7 | IngestId·page ordinal·이전 digest·item records → page receipt·진행 cursor | 적재 계약 |
| SealIngest / GetIngest / CancelIngest | 8 / 9 / 10 | session의 seal / 결과 cursor / 취소 조건 → 각 내구 상태·bounded 결과 | 적재 계약 |
| GetRoutes | 11 | 알려진 revision → 권한 범위 endpoint projection | 클라이언트 계약 |
| BeginSchema | 12 | domain·TaskId·완결 변환 정의 → 내구 task 영수증 | 제어 계약 |
| GetSchema | 13 | domain·TaskId·완료 대기 여부 → 관측 task 영수증 | 제어 계약 |
| CancelSchema | 14 | domain·TaskId → 취소/기존 활성화 영수증 | 제어 계약 |
| BeginMembership | 15 | domain·TaskId·최종 voter/learner 집합 → 내구 구성 작업 영수증 | 제어 계약 |
| GetMembership | 16 | domain·TaskId·완료 대기 여부 → 등록/완료 journal 위치 | 제어 계약 |

Search의 tree는 [QueryPlan](query-execution.md#1-계획과-책임)의 `corpus, root_predicate, relation_stages, value_slots, expressions, order, aggregates, retrieval`을 외부 논리 이름/값으로 전달한다. 내부 pointer·Core DocId·prepared plan·replica/view grant를 입력받지 않는다. 후속 검색 기능은 같은 Search method의 capability와 typed variant를 확장한다. 각 variant를 실제 구현할 때 해당 tag·필수 field·출력 타입을 함께 등록하고 미구현 capability를 광고하지 않는다. 일반 홉은 stage 배열이며 고정 1/2/3 분기로 encoding하지 않는다.

Search 입력은 `corpus:kinds list, root_predicate:match_all(1)|term(2,field,value)|plan(3,node_count:u32,root:u32,nodes), mode:nrt(1)|fresh(2)|at_least(3,WriteVersion), limit:u64, analytics:ValuePlan, vector:optional ExactVector`다. kinds 생략은 허용된 전체 종류, limit은 필수·0이면 count 전용이다. term은 정확한 색인 term bytes다. 분석 query의 별도 variant를 term으로 조용히 낮추지 않는다. 완결 성공 결과는 ViewId·WriteVersion cut·u64 count·kind/key/score hit 목록이며 기존 canonical tie를 유지한다. 후속 typed projection·정렬/집계·page 필드는 검색 명세의 타입과 동일하게 확장한다.

### 검색 predicate DAG

`lexical_graph` capability(bit 7)는 아래 predicate DAG의 실제 실행을 뜻한다. SDK는 plan 입력에 이 capability를 요구하며 미지원 서버에 단순 term으로 낮춰 전송하지 않는다. `full_search`와 `pages`는 각각의 전체 기능을 갖춘 서버만 광고한다.

논리 predicate는 flat node 배열과 root index로 전달한다. 각 참조는 앞서 정의된 node만 가리키며 순환·미정의 참조를 decode에서 거부한다. decode는 입력 bytes와 job arena에 의해 제한되고 재귀 stack을 사용하지 않는다. match_all/term 단축 입력도 동일한 단일 node plan으로 정규화한다. 실행되지 않는 node는 통계 수집·schema binding에서 제외한다.

| node tag | payload |
|---|---|
| match_all=1 / match_none=3 | 없음 |
| term=2 | field:Blob, exact indexed term:Blob |
| phrase=4 | field:Blob, term_count:u32, terms:Blob[], positions:u32 list, slop:u32 |
| boolean=5 | must/should/must_not 각각 u32 index list, minimum_should_match optional u32 |
| boost=6 | input:u32, factor:f32 bits |
| constant_score=7 | input:u32 |
| exists=8 | field:Blob |
| disjunction_max=9 | input index list, tie_breaker:f32 bits |
| expansion=10 | logical dictionary selection record |

list는 u32 count 뒤 payload를 둔다. phrase의 빈 positions는 연속 위치이며 명시 positions는 terms와 같은 길이의 비감소 순서다. boost는 유한 비음수, tie_breaker는 유한 0..1이다. 정확한 term/phrase는 자동 분석하지 않는다. schema에 없는 lexical field의 leaf는 match_none이며 Boolean·부정 의미는 Core가 평가한다. 전체 corpus의 kind별 field binding을 유지하고 비공개 identity field를 노출하지 않는다.

통계 요청은 reachable term/phrase의 고유 (field,term) 목록 전체를 partition당 한 번에 처리한다. 응답에는 빈도 0인 term도 포함한다. coordinator는 요청 목록과 동일한 coverage·schema인지 확인하고 kind별로 합산한 뒤 fragment에 보낸다. 같은 term이 여러 leaf에 있어도 통계는 한 번만 더한다. 조회한 통계 배열·문자열은 QueryWork가 소유하며 수신 frame 해제 뒤에도 유효하다.

### 전역 단어 확장

`global_rewrite` capability(bit 10)는 expansion node를 같은 corpus에서 선택한다. 레코드는 `field:Blob, kind:u8, limit:u32, text:Blob, upper:Blob, json_path:optional Blob list, include_lower:bool, include_upper:bool, max_edits:u8, transpositions:bool, prefix_length:u32, lower_unbounded:bool, upper_unbounded:bool, rewrite:u8, regex_flags:u8, ascii_case_insensitive:bool, named(name:Blob,expression:Blob) list` 순서다.

kind tag는 prefix=1/wildcard=2/fuzzy=3/range=4/regex=5/fuzzy_prefix=6, rewrite tag는 constant_score=1/scoring_boolean=2/top_terms_scoring=3/top_terms_blended=4/top_terms_boost=5다. limit은 필수 양수다. complete rewrite는 limit 초과 시 자원 오류, top-terms rewrite는 그 수만큼 전역 단어를 선택한다. 제품이 정한 숨은 local truncation은 없다. regex_flags의 하위 6bit는 intersection/complement/empty/any_string/named/interval 허용이며 상위 2bit는 0이다. JSON analyzed string은 명시 path에 묶는다. 선택된 전역 term 목록·DF/TTF는 같은 ScoreContext와 Core PreparedCorpus를 통해 모든 fragment가 소비한다.

### Exact vector 입력

`exact_vector` capability(bit 9)는 같은 E의 dense/sparse/multi_dense exhaustive scoring을 제공한다. ExactVector는 field:Blob과 Scoring 레코드다. root_predicate는 vector 결과의 eligibility이고 점수는 선택한 vector scoring에서 온다. 값 조건·정렬·집계도 상위 K 선택 전에 같은 Core frame에서 실행한다. ANN/window·hybrid는 별도 실행 계약이며 이 입력을 자동으로 축소하지 않는다.

Input tag는 dense=1(f32 list), sparse=2(u32 indices list, f32 values list), multi_dense=3(f32 values list, rows:u32)다. Scoring tag는 nearest=1(Input), recommend_best_score=2·recommend_sum_scores=3(positives/negatives Input list), context=4(positive/negative Input pair list), discover=5(target Input, pair list), feedback=6(target Input, vector/score:f32 item list, a/b/c:f32)다. list·optional·float encoding은 ValuePlan과 같다. schema가 vector 차원·metric·kind와 scoring 입력의 적합성을 판정한다. 비유한 float·잘린 입력은 codec에서 거부한다.

### 값 조건·정렬·집계

`typed_values` capability(bit 8)는 검색 predicate에 이어 같은 Core frame에서 값 조건·계산·정렬·projection·전체 집계를 수행한다. ValuePlan은 `fields, expressions, predicates, order, projection, aggregates` 배열을 순서대로 담는다. 빈 계획은 점수 내림차순과 canonical identity tie다. 각 배열은 u32 count 뒤 레코드다. 모든 integer/float bits는 little-endian, optional은 0/1 presence 뒤 값이다.

- Field는 논리 이름·선언한 값 kind·선택적인 multi selector(min/max/middle_min/middle_max)다. schema에 있는 필드는 kind를 대조하고 native field로 결합한다. 해당 종류에 없는 필드는 선언 타입의 missing이다. 내부 canonical key 열은 사용자가 접근하지 않는다.
- Binding은 field index 또는 계산 expression index다. Expression은 value·typed constant·앞선 두 expression의 add/sub/mul/div/min/max/coalesce다. Predicate는 exists·typed compare·앞선 predicate의 NOT/AND/OR이며 마지막 predicate가 결과 조건이다. 순환/미정의 참조는 오류다.
- Order는 score/value, desc, missing_first다. missing 위치는 desc와 독립이고 모든 order 뒤 canonical kind/key가 온다. Projection은 Binding 배열이며 scalar multi 소비에는 selector가 필요하다.
- Aggregate는 count/sum/min/max/avg/terms와 Binding, selected/all_values 모집단이다. 집계는 TopK 전에 전체 일치 문서를 소비한다. 전역 avg는 partial sum/count를 결합한다. terms는 전역 exact bucket이며 각 shard의 상위 bucket만 고르지 않는다. count=0인 sum/avg/min/max는 missing이다.
- Scalar는 unsigned:u64, signed:i128, real:f128, boolean, bytes의 tagged 값이다. Aggregate sum은 u128/i128/f128을 보존한다. i128→f64 축소나 문자열 숫자 변환을 숨기지 않는다. 결과 hit는 sort tuple과 projection 값을 소유하고 aggregate 결과는 documents/missing/value count/min/max/sum/average 및 완전 bucket 목록을 갖는다.

`slot` binding은 query-local ColumnChunk의 SlotId를 가리킨다. 공급한 열의 타입·snapshot·coverage는 Core prepare가 판정하며, 사용자 native field ID를 대신 쓰지 않는다. SDK는 slot을 포함한 요청에 `relation_values` capability(bit 11)를 요구한다. 서버는 관계 값의 공개 실행 전체를 제공할 때 이 capability를 광고한다.

tag의 고정 숫자는 다음과 같다. 레코드 field는 위 설명 순서로 인코딩한다.

| 구분 | tag |
|---|---|
| scalar | unsigned=1, signed=2, real=3, boolean=4, bytes=5 |
| kind | u64=1, i64=2, f64=3, f32=4, boolean=5, date=6, integer=7, real=8, string=9, binary=10, ip=11, point=12, i64_point=13, u64_point=14, geo_point=15, geo_shape=16, json=17 |
| binding / expression | field=1, computed=2, slot=3 / value=1, constant=2, arithmetic=3 |
| arithmetic / predicate | add=1, sub=2, mul=3, div=4, min=5, max=6, coalesce=7 / exists=1, compare=2, not=3, conjunction=4, disjunction=5 |
| compare / selector | eq=1, ne=2, lt=3, le=4, gt=5, ge=6 / min=1, max=2, middle_min=3, middle_max=4 |
| order key / aggregate | score=1, value=2 / count=1, sum=2, min=3, max=4, avg=5, terms=6 |
| aggregate population / sum | selected=1, all_values=2 / unsigned=1, signed=2, real=3 |

ValuePlan은 Gateway의 요청 arena가 소유한다. fragment는 필드·식 참조를 Core binding으로 낮추고 Core가 predicate·계산·정렬·집계를 실행한다. 전역 수집기는 동일 typed 순서로 partition TopK를 병합하고 집계 partial을 합친다. 전체 검색 입력에는 원격 콜백이나 native 주소를 싣지 않는다. 부족한 workspace/출력 예산에서는 exact 결과를 자르지 않고 자원 오류를 반환한다.

### Ingest의 page와 진행 결과

아래 숫자 필드는 little-endian이며 ID는 16 bytes, digest는 32 bytes다. `Handle = IngestId + epoch:u64`로 표현한다. epoch는 적재 task의 실행 세대이며 서버 process identity와 다르다.

| method | 입력 순서 |
|---|---|
| BeginIngest | `id, kind_count:u32, kind:Blob[]` |
| AppendIngest | `Handle, page:u64, first_item:u64, previous_digest, count:u32, mutation:Blob[]` |
| SealIngest | `Handle, pages:u64, items:u64, final_digest` |
| GetIngest | `id, from:u64, wait_for_terminal?:u64` |
| CancelIngest | `Handle` |

kind와 item 목록은 비어 있을 수 없다. 각 mutation Blob은 Mutate의 완결 typed 입력이며 별도 온라인 RequestKey를 넣지 않는다. 서버는 인증 principal·IngestId·item ordinal로 identity를 만든다. Append의 page/first/digest는 직전 durable receipt에서 이어 쓰며 최초 값은 0/0/zero digest다. task가 open인 동안 전량 길이를 미리 선언할 필요가 없다. 한 page의 입력·결과 한도는 OpenCall과 서버 작업/저장 한도를 따른다.

성공 관측은 ResultChunk에 Progress를 싣고 `End(Observed, ok)`로 끝난다. Progress의 필드 순서는 `Handle, decision:u8, phase:u8, failure:u8, pages:u64, received:u64, terminal:u64, succeeded:u64, pending_bytes:u64, chain_digest, last_version:u64, next:u64, result_count:u32, results[]`다. last_version은 성공 activation의 마지막 sequence이며 아직 성공이 없으면 0이다. decision은 accepted=0/stale=1/collision=2/missing=3/sealed=4/cancelled=5/gap=6/capacity=7, phase는 open=1/sealed=2/cancelled=3/failed=4, failure는 none=0/schema_changed=1/invalid_input=2/item_too_large=3이다. decision은 이 호출의 채택 결과이고 나머지는 관측 시점의 durable 진척이다.

Get 결과 item은 `ordinal:u64, status:u8, digest?:[32]u8, version?:u64, result:Blob`이다. status는 pending=0/applied=1/rejected=2/cancelled=3/failed=4다. applied result는 `1:u8, incarnation[32], revision[32]`, rejected는 `0:u8, rejection:u8`로 표현하며 rejection은 Mutate와 같다. 나머지 상태의 result는 비어 있다. 검색 version과 개별 CAS revision을 구별한다. next는 반환된 ordinal 다음 위치다. pending 결과를 다시 보려는 호출은 그 ordinal부터 재관측한다.

Get의 선택적 대기와 실패·취소·완료 의미는 [적재 계약](../contracts/ingestion.md)이 소유한다. 쓰기형 ingest Call이 접수된 뒤 연결이 끊기면 SDK는 OutcomeUnknown을 보존한다. 동일 id/page/digest로 재관측하거나 Begin/Get으로 durable 진행을 읽는다. 연결을 닫았다는 사실로 CancelIngest를 합성하지 않는다.

### GetRoutes의 권한 투영

입력은 알려진 source_route_revision 32 bytes다. 결과 body는 revision 32 bytes·entry 수 u32와 정렬된 entry 배열이다. entry는 kind Blob·first u64·last u64·destination tag u8로 구성한다. destination 0은 **현재 인증된 연결**에서 처리할 수 있는 범위이며 bootstrap/LB 주소가 해당 노드의 영구 주소라는 뜻이 아니다. destination 1은 source node u64·host Blob·port u16·TLS server_name Blob이다. 서로 겹치는 범위와 잘못된 endpoint는 거절한다.

서버의 불변 라우팅 구성에서 canonical projection의 SHA-256으로 revision을 만든다. 이 값은 내용을 식별하며 크기 순서로 신구를 비교하는 정수가 아니다. 응답은 Principal이 허용한 kind만 포함하고 내부 scope·peer 주소·grant를 노출하지 않는다. 알려진 revision이 같아도 전체 허용 projection을 반환한다. 따라서 revision만 알고 cache가 없는 클라이언트가 재요청할 필요가 없다. 응답은 호출의 결과 byte 한도와 credit을 따르며 큰 topology를 무제한으로 내보내지 않는다.

## 5. Value·원본 digest·encoding

SDK DTO와 server input model은 wire에서 독립적이며 둘 다 아래 좁은 codec를 소비한다. 내부 제품 record codec의 checked Reader/Writer 원리를 쓰고 외부용 Value를 별도 둔다. Zig enum ordinal·usize·포인터·anyerror 번호·Core 내부 union을 직렬화하지 않는다.

`Blob = length:u32 + bytes`, `List = count:u32 + elements`, optional은 0/1 tag 뒤 값이다. map은 UTF-8 key의 정렬 목록이며 중복은 거절한다. EntityKey는 kind Blob·key Blob이다. 현재 identity 토큰의 원래 정규 bytes를 유지하며 hex로 왕복 변환하지 않는다. body Value tag는 null=0, false=1, true=2, string=3, decimal=4, array=5, object=6, binary=7, packed_numbers=8이다. decimal은 sign:u8·coefficient ASCII Blob·exponent ASCII Blob이며 정규화 규칙은 [원본 digest](protocol.md#공개-변경-입력의-원본-digest)와 같다. binary는 raw bytes다. typed query 결과의 정수/부동/벡터 값은 선언한 타입 tag·고정 폭 little-endian 값/목록으로 반환한다. signed zero·넓은 정수·missing/null을 구별하고 NaN/무한의 허용 여부는 필드/검색 타입 계약을 따른다.

body의 원본 의미는 기존 fields/references/clear/reference_edits와 같다. decimal/array/object는 lossless token tree로 직접 해석하며 중간 JSON 문자열을 만들지 않는다. binary Value는 표준 Base64 문자열의 전송 축약이며 새로운 논리 값 타입이 아니다. 원본 digest와 schema 해석 모두 그 문자열과 같은 값으로 처리한다. binary 필드는 직접 bytes를 소비할 수 있고 다른 문자열 필드는 필요한 경우 그 Base64 문자열을 소비한다. Base64 전체 임시 문자열은 digest에 필요 없다. digest 규칙과 저장된 RequestKey/결과는 바꾸지 않는다. SDK의 정수 생성자는 정확한 십진 값을, float convenience 생성자는 그 타입의 **shortest round-trip 십진 표현**을 Decimal로 고정한다. 정확한 원래 십진 값이 필요하면 Decimal 생성자를 사용한다. 입력 IEEE 값을 서버에서 다시 임의 decimal로 바꾸지 않는다. 벡터 입력도 동일 숫자 값 의미로 전달하고 분석/저장 타입 변환은 source schema owner가 수행한다.

packed_numbers는 `element_type:u8, count:u32, payload[count × width]`이며 i64=1/u64=2/f32=3/f64=4, 폭은 8/8/4/8 bytes다. 곱셈 overflow·payload 완결을 먼저 검사한다. 논리 의미는 같은 숫자의 array이며 nested array/vector 구조 안에도 사용할 수 있다. 정수는 정확한 십진 값으로, 부동 값은 위 shortest round-trip 규칙으로 정규 digest에 공급한다. NaN/무한은 변경의 lossless 숫자 입력으로 거절한다. 값 visitor는 packed backing을 차용해 순회하고 숫자마다 별도 heap 문자열/Value 객체를 만들지 않는다. schema owner는 동일 타입과 범위를 검증하며 packed tag로 권한/분석/정답 검사를 우회하지 않는다. 이 packing은 wire 바이트와 숫자별 decode 할당을 줄이는 선택이며 정규 digest의 O(숫자 수) 작업과 원래 색인 비용은 남는다.

source의 opaque PreparedBody는 현재 native Value bytes/tree를 소유하고 이후 schema와 digest가 같은 준비 결과를 소비한다. 제품 source가 JSON 요청을 파싱하지 않는다. 선택적 `protocol/client/json`은 앱/CLI 입력과 JSON 타입 필드의 표현 adapter이며 native listener의 요청 envelope가 아니다.

codec는 `encodedSize`, bounded `encode`, worker의 bounded `decode`와 canonical token visitor를 제공한다. token 정규화와 schema 판단을 다른 parser에서 반복하지 않는다. 최대 depth/요소/bytes는 작업량·heap 예약에서 계산하고 field/vector 입력 한도를 대체하는 고정 제품 제약으로 만들지 않는다. body가 frame보다 크면 bytes를 나누되 frame 경계를 Value 경계로 가정하지 않는다. 단건 decode는 완결된 예약 입력, 집합은 완결 page를 소비한다.

## 6. 결과·오류·호환

End는 `status:u16, code:u16, request_identity?, original_digest?, write_version?, result_metadata?, detail?`이다. terminal 한도는 양쪽 frame cap의 최소다. 필수 내구 metadata·digest·version을 담을 고정 최소 frame을 협상하며, identity echo가 그 한도를 넘으면 optional echo만 생략한다. 큰 identity를 받아 내구 적용한 뒤 같은 identity를 End에 반복하느라 결과를 반환하지 못하는 상태를 만들지 않는다. 큰 결과는 ResultChunk에 두고 End의 작은 terminal 공간은 접수 때 확보한다. status는 Applied=1, Rejected=2, Observed=3, NotAccepted=4, ObservationFailed=5다. code는 성공=0, InvalidInput=1, Unauthorized=2, Forbidden=3, UnsupportedCapability=4, IdentityConflict=5, ConditionFailed=6, InputTooLarge=7, ResourceExhausted=8, DeadlineExceeded=9, Cancelled=10, Unavailable=11, StalePage=12, WrongDomain=13, Moved=14, InternalFailure=15다. 세부 source/query 오류는 명시한 typed detail로 확장하며 Zig 오류 번호를 노출하지 않는다.

LookupRequest의 proof payload는 Mutate와 같은 원래 header/body 뒤의 32-byte original_digest다. 서버는 원래 입력으로 digest를 다시 계산하고 현재 Principal의 kind 권한을 확인한다. terminal record에 없는 scope binding을 caller의 선언으로 대신하지 않는다. Lookup은 현재 결과 projection의 terminal/미결정 관측만 반환하며 미관측을 abort로 해석하지 않는다. 정상 mutation의 journal/storage 형식을 바꾸지 않는다.

code만 보고 재시도하지 않는다. status·RequestKey·남은 deadline·route revision·method의 내구/관측 의미가 재시도 판단의 입력이다. Applied/Rejected의 원래 결과 bytes는 출력 codec로 표현할 때 의미를 바꾸지 않는다. 지원하지 않는 major는 기동 협상에서 거절한다. 같은 major의 추가 optional field/capability만 허용하며 기존 field의 타입/의미를 재정의하지 않는다. 현재 형식 하나만 운영하며 이행을 이유로 구 wire reader를 제품에 남기지 않는다.

## 7. 서버·패키지 경계와 교체

| 위치 | 소유 책임·공개 접점 |
|---|---|
| `src/protocol/` | client record·Value·identity의 순수 외부 DTO/codec·stable error. Core/제품 owner import 없음 |
| `src/net/` | socket/TLS·bounded byte channel. 순수 공통 runtime만 사용하며 protocol/제품 상태 import 없음 |
| `src/runtime/` | 서버·SDK가 함께 사용하는 environment lease·bounded executor·readiness reactor·heap quota. 제품 상태/합의/Core import 없음 |
| `src/sdk/` | Client·Call·connection pool·routing hint·owned result. protocol/net/runtime만 소비 |
| `src/product/gateway/` | 인증 Principal·native listener→typed invocation→Work, transport 결과 전달 |
| source/query/ingestion | owned typed 입력·논리 결과. HTTP/JSON·외부 socket·SDK 상태 import 없음 |
| `src/cli/` | native serve/config와 SDK 소비 명령·예제. embedded Core export와 분리 |

서버 접점은 `Invocation {principal, method, owned_input, observation_deadline, completion}`과 `InvocationResult {typed_outcome, owned_result}`이다. Gateway가 Principal을 발급하고 업무별 worker가 입력 타입/권한을 준비한다. source는 `Original`의 lossless token producer를, QueryWork는 owned logical query를 받는다. source 조건/journal 해소·E 선택·fragment merge를 listener나 SDK로 옮기지 않는다. ResultLease는 소비 완료 뒤 reclaim 경로에 반환하고 callback만 끝났다는 이유로 backing을 해제하지 않는다.

제품 경로는 codec·SDK·native listener·typed mutation/query·CLI/구성의 한 경계로 구성한다. Gateway는 Principal과 native 입력을 받고, Coordinator는 Prepared와 typed 결과를 주고받는다. Source endpoint는 host/port/TLS 서버 이름이다. Core JSON 필드·source의 lossless canonical Value·JSON 구성 파일은 HTTP 실행 경로와 다른 책임이며 삭제 대상이 아니다. 내부 peer를 SDK API로 노출하는 shortcut도 없다. 집합 method의 실제 실행은 적재 단위에서, 전체 query/page variant는 검색 단위에서 같은 경계로 구현한다.

## 위치·타입·JSON·공간 predicate 입력

`native_predicates` capability(bit 13)는 named 위치 DAG, numeric/IP/point 범위, JSON path/nested 및 geo 조건을 뜻한다. predicate DAG tag 11은 positions, 12~16은 numeric/IP/f64-point/i64-point/u64-point range, 17~20은 geo box/distance/polygons/shape, 21~22는 JSON path/nested다. 구조·union tag·필드 순서는 `protocol/search/positions.zig`와 `filters.zig`의 명시적 wire 선언을 따른다. SDK는 root·관계 대상·candidate branch에 사용한 기능을 모두 요구한다. 미지원 서버에 다른 조건으로 치환하지 않는다.

위치 질의는 field 이름·backward-reference DAG·root와 span/interval scoring을 입력한다. term/or/near/phrase/repeating/filter/position-range/excluding/containing/within/relation/positioned/field-mask/extend가 기존 native 위치 의미를 따른다. field-mask는 해당 field의 위치와 term 통계를 읽으며 분석기의 좌표·gap 정렬을 질의가 책임진다. 존재하지 않는 field는 empty source다. interval은 pivot/exponent를 명시하고 span의 BM25와 구분한다.

numeric range는 같은 타입의 두 경계와 field 이름을 전달한다. 날짜는 native epoch 정수, IP는 IPv4-mapped IPv6를 포함한 16-byte 주소, point는 원자 tuple 축별 경계다. JSON path는 key segment 배열이며 nested 질의의 flat DAG가 같은 객체의 조건을 결합한다. 공간 입력은 위도/경도 좌표와 geometry를 전달하고 native 저장 encoding·prepared pointer를 노출하지 않는다. schema/type·좌표·native 연산 제약은 서버의 기존 prepare가 판정한다.

Typed Field의 `kind`는 투영 결과 타입이다. 선택적인 `json{path,type}` 또는 `spatial{axis|distance|ip|tuple|geotile}` 중 하나로 native 값의 투영을 지정한다. JSON/공간 투영은 여러 값을 만들 수 있으므로 scalar 정렬·계산·projection은 selector를 명시한다. 전체 값 집계는 `all_values`로 같은 source를 소비한다. Expression tag 4의 `unary{op,input}`는 negate/abs이며 선행 node만 참조한다. 이 추가 입력도 `native_predicates` capability가 필요하다.

`computed_score` capability(bit 14)는 `analytics.scoring`의 실제 실행을 뜻한다. scoring은 자기 expression DAG와 result node를 가진다. `base_score`는 exhaustive에서는 원래 lexical/vector 점수, candidate-window에서는 전역 fusion 점수다. `value`는 공통 analytics의 field/computed 또는 관계 slot을 입력하며 산술·단항 node 참조는 scoring DAG 안의 선행 node를 가리킨다. 결과 점수는 finite f32이고 missing은 명시 오류다. 공통 predicates·집계는 scoring 결과를 참조하지 않으므로 후보 선택과 전체 모집단의 의미가 순환하지 않는다. API가 정렬을 별도로 지정하면 그 정렬을 유지하면서 반환 score를 계산한다.

### Lexical similarity 입력

논리 QueryPlan은 similarity에 BM25 k1/b와 선택적 provider(name, version, context bytes)를 담는다. provider 코드는 서버에 등록하며 wire에 함수 주소를 싣지 않는다. context는 입력 바이트 예산을 소비하고 이름·버전·context·BM25 설정은 query/ScoreContext fingerprint에 포함된다. root, target predicate, lexical candidate branch가 같은 입력 형식을 사용한다. `lexical_similarity` capability가 필요한 요청은 미지원 서버에 전송하지 않는다.

### 전역 모델 단계

CandidateWindow의 `rerank`는 이름·버전·불변 context·feature 목록·keep을 가진 단계 배열이다. feature는 typed 값 binding(계산/target slot 포함), stored/current text, projected text, dense/sparse/multi-vector다. 전송에는 논리 필드 이름과 binding만 사용한다. runtime 모델 등록은 `Node.createWithProviders`가 받고, callback에는 canonical kind/key와 값이 전달된다. `model_rerank` capability는 전역 후보 materialization·유한 score·고정 페이지까지의 실행을 뜻한다. 없는 모델 버전은 오류다. 모델 단계의 keep은 후보 수에만 작용하고 전체 count/집계 의미를 변경하지 않는다.

### 전체 검색 capability

`full_search`는 논리 lexical/positional/typed 필터, 전역 live 통계와 rewrite, dense/sparse/multi 및 composite scoring, 일반 관계 DAG와 target 값, 계산 점수, 전역 후보 fusion·모델 단계, exhaustive/window 페이지의 제품 입력 계약을 함께 제공함을 나타낸다. 개별 feature bit는 요청별 최소 요구 기능을 협상한다. 모델/유사도 함수의 설치 여부는 이름·버전 등록으로 판단한다. 검색 실행을 가진 서버와 SDK는 동일한 `Features.search` 집합으로 이 능력을 광고한다.

## 관리용 schema 메시지

`schema` capability는 관리 서비스가 설치된 서버만 광고한다. 인증 credential의 `management=true`와 도메인 전체 권한(`kinds=null`)을 함께 요구한다. 기본 credential에는 관리 권한이 없다. 일반 변경 권한으로 schema를 변경할 수 없다.

입력은 domain 16 bytes, TaskId 16 bytes이며 BeginSchema에는 길이 있는 완결 `BRSCHEMA` 변환 artifact, GetSchema에는 `wait_terminal:u8`을 추가한다. artifact는 old/new descriptor와 필드·reference 대응, 명시적 삭제·missing/default 규칙을 담는다. 서버가 provider·필드·기대 schema·준비 자원을 검증한다. 원격 worker의 prepared receipt·내부 pointer·파일 경로는 관리 입력으로 받지 않는다. artifact codec의 의미는 [전환 정의](control-transitions.md#변환-정의와-준비-저장소)가 소유한다.

결과는 TaskId, decision:u8, epoch:u64, phase:u8, C, optional H, optional W 순서다. 각 cut은 journal index:u64와 visible:u64이며 optional cut 앞에 존재 여부:u8을 둔다. decision은 accepted=0/stale=1/occupied=2/collision=3/inactive=4/retired=5/no_baseline=6/too_large=7/incomplete=8, phase는 preparing=0/closed=1/aborted=2/activated=3/checkpointed=4다. 복구 정책이 있는 배포는 기동 시 canonical 기준점을 자동 준비한다. 그 사이 BeginSchema는 기준점 등록 통지를 기다리며 task를 먼저 생성하지 않는다. `no_baseline`은 기준점과 준비할 복구 정책이 없어 task를 생성하지 않았다는 결과다. 영수증은 ResultChunk와 End(Observed, ok)로 반환한다.

같은 TaskId·같은 정의를 다시 제출하면 원래 task를 반환한다. 다른 정의면 collision이며 schema가 이미 바뀌었다고 새 task로 실행하지 않는다. GetSchema의 완료 대기는 activation 또는 abort의 적용 통지로 해소한다. 호출 deadline·취소는 관측을 닫으며 내구 task를 취소하지 않는다. CancelSchema는 현재 task epoch에서 abort를 제안한다. 이미 활성화된 경우 retired와 원래 W를 반환한다.

## 관리용 journal 구성 메시지

`membership` capability를 협상한 관리 credential이 BeginMembership/GetMembership를 사용한다. 입력은 domain 16bytes·TaskId 16bytes에 이어 정렬된 voter/learner node ID 배열이며 배열은 u32 count와 u64 ID를 사용한다. GetMembership는 완료 대기 여부 u8을 사용한다. 응답은 TaskId·decision u8·started/completed journal position u64다. completed=0은 아직 최종 구성이 적용되지 않았음을 뜻한다. caller가 joint 중간 단계를 구성하거나 replica Ready 증거를 제출하지 않는다.

같은 ID와 같은 목표는 원래 영수증, 다른 목표는 collision, 다른 진행 중 작업은 occupied다. source/read/publisher 책임이 남은 노드를 learner에서도 제거하려는 목표와 배포의 허용 영구 상실 수를 만족하지 못하는 quorum은 unsafe_target으로 거절한다. 정렬·중복·권한·크기 오류는 호출 오류다. 호출 취소·연결 단절은 구성 변경의 rollback이 아니다.

## 검색 복제본 배치 메시지

`layout` capability(bit 20)는 BeginLayout(17)·GetLayout(18)·CancelLayout(19)를 제공한다. 도메인 전체 관리 권한을 요구한다. 공통 입력은 domain 16 bytes와 TaskId 16 bytes다. Begin은 기대 layout fingerprint의 존재 여부:u8와 선택적 32 bytes(도메인 관리자의 `get_routes` `revision`과 동일한 정규 topology SHA-256), 이어서 연산 태그 `op_tag:u8`과 본문을 담는다.
- `rebalance = 1`: `scope 수:u32`, 각 `scope:u64`·`node 수:u32`·오름차순 `node:u64` 목록(scope 오름차순).
- `split = 2`: `source_scope:u64`, `split_key:u64`(`maxInt(u64)` 불가), `left_scope:u64`·오름차순 `left_nodes`, `right_scope:u64`·오름차순 `right_nodes`(세 scope는 상호 상이).
- `merge = 3`: `left_scope:u64`, `right_scope:u64`, `target_scope:u64`·오름차순 `target_nodes`(세 scope는 상호 상이하며 동일 kind의 인접 범위여야 함).
기대 fingerprint 생략은 서버의 선형화된 관측 시점을 기준으로 한다. 명시한 기대 fingerprint가 현재 topology와 다르면 placement 검증에 앞서 `.stale`을 반환한다. 동일 TaskId 재제출은 최초 요청 다이제스트와 대조한다.

Get은 wait_terminal:u8, Cancel은 0인 대기 flag를 담는다. 응답은 TaskId·decision:u8·phase:u8·started/activated/completed:u64다. decision은 accepted=0/occupied=1/collision=2/inactive=3/stale=4/invalid_target=5/incomplete=6/retired=7이며 phase는 preparing=0/finishing=1/completed=2/cancelled=3이다. 같은 배치 요청은 세 위치가 같을 수 있다. 변경된 배치는 목표 coverage의 공개, 배치 채택, 최종 공개를 구분한다. 연결 종료는 내구 작업을 취소하지 않는다. 취소 가능 경계와 전환 의미는 [배치 전이](control-transitions.md#배치-작업의-원자-전이)가 소유한다.

### Source 담당 변경 메시지

`owner` capability(bit 21)는 BeginOwner(20)·GetOwner(21)를 제공하며 도메인 전체 관리 권한을 요구한다. 공통 입력은 domain 16 bytes와 TaskId 16 bytes다. Begin은 scope:u64, 기대 epoch 존재 여부:u8와 선택적 epoch:u64, 목표 node:u64와 native Endpoint(host blob·port:u16·server_name blob)를 담는다. Get은 wait_terminal:u8을 담는다. 결과 본문은 TaskId·decision:u8·phase:u8·OwnerEpoch:u64·started:u64·completed:u64이며 status는 observed다. phase는 preparing/completed/superseded다. 선택적 epoch 생략은 선형화된 관리 관측으로 epoch를 고정한다. 완료 대기는 canonical 적용 통지로 진행하며 고정 간격 재조회는 없다.

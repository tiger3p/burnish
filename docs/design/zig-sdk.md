# Zig SDK의 공개 API와 수명

문서 ID: `DESIGN-ZIG-SDK` · 층위: 구현 설계

소유 범위: linked SDK의 타입·입력/결과 소유권·비동기 실행·취소·연결/route cache·배포. 선행 정의는 [외부 계약](../contracts/client.md), [프로토콜](client-protocol.md)이다. 단일 샤드 코어의 공개 API와 역할은 [`tiger3p/wimble`](https://github.com/tiger3p/wimble) 저장소가 소유한다.

## 1. 패키지와 실행 책임

`wimble`은 별도 저장소([`tiger3p/wimble`](https://github.com/tiger3p/wimble))의 순수 Zig embedded module이며 `burnish_client`는 protocol/net/runtime/sdk만 링크하는 별도 build module이다. `src/client.zig`가 Client·Options·Request·Result·Ticket·Observer·Completion과 순수 protocol을 export한다. SDK는 `wimble`, `src/product/` owner·journal·replica를 import하지 않는다. 외부 DTO의 같은 이름을 공유해도 내부 Authority 상태와 타입을 alias하지 않는다.

Client는 앱에 한 번 만들어 재사용한다. 기본 실행은 SDK 전용 network driver 한 실행 주체와 thread-safe bounded submission inbox다. 이는 연결마다 thread/요청마다 thread를 만드는 모델이 아니다. 앱이 thread를 직접 운용하려면 같은 `Driver.run`을 자기 thread에서 실행하며 내부/외부 driver를 동시에 실행하지 않는다. nonblocking readiness와 깨움 사건으로 진행하고 CPU spin·sleep polling이 없다. socket write/read·TLS·wire stream은 driver가 직렬 소유한다. Client가 소유한 call map·route cache·pool 메타데이터는 짧은 상태 잠금으로 제출·완료를 조율하며, 그 잠금을 잡은 채 DNS·원격 완료·사용자 callback을 기다리지 않는다.

대형 encode/decode와 결과 free는 network turn에 넣지 않는다. 입장한 Call의 encode/decode 작업을 Client의 bounded worker executor에 보내고 완료로 재개한다. 별도 배포 환경 없이 사용할 수 있도록 SDK가 작은 executor를 소유하며 worker 수/stack은 byte/work/CPU 예산에서 계산한다. 호스트 실행기를 주입할 때도 capture→Finished·allocator 수명 계약이 같아야 한다. 라이브러리에 별도 actor framework를 내장하지 않는다.

## 2. 공개 형태

```zig
pub fn Client.create(allocator: Allocator, io: std.Io, options: Options) !*Client;
pub fn Client.environment(self: *Client) *Environment;
pub fn Client.awaitReady(self: *Client) !void;
pub fn Client.statistics(self: *const Client) !Client.Statistics;
pub fn Client.domain(self: *const Client) ![16]u8;
pub fn Client.submit(self: *Client, request: *?*Request,
    options: CallOptions, observer: Observer) !Ticket;
pub fn Client.cancel(self: *Client, ticket: Ticket) void;
pub fn Client.close(self: *Client) void;
pub fn Client.join(self: *Client) !void;
pub fn Client.destroy(self: *Client) !void;

pub const Ticket = struct { generation: [16]u8, ordinal: u64 };
pub const Observer = struct {
    context: *anyopaque,
    completed: *const fn (*anyopaque, Completion) void,
    closed: *const fn (*anyopaque, Ticket) void,
};
pub const Completion = union(enum) {
    result: *Result,
    transport: struct { cause: anyerror, outcome_unknown: bool },
};
```

Options는 bootstrap endpoint·expected domain/client·TLS trust·credential·요청 heap/동시 작업/frame/worker/stack 예산·handshake/drain 종료 상한을 받는다. Client 생성은 실행기와 예산을 구성하고 주소 해석을 resolver에 제출한다. TLS/인증은 driver에서 진행한다. 호출자는 awaitReady로 초기화를 기다리거나 먼저 submit할 수 있다. CallOptions의 관측 deadline은 접수 시 monotonic clock에 고정하고 인증 중 보류 시간도 포함한다. frame 크기와 deadline은 문서 크기나 NRT 배치 시간의 대용값이 아니다.

submit 성공만 request.*를 null로 비우고 SDK가 참조를 인수한다. 오류이면 입력과 비동기 borrow를 인수하지 않는다. Ticket은 무작위 실행 세대와 단조 ordinal이며 다른 Client의 ticket을 취소에 사용하면 no-op이다. 내부 포인터나 영속 RequestKey를 ticket으로 노출하지 않는다.

입력 backing의 실제 크기·결과 수집 한도·terminal·callback/drain 공간을 SDK 예산에서 센다. Client.environment에서 만든 입력은 이미 계상됐으므로 다시 차감하지 않는다. 다른 환경의 immutable Request를 인수하면 해당 Data/input/identity bytes를 별도 Hold로 차감하고 실제 SDK 입력 참조 반환 때 해제한다. mutation/lookup은 작은 End metadata로 결과를 전달하므로 검색용 대형 body window를 물리 할당하지 않는다. 검색 collect는 요청별 response_bytes만 예약하며 초과 결과를 자르지 않는다.

completed와 closed는 해당 Call에서 직렬로 worker가 실행한다. Client/driver lock을 잡거나 submit 안에서 콜백을 호출하지 않는다. completed는 관측의 마지막 결과이고, closed는 입력·전송·decode·callback 정리가 끝난 마지막 통지다. 결과의 소유권은 completed에서 애플리케이션으로 이전된다. 사용자는 Result.release로 반환한다. Result는 Call 입력을 붙잡지 않으며 Client 종료 후에도 환경 lease로 살아 있다.

close는 신규 접수를 막고 관측을 취소/배출한다. join은 실제 실행 종료를 기다리는 호스트 경계이며 해당 Client의 worker/driver 안에서는 SelfJoin이다. destroy는 반환하지 않은 Request/Result가 있으면 ClientInUse다. 통신 자원을 닫은 뒤에도 살아 있는 lease를 반환하고 destroy를 다시 호출할 수 있다. Result.clone(application_environment)은 필요한 결과만 독립 애플리케이션 계정에 복사한다.

## 3. 입력 작성과 해시

`Request.mutation`·`Request.search`는 typed Value·조건·논리 query를 받고 owned immutable Request를 반환한다. 생성 완료는 외부 borrow를 끊어 key/string/list를 소유한 backing에 담는다. 빌드 실패는 builder만 반환하며 서버 요청을 만들지 않는다. 대형 입력은 copy 횟수를 줄이기 위해 `OwnedBuffer.take`로 소유 이전할 수 있다. 일반 borrowed slice를 비동기로 저장하는 overload는 두지 않는다. homogeneous 숫자 배열/vector는 protocol의 packed_numbers로 인코딩해 숫자마다 십진 문자열 객체를 만들지 않는다. canonical digest의 숫자 visitor와 schema 해석은 같은 논리 값을 사용한다.

Mutation 요청에는 application RequestKey·원래 입력·조건을 담고 RequestDescriptor에 domain·key·원본 digest를 노출한다. 앱은 재시작 재관측에 필요한 descriptor와 입력 또는 자기 원본 참조를 보존한다. LookupRequest도 원래 입력을 요구한다. RequestKey·digest와 임의 kind 선언만으로 다른 kind 결과의 관측 권한을 만들지 않는다. SDK의 자동 identity 생성은 프로세스 재시작 후에도 미확인 key를 찾을 수 있도록 송신 전 descriptor 전달을 완료한 경우만 허용한다. SDK가 durable client outbox를 기본으로 운영하지 않는다.

`sdk/request.Request`는 immutable encoded 입력·사용자 identity·원본 digest와 환경 lease를 소유한다. 재관측할 앱은 submit 전에 retain해 원본을 보존할 수 있고, 결과가 원래 큰 입력을 자동으로 붙잡지 않는다. 원본 digest와 source 라우팅 hash는 protocol의 공통 순수 구현을 SDK와 source가 함께 사용한다.

`Request.ingest(environment, Input, input_limit)`는 Begin/Append/Seal/Get/Cancel 입력을 소유한다. `Request.appendIngest(environment, AppendHeader, []MutationInput, input_limit, value_limits)`는 typed header/body 목록을 한 owned page로 직접 인코딩한다. 항목마다 온라인 Request를 만들거나 임시 RequestKey를 발급하지 않는다. 생성이 끝나면 호출자는 입력 Value·목록을 반환할 수 있다. session 전체를 RAM에 모으지 않고 receipt의 page/item/digest를 이어 다음 page를 작성한다.

`Result.value().ingest`는 durable receipt와 bounded 진척/결과를 제공한다. `results[i].outcome(domain)`은 성공 incarnation·revision·WriteVersion 또는 조건 거절을 해석한다. 결과 slice는 Result 수명에 속한다. `complete()`는 sealed 입력의 모든 item이 terminal인지 판단하고 성공 수는 별도로 읽는다. 검색 반영을 확인하려면 last_version을 at_least 검색에 사용한다. Get의 `wait_for_terminal`로 상태 변경을 기다릴 수 있으며 SDK가 짧은 주기의 조회 반복을 만들지 않는다.

Begin/Append/Seal/Cancel의 관측 유실은 OutcomeUnknown이다. 앱은 IngestId와 page 입력/digest를 보존해 Begin/Get으로 상태를 확인하고, 반환 epoch로 후속 작업을 이어간다. Client의 mutation용 auto_reobserve를 적재 전체 자동 재실행으로 확대하지 않는다.

동일 lossless input의 정규 digest는 protocol codec의 token visitor를 이용하며 중간 JSON 생성/재파싱을 하지 않는다. 서버는 외부 bytes를 신뢰하지 않고 인증 identity·정규 입력을 한 번 확인한다. SDK의 digest는 서버 schema/조건 판단을 대신하지 않는다. source 조건·중복 결과 해소·WAL·E/통계·조인 실행은 서버가 소유한다.

## 4. 호출군과 결과

| SDK 요청/handle | 관측·재시도·소유 책임 |
|---|---|
| Mutate / LookupRequest | PUT/PATCH/DELETE·CAS/incarnation·동일 key/digest 재관측. Applied/Rejected와 OutcomeUnknown 구분 |
| Search | 논리 query·nrt/fresh/at_least. snapshot·global score·merge는 서버가 선택. 검색 재실행은 새 관측 |
| Page | opaque token·sequence 보유. next는 동일 sequence 재관측, close는 서버 해제 요청. 다른 E 검색으로 대체 금지 |
| Ingest | durable IngestId/schema·page ordinal/digest chain. append의 전송 종료와 page receipt/activation/검색 완료 구분 |
| Route cache | 인증 서버 projection만 cache, source hint로 사용. 검색 shard planner나 authority 발급을 포함하지 않음 |

`Search.page = .{ .lifetime_ns = ... }`는 페이지 생성을 요청하며 양수 limit와 유한 보존 시간을 명시한다. `Result.value().search.page`는 opaque cursor와 현재 sequence를 제공한다. `Request.nextPage(environment, .{ .cursor, .sequence, .size })`는 다음 sequence를 요청하고, 응답 유실 시 같은 sequence·size로 재관측한다. `Request.closePage(environment, cursor)`의 성공 결과는 `page_closed`다. cursor bytes는 Result 수명에 속하며 Request 생성이 입력을 복사한다. page가 열린 Client의 검색 서버 주소로 호출하고 재접속할 수 있다. 보존 시간·입장 한도는 서버 자원 한도 정책을 따른다.

ResultLease는 immutable typed 결과와 참조 계정이며 `release()`로 반환한다. 작은 terminal scalar도 body와 같은 명시 수명 규칙을 가진다. `clone(application_environment)`는 앱이 자기 예산으로 보존할 때만 복사한다. SDK 수신 arena 전체를 결과 하나에 붙여 다른 Call의 메모리를 묶지 않는다. call-local arena도 마지막 result/worker borrow가 끝나기 전에 reset하지 않는다.

chunk callback에 전달한 lease의 소유자는 사용자다. 소비 후 release가 receive credit을 실제 반환한다. callback 반환 자체를 소비로 추정하지 않는다. callback이 받은 chunks를 모두 보존하면 output window에 도달해 backpressure가 걸린다. 편의 collect API는 결과 상한을 받아 그 안에서 모으고 초과하면 명시 오류로 종료한다. 전체 적재/무제한 검색 결과를 자동 배열로 모으지 않는다.

최종 검색 결과 metadata는 End 성공 뒤 사용할 수 있다. 이미 받은 chunk는 완료 전 provisional이며 완료 실패 시 collect API는 성공 hit 배열을 반환하지 않는다. streaming 사용자는 실패를 처리하고 provisional 자료를 반환한다. AppendIngest의 receipt는 해당 페이지가 내구 보존됐음을 뜻하며 입력 bytes 전송량을 성공 item 수로 보고하지 않는다.

`Request.routes(environment, known_revision)`는 권한별 source 배치를 조회한다. `Result.value().routes`의 body와 endpoint 문자열은 다른 결과처럼 Result가 소유한다. `Client.statistics()`는 destroy 전 읽는 관측 snapshot이며 TLS application bytes·완결 frame 수·quota 사용량/peak를 반환한다. TLS record·TCP/IP overhead와 OpenSSL 내부 heap·RSS를 포함하지 않는다.

## 5. 재접속·pool·종료

### 논리 호출과 연결 시도

Client의 Call은 원본 Request·사용자 Ticket·최초 deadline·결과 불확실성을 소유한다. Session의 stream은 그 Call의 한 번의 송신 시도다. 한 Call은 동시에 한 stream만 사용하며, 이전 stream의 `closed` 뒤에만 다음 연결에 제출한다. `Moved`는 입력 미접수를 뜻하므로 같은 입력을 지정 endpoint로 옮긴다. 이미 접수됐을 가능성이 있는 연결 유실은 `auto_reobserve`인 mutation/lookup만 같은 identity·digest로 재제출한다. 검색은 자동으로 다른 관측으로 바꾸지 않는다. 재접속 자체의 실패는 호출자에게 반환하며 실패한 인증·주소 해석을 내부 재시도 루프로 반복하지 않는다.

deadline·취소는 결과 통지와 자원 종료를 분리한다. 결과가 확정되면 completed를 전달하고, 원본 참조·마지막 stream·callback이 끝나면 closed를 전달한다. 재시도 사이에 실패하더라도 이전 시도의 outcome_unknown을 유지한다. 새 서버의 NotAccepted만으로 이전 서버에서 미실행됐다고 판단하지 않는다.

연결 pool은 endpoint별 한 연결을 재사용한다. 전체 사용자 Call 수는 active_calls 이하다. endpoint 한도는 별도 connections이며 생략하면 active_calls+1이다. 추가 한 자리는 현재 호출을 가진 연결의 교체를 허용하는 수명 공간이다. idle 연결을 교체할 때 실제 drain과 Session 해제 후 자격을 재사용한다. 자격이 없으면 Call은 반환 사건을 기다리며 최초 deadline을 유지한다. 연결마다 발급된 stream descriptor는 전송 상태의 상한이지 사용자 작업의 추가 입장권이 아니다. descriptor·permit 비용은 최대 connections×(active_calls+1)로 계산하고 SDK heap에 포함한다. frame·TLS·descriptor 할당이 실패하면 접속을 만들지 않는다.

주소 해석은 별도 bounded resolver 실행기에서 수행한다. network driver와 결과 callback 실행기는 DNS를 기다리지 않는다. resolver는 주소와 연결 생성 결과를 pool에 돌려주며, 접속/TLS/인증은 readiness로 진행한다. 최초 인증에서 확정한 domain·principal을 다음 연결의 필수 binding으로 사용한다. Client close 동안 진행 중인 해석도 결과를 반환할 때까지 소유하고 생성된 접속을 폐기한다.

route cache는 인증된 GetRoutes projection과 Moved hint만 받는다. projection의 local 항목은 그것을 반환한 연결 세대에만 유효하다. Moved hint는 엔티티 digest를 키로 bounded cache에 보관하며 오래된 hint는 제거할 수 있다. cache의 적중 여부는 정합성을 바꾸지 않고 서버가 최종 소유권을 판단한다. 최초 연결의 route 조회는 별도 control Call 한 자리와 bounded 결과 공간을 사용하며 사용자 Call 자격을 소비하지 않는다. projection 수집 한도 초과는 cache 미설치로 끝나고 이후 요청의 Moved로 필요한 위치를 배운다.

pool은 endpoint identity와 TLS trust/domain·principal binding으로 구분한다. 인증이 다른 호출을 같은 principal 연결에 섞지 않는다. bootstrap/route 변경은 driver가 단일 cache에서 판정한다. GetRoutes·새 permit·credit·socket readiness·단발 deadline으로 재개하고 topology를 매 요청 조회하지 않는다. route의 주소는 source별 권한 범위와 신뢰 서버 이름을 포함하며 HTTP URL/Location을 저장하지 않는다.

연결이 끊기면 전송 map은 관측을 해소하고, 변경은 원래 RequestKey로 동일 입력 재시도/조회할 수 있다. 앱이 `auto_reobserve`를 선택하면 남은 deadline 안에서만 수행하며 다른 key나 schema 조건으로 바꾸지 않는다. query/page/ingest별 규칙은 클라이언트 계약을 따른다. 기본 safe retry도 입력/descriptor 수명과 byte 한도 안에서 수행한다. 네트워크 장애 중 무제한 backoff 상태/새 연결을 생성하지 않는다.

close는 신규 submit을 NotCaptured/Closing으로 거절하고 활성 관측을 닫는다. join은 driver/encode/decode/callback 실행이 끝날 때까지 기다리는 명시적 동기 경계다. 이미 반환한 result lease는 독립 environment lease로 살아 있다. destroy는 join 완료와 모든 lease 반환을 확인한다. 부분 기동 실패는 시작한 thread·SSL/fd·worker·예약을 역순 회수하고 allocator를 반환한다.

## 6. 사용성·인수

Zig-only 첫 SDK는 타 언어 앱에서 바로 호출할 수 있는 클라이언트 수를 줄인다. 이를 보완하는 산출물은 독립 wire 문서·Zig 패키지/예제·SDK 기반 CLI의 put/patch/delete/search·credential/TLS/seed 설정·typed error 출력이다. HTTP adapter는 필요 앱이 같은 SDK로 구축하며 제품 서버에 HTTP fallback을 넣지 않는다. SDK를 사용한 외부 HTTP 예제가 필요하면 별도 소비자 패키지로 추가한다.

첫 인수는 실제 socket/TLS에서 단건 쓰기→원래 결과 재관측→NRT/fresh/at_least 검색, 동시 Call의 역순 결과, timeout 뒤 late frame, 느린 소비자와 취소, source 이동·응답 유실·접속 종료·close를 필요한 최소 사례로 확인한다. 정확한 operation 결과·해제 계정·내구 identity를 함께 확인한다. codec 단위 통과만으로 제품 경로 완료 처리하지 않는다. 전체 ingest/일반 query 기능은 각 업무의 구현 단위가 이 API를 확장하며 외부 경계를 다시 만들지 않는다.

## 후보 검색 입력과 결과

`Search.window`에 branch별 `source`, `size`, `weight`, vector `navigation`을 지정하고 전체 `fusion`과 `size`를 정한다. `source.lexical`은 일반 논리 query DAG, `source.vector`는 기존 dense/sparse/multi·추천/context 등 scoring 입력이다. `fusion.rrf`는 양수 k, `fusion.dbsf`는 Core의 표본 분포 정규화다. `Search.query`·relations·analytics의 조건은 공통 일치 모집단을 정의한다. `Search.limit`는 반환/페이지 크기이고 window size는 후보 모집단 크기다.

`Search.vector`는 exhaustive scoring, `Search.window`는 명시적 후보 검색이므로 함께 지정하면 입력 오류다. SDK는 window 요청에 `candidate_window` capability를 요구한다. `search.window` 결과 보고와 전체 일치 count·집계가 함께 반환된다. window에 페이지를 요청하면 최초 완성 후보의 순서·투영을 그대로 보존하며 nextPage는 새 ANN 검색을 실행하지 않는다.

## Schema 관리 호출

`Request.schema`는 Begin/Get/CancelSchema와 owned 입력 bytes를 생성하고 서버의 schema capability를 요구한다. `Result.schema`는 task 판정·C/H/W를 전달한다. 변환 입력은 관리 도구가 생성한 완결 artifact이며 SDK는 이를 소유해 전송한다. 서버/Core 구현을 SDK에 import하지 않는다. GetSchema의 `wait_terminal`은 원격 완료 사건을 기다리며 반복 조회하지 않는다. 요청 실패 뒤 같은 TaskId와 원본 정의로 결과를 재관측한다. 일반 변경의 RequestKey와 관리 TaskId는 서로 다른 identity다.

`Request.membership`은 원하는 voter/learner 집합 또는 TaskId 조회를 immutable 요청으로 소유한다. `Result.membership`의 등록/완료 위치는 Call과 독립 수명을 가진다. 응답 유실 후 같은 TaskId와 같은 목표를 다시 제출하거나 조회한다. API 호출 취소는 서버의 내구 구성 작업을 취소하지 않는다.

`Request.layout`은 scope별 목표 node 목록을 복사한 불변 관리 요청이다. schema와 내부 준비 증거는 클라이언트가 만들지 않는다. `Result.layout`은 등록·채택·완료 위치와 취소 상태를 독립적으로 소유한다. GetLayout의 `wait_terminal`은 서버의 실제 적용 사건으로 완료되며 SDK polling을 만들지 않는다.

`Request.handoff`는 BeginOwner/GetOwner 입력과 endpoint 문자열을 복사한다. `Result.owner`는 TaskId·권한 epoch·내구 시작/완료 위치를 소유한다. 일반 변경 요청이 Moved를 받으면 같은 요청 identity와 본문을 유지해 인증된 새 endpoint로 재전송한다. 결과 불확실 여부와 객체 cleanup은 계속 별개다. 서버 이동·재시작은 클라이언트가 mutation identity를 새로 만드는 사유가 아니다.

## 집합 입력 페이지의 준비와 전송

`IngestPage`는 한 페이지의 typed mutation을 bounded encoded bytes로 소유한다. append는 입력 borrow가 유효한 호출 안에서 길이·형식을 확인하고 즉시 인코딩한다. 들어갈 공간이 없으면 기존 페이지를 바꾸지 않고 false를 반환한다. 호출자는 해당 입력을 다음 페이지로 넘기거나, 빈 페이지에도 못 들어가는 단일 입력을 거절한다. 실패한 인코딩도 기존 페이지의 항목 수와 bytes를 유지한다.

페이지가 소유한 bytes는 session handle·page ordinal·이전 chain에 독립적인 mutation 집합이다. 실제 AppendHeader는 선행 durable receipt를 얻은 뒤 Request 생성 시 붙인다. Request는 완전한 입력 사본을 소유하므로 원본 페이지는 그 뒤 재사용·파괴할 수 있다. 기존 배열형 `Request.appendIngest`도 같은 인코딩 경로를 사용한다. 원본 JSON tree·임시 단건 Request·항목별 온라인 identity를 페이지 수신 완료까지 붙잡지 않는다.

애플리케이션은 `Client.submit` 뒤 SDK가 통신하는 동안 다음 페이지를 준비할 수 있다. 한 session의 다음 Append는 앞 페이지의 durable receipt를 관측한 뒤 제출한다. 준비된 다음 페이지는 하나만 보유하며, 현재 페이지·다음 페이지·SDK가 소유한 실행 요청의 bytes를 각각 계상한다. byte 한도는 협상한 입력 한도에서 protocol prefix 크기를 제외해 계산한다. 고정 항목 수·추가 스레드·배치 timer를 요구하지 않는다.

capacity 응답이면 현재 페이지를 그대로 보존하고 실제 진척을 관측한 뒤 같은 입력을 다시 제출한다. 다음 페이지를 준비했다는 이유로 미수용 페이지를 건너뛰거나 chain을 앞당기지 않는다. 다음 입력 해석에 실패해도 이미 제출한 호출의 결과·Closed를 먼저 해소한다. 취소·종료에서도 observer가 가리키는 호출 상태는 Closed까지 생존한다.

Kudu `be0084db6888a37c5bdbb8723e82c4f5610a5bdc`의 `client/batcher.cc::FlushBuffer`와 Quickwit `5fd12206ee3113b54a656e4cd768785a804722f9`의 `actors/doc_processor.rs`를 대조해 입력 준비와 실행 payload의 소유권 분리를 적용한다. 지그서치는 기존 SDK 비동기 호출을 사용하며 다른 runtime이나 무제한 입력 queue를 추가하지 않는다.

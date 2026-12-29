# 외부 클라이언트의 호출과 관측

문서 ID: `CONTRACT-CLIENT` · 층위: 협업 계약

소유 범위: 외부 접속·호출의 수명, 인증 주체, 라우팅, 결과와 재접속. 선행 정의는 [제품 요구](../product/requirements.md), [메시지 수명](communication.md), [변경](mutation.md), [검색](query.md), [집합 적재](ingestion.md)다. bytes는 [클라이언트 프로토콜](../design/client-protocol.md), 메모리·진행은 [클라이언트 정책](../policies/client-flow.md), 호출 API는 [Zig SDK](../design/zig-sdk.md)가 정의한다.

## 접속과 작업

제품의 기본 원격 진입점은 네이티브 프로토콜이다. Zig SDK는 애플리케이션에 링크하는 클라이언트이며 별도 중계 서버가 아니다. HTTP 서버는 SDK를 소비하는 별도 애플리케이션이다. 임베디드 Core와 원격 SDK는 독립적으로 사용할 수 있다.

Connection은 인증한 Principal과 협상한 protocol/capability·전송 자원·활성 Call을 소유한다. Call은 한 관측의 입력·출력과 deadline을 소유한다. 서버 Work는 서버에 인계된 실행·child·정리를 소유한다. 연결이 닫혀도 내구 변경·ingest session·명시적으로 유지한 PageSession은 연결의 부속 상태로 소멸하지 않는다.

| identity | 발급자·유효 범위 | 의미 |
|---|---|---|
| ConnectionId | 양단이 handshake에서 고정한 nonce·접속 수명 | 다른 접속의 Call을 구별. durable identity가 아님 |
| StreamId | 해당 접속의 클라이언트, 단조 증가·재사용 없음 | 전송상의 한 Call. 재시도는 새 StreamId |
| RequestKey | 인증한 안정 client identity + 애플리케이션 request identity | 접속·credential·서버 변경과 무관한 변경 identity |
| IngestId/item ordinal | 적재 계약의 입력자·내구 session | frame 분할과 재접속으로 바뀌지 않음 |
| Page token/sequence | 검색 PageSession | 같은 E·plan·권한·페이지 순서에 결합. 일반 재검색 identity가 아님 |

SDK는 새 변경마다 애플리케이션이 보존할 RequestKey를 받거나 생성해 **송신 전에 호출자에게 제공**한다. 연결 재시작 후 임의 새 key를 발급해 불확실 변경을 다시 실행하지 않는다. HTTP adapter도 외부 요청의 재시도 identity를 이 RequestKey로 보존한다.

## 접속·인증·권한

외부 listener는 peer listener와 별개다. 외부 credential은 source/query/ingest의 허용된 기능만 요청하며 node session·Raft·fence·replica install 권한을 만들지 못한다. client는 신뢰 CA와 서버 이름을 검증한 TLS 위에서 인증한다. credential은 cluster pair key와 분리한다. TLS의 구체 구현과 제한은 프로토콜 설계가 소유한다.

Principal은 서버 인증 producer가 발급한 안정 client identity·허용 kind·기능 권한·credential revision이다. credential 회전은 RequestKey namespace를 바꾸지 않는다. 매 작업의 접수와 기존 결과/page 관측은 현재 권한을 확인한다. 취소·자기 관측의 종료는 권한 회수 뒤에도 허용해 자원 반환을 막지 않는다. 보안 구성의 교체는 연결 principal을 갱신하거나 폐쇄하는 사건을 전달하며, 연결 시 인증만으로 무기한 권한을 유지하지 않는다.

클라이언트가 보낸 client identity·owner epoch·query ticket·내부 prepared proof를 권위로 신뢰하지 않는다. 내부 fragment 요청은 외부 method가 아니다. HTTP adapter가 여러 사용자를 대리할 때 서버는 adapter credential의 권한으로 판단한다. 사용자별 분리가 필요하면 각 사용자에 대응하는 서버 credential을 사용하며 임의 impersonation header를 추가하지 않는다.

## 메시지와 결과의 의무

| 메시지 | 송신→수신 | 수신 책임·결과 |
|---|---|---|
| Hello / Welcome | Client↔Listener | 호환 major·기능·domain·서버 identity·한도 협상. 사용자 작업을 시작하지 않음 |
| Authenticate / Authenticated | Client↔Auth owner | TLS 안에서 자격 검증·Principal 발급. 실패 시 접속 종료, credential을 로그에 남기지 않음 |
| OpenCall / Ready | Client→Gateway→Call | method·조건·identity·입력 선언 검사, bounded 입력/완료 공간 인수. Ready는 source 접수/내구 성공이 아님 |
| InputChunk / FinishInput | Client→Call | 순서 있는 입력과 완결 경계 인수. 전송 credit과 작업 credit을 구별 |
| ResultChunk | Work→Call→Client | method별 결과의 유한 조각. 뒤의 End가 실패하면 전체 검색 성공으로 사용하지 않음 |
| End | Server→Client | 이 관측의 단 하나 최종 상태. 내구 명령 결과와 관측 실패를 구별 |
| Cancel / InputClosed | Client→Call | 새 입력 중지·관측/협력적 취소 요청. 내구 abort의 증거가 아님 |
| Credit | 양방향 수신 owner→송신자 | 실제 반환/예약된 방향별 byte 공간과 접수 permit. 실행 완료 ACK가 아님 |
| Route / RouteChanged | 서버 라우팅 projection→Client | 권한 범위의 endpoint·domain·revision 안내. source 조건이나 새 권위 발급이 아님 |
| Drain | 양단 Supervisor→상대 | 신규 Call 차단·명시한 진행 중 관측 배출. 내구 작업 취소가 아님 |

전송 입력을 받아 Gateway의 start를 호출한 사실은 변경 작업의 접수 증거가 아니다. 실행 슬롯이 없거나 source submit이 소유권을 인수하지 않은 채 실패하면 해당 판단을 소유한 Gateway가 `not_accepted`를 반환한다. 실행 소유권을 넘긴 뒤의 실패·취소·연결 상실은 미접수로 추정하지 않으며 `observation_failed`와 동일 identity의 결과 확인을 사용한다. 같은 오류 코드라도 실제 인수 경계에 따라 이 상태가 달라진다.

OpenCall 이전에는 client가 입력을 소유한다. 서버의 Ready 이전에는 선언한 큰 body를 보내지 않는다. Ready 뒤 수신 credit 안에서만 InputChunk를 보낸다. 문서의 전체 원자 입력은 완결·검증 전 source 명령으로 제출하지 않는다. 집합은 완결된 page별로 진행하며 전량 FinishInput을 기다려야 activation 가능한 구조를 만들지 않는다.

작은 입력도 같은 OpenCall→검사→인수 계약을 사용한다. 협상된 사전 예약 byte/Call permit가 있으면 OpenCall에 입력을 동봉해 별도 Ready 왕복을 생략할 수 있다. permit는 실제 서버의 입력/완료 예약이며 연결 수 증가로 복제되지 않는다. 첫 요청/permit가 없는 요청의 Ready 왕복과 정상 warm 요청의 경로를 계측에서 구별한다.

서버는 Work 인계와 동시에 입력·완료 의무를 Work로 이전한다. reactor/connection 객체를 Work의 allocator·입력 backing으로 차용하지 않는다. Work의 결과가 Call에 인계돼도 실제 child/borrow 종료 전 Work를 파괴하지 않는다.

## 최종 상태와 불확실성

End의 상태는 `Applied`, `Rejected`, `Observed`, `NotAccepted`, `ObservationFailed`로 구분한다. Applied/Rejected는 변경 계약의 원래 내구 결과다. Observed는 검색·상태 조회 등 method의 완결 결과다. NotAccepted는 해당 관측 경계에서 새 실행을 인수하지 않았음을 뜻하며, **같은 RequestKey가 과거에 실행되지 않았다는 뜻은 아니다**. ObservationFailed는 timeout·접속/coverage 상실·취소 등이며 내구 거절로 변환하지 않는다.

SDK는 transport 오류와 typed operation 결과를 분리한다. 송신 시작 후 내구 결과를 받지 못한 변경은 `OutcomeUnknown(RequestKey)`로 반환한다. 같은 key·같은 원본으로 재관측하거나 LookupRequest를 사용한다. 결과 부재만으로 폐기를 단정하지 않으며 기존 [해소 계약](../design/request-resolution.md)을 따른다. LookupRequest는 RequestKey·digest와 **원래 변경 입력 전체**를 관측 proof로 제공한다. 서버는 그 입력에서 kind 권한과 정규 digest를 확인한 뒤 기존 결과만 조회하며 새 변경을 실행하지 않는다. 현재 terminal record는 source kind를 독립 저장하지 않으므로, client가 선언한 kind와 digest만 받아 권한을 승인하지 않는다. SDK의 보관 입력 또는 앱의 원본을 재사용한다. 큰 입력의 재조회에는 입력 bytes/hash 비용이 남으며 정상 성공 경로에는 추가하지 않는다.

검색의 중간 hit는 provisional이다. End 성공에 E·cut·exact count/집계 완결·page binding이 있어야 검색 결과로 채택한다. 실제 실행이 끝나기 전 확정 TopK를 stream한다는 보장을 만들지 않는다. wire chunk는 결과 전송 크기를 줄이며 검색 알고리즘의 전체 모집단 계산을 없애지 않는다.

## 취소·늦은 응답·연결 종료

Call 관측 종료 callback은 한 번이다. timeout은 호출자를 깨우지만 송수신 buffer·늦은 frame의 drain 상태·서버 child는 각 소유자가 실제 종료할 때까지 유지한다. SDK는 Call 종료 후 작은 DrainCell로 이전할 수 있으며 이 공간도 접수 전에 예약한다. StreamId는 접속에서 재사용하지 않는다.

한 방향의 FinishInput/InputClosed 뒤에는 그 방향의 새 데이터가 없다. 서버 End 뒤에는 서버의 새 ResultChunk가 없다. 이미 queue에 들어간 frame은 이 경계 앞에 순서대로 전송하거나 접속 실패로 배출한다. 양방향 경계가 끝나야 stream 전송 상태를 회수한다. 상대가 경계를 끝내지 않으면 호출/정리 deadline으로 접속을 닫는다. 같은 접속의 다른 Call은 관측 실패할 수 있으며 SDK가 원래 identity로 안전하게 해소한다.

서버의 socket 종료는 관측을 닫고 입력 borrow를 반환한다. 미제안 준비는 기존 abandon 근거에 따라 회수하며, 불확실 제안은 Work/cleanup owner가 journal 결과·retire·session fence로 해소한다. client가 없어도 끝나야 하는 정리를 새 client 접속이나 client credit에 의존시키지 않는다.

## 라우팅과 재시도

SDK는 bootstrap seed에서 인증된 topology projection을 받고 source kind/range에 대한 endpoint hint를 cache할 수 있다. 서버는 요청 domain·실제 owner binding을 다시 판정한다. 검색은 coordinator에 보낸다. coordinator가 E·coverage·replica·fragment/조인을 선택하며 SDK가 shard 결과를 직접 합치지 않는다.

새 owner 준비 대기는 서버의 기존 continuation이 소유한다. SDK에 Busy를 반복 반환해 정상 진행을 만들지 않는다. 이동 안내를 받으면 같은 RequestKey·입력·조건·남은 deadline을 유지하고 인증된 같은 domain endpoint로 연결한다. 같은 route revision의 반복 이동/순환은 cache를 무효화하고 bootstrap 관측으로 해소하거나 명시적으로 실패한다. 임의 URL에 credential을 전달하지 않는다.

SDK는 전송 불확실 변경을 자동 재시도하더라도 key/digest를 유지한다. 검색을 다시 실행하면 기본 NRT/fresh는 새 관측이므로 E/frontier가 달라질 수 있다. page 재전송은 같은 token/sequence로 하며 다른 E 재검색으로 대신하지 않는다. 동시 독립 호출의 송신 순서만으로 source 변경 순서를 약속하지 않는다. 앞 성공 결과를 받은 뒤 다음 명령을 제출하는 인과관계는 보존한다.

## 도메인 관리 권한과 관측

Schema 관리 호출은 명시적 도메인 관리 credential로만 허용한다. 일반 엔티티 권한은 관리 권한을 포함하지 않는다. BeginSchema 성공 영수증은 내구 task 등록이며, 새 검색 정의의 공개는 H 준비와 W 활성화 뒤에 이루어진다. GetSchema는 같은 TaskId의 상태 또는 활성화/중단 완료를 관측한다. 호출자 연결 종료·deadline은 내구 작업의 취소가 아니다. CancelSchema는 journal에서 activation과 순서가 결정되는 별도 명령이다. 이미 활성화한 변경을 취소 응답으로 되돌리지 않는다. 상세 상태는 [제어 계약](control.md)이 소유한다.

관리 호출의 task 존재·중복·취소 판정은 안전한 journal ReadIndex와 수신 노드의 해당 위치 적용 뒤에 시작한다. 다른 서버에서 이미 접수한 task를 뒤처진 로컬 catalog만 보고 missing으로 반환하지 않는다. 완료 대기는 이 첫 확인 이후 task 적용 통지로 진행한다. 이 관리 읽기의 quorum 경계는 기본 NRT 검색에 추가되지 않는다.

BeginMembership는 최종 journal voter·learner 집합을 지정하는 내구 관리 작업이다. GetMembership 완료는 최종 stable configuration의 실제 적용 위치를 반환한다. 관리 권한·최초 ReadIndex·로컬 적용·연결 취소의 경계는 schema 관리와 동일하다. 구성 변경 중에는 종전·새 quorum 규칙을 따른다. 검색 replica 배치나 source owner를 암묵적으로 이동하지 않는다.

BeginLayout은 기존 logical scope의 검색 복제본 위치를 바꾸는 내구 관리 작업이다. 등록 성공은 이동 완료와 구분하며 GetLayout 완료는 최종 목표 배치의 전체 scope가 같은 시점으로 공개됐음을 뜻한다. 이전 검색·페이지의 보호된 시점은 해당 요청 수명 동안 유지한다. source 담당 서버와 journal 투표 구성은 이 요청으로 바뀌지 않는다. CancelLayout은 최종 배치 채택 전 원래 배치를 다시 준비해 공개하는 작업이며 호출 취소와 구별한다.

BeginOwner는 한 scope의 쓰기 담당 서버를 옮기는 내구 관리 작업이다. TaskId·scope·목표 node/endpoint와 선택적 기대 OwnerEpoch를 받는다. 등록은 옛 쓰기 권한의 fence를 뜻하고 GetOwner 완료는 목표 session의 application과 새 SourceOwner가 준비돼 intake가 열린 상태를 뜻한다. 읽기 배치와 투표 구성은 유지한다. 이동 전 확정한 RequestKey 결과는 보존하며 같은 요청 재전송은 새 담당에서도 원래 결과를 반환한다. 호출 취소는 이동 취소가 아니며, 준비 중 목표를 바꾸는 새 요청은 현재 OwnerEpoch를 기준으로 기존 작업을 superseded로 끝낸다.

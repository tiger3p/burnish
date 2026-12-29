# 검색용 reference의 제품 의미

문서 ID: `PROD-RELATIONS` · 층위: 제품 요구

소유 범위: reference 저장·수정·대상 부재·삭제·검색 해석과 계수의 의미. 선행 정의는 [제품 개념](concepts.md)이다. 관련 정본인 [제품 요구](requirements.md)는 일반 변경·최신성·검색 정답을 소유한다. 메시지·파생 인덱스·배달·자료구조는 협업 계약과 구현 설계가 소유한다. 선택 근거와 다른 모델의 비용은 [관계 보장 비교](../evidence/relation-guarantees.md)에 있다.

## 저장하는 것과 해석하는 것

reference는 source 엔티티에 귀속되는 대상 식별자다. 엔티티 값과 해당 reference 목록은 하나의 원자 변경에 포함할 수 있다. source의 schema·필드 조건·CAS·incarnation·동일 요청 결과 보존은 일반 변경과 같은 계약을 따른다.

대상 엔티티가 아직 없거나 삭제된 상태여도 reference를 저장할 수 있다. 엔진은 reference를 수용하기 위해 target의 존재·생존을 예약하지 않는다. 같은 target을 참조하는 source들이 target 값 변경이나 삭제에 따라 함께 다시 색인돼야 하는 계약도 없다.

저장 reference와 검색에서 해석된 연결은 다르다. 검색 시점 E에서 source와 target이 모두 살아 있고 해당 reference가 가리키는 대상임을 같은 E의 mapping으로 확인할 수 있을 때 연결된다. target 부재는 미연결이다. 필요한 shard·snapshot을 읽지 못한 상태는 부재 증거가 아니며, coverage 실패를 미연결로 숨기지 않는다.

## 논리 키와 재연결

reference의 target은 데이터 범위·엔티티 종류와 논리 키로 식별한다. 특정 target incarnation·node·물리 문서 ID에 고정하지 않는다. 같은 키를 삭제 후 재생성하면 source reference를 수정하지 않아도 재생성을 포함한 E에서 새 target과 연결된다. 삭제만 포함하고 재생성 전인 E에서는 미연결이다.

이전 E의 query는 그 E의 target incarnation과 mapping을 유지한다. 현재 key mapping을 이전 snapshot에 끼워 넣지 않는다. target 재연결은 source 명령 재실행이 아니며 저장 reference의 내구 결과를 바꾸지 않는다. source 자체에 대한 변경은 계속 source incarnation·CAS로 보호하므로 삭제 전 source를 대상으로 한 변경이 재생성 source에 적용되지 않는다.

## 대상 삭제와 source 독립성

target 삭제는 그 target의 생존 변경이다. target을 참조하는 source 문서와 저장 reference는 보존한다. 자동 자식 삭제·마지막 소유 부모 판정·FK restrict·자동 연결 제거는 기본 제품 연산이 아니다.

예를 들어 메뉴 M이 브랜드 B를 참조할 때 B를 삭제해도 M의 가격·텍스트·reference는 유지된다. 삭제 전 E의 브랜드 조건 조인은 B의 값을 사용한다. 삭제를 포함한 E의 조인은 B를 미연결로 해석한다. 메뉴 자체의 조건만 검색하면 M은 계속 일치할 수 있다. 브랜드에 연결된 메뉴만 요구한 질의에서는 해당 연결이 일치하지 않는다.

미연결 reference는 저장 상태의 오류가 아니다. target이 없다는 이유로 다른 변경의 NRT 공개를 막거나 background 작업이 source를 임의 삭제하지 않는다. 저장 공간·작업 예산은 일반 admission과 회수 정책으로 제한한다.

## 질의와 exact 결과

INNER/EXISTS 의미의 조인은 해석된 연결에 대해서만 target 조건을 평가한다. NOT EXISTS는 해당 시점에 조건을 만족하는 연결이 없는 source를 선택할 수 있다. outer join을 제공하는 질의는 미연결을 missing 값으로 표현해야 하며, target의 빈 문자열·0과 혼동하지 않는다. 이 규칙이 새로운 query 문법을 필수로 추가하는 것은 아니다.

source의 원본 reference 식별자를 조건으로 삼는 연산과 target의 값을 조회하는 조인은 구분한다. 같은 target에 대한 AND는 한 target에서 함께 만족해야 한다. 여러 경로로 같은 source에 도달했을 때의 중복 제거와 일반 다중 홉의 유한 예산은 검색 계약을 따른다.

count·집계는 요청한 모집단을 기준으로 exact 계산한다. 저장 reference 수, 살아 있는 target으로 해석된 edge 수, 일치한 엔티티 수는 서로 다를 수 있다. reverse index의 raw 후보 수나 ANN 후보 수를 대신 반환하지 않는다.

## 유지하는 보장과 범위

reference의 유연한 대상 존재 규칙과 내구성·원자성은 별개다. source 값·관계의 원자 변경, quorum 내구 결과, 재시도 결과, 같은 E의 값·관계·생존·mapping, 성공 순서를 포함하는 prefix, fresh/at_least의 최신성 조건을 유지한다.

self reference와 순환 reference를 데이터 생명주기 소유로 해석하지 않는다. 일반 다중 홉 실행은 이들을 예산 안에서 처리하고 질의의 경로/엔티티 중복 규칙을 지킨다. 초기 집합은 target보다 source가 먼저 도착할 수 있다. 내부/외부 target 구분은 계획·배치·진단에 사용하며 FK 존재 확인을 요구하지 않는다.

강한 FK·ownership cascade를 선택 옵션으로 함께 구현하지 않는다. 별도 검증·집합 삭제 연산의 필요가 생기면 그 입력·원자성·실패·복구·비용을 독립적인 제품 요구로 정의한다.

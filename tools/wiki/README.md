# Wikipedia 시험 데이터

이 도구는 위키 원본을 제품 독립 파일로 변환하고, 별도 적재 코드가 기존 Zig SDK로 입력한다. 제품/Core에는 위키 의미론을 추가하지 않는다. Node 22.17 이상, `bzip2`, `curl`, 프로젝트 Zig toolchain이 필요하다.

## 원본과 파싱

공식 날짜 고정 XML multistream 분할 덤프를 사용한다. `selection.json`은 `wiki`, `date`, `files: [{name,url,bytes,sha1}]`를 갖는다. SHA-1은 공식 dumpstatus.json의 전송 무결성 확인용이며, 출력 식별은 SHA-256을 사용한다. 다운로드 전 합계 용량과 작업 공간을 계산한다. 전체 영어 위키 다운로드를 전제하지 않는다.

`wtf_wikipedia@10.4.2`(MIT)를 테스트 전처리 의존성으로 사용한다. 실제 참고 revision은 `fd5c9161a20e69543e76ea1820910901694fcffb`, `src/01-document/Document.js`의 `links`, `categories`, `text` 및 링크 파서다. [소스](https://github.com/spencermountain/wtf_wikipedia/tree/fd5c9161a20e69543e76ea1820910901694fcffb). SAX XML 파서는 `saxes@6.0.0`이다. 잠금 파일로 전처리 의존성을 고정한다. 기존 도구의 Node 환경을 재사용하며 새 제품 runtime/FFI는 추가하지 않는다.

본문은 오프라인 wikitext 파서가 생성한 텍스트다. MediaWiki 서버의 템플릿/Lua 전체 확장 결과가 아니며, 관계는 이 파서가 추출한 내부 링크·분류다. 템플릿 확장 뒤 나타나는 모든 링크를 수집한다고 주장하지 않는다. 넘겨주기는 제목 해석에 사용하고 별도 검색 문서로 적재하지 않는다. XML의 정본 제목은 그대로 보존한다. 링크 제목은 `mediawiki-title@0.7.5`와 고정 `enwiki-siteinfo.json`으로 해석한다. 일반 Unicode 대문자 변환으로 문서 식별자를 합치지 않는다. 제목 처리 참고는 [Wikimedia 구현](https://github.com/wikimedia/mediawiki-title/tree/6880ae1a9ffdfa2eea9fd75b472493a67dabcc48)의 `_capitalizeTitle`과 PHP 호환 대문자 매핑이며 원본 `ß`와 `SS`는 별개다. 앵커는 문서 단위로 합친다.

## 변환 계약

`convert.json`:

- `wiki`, `date`, `files`: 각 입력의 `path`(설정 파일 기준), 원본 `url`, 공식 `sha1`.
- `articles`: 명시적 절단이 필요한 경우의 문서 상한. 기본 `null`은 아래 roots에서 실제 링크로 도달하는 전체 집합을 선택한다. 숫자를 맞추는 대신 관계 분포와 자원 비용으로 범위를 판단한다.
- `roots`: 여러 주제의 시작 제목. 선택은 outgoing BFS, 동률은 숫자 page ID 순서다. `articles: null`은 연결을 소진하면 종료한다. 명시적인 건수 모드에서만 미선택 최소 page ID로 이어간다.
- `required_free_bytes`: 원본 외 작업 공간의 명시적 입장 조건.
- `max_page_bytes`: 페이지당 파서 메모리 입력 상한. 초과 시 실패하고 누락시키지 않는다.

SQLite가 본문·관계 중간 상태를 디스크에 소유한다. XML은 현재 페이지, 출력은 현재 문서만 메모리에 유지한다. 선택된 문서가 직접 속한 분류는 실제 namespace 14 문서 또는 공식 category 테이블에서 확인한 엔티티를 함께 넣는다. category 테이블 입력은 `format: "category-sql"`로 표시한다. 이 엔티티는 `wiki:category:cat_id`로 식별하고 본문은 비어 있으며 `origin: category_table`로 구분한다. 페이지 엔티티는 `wiki:page_id`와 `origin: page`를 사용한다. 기사 수와 분류를 포함한 전체 엔티티 수는 다르다. 소스 분할에 없는 대상은 실제 삭제/없는 문서라고 판정하지 않는다.

| 파일               | 의미                                                                                                     |
| ------------------ | -------------------------------------------------------------------------------------------------------- |
| `documents.jsonl`  | ID=`wiki:page_id`, article/category, 제목·본문·revision·timestamp·원문 URL                               |
| `relations.jsonl`  | source, type=`link/category`, target; 선택된 실제 대상만 포함, 중복 제거                                 |
| `unresolved.jsonl` | 범위 밖 대상 제목과 이유: 소스에 없음, redirect 순환, 선택 범위 밖, 잘못된 제목, 원본의 모호한 중복 제목 |
| `manifest.json`    | 원본/라이선스·파서·선택 규칙·파일 해시·크기·개수·관계 통계                                               |
| `conversion.json`  | 변환 시간·CPU·RSS; 결정적 데이터 해시와 분리                                                             |

분류 대상과 링크 대상이 없는 경우 가짜 문서를 생성하지 않는다. 원본에 없는 사실 관계를 합성하지 않는다. self-link/reciprocal pair는 명시적으로 집계한다. 이는 모든 길이의 순환을 열거한 수치가 아니다.

공식 분류표에서도 현재 제목 규칙에 맞지 않는 행은 `source_stats.invalid_category_titles`에 집계한다. 해당 이름을 가리키는 링크는 `invalid_title`로 남기며 정상 대상처럼 연결하지 않는다. 시작 제목은 고정 원본 구간에 실제로 있어야 하며, 누락된 시작점을 다른 문서로 자동 대체하지 않는다.

출력은 `.partial` 디렉터리에 작성하고 성공 시 최종 이름으로 바꾼다. 불완전 출력에 이어 쓰지 않는다. 같은 입력/설정/의존성에서 데이터와 manifest가 동일해야 한다. 공식 덤프는 [Wikimedia 데이터 제공](https://meta.wikimedia.org/wiki/Data_dumps/What%27s_available_for_download)에서 선택한다. 본문은 출처·revision·URL·[라이선스](https://en.wikipedia.org/wiki/Wikipedia:Copyrights)를 유지한다.

## 실행

```sh
npm ci --prefix tools/wiki
mkdir -p .work/wiki/source
cp tools/wiki/enwiki-20261101.json .work/wiki/source/convert.json
node tools/wiki/fetch.mjs .work/wiki/source/convert.json
node tools/wiki/convert.mjs .work/wiki/source/convert.json .work/wiki/converted
node tools/wiki/prepare.mjs .work/wiki/converted .work/wiki/prepared
mise exec -- zig build wiki-import native-server -Doptimize=ReleaseFast
node tools/wiki/run-local.mjs .work/wiki/prepared .work/wiki/deployment
```

`prepare.mjs`는 공통 파일 해시를 확인하고 SDK 입력 JSONL·스키마·독립 계산한 검사 쿼리를 만든다. 이 파생 파일은 원본 공통 파일과 분리한다. 참조의 대상 kind를 보존하도록 `link_article`, `link_category`, `category` 필드로 매핑한다. 텍스트는 ASCII whitespace 분리·ASCII 소문자화 analyzer로 처리하며 검사도 동일한 토큰 의미로 계산한다. 이 설정은 시험 설정이며 제품의 분석기 제한이 아니다.

값 필드는 `source_id`(원본 page ID 또는 category ID), `text_bytes`(추출 본문의 UTF-8 바이트 수), `updated_at`(원본 페이지 수정 시각의 Unix 초)이다. 분류표에서 보충한 엔티티에는 페이지 수정 시각이 없으므로 `updated_at`을 만들지 않는다.

`run-local.mjs`는 기존 테스트 deployment 생성기와 host 자원 계산을 재사용한다. 기동 전에 WAL·artifact·native 파일 계정의 선언 합계에서 기존 배포 파일 공간을 뺀 잔여량과 OS/측정 출력용 2GiB가 실제로 남아 있는지 확인한다. 새 host 배분도 이 여유를 먼저 제외한다. 입력 파일 크기의 고정 배수만으로 전체 실행 공간을 판단하지 않는다. 별도 서버로 적재하려면 생성된 `import.json`의 client 접속 설정을 사용하고 스키마를 먼저 준비한다. 비밀 credential은 Git 제외 출력에만 둔다.

## 적재·재개·측정

검색별 `elapsed_ns`는 SDK 요청 준비부터 응답의 건수·버전 확인까지 걸린 시간이다. 같은 이름의 반복 검색은 이 값으로 비교한다. `hits`는 반환한 행 수이며 `top_sha256`은 반환 순서대로 종류·키·점수 비트를 해시한 값이다. 해시는 응답시간 측정을 끝낸 뒤 계산한다.

`burnish-wiki-import import.json [stop-after-durable-pages]`는 SDK ingest를 사용한다. 원본 바이트 해시·서버 domain·사용자 session 이름으로 ingest ID를 만든다. 서버 receipt가 내구 진행의 유일한 소유자다. 재시작은 같은 파일의 received ordinal까지 스캔하고 나머지를 제출한다. 응답 유실은 실패를 보고한 뒤 같은 설정으로 재개한다. 임의 재시도 identity나 로컬 추정 진행으로 중복 쓰지 않는다. 같은 session의 동시 실행은 지원하지 않는다.

각 페이지는 요청 바이트 한도 안에서 채운다. capacity는 terminal 완료 통지를 기다린 뒤 같은 페이지를 다시 제출한다. 더 진행할 항목도 없는데 capacity가 반환되면 한도 불일치로 실패한다. sealed 세션도 결과와 검색을 다시 확인할 수 있다. `stop-after-durable-pages`는 중단/재개 시험용이며 제품 sleep/polling을 추가하지 않는다.

세 시간은 입력 해시를 확인한 뒤 SDK가 적재 세션을 열기 직전부터 잰다. `durable_ms`는 모든 항목의 내구 적용 성공까지, `first_search_ms`는 마지막 쓰기 버전을 포함하는 첫 쿼리에서 예상 건수를 확인할 때까지, `verified_ms`는 지정한 쿼리를 모두 확인할 때까지다. 재개 실행은 `resumed_items`와 함께 읽는다. 앞선 실행과 원본 변환에 든 시간은 별도로 기록한다.

적재 결과는 `result.json`·`execution.json`, `WIKI_VERIFY_VERSION`의 재시작 검색 결과는 `recovery-result.json`·`recovery-execution.json`에 기록한다. 재시작 검사가 최초 적재 수치를 덮어쓰지 않는다.

로컬 배포의 `12 GiB` memory / `1 GiB` 외부 도구 예산(`outside_memory_bytes`)은 16 GiB 호스트 시험 설정이다. 기동 전 최소 `2 GiB` 운영 여유를 먼저 확인한 뒤, 신규 배포에서는 `localFixture` 기본값과 입력 크기의 3배 중 큰 값을 `wal_disk_bytes`, `artifact_disk_bytes`, `read.runtime.files.disk`에 각각 선언하고, 제품의 `burnish serve <config> --admission-plan` 호스트 입장 검사를 통과해야 실행한다. `ingress.input_bytes`는 `max(64 KiB, max_line_bytes * 2)`의 2의 거듭제곱 올림으로 맞춰 항목을 자르지 않으며, 기본 힙 예산은 `localFixture` 값(`data 1 GiB`, `control 256 MiB`, `native 2 GiB`)을 따르고 `WIKI_DATA_HEAP_MIB`, `WIKI_CONTROL_HEAP_MIB`, `WIKI_NATIVE_HEAP_MIB` 환경 변수로 명시적으로 재지정할 수 있다(변경 시 `--admission-plan`으로 호스트 입장을 재검사한다).

재개 시 호스트 디스크 예산에는 이미 해당 배포 디렉터리가 점유한 공간도 포함하며, `WIKI_VERIFY_VERSION` 읽기 전용 복구 검증에서는 `2 GiB` 운영 여유만 확인한다. 오프라인 복구·집합 완료·공개 대기는 기본 최대 30분이며 `WIKI_DEADLINE_SECONDS`로 실행 한도를 지정한다. 이는 대용량 본문의 전체 작업·복구를 포함하는 시험 종료 상한이며 실제 완료 사건이 오면 즉시 끝난다.

`WIKI_SETTLE_PREFIX=1`과 `stop-after-pages`를 함께 쓰면 해당 입력 receipt 뒤 모든 수신 item의 terminal 성공을 기다리고, 마지막 write version의 `at_least` 검색에서 전체 문서 수를 확인한다. `stopped.json`의 `receipt_ms`, `terminal_ms`, `searchable_ms`는 서로 다른 완료 경계다. 세션은 seal하지 않아 이어서 적재할 수 있다. 이 검사는 prefix의 성공·검색 가능한 개수를 확인하며 전체 corpus의 관계·검색 oracle 검사를 대신하지 않는다. 비교용 고정 실행 파일은 `WIKI_SERVER_BINARY`로 지정한다. `WIKI_HOLD_AFTER_VERIFY=1`의 수동 보류 시간은 처리 시간으로 사용하지 않는다.

실행 종료 시 서버의 기존 진단 신호(`SIGUSR1`)로 `diagnostics.json`을 저장한다. 적재 도구의 `result.json`과 구분해 서버 CPU/RSS·Multi-Raft 카운터·힙 계수를 확인할 수 있다. 실패 실행에도 진단과 서버 로그를 남긴다.

재시작 검색 복원은 `WIKI_VERIFY_VERSION=<성공한 write version>`으로 측정한다. 같은 prepared 입력·배포를 사용하며 ingest begin/append/seal을 실행하지 않고 SDK `at_least` 검색과 기존 정답 검사를 수행한다. 각 검사 `elapsed_ms`에는 해당 버전 공개 대기가 포함된다. `recovery_search` 출력의 전체 시간은 SDK 연결 뒤 검사 시작부터이며 서버 기동 시간과 구분한다.

`execution.json`의 `verification_end_to_end_ms`는 서버 실행부터 마지막 SDK 정답 검사 완료까지이며 기동·입력 hash 확인도 포함한다. `end_to_end_ms`는 진단·서버 종료까지 포함한다. `WIKI_HOLD_AFTER_VERIFY=1`은 검사 뒤 서버를 유지해 백그라운드 출력과 Xcode 진단을 관측하는 시험 제어다. 완료 로그를 확인한 뒤 wrapper 프로세스에 `SIGUSR2`를 보내면 진단을 저장하고 종료한다. 이 보류 시간은 `verification_end_to_end_ms`에 들어가지 않는다.

CPU 실행 병렬도는 `WIKI_CPU_WORKERS`로 지정한다. 양의 정수만 허용하며, 변경 시 제품의 `--admission-plan`으로 전체 자원 예산을 다시 확인한다. 값은 배포의 `server.json`에 기록된다. 반복 비교에서는 입력·빌드·메모리 및 디스크 한도를 함께 고정한다.

기본값 `serial`은 페이지 하나의 내구 영수증을 받고 다음 페이지를 보낸다. `WIKI_APPEND_MODE=negotiated`는 여러 페이지를 미리 제출해 각 샤드가 다음 항목을 함께 처리할 수 있게 한다. 동시에 제출하는 페이지 수는 SDK와 서버가 허용하는 수 중 작은 값이다. 두 한도가 각각 16과 8이면 최대 8페이지다. 두 방식 모두 입력 순서와 페이지 내용을 보존하고, 마지막 페이지까지 내구 영수증을 확인한 뒤 세션을 봉인한다. `result.json`의 `append_window`는 실제 허용 폭이다. 같은 샤드 배치에서도 검색 준비에 쓸 수 있는 메모리에 따라 먼저 쓰기를 끝낸 뒤 검색을 기다리는 시간이 달라진다. 관련 성능 교훈은 [성능 교훈](../../docs/evidence/performance-lessons.md)을 참고한다.

전체 위키를 한 대에서 적재하면서 기사 색인 두 개를 병렬로 만드는 예다. 새 배포에서 종류별 해시 범위를 균등하게 나누며 생략한 종류는 샤드 하나를 사용한다. `WIKI_CPU_WORKERS`는 통합 워커 풀의 CPU 작업자 수다.

```sh
WIKI_SHARDS_BY_KIND='{"article":2}' WIKI_CPU_WORKERS=2 WIKI_APPEND_MODE=negotiated \
  node tools/wiki/run-local.mjs .work/wiki/prepared .work/wiki/two-article-shards
```

같은 저장소를 재개하면 저장한 배치를 사용한다. 샤드 수를 비교할 때는 각 실행에 새 디렉터리를 지정하고, `server.json`의 호스트 메모리·디스크 한도와 실제 입력 해시를 함께 대조한다.

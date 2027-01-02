# 선택형 CodeGraph 및 최소 소스 컨텍스트 (실험적)

MAGI-Sec은 [CodeGraph (colbymchenry/codegraph)](https://github.com/colbymchenry/codegraph)를
선택형 구조 탐색 도구로 사용할 수 있습니다. [MIT 라이선스](https://github.com/colbymchenry/codegraph/blob/main/LICENSE)의
별도 오픈소스 프로젝트이며, 로컬 심볼·호출 관계 인덱싱과 Codex 및
Claude Code 연동을 제공합니다. Python·Java 등 지원 언어와 설치
방법은 업스트림 문서를 확인하세요. MAGI-Sec은 해당 코드를 재배포하거나
런타임 의존성으로 추가하지 않습니다. 다른 코드 그래프 도구도 동일한
경로/줄 선택 형식을 사용하면 됩니다.

구조 탐색으로 읽어야 할 후보 파일과 심볼을 좁히고, 실제 소스 줄만
선택하면 매번 파일 전체를 읽는 데 드는 컨텍스트를 줄일 수 있습니다.
그러나 그래프의 누락·오래된 인덱스·동적 호출 분석 한계가 있으며,
그래프를 취약점 증거나 전체 커버리지로 간주하지 않습니다.
MAGI의 실제 토큰 소비, 비용, 후보 재현율은 아직 비교 평가하지
않았습니다. 아래의 소스·프롬프트 바이트 수는 토큰 수가 아닙니다.

## 1. 승인 범위를 먼저 확정

Linux 또는 macOS(실기 검증 대기)에서 [소스 스냅샷 가이드](source-snapshot.ko.md)에 따라
정확한 승인 파일 목록과 스코프, HMAC 키를 준비합니다. 아래 예시는
가이드의 합성 스냅샷을 이미 생성한 상태에서 저장소 루트에서 실행합니다.
실사용 시 별도 접근 제한을 적용한 개인 디렉터리(예시에서는
Git에 포함되지 않는 `runs/`)와 동일 키를 사용하세요.

```bash
umask 077
magi-sec source-graph-stage \
  --project-root examples/source-review/project \
  --scope examples/source-review/scope.json \
  --snapshot runs/source-snapshot.json \
  --output-dir runs/graph-source
```

스냅샷의 모든 승인 파일의 현재 바이트를 검증한 후 새 디렉터리에
그 파일만 복사합니다. 기존 경로는 덮어쓰지 않으며 Git 이력,
상위 디렉터리, 모델 응답은 복사하지 않습니다. 이미 승인한 일반
소스 파일에도 비밀이 들어 있을 수 있으므로 직접 검토해야 합니다.
복사본은 원본 소스를 포함하는 민감 자료입니다.

## 2. 선택적으로 구조 탐색

조직에서 검토·허가한 CodeGraph가 이미 설치되어 있고, 이 복사본만
읽을 수 있도록 운영자가 격리한 경우 **별도 로컬 세션**에서 실행합니다.
업스트림 설치 명령은 전역/프로젝트 설정을 변경할 수 있으므로
MAGI-Sec 하네스는 자동 설치, MCP 서버 등록, 권한 부여, 자동 인덱싱,
업데이트를 수행하지 않습니다. 도구가 필요하지만 설치되어 있지 않으면
[사용자 동의 기반 magi-setup](optional-tools.ko.md)으로 별도의
설치 계획을 확인하고 명시 승인한 뒤 설치할 수 있습니다.

```bash
(cd runs/graph-source && codegraph init --local-only)
(cd runs/graph-source && codegraph explore "record authorization policy")
```

`--local-only`는 업스트림의 인덱스 초기화 옵션이며 OS 격리 옵션이
아닙니다. CodeGraph 자체의 프로세스 권한, 저장 위치 및 네트워크
동작은 운영자가 별도로 통제하고 검토해야 합니다. 원본 저장소의
전체 인덱스나 다른 프로젝트의 공유 인덱스에 승인 범위 밖 자료가
포함되어 있다면 사용하지 마세요. 그래프 결과는 소스 및 경로를
포함할 수 있습니다. 원격 모델에 보내거나 로그로 공개하지 말고
필요한 좌표만 선택합니다. `.codegraph/`는 Git에 커밋하지 않습니다.

기존 Codex/Claude Code 프로젝트에서 `magi-discover`와
`magi-review`가 승인된 제한 인덱스를 사용하도록 안내할 수 있습니다.
이미 설치한 스킬은 설치 명령이 덮어쓰지 않습니다. 새 스킬을 사용하려면
기존 설치를 개인 위치에 백업하고 신뢰한 최신 체크아웃에서 명시적으로
재설치하세요. CodeGraph가 없어도 정확한 파일과 줄을 직접 선택하면 됩니다.

## 선택: 구문 기반 탐색 ast-grep

[ast-grep](https://github.com/ast-grep/ast-grep)은
[MIT 라이선스](https://github.com/ast-grep/ast-grep/blob/main/LICENSE)의
별도 오픈소스 AST(추상 구문 트리) 검색 도구입니다. CodeGraph가
심볼과 관계를 찾는 데 유용하다면 ast-grep은 정규식보다 코드 문법을
중심으로 관련 구문을 찾는 데 유용합니다. 조직에서 검토한 실행 파일이
이미 설치되어 있을 때만 승인된 개인 복사본에서 읽기 전용으로 사용하세요.
MAGI 하네스는 설치·실행·수정·MCP 등록을 자동화하지 않습니다.
필요한 경우 [별도 동의 기반 설치](optional-tools.ko.md)를 완료한 후 사용합니다.

합성 소스에서 반환 구문 위치를 선택하는 예시입니다.

```bash
(cd runs/graph-source && ast-grep run --lang python -p 'return $VALUE' --json src/example.py) > runs/ast-matches.json
magi-sec source-context \
  --project-root examples/source-review/project \
  --scope examples/source-review/scope.json \
  --snapshot runs/source-snapshot.json \
  --ast-grep-json runs/ast-matches.json \
  --output runs/ast-context.json
```

[JSON 결과 형식](https://ast-grep.github.io/guide/tools/json.html)의
상대 경로와 0부터 시작하는 줄/열을 MAGI의 1부터 시작하는 줄 범위로
변환합니다. 종료 열이 0이면 이전 줄까지 선택합니다. 최대 64 KiB,
1~64개 매치만 가져오고 경로와 줄 범위를 다시 스냅샷에서 검증합니다.
검색 결과의 원문, 메타변수와 주변 문장은 전송하지 않습니다. 스냅샷 밖 파일,
잘못된 좌표 또는 rewrite 필드가 들어간 결과는 거절합니다. 매치가 없는
경우 보안성 증명이 아니며 다른 범위를 직접 선택할 수 있습니다.
필요한 제어 흐름(예: 메서드 전체)은 다음 단계처럼 직접 줄 범위를
넓혀 별도 컨텍스트를 생성하세요. 검색 자체나 매치 수는 취약점 판정이
아닙니다. 원본 검색 결과도 민감 자료이며 실제 설치/실행 호환성은
아직 검증되지 않았습니다.

## 선택: Git 변경 줄 중심 탐색

기존 Git 비교 결과를 사용하려면 `source-context --git-diff`로 승인된
현재 스냅샷의 새 쪽 줄과 주변 문맥만 선택합니다. Git을 직접 실행하거나
삭제된 코드를 전달하지 않으며 항상 부분 탐색으로 표시합니다.
[Git 증분 탐색 가이드](git-diff-review.ko.md)를 참고하세요.

## 선택: 변경 코드의 호출·참조 관계 확장

승인된 CodeGraph 인덱스에서 얻은 호출자/피호출자 등 관계를 경로와
줄 좌표만 가진 `magi-source-relations/1`로 정리한 경우
`source-context --git-diff ... --relations ...`로 기존 변경 범위와
결합할 수 있습니다. Light/Deep 기본 깊이 및 검토 예산에 따라
추가 관계를 제한합니다. CodeGraph 네이티브 응답의 자동 가져오기,
관계 자체의 검증 또는 인덱싱은 수행하지 않습니다.
[관계 기반 증분 탐색 가이드](source-relations.ko.md)

## 3. 실제 줄 범위로 컨텍스트 생성

그래프의 텍스트 전체는 전달하지 않습니다. 원본 스냅샷에 대해
선택 좌표를 확인하고, 필요한 주변 제어 흐름을 함께 선택하세요.

```bash
magi-sec source-context \
  --project-root examples/source-review/project \
  --scope examples/source-review/scope.json \
  --snapshot runs/source-snapshot.json \
  --range src/example.py:4-6 \
  --range src/example.py:9-11 \
  --output runs/discovery-context.json
```

또는 `--selection runs/selection.json`에 아래와 같은 중립 형식을
전달할 수 있습니다(`--range`와 동시 사용 불가).

```json
{
  "schema_version": "magi-source-selection/1",
  "ranges": [
    {"path": "src/example.py", "start_line": 4, "end_line": 6},
    {"path": "src/example.py", "start_line": 9, "end_line": 11}
  ]
}
```

선택 밖 파일이나 존재하지 않는 줄은 거절합니다. 겹치거나 인접한
구간을 병합하며 선택은 최대 64개 구간·총 1,000줄, 기본 16 KiB
원본 바이트입니다(`--max-bytes`, 최대 32 KiB). 직렬화된 문서는
최대 64 KiB입니다. 한도를 초과하면 조용히 잘라내지 않고 실패합니다.
매번 승인된 모든 원본 파일을 재검증하되, AI에 제공할 텍스트는
선택한 줄만 저장합니다. 결과는 일반 스냅샷과 달리 **원문이 포함된**
개인 HMAC 봉인 파일입니다. 키를 가진 운영자만 변경할 수 있도록
키와 파일을 관리하고, 그 자체를 암호화라고 오해하지 마세요.

## 4. 전송 예정 확인 및 명시 승인

```bash
magi-sec source-discover-run \
  --context runs/discovery-context.json --client codex --dry-run
```

`snapshot_bytes`, `selected_bytes`, `selected_lines`, `prompt_bytes`와
`context_hmac_sha256`을 보여 줍니다. 모델·프로세스는 실행하지 않으며
소스 본문을 stdout에 표시하지 않습니다. 개인 컨텍스트를 직접
검토하여 비밀·개인정보·회사 코드 반출 정책을 확인하세요.

실제 실행은 [기존 격리 실행기의 요건](automated-review.md)
(Linux bubblewrap, 신뢰하는 네이티브 실행 파일, 승인된 API 자격증명)을
충족하고 조직 정책상 모델 제공자 전송을 승인한 경우에만 수행합니다.
아래 EXACT_CONTEXT_SEAL은 앞서 표시된 정확한 HMAC 값으로 교체합니다.

```bash
magi-sec source-discover-run \
  --context runs/discovery-context.json --client codex \
  --allow-provider-transfer --approved-context EXACT_CONTEXT_SEAL \
  --timeout 120 --output runs/proposals.json
```

Claude Code는 `--client claude`로 선택합니다. 필요한 경우
`--model`, `--codex-bin` 또는 `--claude-bin`을 지정합니다.
한 번에 탐색 모델 세션 한 개만 실행하고 probe와 실행을 포함한
시간 한도를 적용합니다. 자동 세션은 CodeGraph/MCP나 원본 소스
파일시스템에 접근하지 않으며, 승인한 동결 컨텍스트만 전달합니다.
현재 소스가 이후 바뀌어도 전송할 내용은 승인 시점의 봉인본이며,
다음 단계에서 원본을 다시 확인합니다.

결과는 기존 `magi-source-candidates/1` 후보 형식입니다.
선택 줄 밖 위치, 임의 필드, 검증 주장 또는 잘못된 형식이 있으면
전체 응답을 거절합니다. 일부 줄만 선택했으면 COMPLETED 응답도
PARTIAL로 기록합니다. 정상 전체 선택은 종료 코드 0, 유효한
PARTIAL/FAILED 후보 문서나 모델 실행/응답 실패는 3, 입력·승인
실패는 2입니다. 실행 실패 또는 잘못된 응답은 후보 파일을 생성하지
않습니다. 완료는 전체 보안 커버리지나 안전성 증명이 아닙니다.

## 5. 기존 MAGI 평가로 연결

```bash
magi-sec assessment-prepare --tool source-review \
  --assessment-id synthetic-source --round-id round-1 --source-id ai-source \
  --input runs/proposals.json \
  --scope examples/source-review/scope.json \
  --source-snapshot runs/source-snapshot.json \
  --snapshot-root examples/source-review/project \
  --engine-version approved-model --rules-version checklist-1 \
  --observed-at 2026-01-01T00:00:00Z --output-dir runs/source-assessment
```

실제 사용에서는 엔진 버전과 관찰 시각을 실제 값으로 바꾸고
동일 스냅샷·컨텍스트·후보 파일을 개인 보관하세요. 해당 위치를
다시 검증하고 [기존 독립 리뷰](source-discovery.ko.md#4-독립-리뷰-세션에-전달하고-결과-수집)로
연결합니다. [승인된 소스 기반 3인 자동 리뷰](source-context-review.ko.md)는
같은 스냅샷과 후보 위치에 해당하는 봉인 컨텍스트를 세 자동 리뷰
세션에 전달할 수 있습니다. 미지정 시 기존 메타데이터 방식이 유지됩니다.
탐색 결과는 투표가 아니며 모델 다수결만으로 취약점을 확정하지
않습니다. 원본 소스, 복사본, 인덱스, 컨텍스트 및 후보는 모두 조직
보안 정책에 따라 보관·폐기합니다.

현재 합성 테스트는 스냅샷 검증, 범위 제한, 승인, 두 클라이언트의
구조화 응답 계약을 검증합니다. 실제 CodeGraph 실행, 제공자 추론,
토큰 절감 및 취약점 탐지 품질은 별도 실사용 검증이 필요합니다.

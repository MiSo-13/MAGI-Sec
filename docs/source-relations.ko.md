# 변경 코드와 관련 코드의 그래프 기반 증분 탐색

MAGI-Sec의 `source-context --git-diff --relations`는 변경된 현재
코드와 관련된 호출자·피호출자·import·참조 코드의 좌표를 **검토 힌트**로
받아 기존 개인 소스 컨텍스트에 추가합니다. 전체 저장소를 모델에
보내지 않고, 변경 코드와 관련된 범위만 읽히는 방법입니다.

CodeGraph는 선택 도구입니다. 이 명령은 CodeGraph, ast-grep, Git,
스캐너나 AI를 실행하거나 설치하지 않습니다. CodeGraph 자체의 네이티브
응답 또는 MCP 통신을 직접 가져오는 기능이 아니라, 운영자가 승인한
그래프 쿼리 결과에서 정확한 좌표를 선택해 사용하는 중립 입력 방식입니다.
실제 호출 관계의 정확성 및 누락 없는 분석을 보장하지 않습니다.

## 1. 승인된 스냅샷과 Git 패치 준비

[Git 변경 줄 중심 탐색](git-diff-review.ko.md)의 단계에 따라 승인된
현재 소스 파일을 스냅샷에 포함하고, 운영자가 별도로 생성한 Git
zero-context patch를 준비합니다. 관련 코드를 선택할 때에는 미리
승인된 스냅샷 파일만 사용합니다.

이미 승인된 CodeGraph 인덱스가 있다면
[선택형 CodeGraph 가이드](codegraph.ko.md)에 따라 그 스냅샷의 개인
복사본만 대상으로 필요한 호출 관계를 조회합니다. 현재 스냅샷과
일치하지 않는 오래된 인덱스 결과는 사용하지 마세요.
ast-grep 또는 직접 확인한 코드 좌표를 같은 형식으로 입력할 수도
있습니다. 관계 정보가 없으면 `--relations` 옵션을 생략하는 것이
기본 경로입니다. 설치가 필요하면 `magi-setup`의 별도 동의를 받습니다.

## 2. 관계 힌트 파일 만들기

다음 JSON은 **형식 예시**입니다. 실제 승인한 스냅샷의
`snapshot_hmac_sha256`과, 그래프 결과 또는 직접 확인에서 얻은 상대
경로 및 정확한 줄 번호로 바꾸세요. 근거 없는 관계를 만들어 넣지
마세요. JSON에는 소스 원문, 심볼 검색 명령, 자격증명 또는 취약점
판정을 넣지 않습니다.

```json
{
  "schema_version": "magi-source-relations/1",
  "snapshot_hmac_sha256": "ACTUAL_SNAPSHOT_HMAC",
  "origin": "codegraph",
  "edges": [
    {
      "kind": "CALL",
      "source": {
        "path": "src/api/controller.py",
        "start_line": 10,
        "end_line": 20
      },
      "target": {
        "path": "src/service/authorization.py",
        "start_line": 35,
        "end_line": 42
      }
    }
  ]
}
```

- `origin`: codegraph, ast-grep, manual, other 중 하나. 제공자가
  선언하는 탐색 힌트 출처일 뿐 실제 도구 출력을 인증하지 않습니다.
- `kind`: CALL, IMPORT, REFERENCE 중 하나. 방향은 source → target
  으로 기록하지만 선택은 호출자와 피호출자 등 양방향으로 탐색합니다.
- 모든 endpoint는 현재 스냅샷 내 정규 상대 경로와 1부터 시작하는
  실제 줄 범위입니다. 중간 연결에서 같은 심볼을 표현하려면 정확히
  같은 경로·시작·끝 좌표를 재사용하세요. 부분적으로 겹치는 그래프
  endpoint를 자동으로 같은 심볼로 추론하지 않습니다.
- 64 KiB 이하 JSON, 최대 256개 edge. 중복된 동일 edge, 자기 연결,
  부가 필드, 오래된 스냅샷 식별자, 범위 밖 경로나 줄은 거절합니다.
  변경 코드와 연결되지 않는 edge도 예외 없이 검증합니다.

## 3. 제한된 관계 확장 실행

```bash
PROJECT=/path/to/approved-project
PRIVATE="$HOME/magi-private"

magi-sec source-context \
  --project-root "$PROJECT" \
  --scope "$PRIVATE/scopes/source.json" \
  --snapshot "$PRIVATE/runs/current-snapshot.json" \
  --git-diff "$PRIVATE/runs/change.diff" \
  --relations "$PRIVATE/runs/relations.json" \
  --mode light \
  --output "$PRIVATE/runs/related-context.json"
```

먼저 기존 Git 패치에 있는 현재 추가/변경 줄을 스냅샷 바이트와
검증하고 주변 줄을 포함한 기본 컨텍스트를 구성합니다. 그 범위에
겹치는 관계 endpoint를 시작점으로 사용합니다. 넓이 우선으로
연결을 따라가며, 같은 hop에서는 상대 경로와 좌표순으로 결정합니다.
기본 변경 줄 컨텍스트는 절대 희생하지 않습니다. 추가 범위가 예산을
초과하면 해당 범위는 누락으로 기록하며 그 endpoint를 경유해 더 먼
범위까지 확장하지 않습니다.

| 설정 | Light / 모드 미지정* | Deep |
| --- | --- | --- |
| 관계 탐색 깊이 | 1 hop | 2 hop |
| 추가 범위 최대 | 8 | 24 |
| 소스 바이트 예산 (모드 적용) | 8 KiB | 32 KiB |

*모드 미지정 시 기존 소스 바이트 기본값(16 KiB)을 유지합니다.
사용자 정의 프로필은 base_mode의 관계 깊이/개수 기본값을 따르고
프로필의 `source_bytes`, `diff_lines`를 적용합니다. 명시 옵션으로
`--relation-depth 1~3`, `--max-related-ranges 1~32`,
`--max-bytes`, `--surrounding-lines`를 조절할 수 있습니다. 기존 최대
64개 범위·1,000줄·32 KiB 원문·64 KiB 직렬화 상한은 유지합니다.

### 결과 해석

요약은 기존 변경 줄 집계와 함께 `relation_counts`, `base_selected_bytes`,
`related_selected_bytes`, 관계 입력 HMAC, 사용 예산 및 경고를 표시합니다.
소스·경로·그래프 원문은 stdout에 출력하지 않습니다.

| 필드 | 의미 |
| --- | --- |
| seed_nodes | 기본 변경 컨텍스트와 겹치는 그래프 endpoint 개수 |
| related_ranges_added | 실제로 추가한 관계 endpoint 범위 개수 (병합 전) |
| already_covered_nodes | 기존 선택에 이미 전체 포함된 도달 endpoint |
| skipped_range_limit_nodes | 추가 범위 수 제한으로 제외 |
| skipped_context_budget_nodes | 기존 범위·줄·바이트·문서 예산으로 제외 |
| depth_boundary_nodes | 탐색 마지막 hop에서 더 탐색할 수 있었던 미방문 바로 이웃 |
| unreached_nodes | 그래프에서 방문하지 않은 endpoint (연결되지 않은 범위나 제한으로 제외된 더 먼 범위 포함) |

정상적으로 분리된 그래프 부분이 미도달인 것은 그 자체로 별도 오류가
아닙니다. 그러나 관계 시작점이 없거나, 범위 수·컨텍스트 예산·탐색
깊이 때문에 도달 가능한 관련 범위를 제외하면 `relation_warnings=true`,
종료 코드 3으로 기록합니다. 기존 Git 패치에서 누락/삭제 경고가 있어도
코드 3입니다. 생성된 파일은 사용할 수 있지만 부분 탐색임을 명시하고
`context_written`을 확인하세요. 검토할 변경 줄이 없으면 파일을 만들지
않습니다. 잘못된 힌트, 소스 변경, 기본 diff 컨텍스트 예산 초과 등은
코드 2이며 기존 출력은 덮어쓰지 않습니다. 관계 그래프가 비어 있거나
시작점이 없으면 기존 변경 컨텍스트만 유지합니다.

## 4. 검토에 연결

원래 `magi-source-context/1` 봉인 형식이 유지되므로 기존 탐색
명령과 호환됩니다.

```bash
magi-sec source-discover-run \
  --context "$PRIVATE/runs/related-context.json" \
  --client codex --dry-run
```

Claude 사용자는 `--client claude`를 선택합니다. 정확한 컨텍스트
내용·HMAC과 외부 전송을 별도로 승인해야 실제 호출할 수 있습니다.
원하는 앵커 후보를 기존 평가에 준비한 뒤
`assessment-run --candidate ... --source-context ... --source-location ... --dry-run`
으로 같은 컨텍스트를 세 독립 역할에 전달할 계획을 확인할 수도
있습니다. 후보의 정확한 경로와 줄 범위가 컨텍스트에 포함되어야 합니다.
여러 후보를 한 번에 검토할 때는 `source-review-plan --relations`를
사용해 같은 관계 입력을 후보별 문맥에 반영할 수 있습니다. 모든
선택 후보의 기본 세 역할 프롬프트 예산을 먼저 예약하고 남은 예산
안에서만 추가 범위를 선택합니다. v2 계획에 관계 경고와 집계가
함께 봉인됩니다. [후보별 일괄 리뷰](source-review-plan.ko.md)

그래프는 탐색 힌트이지 검증된 증거·데이터 흐름·취약점 판정이
아닙니다. 관련 코드가 변경으로부터 연결되지 않거나 동적 호출이
누락될 수 있고, 그래프 결과 또한 공격자나 모델이 조작할 수 있습니다.
스냅샷 식별자가 일치해도 그래프 관계 자체를 인증하지 않습니다.
범위 밖 소스, 원본 전체 저장소 또는 미승인 그래프 쿼리는 허용하지
않습니다. AI 탐색 결과는 항상 PARTIAL이며 이전 투표는 재사용하지
않습니다. 단일 `source-context` 관계 힌트 출처와 누락 집계는 생성 요약에
기록하므로 필요한 경우 개인용 디렉터리에 보관하세요. v2 배치
리뷰 계획은 해당 집계를 계획과 결과에 봉인합니다.

## 5. 합성 코드 입력 크기 측정

6개 파일, 각각 100줄인 합성 소스에서 한 줄 변경 및 3개 관련 범위를
제공하고 주변 문맥을 0줄로 고정한 실제 로컬 애플리케이션 측정입니다.

| 선택 | 소스 줄 | 소스 바이트 | 탐색 프롬프트 바이트 |
| --- | ---: | ---: | ---: |
| 전체 선택 | 600 | 9,800 | 11,757 |
| 변경 줄만 | 1 | 13 | 1,032 |
| 관계 1 hop 포함 | 7 | 109 | 1,267 |
| 관계 2 hop 포함 | 10 | 169 | 1,401 |

2 hop의 관련 문맥은 전체 선택 대비 애플리케이션 프롬프트가 약
88.1% 작았고, 변경 줄만 선택한 경우보다 관련 정보가 추가됐습니다.
이 값은 한 합성 예제의 실제 바이트 수이며 모델 토큰 수, 과금,
탐지율, 실제 CodeGraph 실행 결과가 아닙니다. 전체 선택과 증분
탐색의 후보 재현율·실사용 비용 검증이 따로 필요합니다.

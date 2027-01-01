# Git 변경 코드 중심의 증분 보안 탐색

`source-context --git-diff`는 승인된 Git 프로젝트의 변경된 코드만
선택하여 기존 MAGI 소스 탐색 흐름에 연결합니다. Git 전체 저장소를
매번 AI에 읽히는 대신 변경된 줄과 필요한 주변 문맥을 제한된 크기로
묶는 방식입니다. Git diff는 **선택 힌트**이며 보안 판정이나 검증된
변경 이력은 아닙니다.

이 명령은 Git 프로세스, 체크아웃, 패치 적용, 스캐너, AI 제공자를
직접 실행하지 않습니다. 별도 Git 라이브러리나 설치가 필요하지
않습니다. 최초 점검, 변경되지 않은 취약점 탐색, 권한/의존성/설정의
간접 효과를 검토하기 위한 전체 평가도 계속 수행하세요.

## 1. 비교 기준과 승인 범위 확정

운영자가 승인한 신뢰 가능한 로컬 Git 프로젝트에서 직접 변경
내역을 확인합니다. `BASE`는 회사 정책에 따라 선정한 비교 기준
커밋 SHA입니다. 예를 들어 PR의 검토 대상 브랜치 기준 커밋을
사용할 수 있습니다. 경로와 SHA는 실사용 값으로 바꾸세요.

```bash
PROJECT=/path/to/approved-project
PRIVATE="$HOME/magi-private"
BASE=approved_base_commit_sha

umask 077
mkdir -p "$PRIVATE/runs"

git -C "$PROJECT" diff --name-status --no-renames "$BASE" --
```

다음 명령은 기준 커밋과 현재 **추적되는 작업 트리**의 차이를
기록합니다(스테이지된 변경과 추적 파일의 작업 트리 변경 포함).
추적되지 않은 파일은 자동 포함되지 않습니다. 필요한 파일은
별도의 명시 승인된 소스 선택으로 검토하세요. 신뢰 가능한 로컬
저장소에서만 Git을 실행하고, 외부 diff/textconv는 사용하지 않습니다.

```bash
git -C "$PROJECT" diff \
  --no-ext-diff --no-textconv --no-color --no-renames \
  --unified=0 --inter-hunk-context=0 \
  --src-prefix=a/ --dst-prefix=b/ --submodule=short \
  "$BASE" -- > "$PRIVATE/runs/change.diff"
```

기준과 대상 커밋을 모두 명시한 diff도 가능하지만, 현재 작업 트리의
파일이 diff의 새 쪽 바이트와 일치해야 합니다. 원본 패치에는 삭제된
코드, 내부 파일명, 비밀 정보가 포함될 수 있어 외부로 보내거나 Git에
커밋해서는 안 됩니다. 범위가 너무 크면 승인된 경로에 한해 나눠서
생성한 뒤 별도로 처리합니다.

변경 파일 목록을 검토하고 기존 [소스 스냅샷](source-snapshot.ko.md)
명령으로 현재 승인된 정확한 파일을 선택합니다. 변경이 없는 파일도
필요한 검토 범위라면 포함할 수 있습니다. 기존 봉인 파일이 이전
리비전이라면 덮어쓰지 말고 새 스냅샷을 생성하세요. 기존 키를
안전하게 `MAGI_EVIDENCE_HMAC_KEY`에 주입한 상태에서 실행합니다.

```bash
magi-sec source-snapshot \
  --project-root "$PROJECT" \
  --scope "$PRIVATE/scopes/source.json" \
  --file src/api/handler.py \
  --file src/service/authorization.py \
  --output "$PRIVATE/runs/current-snapshot.json"
```

diff의 파일명으로 임의의 파일을 읽거나 스코프를 확장하지
않습니다. 승인된 스냅샷 파일 목록이 판단 기준입니다.

## 2. 변경된 줄 컨텍스트 생성

```bash
magi-sec source-context \
  --project-root "$PROJECT" \
  --scope "$PRIVATE/scopes/source.json" \
  --snapshot "$PRIVATE/runs/current-snapshot.json" \
  --git-diff "$PRIVATE/runs/change.diff" \
  --surrounding-lines 3 \
  --max-bytes 16384 \
  --output "$PRIVATE/runs/incremental-context.json"
```

- 변경된 새 쪽 줄과 좌우 주변 문맥(기본 3줄, 최대 50줄)을 선택합니다.
  겹치거나 인접한 범위는 기존 컨텍스트 로직으로 병합합니다.
- 새 코드 줄은 현재 승인된 파일 바이트와 정확히 일치해야 합니다.
  스냅샷에 있는 모든 파일은 기존의 descriptor-relative 읽기
  경계와 HMAC으로 다시 검증합니다. 필요한 원문은 검증된 현재
  파일에서만 가져오고, 패치 텍스트 자체를 제공하지 않습니다.
- 삭제만 있는 hunk는 남아 있는 인접 줄을 선택하고 경고를 기록합니다.
  삭제된 원문 자체는 리뷰 컨텍스트에 포함하지 않으며, 현 파일에
  남은 줄이 없으면 전달할 컨텍스트가 없습니다.
- 삭제 파일, 바이너리·파일 모드만 변경된 파일, 비정규 파일 유형,
  승인 범위/스냅샷 밖 파일, 빈 파일은 집계하고 임의로 읽지 않습니다.
  파일 모드와 코드가 동시에 바뀐 경우 코드 부분만 처리하며 경고를
  남깁니다.
- 표준 Git zero-context patch 형식을 지원합니다. rename/copy 감지,
  combined diff, binary patch 본문, nonzero-context hunk 및 잘못된
  경로·줄 수·중복/겹친 hunk는 거절합니다. 이름의 공백, UTF-8,
  Git C 스타일 octal quoting, CRLF, 마지막 개행이 없는 줄을 처리합니다.
  CR-only 줄 구분이나 현재 파일과 줄 끝이 달라지는 경우는 거절합니다.
- 패치 최대 2 MiB, 256개 파일 섹션, 1,024개 hunk. 선택된 구간은
  병합 전 최대 64개, 병합 후 최대 1,000줄, 기본 16 KiB(최대 32 KiB)
  원문 및 기존 컨텍스트 문서 크기 제한을 적용합니다. 한도 초과는
  자동 잘림이 아닌 오류입니다. 새 출력 경로를 사용하세요.

요약에서 `snapshot_bytes`, `selected_bytes`, `selected_lines`,
`diff_counts`를 확인합니다. 누락 항목과 삭제 전용 hunk는 별도 집계합니다.
`diff_hmac_sha256`은 운영자가 제공한 패치의 로컬 키 기반 식별일
뿐 Git 이력/기준 리비전/삭제 전 원문을 검증하지 않습니다. 이 요약은
필요한 경우 개인 저장소에 별도로 보관하세요. 봉인된 컨텍스트 파일은
원래 `magi-source-context/1` 형식을 유지합니다.

| 종료 코드 | 의미 |
| --- | --- |
| 0 | 선택한 현재 코드 컨텍스트 생성, 누락/삭제 전용/모드 변경 경고 없음. 여전히 부분 탐색입니다. |
| 2 | 잘못된 패치, 스냅샷 변경, 한도 초과, 파일 충돌 등. 기존 출력은 덮어쓰지 않습니다. |
| 3 | 검토 가능한 일부 구간만 생성하고 누락/삭제 경고가 있거나, 선택할 현재 줄이 없어 컨텍스트를 생성하지 않음. |

코드 3이면 `context_written`을 먼저 확인하세요. 빈 diff 또는 승인
범위에 검토 가능한 변경이 없을 때는 파일을 만들지 않습니다.
`complete_selection`은 항상 false이며 `coverage`는 NOT_ATTESTED입니다.
이는 전체 스냅샷을 선택한 경우에도 동일합니다.

## 3. AI 전송 예정 확인과 기존 3개 에이전트 검증

컨텍스트가 생성된 경우 Codex 또는 Claude Code 중 필요한 클라이언트를
선택하여 기존 [자동 소스 탐색](codegraph.ko.md#4-전송-예정-확인-및-명시-승인)
명령을 사용합니다.

```bash
magi-sec source-discover-run \
  --context "$PRIVATE/runs/incremental-context.json" \
  --client codex --dry-run
```

전송 전에 `prompt_bytes`와 개인 컨텍스트 내용을 검토합니다.
실제 제공자 전송은 기존 `--allow-provider-transfer` 및 정확한
`--approved-context` 봉인 승인 이후에만 가능합니다. 증분 탐색에서
모델이 COMPLETED라고 응답해도 기존 정규화가 PARTIAL로 기록합니다.
이후 후보를 동일한 현재 스냅샷에 연결하고 [MAGI 독립 리뷰](source-review-plan.ko.md)
과정을 통해 세 참가자의 판단을 수집합니다.

이 기능은 이전 투표를 재사용하지 않고 기존 보안 결과를 삭제하지
않습니다. 기존 도구 스캔 결과 및 전체 평가를 대체하지 않으며,
사라진 후보를 해결 상태로 처리하지 않습니다. 과거 평가와 비교할
때는 [assessment-compare](assessment-retest.md)의 기존 범위와
비교 가능성 판단을 유지해야 합니다.

## 4. 입력 크기 예시 (합성 코드 로컬 측정)

500줄, 5,000바이트 파일의 가운데 한 줄 변경에 대해 주변 3줄씩
선택하여 동일한 소스 탐색 프롬프트 빌더를 사용했습니다.

| 항목 | 전체 파일 선택 | Git 변경 선택 |
| --- | ---: | ---: |
| 원본 줄 수 | 500 | 7 |
| 전달할 소스 바이트 | 5,000 | 70 |
| 애플리케이션 프롬프트 바이트 | 6,521 | 1,101 |

원본 코드량은 98.6%, 프롬프트 바이트는 약 83.1% 감소했습니다.
이는 한 합성 파일의 실제 로컬 바이트 측정이지 실제 AI 토큰,
과금, 탐지 정확도 또는 실행 시간 측정이 아닙니다. 해당 값은
변경 크기·컨텍스트 설정·모델에 따라 달라집니다. 범위를 지나치게
줄이면 권한 처리, 호출 경로, 간접 영향을 놓칠 수 있으므로 필요 시
더 넓은 [선택형 CodeGraph 탐색](codegraph.ko.md), 직접 범위 선택
또는 전체 점검을 별도로 진행하세요.

## 5. 이전 스냅샷과 Git 리비전 확인

`source-snapshot-compare`로 이전·현재 선택 파일의 봉인된
메타데이터를 비교하고 다음 문맥 선택에 참고할 수 있습니다.
`assessment-revision-check`는 원래 소스 리뷰 보고서와 스냅샷을
연결하고 현재 선택 파일 바이트와 명시한 Git HEAD의 blob을 비교합니다.
두 명령은 diff 기준 이력, 전체 작업 트리 또는 과거 투표 재사용을
인증하지 않습니다. [리비전 확인 가이드](assessment-revision.ko.md)

## 6. 관련 코드까지 확장

동일한 현재 스냅샷에 연결된 승인된 호출·참조 좌표 힌트가 있다면
`--relations`를 추가해 변경 코드의 관련 문맥을 계획할 수 있습니다.
원래 diff 범위를 보존하고 한도에 걸린 추가 범위를 명시적으로
제외합니다. [관계 기반 증분 탐색 가이드](source-relations.ko.md)

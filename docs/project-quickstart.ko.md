# 처음 사용하는 사람을 위한 실전 가이드

MAGI-Sec은 AI 보안 점검을 관리하는 **하네스**입니다. 스캐너처럼
무조건 모든 파일이나 서비스를 검사하는 도구가 아닙니다. 기존 스캐너
결과 또는 AI가 찾은 후보를 준비하고, 같은 후보를 세 역할이 독립적으로
검토한 뒤 근거와 상태를 종합합니다.

## 1. 무엇부터 시작할까?

| 현재 상황 | 시작 방법 |
| --- | --- |
| 하네스가 처음이고 프로젝트가 없음 | [README의 합성 예제](../README.ko.md#빠른-시작) |
| Semgrep, Nuclei 등 기존 결과가 있음 | 아래 2~3단계에서 입력 준비 |
| 스캐너 없이 소스 코드를 검토하고 싶음 | [AI 소스 탐색](source-discovery.ko.md)으로 후보 생성 |
| Codex/Claude에게 단계별 안내를 맡기고 싶음 | [magi-assess 코디네이터](assessment-coordinator.ko.md) |
| 이전 점검과 비교하고 싶음 | [재검증](assessment-retest.md) |

[설치 방법](../README.ko.md#빠른-시작)에 따라 Python 3.12 이상
가상환경에 MAGI-Sec을 설치합니다. 아래 명령은 POSIX 셸 예제입니다.
Windows에서는 [WSL2 없이 PowerShell로 시작하기](platforms.ko.md#windows에서-첫-점검-wsl2-없이)를
참고하세요.

AI 클라이언트를 이미 사용한다면 점검할 프로젝트에 스킬을 설치합니다.
MAGI-Sec을 설치한 가상환경에서 프로젝트 경로를 지정하세요.

```bash
magi-sec install-skill --project /path/to/approved-project --client codex --skill all
```

Claude Code는 `--client claude`, 둘 다 사용하려면 `--client both`를
선택합니다. 스킬은 MAGI-Sec 저장소가 아니라 점검할 프로젝트에 설치됩니다.
프로젝트를 열어 승인된 범위에서 `magi-assess`로 Light 점검을 요청하세요.
수동 독립 세션을 기본 시작 방법으로 권장합니다. 별도 자동 실행 환경,
기업 정책 파일, CodeGraph, ast-grep 또는 두 종류의 AI 클라이언트는 필요하지 않습니다.

점검 결과가 어떻게 합쳐지는지도 보려면 MAGI-Sec 저장소에서 예제
판정 파일을 수집해 보세요.

```bash
magi-sec review --request examples/manual-review/request.json \
  --analyzer examples/manual-review/analyzer.json \
  --verifier examples/manual-review/verifier.json \
  --auditor examples/manual-review/auditor.json
```

예제의 판정은 사람이 작성한 합성 데이터입니다. 양성 2표와 기권
1표지만 검증된 근거가 없어 `decision.status`는 POTENTIAL입니다.
`decision.votes`에서 표 수를 확인할 수 있습니다. 실제 AI나 스캐너를
실행하지 않아도 이 차이를 확인할 수 있습니다.

## 2. 실제 프로젝트의 입력 준비

기존 Semgrep 결과 하나를 예로 들어 보겠습니다.

- 점검할 프로젝트와 허용된 경로를 정합니다. [범위 JSON 예제](../examples/scanner-import/semgrep-scope.json)의 `scope_id`, `authorization_ref`, `assets`를 실제 승인 범위에 맞춰 작성합니다.
- 실제 도구의 결과 JSON, 엔진 및 규칙 버전, 점검 시각을 준비합니다. 도구별 입력은 [스캐너 명세](scanner-import.md)를 참고합니다.
- 평가 전용 32바이트 키(64자리 16진수)를 비밀 저장소에서 `MAGI_EVIDENCE_HMAC_KEY` 환경 변수로 불러옵니다. 이것은 후보 ID 및 결과 무결성 확인용이며 AI API 키와 다릅니다. 동일 프로젝트의 재검증에는 같은 키를 유지합니다.

개인 전용 입력·출력 디렉터리를 Git 저장소 밖에 두세요. README의
일회용 키 생성 예시는 합성 데모에 적합합니다. 실제 평가 키나
원본 보고서, 소스 문맥은 커밋하지 않습니다.

## 3. 점검 준비와 계획 미리보기

아래 경로·버전·시각은 예시입니다. 실제 승인된 파일과 값으로
바꿔야 하며 출력 디렉터리는 아직 없어야 합니다.

```bash
umask 077
mkdir -p "$HOME/magi-private/runs"
RUN="$HOME/magi-private/runs/backend-round-01"

magi-sec assessment-start --tool semgrep \
  --assessment-id backend-review --round-id round-01 \
  --source-id backend-sast \
  --input "$HOME/magi-private/reports/semgrep.json" \
  --scope "$HOME/magi-private/scopes/source.json" \
  --engine-version 1.100.0 --rules-version approved-rules-revision \
  --observed-at 2026-01-01T00:00:00Z \
  --output-dir "$RUN" --mode light --client codex
```

이 명령은 후보와 리뷰 요청을 준비하고 검토 계획을 출력합니다.
AI 호출이나 스캔을 하지 않습니다. 스캐너 여러 개를 함께 쓰는 경우
[계획 파일 방식](assessment-workflow.md), 소스 후보는
[AI 제안 가져오기](source-discovery.ko.md)를 사용합니다.

| 출력 | 확인할 내용 |
| --- | --- |
| `candidate_count`, `sources` | 준비된 후보 수와 입력별 상태 |
| `preview.candidate_ids`, `preview.planned_sessions` | 실제 검토할 후보와 세션 수 |
| `preview.prompt_workload` | AI별 프롬프트 바이트, 크기 제한 초과 역할 |
| `has_warnings`, `next_action` | 입력 경고 및 다음 확인 사항 |

이미 준비했다면 다시 생성하지 말고 계획만 수정해 미리봅니다.

```bash
magi-sec assessment-run --run-dir "$RUN" --mode light --client codex --dry-run
```

- `--mode deep`: 모든 후보를 검토하도록 계획합니다(기본 예산 초과 시 거절).
- `--candidate EXACT_CANDIDATE_ID`: `manifest.json`의 실제 후보 ID를 지정합니다.
- `--client claude` 또는 `--client codex --auditor claude`: 단일 또는 혼합 클라이언트 구성입니다.
- `--profile /path/to/profile.json`: [사용자 정의 설정](custom-profile.ko.md)을 사용합니다.

작업량 미리보기는 실제 토큰 수나 결제 금액을 측정하지 않습니다.

## 4. 독립 검토 실행 방법 선택

| 사용 환경 | 권장 경로 |
| --- | --- |
| 기존 Codex/Claude 구독이나 로그인 사용 | 수동 독립 검토 |
| 네이티브 Windows 또는 macOS | 수동 독립 검토 (자동 실행 미지원) |
| 격리 조건을 충족하는 Linux 환경과 별도 API 인증 | 실험적 자동 검토 |

스킬 설치나 `assessment-start`는 세 AI 세션을 자동 시작하지 않습니다.
실제 클라이언트 스킬 발견·호출은 아직 출시 전 검증 대상입니다.

### 수동 검토 — 기존 Codex·Claude 세션 사용

세 개의 새 세션에서 `magi-review` 스킬을 사용하고 각 역할에
같은 후보와 승인된 근거, 고유 실행 ID를 제공합니다. 다른 역할의
초기 판단을 공유하지 않습니다. 리뷰 JSON을 검토·비식별화한 후
준비 디렉터리의 역할별 폴더(`verdicts/MAGI-01/`, `verdicts/MAGI-02/`,
`verdicts/MAGI-03/`)에 후보 ID를 파일명으로 하여 각각 저장합니다. 구체적인 요청 방법과 파일 형식은 [수동 리뷰](manual-review.md),
[통합 결과 수집](assessment-workflow.md#2-review-candidates-independently)을
참고하세요. 운영자가 세션의 접근 권한과 독립성을 관리해야 합니다.

```bash
magi-sec assessment-collect --run-dir "$RUN" > "$RUN-report.json"
```

### 자동 검토 — MAGI가 독립 세션 실행 (실험적)

[자동 실행 환경](automated-review.md)에 따라 선택 클라이언트의
네이티브 Linux 바이너리, Bubblewrap 및 제공자 API 인증을 준비합니다.
기존 구독 로그인 저장소는 이 방식에서 지원하지 않습니다.

```bash
magi-sec doctor --client codex --check-hosted-config
```

이 명령은 로컬 격리·클라이언트 기능과 인증 변수 존재 여부만
확인합니다. AI 호출이나 인증 검증은 하지 않습니다.
정확한 미리보기, 요청 내용·제공자·예산을 검토하고 전송과 비용에
동의한 경우에만 `assessment-run`의 `--dry-run`을
`--allow-provider-transfer`로 변경하여 실행하고 JSON 결과를
개인 디렉터리에 저장합니다. 아래는 위 미리보기와 동일한 일반
스캐너 결과를 사용한 예입니다. **별도 승인을 받은 뒤에만 실행하세요.**

```bash
magi-sec assessment-run --run-dir "$RUN" --mode light --client codex \
  --allow-provider-transfer > "$RUN-hosted-report.json"
```

소스 문맥 및 체크포인트는 별도의 봉인 승인도 필요합니다. 세션
제한은 실제 요금 상한이 아닙니다. [실행·재개 상세 절차](batch-review.md)

## 5. 결과 확인과 다음 조치

```bash
magi-sec assessment-status --run-dir "$RUN"
magi-sec assessment-status --run-dir "$RUN" --report "$RUN-report.json"
```

첫 번째 명령은 수동 판정, 두 번째는 같은 준비 디렉터리의 저장된
JSON 보고서를 확인합니다. 자동 리뷰의 보고서도 `--report`로
확인합니다. 서로 다른 방식의 투표를 자동으로 합치지 않습니다.

| 상태 | 해석 |
| --- | --- |
| POTENTIAL | 양성 다수결이나 검증된 재현 근거가 부족함 |
| INCONCLUSIVE | 판단이 부족하거나 근거가 충돌함 |
| UNVERIFIED | 필요한 검증이 차단되거나 불가능함 |
| CONFIRMED | 양성 다수결과 검증된 재현 근거가 있음 |
| NOT_DETECTED | 필요한 승인된 검증을 완료한 범위에서 탐지되지 않음 |

일반 스캐너 결과 및 수동/호스티드 평가만으로 CONFIRMED 또는
검증된 NOT_DETECTED를 만들 수 없습니다. 종료 코드 0은 안전
판정이 아니며, 코드 3은 경고 또는 미완료 상태입니다. 코드 2가
발생하면 입력, 무결성 또는 실행 조건을 확인합니다.

보고서를 저장한 후에는 필요에 따라 다음을 사용합니다.

| 목적 | 가이드 |
| --- | --- |
| 검토 우선순위와 수정 제안 | [개발자 작업 목록](assessment-handoff.ko.md) |
| 중단된 자동 평가 이어가기 | [체크포인트 재개](batch-review.md#resume-an-interrupted-review-optional) |
| IDE/외부 도구로 결과 전달 | [SARIF](assessment-sarif.ko.md) |
| 변경 후 다시 확인 | [재검증 및 이력 비교](assessment-retest.md) |
| 회사별 평가 기준 | [프로젝트 정책](project-policy.ko.md) |

실제 권한과 검증 근거가 필요한 작업은 별도로 승인합니다. 실제
AI·스캐너 호환성과 탐지 정확도의 검증 현황은 [출시 기준](v0.1-completion.ko.md)에
정리되어 있습니다.

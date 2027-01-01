# 실제 프로젝트에서 MAGI-Sec 시작하기

MAGI-Sec을 처음 도입할 때는 기존 보안 점검 결과 하나를 준비하고,
리뷰할 후보 하나를 선택해 실행 계획을 확인하는 것부터 시작합니다.
이 가이드는 이미 승인된 점검 범위와 결과 파일을 사용하는 방법입니다.
MAGI-Sec이 대상 소스 전체를 자동으로 분석하거나 운영 서버에
요청을 보내는 절차가 아닙니다.

## 1. 설치

Linux 등의 Python 3.12 이상 환경에서 신뢰하는 MAGI-Sec 체크아웃을
설치합니다. 가상환경을 활성화한 채 아래 명령을 사용합니다.

```bash
git clone https://github.com/MiSo-13/MAGI-Sec.git
cd MAGI-Sec
python -m venv .venv
source .venv/bin/activate
python -m pip install .
magi-sec --version
magi-sec --help
```

오프라인 준비와 결과 수집에는 Codex, Claude Code, 스캐너 실행 파일
또는 제공자 API 인증이 필요하지 않습니다. 수동 독립 리뷰에 스킬을
사용할 경우에만 프로젝트에 설치합니다 (경로는 실제 경로로 변경).

```bash
magi-sec install-skill --project /path/to/approved-project --client codex
```

스킬 파일은 설치된 패키지에서 복사하므로 별도 체크아웃에서 명령을
실행할 필요가 없습니다. 전체 스킬은 `--skill all`로 선택합니다.
신뢰하는 특정 소스 버전을 사용할 때만 `--checkout`을 지정합니다.
Claude Code만 사용하면 `--client claude`, 둘 다 설치하려면
`--client both`를 지정합니다. 기존 스킬 파일은 덮어쓰지 않습니다.
설치 자체는 실제 클라이언트의 스킬 로딩 및 실행 성공을 증명하지 않습니다.

## 2. 승인된 입력 준비

| 도구 | 사용 가능한 기존 결과 | 범위 |
| --- | --- | --- |
| Nuclei | HTTP(S) JSONL | 승인된 정확한 HTTP(S) origin |
| Semgrep | JSON | 승인된 소스 경로 |
| Trivy | 취약점 JSON | 승인된 아티팩트 |
| Gitleaks | JSON | 승인된 소스 경로, dir 또는 git 모드 |
| Trivy config / Checkov | JSON | 승인된 소스 경로와 원래 스캔 루트 |
| AI source-review | MAGI 후보 JSON | 승인된 소스 경로 (직접 탐색 스킬) |

스캐너 결과가 없어도 [AI 소스 탐색 가이드](source-discovery.ko.md)를 통해 후보를 제안하고 같은 평가 흐름에 연결할 수 있습니다. Linux에서는 [소스 스냅샷](source-snapshot.ko.md)으로 명시한 파일의 실제 내용 변경 및 후보 위치를 확인할 수 있습니다.

예를 들어 기존 Semgrep JSON과 승인된 소스 범위 JSON을 준비합니다.
[범위 예제](../examples/scanner-import/semgrep-scope.json)와
[스캐너 입력 명세](scanner-import.md)를 참고하여 실제 승인 정보만
기록하세요. 예제의 승인 참조나 가상의 스캔 시각을 실제 프로젝트에
그대로 사용하지 마세요. 도구가 결과에 포함한 경로는 해당 도구의
범위 명세와 일치해야 합니다.

평가 입력·출력은 Git 작업 디렉터리 밖의 개인 전용 디렉터리에
보관합니다. 개인은 신뢰하는 비밀번호 관리자에 프로젝트별 키를 보관할
수 있습니다. 기업은 회사 정책에 따른 비밀 관리 시스템을 사용합니다.
각자 선택한 비밀 관리 방법으로부터
`MAGI_EVIDENCE_HMAC_KEY` 환경 변수에 평가 전용 32바이트 키
(64자리 16진수)를 안전하게 주입하세요. 같은 프로젝트의 재검증까지
동일 키를 사용해야 후보 ID가 유지됩니다. 키·원본 리포트·결과물은
커밋하지 마세요.

개인용 테스트에서 일회성 평가 키가 필요하다면 현재 셸에서 다음처럼
생성할 수 있습니다. 키 값은 화면에 출력하지 않습니다. 재검증할
프로젝트에서는 생성한 키를 신뢰하는 비밀 저장소에 먼저 보관하고
다음 실행부터 동일 키를 안전하게 불러오세요.

```bash
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```


## 통합 시작 명령 (권장)

`assessment-start`는 아래 3~4단계의 준비와 검토 계획 미리보기를
한 번에 수행합니다. 아래 3단계 명령의 `assessment-prepare`를
`assessment-start`로 바꾸고 `--mode light --client codex`를
추가해 사용하세요. 기존 출력 디렉터리는 덮어쓰지 않습니다.
준비 후에는 `assessment-status --run-dir <준비된 디렉터리>`로
누락된 역할을 확인할 수 있습니다.

Codex·Claude가 전체 흐름을 안내하도록 하려면 설치 명령에
`--skill all`을 추가하세요. 기존 기본값은 `magi-review`이며,
전체 설치에는 `magi-assess`도 포함됩니다. 외부 도구는 설치하지
않습니다. [코디네이터 가이드](assessment-coordinator.ko.md)

## 3. 별도 계획 파일 없이 평가 준비

다음 명령의 경로, 버전, 시각은 예시이며 실제 승인된 점검의 값을
넣어야 합니다. `$HOME/magi-private`은 기존에 접근 제한한 개인
디렉터리로 대체할 수 있습니다. 출력 디렉터리는 새 경로여야 합니다.

```bash
umask 077
mkdir -p "$HOME/magi-private/runs"

magi-sec assessment-prepare --tool semgrep \
  --assessment-id backend-review --round-id round-01 \
  --source-id backend-sast \
  --input "$HOME/magi-private/reports/semgrep.json" \
  --scope "$HOME/magi-private/scopes/source.json" \
  --engine-version 1.100.0 --rules-version approved-rules-revision \
  --observed-at 2026-01-01T00:00:00Z \
  --output-dir "$HOME/magi-private/runs/backend-round-01"
```

출력의 `sources`, `requests`, `has_warnings`, `coverage`를
확인합니다. 후보별 JSON 요청은 새 워크스페이스의 `requests/`에
생성됩니다. 후보가 0개이거나 입력 경고(종료 코드 3)가 발생해도
시스템이 안전하다는 뜻이 아닙니다. 입력 오류를 해결하고 새 출력
경로에서 다시 준비하세요. 이미 생성된 경로는 덮어쓰지 않습니다.

Nuclei는 JSONL 이벤트 시각을 읽으므로 `--observed-at`을 지정하지
않습니다. Gitleaks는 `--gitleaks-mode`, IaC 도구는
`--source-root`가 추가로 필요합니다. 여러 스캐너 또는 Trivy와 OSV
권고 대조를 함께 처리하려면 [계획 파일 방식](assessment-workflow.md)을
사용하세요.

## 4. Light/Deep으로 검토 계획 확인

처음에는 Light 모드로 시작하는 것을 권장합니다. 수집 후보가 많더라도
기본 최대 3개 후보의 독립 3인 검토를 계획하고, 제외된 후보를 명시합니다.
기업 정책 파일은 개인 점검의 필수 조건이 아닙니다.

```bash
magi-sec assessment-run \
  --run-dir "$HOME/magi-private/runs/backend-round-01" \
  --mode light --client codex --dry-run
```

더 많은 후보를 검토하려면 `--mode deep`을 선택하세요. 전체 후보가
기본 세션 예산을 초과하면 실행을 거절합니다. 자세한 조정 방법은
[모드 가이드](review-modes.ko.md)를 참고하세요.

미리보기의 `prompt_workload`는 AI별 요청 바이트와 프롬프트 크기 제한
초과 역할을 보여줍니다. 전송 승인 전에 작업량을 비교할 때 사용하세요.
실제 토큰·요금은 측정하지 않습니다.

매번 동일한 설정을 입력하고 싶지 않다면 오프라인에서
`magi-sec profile-init --mode light --output my-review.json`으로
프로필을 생성한 후 `assessment-run --profile my-review.json`으로
재사용하세요. 자세한 항목은 [사용자 정의 점검 프로필](custom-profile.ko.md)
가이드에 있습니다.

### 후보를 직접 지정하기

`manifest.json`의 `requests`에서 검토할 정확한 후보 ID를 선택하고
요청 파일을 열어 공개할 수 없는 정보가 남아 있지 않은지 점검합니다.

```bash
magi-sec assessment-run \
  --run-dir "$HOME/magi-private/runs/backend-round-01" \
  --candidate EXACT_CANDIDATE_ID \
  --client codex --max-sessions 3 --max-seconds 360 --dry-run
```

`--client claude` 또는 `--client codex --auditor claude`도 사용할 수
있습니다. `EXACT_CANDIDATE_ID`는 실제 후보 ID로 변경하세요.
이 명령은 준비된 전체 인벤토리의 무결성을 검증한 뒤 선택한
후보에 대해 세 역할의 실행 계획만 출력합니다. AI 호출이나 스캔을
하지 않으며 데이터 전송을 승인하지도 않습니다.

## 5. 실제 리뷰와 결과 확인 (선택)

- 수동 리뷰: 서로 분리한 세 세션에서 같은 후보 요청과 역할별
  지침을 사용합니다. 다른 역할의 최초 판정을 공유하지 않습니다.
  저장 위치와 결과 수집은 [통합 평가 가이드](assessment-workflow.md)를
  따릅니다.
- 자동 리뷰: [실험적 자동 실행 환경](automated-review.md)에서
  선택 클라이언트의 네이티브 Linux 바이너리, Bubblewrap 격리
  환경 및 승인된 API 인증을 준비하고 `magi-sec doctor --client codex`
  (또는 claude)를 확인합니다. 실패 시 `failed_stage`, `detail`,
  `missing_controls`, `next_action`을 확인합니다. 실제 사용 전
  `magi-sec doctor --client codex --check-hosted-config`로 선택한
  제공자 인증 환경변수의 존재 여부도 확인할 수 있습니다(키 값 출력,
  로그인 검증, API 호출 없음). 기존 구독 로그인 저장소는 이 자동
  실행 방식에서 지원하지 않습니다. 외부 전송·비용을 승인한 경우에만
  위 명령의 `--dry-run`을 `--allow-provider-transfer`로 변경하고
  개인 디렉터리에 JSON 결과를 저장합니다. 세션 제한은 금액 제한이
  아닙니다. 실제 모델 호환성은 아직 검증해야 합니다.
- 중단된 자동 리뷰: 저장한 보고서의 `assessment-status --report`에서
  선택하지 않은 후보와 실제 미완료 역할을 구분합니다. 원래 체크포인트가
  있다면 [동일한 계획으로 재개 미리보기](batch-review.md#resume-an-interrupted-review-optional)를
  실행해 `checkpoint.recovery`의 추가 어댑터 시도 상한과 남은 횟수를
  확인합니다. 완료 역할은 재호출하지 않으며, 실제 재개에는 별도 승인과
  현재 봉인이 필요합니다.
- 개발자 작업 목록: 원래 준비 디렉터리와 봉인된 JSON 결과를 사용하여
  [assessment-handoff](assessment-handoff.ko.md)로 검토 우선순위·미완료 역할·근거 참조·조건부 수정 안내를 생성합니다. 자동 수정·스캔·외부 전송은 하지 않습니다.
- 재검증: 동일한 평가 ID·소스 ID·승인 범위·HMAC 키로 새
  라운드를 준비하고 별도 JSON 결과를 보관합니다.
  [assessment-compare](assessment-retest.md)로 이전 결과와 비교합니다.
  소스 리뷰에서는 [스냅샷 비교와 Git 리비전 확인](assessment-revision.ko.md)으로
  변경된 선택 파일과 원래 보고서가 참조한 바이트의 커밋 일치 여부도
  확인할 수 있습니다.

AI의 2/3 찬성이나 스캐너 매칭만으로 취약점이 확정되지 않습니다.
검증된 근거가 없는 양성 다수결은 POTENTIAL, 검증 불충분은
INCONCLUSIVE/UNVERIFIED로 다뤄질 수 있습니다. 실제 소스/서비스에서
증거를 검증하는 일은 승인된 별도 절차입니다. 현재 자동 클라이언트
호환성, 실제 격리 Nuclei HTTP 실행, 운영 배포 적용성 등 출시 전 검증
관문은 여전히 남아 있습니다.

처음에는 [합성 단일 보고서 예제](assessment-workflow.md#prepare-a-single-report-without-a-plan-file)로
오프라인 준비를 확인할 수도 있습니다. 합성 예제 통과는 실제 고객
시스템이나 실제 AI 추론의 검증 결과가 아닙니다.

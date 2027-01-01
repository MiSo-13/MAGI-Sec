# 통합 점검 코디네이터

개인 개발자는 Light 모드로 검토 비용을 제한하고, 보안 담당자는
Deep 또는 직접 관리하는 프로필과 프로젝트 정책을 선택할 수 있습니다.
코디네이터는 준비·계획·진행 확인을 안내하며 세 독립 리뷰 역할을
대신하지 않습니다.

## 1. 스킬 설치 (선택)

신뢰하는 MAGI-Sec 패키지를 설치한 후, 승인된 프로젝트로 내장
스킬을 복사합니다. 별도 소스 체크아웃은 필요하지 않습니다.

```bash
magi-sec install-skill --project /path/to/project --client codex --skill all
```

Claude는 `--client claude`, 두 클라이언트는 `--client both`를
사용합니다. `--skill magi-assess`는 코디네이터만 설치합니다.
기존 기본 스킬은 `magi-review`입니다. 동일 파일은 재사용하고,
내용이 충돌하면 덮어쓰지 않습니다. 설치된 파일을 검토해 직접
충돌을 해결하세요. 외부 도구는 설치하지 않으며 실제 클라이언트의
스킬 발견·실행 호환성은 별도 검증 대상입니다.

예시 요청: "magi-assess로 Light 모드의 점검 계획을 준비해줘.
외부 도구 설치나 제공자 전송 전에 물어봐줘."

## 2. 승인된 입력으로 시작

[실제 프로젝트 빠른 시작](project-quickstart.ko.md)에 따라 범위,
실제 기존 결과 파일과 평가 전용 `MAGI_EVIDENCE_HMAC_KEY`를
준비합니다. 비밀키 및 산출물은 저장소 밖에서 보호합니다.

합성 데이터로 먼저 CLI를 익힐 수 있습니다. 아래 명령은 MAGI-Sec
체크아웃에서 실행하며, 실제 평가에 예제 승인정보를 재사용하지 않습니다.

```bash
umask 077
mkdir -p "$HOME/magi-private/runs"
magi-sec assessment-start --plan examples/assessment-plan.json \
  --output-dir "$HOME/magi-private/runs/demo-round-01" --mode light --client codex
```

단일 도구 결과는 `--tool`과 기존 직접 입력 옵션을 사용합니다.
스캐너 결과가 없다면 [소스 탐색](source-discovery.ko.md)에서
승인된 범위의 후보를 준비한 후 연결할 수 있습니다. 코디네이터는
승인된 입력을 받는 것이므로 임의 프로젝트 전체 스캔을 하지 않습니다.

`--mode deep` 또는 `--profile /private/profile.json`을 선택할 수
있고 기존 후보·시간·세션·클라이언트 옵션을 지원합니다. 예산 초과 시
선택을 임의로 줄이지 않고 차단합니다. 이미 준비된 디렉터리에서는
동일 옵션을 `assessment-run --dry-run`으로 다시 확인하세요.

## 3. 진행 확인

```bash
magi-sec assessment-status --run-dir "$HOME/magi-private/runs/demo-round-01"
```

이는 로컬 수동 판정을 확인합니다. 별도로 저장한 호스팅 리뷰 결과는
`--report /private/hosted-report.json`을 추가하여 확인합니다.
두 방식은 자동 병합하지 않으며 완료된 검토를 재실행하지 않습니다.
상태 요약은 역할별 결과 상태, 미완료 후보, 입력 경고 및 중단 이유를
보여줍니다. 완료는 취약점 확정이나 안전 인증이 아닙니다.

저장된 호스팅 보고서의 `hosted_review`에서 실제 선택한 미완료 후보
(`selected_incomplete_candidates`)와 Light 등의 모드에서 선택하지 않은
후보(`unselected_candidates`)를 구분할 수 있습니다. 기존 전체
미완료 집계는 유지하므로, 선택하지 않은 후보를 실패나 자동 재시도
대상으로 해석하지 마세요. 선택한 후보의 역할에는 어댑터 진입 유무와
고정된 다음 확인 사항이 표시됩니다.

체크포인트가 있는 보고서의 `checkpoint_state: REPORT_SNAPSHOT_ONLY`는
보고서 생성 시점의 기록입니다. 실제 재개를 위해서는 원래 계획과
동일한 옵션으로 `assessment-run --resume-checkpoint ... --dry-run`을
실행합니다. `checkpoint.recovery.max_new_session_attempts`와 역할별 남은
횟수, 이미 완료한 역할, 이전 호출 결과가 불확실한 역할을 검토하세요.
완료된 역할은 재사용하고 소진된 역할은 다시 호출하지 않습니다.
새로운 전송·비용 동의와 정확한 체크포인트 봉인 등 기존 승인 절차는
그대로 적용됩니다. [재개 사용법](batch-review.md#resume-an-interrupted-review-optional)

| 종료 코드 | 의미 |
| --- | --- |
| 0 | 준비/미리보기 또는 상태 검사 완료, 경고 없음 (안전 판정 아님) |
| 3 | 입력 경고, 미완료 역할 또는 선택 차단; 준비 디렉터리가 남을 수 있음 |
| 2 | 잘못된 입력, 무결성 오류 또는 운영 실패 |

실제 리뷰는 [통합 평가 워크플로](assessment-workflow.md)와
[사용자 정의 프로필](custom-profile.ko.md)에 따라 정확한 후보·예산·
전송 내용을 확인하고 별도 동의를 받은 후 진행합니다. 소스 문맥
전송에도 기존 별도 승인 절차가 적용됩니다. 두 신규 CLI는 AI 호출,
스캐너 실행, 설치, 배포 또는 자동 재시도를 수행하지 않습니다.

## 4. 다음 리비전의 점검 입력 선별

원래 스냅샷을 보존한 소스 리뷰라면
[Git 리비전과 증분 점검](assessment-revision.ko.md)으로 변경된 선택
파일을 확인하고, 이전 보고서의 소스 바이트가 명시한 현재 Git 커밋과
같은지 확인할 수 있습니다. 선택 목록이 달라졌거나 간접 영향이 있는
경우 검토 범위를 다시 결정하세요. 과거 투표를 자동 적용하지 않습니다.

변경 파일의 승인된 호출 관계나 참조 좌표가 필요한 경우
[관계 기반 증분 탐색](source-relations.ko.md)으로 현재 Git 변경 문맥과
결합할 수 있습니다. 관련 범위 제한 및 선택되지 않은 관계를 확인하고
외부 제공자 전송을 별도 승인받으세요. CodeGraph 미설치 시 기존
변경 줄 컨텍스트 또는 수동 좌표 방식으로 진행할 수 있습니다.

여러 소스 리뷰 후보가 준비되었고 승인된 관계 힌트가 있다면
`source-review-plan --relations ...`로 후보별 문맥과 전체 프롬프트
예산을 확인하세요. 관계를 제외한 v2 계획은 코드 3일 수 있지만
선택 후보들의 기본 문맥을 보존합니다. 보고서에 남은 경고의 후보와
원인을 확인한 뒤 별도 전송을 승인하거나 새 계획을 준비하세요.
[일괄 리뷰](source-review-plan.ko.md)

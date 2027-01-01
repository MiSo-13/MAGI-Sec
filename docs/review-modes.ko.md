# 점검 강도 설정: Light / Deep

MAGI-Sec은 개인 개발자와 기업 보안팀 모두 사용하도록 설계합니다.
점검 규모는 사용자가 선택합니다. **모드는 검토 작업의 크기와 시간을
설정하는 프리셋이지, 취약점 판정 방식이나 권한을 변경하는 기능이 아닙니다.**
어느 모드든 후보 하나에는 Analyzer, Verifier, Auditor 세 독립 역할이 필요합니다.
프로젝트 정책 평가(`assessment-policy`)는 별도 선택 기능입니다.

## 모드 비교

| 설정 | Light (빠른 점검) | Deep (집중 점검) |
| --- | --- | --- |
| 자동 후보 선택 (`assessment-run`) | 신고 심각도 기반 우선 후보 최대 3개 | 준비된 전체 후보 (기본 최대 32개) |
| 독립 리뷰 세션 상한 | 9 | 96 |
| 배치 전체 시간 상한 | 240초 | 1800초 |
| 세션당 시간 상한 | 60초 | 180초 |
| 소스 컨텍스트 생성 상한 | 8 KiB | 32 KiB |
| Git 변경 줄 주변 기본 문맥 | 양쪽 2줄 | 양쪽 10줄 |
| 선택적 관계 탐색 기본 깊이 | 1 hop | 2 hop |
| 선택적 추가 관계 범위 수 | 8 | 24 |
| 후보별 소스 리뷰 계획 주변 기본 문맥 | 양쪽 4줄 | 양쪽 16줄 |
| 소스 리뷰 계획 전체 프롬프트 예산 | 96 KiB | 1 MiB |

시간은 실행 상한이며 예상 소요 시간은 아닙니다. 바이트 예산은 로컬에서
생성하는 소스 또는 애플리케이션 프롬프트 기준이지 실제 공급자의 토큰
수/요금 한도가 아닙니다. 외부 AI 모델 품질이나 실제 비용 절감률은 아직
측정하지 않았습니다.

동일한 준비 번들에서 Light와 Deep을 각각 `--dry-run`으로 실행해
`prompt_workload.planned.application_prompt_bytes`, `by_client` 및
`over_transport_limit_roles`를 비교하세요. 일반 요청과 승인된 소스
문맥 요청 모두 같은 단위로 비교됩니다. 재개 미리보기의
`resume_eligible`은 실제로 다시 시도할 수 있는 역할만 포함합니다.
어느 경우에도 실제 모델 토큰 수나 결제 금액의 추정치로 해석하지 마세요.

## 개인 개발: 빠르게 시작

[실사용 시작 가이드](project-quickstart.ko.md)로 자신의 승인된 소스 또는
스캐너 결과 하나를 준비하세요. 별도의 기업 정책 파일, 모든 스캐너의 설치,
두 가지 AI 클라이언트 설치는 필수가 아닙니다.

```bash
magi-sec assessment-run --run-dir runs/assessment --mode light --client codex --dry-run
```

`--client claude`로 Claude Code만 선택할 수도 있습니다. 미리보기는
AI를 호출하지 않으며, 선택한 후보 ID, 도구 소스별 선택/전체 개수,
미선택 개수, 클라이언트별 역할 및 실제 적용 시간·세션 제한을 표시합니다.
자동 선택은 봉인된 정규화 보고서의 신고 라벨 중 critical/high/error,
그다음 unknown/값 없음, 그다음 나머지를 우선하며 각 그룹의 기존
인벤토리 순서를 따릅니다. 서로 다른 도구의 심각도를 공통 점수로
변환하지 않으며, 실제 위험도 순위가 아닌 검토 순서 힌트입니다.

전송 데이터와 예상 비용을 직접 확인하고 승인한 경우에만 실행합니다.

```bash
umask 077
magi-sec assessment-run --run-dir runs/assessment --mode light --client codex \
  --allow-provider-transfer > runs/light-report.json
```

실험적 호스팅 실행에는 선택한 클라이언트의 별도 인증/격리 전제조건이
필요합니다. 구독 로그인 저장소 대신 승인된 공급자 API 인증이 필요할 수
있습니다. [실행 전제조건](automated-review.md). 외부 전송 없이 사용하려면
기존 수동 독립 검토와 `assessment-collect`를 사용하세요.

## 집중 점검

```bash
magi-sec assessment-run --run-dir runs/assessment --mode deep --client claude --dry-run
```

Deep은 기본적으로 준비한 전체 후보를 대상으로 하며, 후보가 세션 예산을
넘으면 실행을 거절합니다. 더 많은 대상을 검토하려면 합법적인 기존 한도
내에서 예산을 명시하거나 여러 후보 집합에 대해 별도 보고서를 생성하세요.
부분 보고서를 합쳐 전체 완료로 간주하지 않습니다. Deep 역시 스캔을
자동 실행하거나 본래 승인하지 않은 코드·URL로 범위를 넓히지 않습니다.

## 직접 강도 조정

```bash
magi-sec assessment-run --run-dir runs/assessment --mode light \
  --max-sessions 3 --max-seconds 180 --timeout 45 --dry-run
```

명시한 `--max-sessions`, `--max-seconds`, `--timeout`은 모드 기본값을
덮어쓰며 기존 상한(300 세션/3600초/300초)을 넘길 수 없습니다.
자동 Light 선택은 세션 예산을 3으로 나눈 몫만큼 후보를 선택합니다.
`--candidate`, `--all-candidates`, `--source-review-plan`을 지정하면
자동 선택보다 명시 지정이 우선하며 예산 부족 시 일부만 실행하지 않고
거절합니다. `--mode`를 생략한 기존 방식은 그대로 사용 가능합니다
(명시적 후보 선택, 기본 24세션/600초/120초).

여러 옵션을 반복해서 사용한다면 `profile-init`으로 설정 파일을 생성하고
`--profile`로 불러올 수 있습니다. Light/Deep의 값 중 원하는 항목,
자동 후보 선택 방식과 역할별 클라이언트·모델을 조정하세요.
[사용자 정의 점검 프로필](custom-profile.ko.md)

## 소스와 토큰 사용량 조절

기존 명령에 같은 모드를 지정하면 소스 선택·검토 계획의 기본 예산이
적용됩니다. 각 명령의 승인된 스코프, 스냅샷, 입력 및 출력을 지정하는
기존 옵션이 여전히 필요합니다.

- `source-context --mode light` — 작은 소스 컨텍스트와 Git 변경 주변 문맥.
  기존의 정확한 파일/줄 또는 Git 패치 선택을 유지합니다.
- `source-review-plan --mode deep` — 명시적으로 선택한 앵커 후보별 주변
  소스와 총 프롬프트 예산. 생성 시 후보의 위치와 스냅샷을 검증합니다.
- `source-discover-run --mode light` — 탐색 세션 시간 제한. 이미 봉인된
  컨텍스트를 변경하거나 자동으로 잘라내지 않습니다.
- `assessment-run --mode light --source-review-plan ...` — 지정한 봉인
  계획의 후보를 검토합니다. 소스 계획이나 소스 컨텍스트의 기존 바이트
  예산·위치·정확한 HMAC 승인 요건은 그대로 유지합니다.

`--max-bytes`, `--surrounding-lines`, `--max-prompt-bytes` 등 해당 명령의
명시적 옵션으로 기본값을 조정할 수 있습니다. 모드는 개별 명령에 적용되는
프리셋입니다. 이전에 Deep으로 생성한 컨텍스트를 Light 실행에서 사용한다고
해서 그 컨텍스트가 축소되지는 않습니다. 작은 입력을 원한다면 Light로
새 컨텍스트를 만들어 승인하세요.

## 결과 해석 및 기업 사용

자동 리뷰 보고서에는 모드, 선택 방법, 전체/미선택 후보 및 소스별 선택
개수가 봉인됩니다. 선택되지 않은 후보는 삭제하지 않으며 리뷰가
완료되지 않은 상태로 보존하므로 경고 종료 코드 3이 발생합니다.
취소, 시간 초과 및 실패에도 투표를 조작하거나 누락을 성공 처리하지
않습니다. 어떤 모드든 `coverage: NOT_ATTESTED`가 유지됩니다.

기업은 [프로젝트 정책 평가](project-policy.ko.md)를 추가하여 필수 점검,
심각도·후보 기준, 승인 예외 등을 적용할 수 있습니다. Light에서
검토하지 않은 후보나 중단된 리뷰는 기존 정책 게이트를 통과하지 못합니다.
Deep도 증거 유효성·대상 커밋 일치·무취약성을 보장하지 않습니다.
기업 역시 좁은 변경 검토에 Light를 활용할 수 있고, 개인 역시 필요할 때
Deep을 선택할 수 있습니다.

선택적으로 `source-context --git-diff ... --relations ...` 또는
`source-review-plan --relations ...`에 모드를 지정하면 관계 깊이와
범위 수 기본값도 적용됩니다. 배치 리뷰 계획은 후보당 기본 문맥을
전부 예약하고 남은 전체 프롬프트 예산에 맞춰 관련 범위를 추가합니다.
`--relation-depth`, `--max-related-ranges`로 직접 조정할 수 있고,
기존 바이트 예산 및 선택 승인 절차는 유지합니다.
[관계 기반 증분 탐색](source-relations.ko.md) · [후보별 일괄 리뷰](source-review-plan.ko.md)

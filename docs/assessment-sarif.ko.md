# SARIF 결과 내보내기

`assessment-sarif`는 기존 MAGI 통합 평가 보고서를 **SARIF 2.1.0**
(Static Analysis Results Interchange Format) 파일로 변환하는 오프라인
명령입니다. Nuclei, Semgrep, Trivy, Gitleaks, Trivy config, Checkov,
AI source-review 후보를 동일한 형식으로 전달할 수 있습니다.

원래 JSON 보고서와 HMAC 키가 필요합니다. 기존 판정이나 소스 결과를
다시 계산하지 않고 봉인된 정보를 검증한 뒤 필요한 항목만 내보냅니다.
Codex/Claude, 스캐너, 외부 서비스, 별도 라이브러리를 호출하거나 설치하지
않습니다. 자동 업로드나 취약점 종료 처리도 하지 않습니다.

## 1. 기본 모드: 경로 없는 메타데이터

`assessment-collect` 또는 승인된 `assessment-run`에서 저장한 JSON 보고서를
사용합니다. Markdown, 개별 탐지기 보고서, 봉인되지 않은 이전 JSON은
입력으로 사용할 수 없습니다. 평가 준비에 사용했던 동일한 HMAC 키를
기존 비밀 관리 방식으로 환경 변수에 주입하세요.

```bash
umask 077

magi-sec assessment-sarif \
  --report runs/assessment-report.json \
  --output runs/assessment-report.sarif
```

출력 파일은 새 경로여야 하고, Linux에서는 개인 전용 권한(0600)으로
생성합니다. 기존 파일이나 심볼릭 링크를 덮어쓰지 않습니다.

표준 SARIF의 규칙 ID 및 결과와 MAGI 고유 메타데이터를 제공합니다.

| 항목 | 내용 |
| --- | --- |
| `ruleId` | 도구 이름이 포함된 기존 weakness 식별자 |
| `fingerprints.magiCandidateId/v1` | 기존 HMAC 기반 후보 ID |
| `properties.magiStatus` | MAGI 판정(POTENTIAL, INCONCLUSIVE, UNVERIFIED) |
| `properties.magiVotes`, `magiParticipants` | 투표 수, 역할, 참여자 상태 및 판정 |
| `kind`, `level` | 모든 현재 후보는 각각 review, none |
| 실행 단위 `properties` | 평가/라운드 ID, 정책, 소스 및 OSV 권고 상태, 경고, 후보 수 |

현재 통합 평가에서 사용하는 증거는 미검증이며, SARIF 결과를 확정
취약점(fail)이나 통과(pass)로 바꾸지 않습니다. 실제 CVSS 점수가
제공되지 않은 상태에서 임의로 보안 점수를 생성하지도 않습니다.
후보가 없는 경우에도 분석 범위는 NOT_ATTESTED입니다.

후보 ID는 같은 키·범위·후보 위치 등 기존 식별 조건에서 유지됩니다.
파일 내 줄 추가/삭제나 다른 스코프 또는 키 변경에 걸친 안정적인
동일성은 보장하지 않습니다. `baselineState`, 자동 억제, 자동 종료는
생성하지 않습니다. 이력 비교는 [assessment-compare](assessment-retest.md)를
사용하세요.

## 2. 선택 모드: 봉인된 AI 소스 리뷰 계획의 실제 위치

기본적으로 모든 경로를 가립니다. 파일/줄 번호를 포함하려면
[소스 리뷰 계획](source-review-plan.ko.md)을 하나 준비하고, 해당 계획과
원본 평가 번들을 명시하여 경로 공개에 동의해야 합니다.

```bash
magi-sec assessment-sarif \
  --report runs/assessment-report.json \
  --output runs/assessment-with-locations.sarif \
  --include-source-locations \
  --run-dir runs/source-assessment \
  --source-review-plan runs/private-source-plan.json
```

- 보고서·평가 번들·리뷰 계획의 봉인과 후보/스냅샷/위치 연결을 다시 검증합니다.
  불일치하거나 변조되었으면 파일을 만들지 않습니다.
- 계획에 실제로 선택된 후보에 한해서 상대 POSIX 경로를 URI 인코딩하고,
  원래 시작/끝 줄 번호를 SARIF에 기록합니다. 전체 경로나 소스 내용,
  주변 코드, 키, 원본 입력, AI 자유 서술은 포함하지 않습니다.
- 나머지 후보는 경로 없이 그대로 유지합니다. 위치가 없는 후보를 버리거나
  가상의 파일에 할당하지 않습니다. 현재 명령은 하나의 계획을 지원하며
  다른 스캐너의 원본 경로는 복원하지 않습니다.
- 위치는 과거 봉인된 소스 계획과 연결되어 있을 뿐 현재 체크아웃의
  파일을 다시 읽거나 검사한 것은 아닙니다. 동일한 소스 리비전에서
  활용하고, 필요하면 다시 스냅샷을 생성하여 평가하세요.
- 절대 경로 노출을 피하기 위해 `%SRCROOT%`의 실제 URI는 생략합니다.
  소비 도구가 필요로 하면 사용자가 검토한 체크아웃 위치를 연결합니다.

## 3. 종료 코드

| 코드 | 의미 |
| --- | --- |
| 0 | SARIF 파일 생성, 입력 및 요청 모드의 경고 없음. 안전 판정이 아님. |
| 2 | 잘못된 키/봉인, 불일치, 옵션 오류, 출력 경로 충돌 등. 기존 파일 보존. |
| 3 | SARIF 파일 생성, 원본 보고서 경고·호스팅 실행 중단 또는 위치 요청 모드의 일부/전체 후보 위치 누락. |

stdout에는 생성 결과의 후보 수, 위치 포함 여부 수, 상태별 수와 경고만
포함합니다. 기본 메타데이터 모드에서 위치가 없는 것은 정상입니다.

## 4. 외부 서비스 연동 시 유의사항

SARIF는 보안 결과 전달 표준이며 그 자체로 외부 서비스의 알림 등록을
보장하지 않습니다. GitHub code scanning은 파일 위치가 있어야 결과를
표시하며, MAGI의 review/none 결과가 실제 UI에서 어떻게 처리되는지는
아직 업로드로 검증하지 않았습니다. 전체 후보가 표시되거나 지속적인
alert 추적이 된다고 가정하지 마세요.

출력의 평가 ID, 스코프/자산 별칭 및 후보 분류만으로도 내부 프로젝트
정보를 추론할 수 있습니다. 특히 위치 모드는 파일 이름까지 공개합니다.
회사 정책에 따라 공유 여부를 별도로 검토하세요. MAGI는 파일을 생성할
뿐 GitHub/CI 또는 다른 서비스에 전송하지 않습니다. 이 파일이나 원래
봉인된 보고서·계획·HMAC 키를 공개 저장소에 커밋하지 마세요.

참고: [OASIS SARIF 2.1.0 표준](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
[GitHub SARIF 지원 범위](https://docs.github.com/ko/code-security/reference/code-scanning/sarif-files/sarif-support).

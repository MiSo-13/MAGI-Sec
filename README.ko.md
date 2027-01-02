# MAGI-Sec

**독립적인 다중 에이전트 합의를 통한 증거 기반 보안 취약점 검증 프레임워크**

[English](README.md) · [아키텍처](docs/architecture.md) · [로드맵](docs/roadmap.md) · [상세 요구사항](docs/requirements.md) · [1차 완성 기준](docs/v0.1-completion.ko.md) · [배포물 오프라인 검증](docs/release-validation.ko.md)

MAGI-Sec은 하나의 AI 판단에 의존하지 않고 서로 다른 관점에서 취약점 후보를 탐색·검토하여, 독립적인 판단과 실제 검증 근거를 토대로 합의하는 오픈소스 프로젝트입니다.

> **개발 상태:** 합의 코어, 공통 리뷰 스킬, 오프라인 결과 수집 CLI 및 실험적 독립 클라이언트 실행 어댑터 및 Nuclei·Semgrep·Trivy·Gitleaks·Checkov 오프라인 결과 수집(Trivy 설정 진단 포함)을 구현했습니다. [수동 리뷰 사용 방법](docs/manual-review.md) · [합의 엔진](docs/consensus.md). Trivy 후보의 OSV 권고 오프라인 대조와 다중 결과 통합 리뷰 워크스페이스, 선택 후보의 실험적 자동 일괄 리뷰 및 재검증 보고서 비교를 구현했습니다. 내장 합성 소스의 실제 Semgrep CE 실행 검증, Trivy SBOM 의존성 실행 검증과 제약된 Nuclei HTTP 합성 테스트 실행 기반을 구현했습니다. Nuclei의 실제 격리 HTTP 실행 검증은 아직 완료되지 않았습니다. 실제 호스티드 추론 검증, 공식 권고와 배포 환경의 교차 검증 및 제약된 능동 스캐너 실행은 이후 단계입니다. [자동 리뷰 가이드](docs/automated-review.md)

## MAGI 합의 구조

| 구성 | 역할 |
| --- | --- |
| MAGI-01 — Analyzer | 코드 및 설정 분석, 취약점 후보 탐색 |
| MAGI-02 — Verifier | 허가된 범위 내 테스트 및 재현 가능한 증거 확인 |
| MAGI-03 — Auditor | 독립 재검토, 오탐 및 실제 보안 영향 판단 |

기본 합의는 세 참가자의 독립적인 2/3 다수결입니다. 실제 취약점 확인에는 증거 검증이 필요하며 신뢰할 만한 반대 증거는 다수결만으로 배제하지 않습니다. 분석 실패, 검증 불가와 미탐지도 명확히 구분합니다.

## 개발 목표

- Codex와 Claude Code 모두 지원: 공통 스킬과 독립적인 실제 클라이언트 어댑터, 동일/혼합 모델 구성
- Agent Skills 형식의 보안 검증 스킬 및 독립적인 테스트 하네스
- 코드·API·인증·인가·파일 보안 검증
- ProjectDiscovery Nuclei 연동을 통한 공개 CVE 검사 및 증거 수집. 매칭 결과는 검증 대상이며 제로데이 발견을 보장하지 않음.
- 실제 설치·실행 가능한 CLI와 재현 가능한 보고서, 실 클라이언트 및 스캐너 통합 검증
- 검증 근거 및 소수 의견이 포함된 결과 보고서
- 합성 정상/취약 테스트 픽스처를 활용한 정량적 품질 평가
- 기본 읽기 전용 분석 및 허가된 테스트 범위 관리

초기 검증 기준은 OWASP WSTG, ASVS, API Security 및 CWE를 참조합니다.

## 개발 환경

Python 3.12 이상이 필요합니다.

```bash
git clone https://github.com/MiSo-13/MAGI-Sec.git
cd MAGI-Sec
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

Windows PowerShell에서는 `.venv\\Scripts\\Activate.ps1`로 환경을 활성화할 수 있습니다.

## Codex·Claude에서 바로 시작하기

설치된 MAGI-Sec 패키지에 공통 스킬 4개가 포함되어 있습니다.
현재 작업 디렉터리에 관계없이 승인된 프로젝트에 설치할 수 있습니다. `--client`는 `codex`, `claude`,
`both` 중 선택할 수 있습니다.

```bash
magi-sec install-skill --project /path/to/project --client codex --skill all
```

이미 신뢰하는 MAGI-Sec 패키지를 설치했다면 스킬 복사를 위해 별도
체크아웃이 필요하지 않습니다. 배포용 wheel은 신뢰하는 소스에서
`python -m pip wheel --no-deps --wheel-dir dist .`로 빌드한 뒤 대상
가상환경에 설치할 수 있습니다. `magi-sec --version`으로 설치된 버전을
확인합니다. 원하는 신뢰된 체크아웃을 직접 사용할 때는
`--checkout /path/to/trusted/MAGI-Sec`를 지정하세요. 기존 스킬을
덮어쓰지 않으며 외부 도구나 AI 클라이언트를 설치하지 않습니다.
아직 PyPI에 공개된 릴리스는 없습니다.

AI에 **"magi-assess를 사용해서 Light 모드로 점검 계획을 준비해줘"**라고
요청하거나, 이미 승인된 점검 결과와 로컬 평가 키가 있다면 CLI에서
직접 시작할 수 있습니다.

```bash
magi-sec assessment-start --plan /private/plan.json --output-dir /private/round-01 --mode light
magi-sec assessment-status --run-dir /private/round-01
```

준비와 실행 계획 확인을 한 명령으로 연결하고, 상태 조회에서 미완료
후보·역할을 확인합니다. 두 명령은 스캐너·AI를 실행하거나 도구를
설치하지 않습니다. 실제 AI 전송 및 외부 도구 실행은 별도 승인이
필요합니다. [통합 코디네이터 가이드](docs/assessment-coordinator.ko.md)

## 리뷰 스킬 설치 및 결과 취합

MAGI-Sec 저장소에서 다음 명령을 실행합니다.

```bash
magi-sec install-skill --project /path/to/project --client both
magi-sec review --request examples/manual-review/request.json \
  --analyzer examples/manual-review/analyzer.json \
  --verifier examples/manual-review/verifier.json \
  --auditor examples/manual-review/auditor.json
```

Codex만 사용한다면 `--client codex`, Claude Code만 사용한다면 `--client claude`를 선택합니다. 설치는 기존 스킬을 덮어쓰지 않습니다.

예제 결과는 합성 데이터로 작성한 독립 판정 예시이며 실제 AI 실행 결과가 아닙니다. 수동 사용 시 세 개의 별도 세션에서 공통 요청과 각 역할을 전달하고, 초기 판정끼리는 공유하지 않습니다. 상세 절차와 제약사항은 [수동 리뷰 가이드](docs/manual-review.md)를 참고하세요. 외부 스캔이나 API 호출은 발생하지 않으며 검증된 증거 없이 취약점을 확정하지 않습니다.

## 자동 독립 리뷰 (실험적)

Linux의 Bubblewrap 격리 환경과 선택한 네이티브 CLI 및 API 인증 환경 변수가 필요합니다.
실제 사용 시 전송할 리뷰 요청을 사전에 검토·비식별화하고, 제공자 비용과 데이터 전송에 동의해야 합니다.

```bash
magi-sec doctor --client codex --check-hosted-config
magi-sec run --request examples/manual-review/request.json --client codex --allow-provider-transfer
```

`doctor`는 네트워크를 사용하지 않고 실행 환경·필수 옵션을 검사합니다.
실패 단계와 해결 방향을 제공하며, `--check-hosted-config`는 선택 제공자의 인증 환경변수 존재 여부만 확인합니다. 인증 검증이나 AI 호출은 하지 않습니다.

`--client claude`를 지정하면 Claude Code만 사용하며, `--auditor claude`처럼 역할별 혼합 구성이 가능합니다.
현재 구현은 허가된 요청 데이터만 전송하는 도구 비활성 텍스트 리뷰로, 소스 자동 탐색이나 스캔은 하지 않습니다.
실제 모델 추론과 전체 호환성은 아직 검증하지 않았습니다. [상세 사용 방법 및 제약](docs/automated-review.md)

## 사용 목적에 맞는 점검 강도 선택

개인 개발자와 팀 모두 필요한 검토 강도를 직접 선택할 수 있습니다.
준비된 승인 평가 디렉터리에서 AI 호출 없이 먼저 계획을 확인하세요.

| 모드 | 기본 후보 범위 | 세션 상한 | 전체 시간 상한 |
| --- | --- | ---: | ---: |
| `--mode light` | 신고 라벨 우선 최대 3개 | 9 | 4분 |
| `--mode deep` | 준비된 전체 (최대 32개) | 96 | 30분 |

```bash
magi-sec assessment-run --run-dir runs/synthetic-assessment --mode light --client codex --dry-run
magi-sec assessment-run --run-dir runs/synthetic-assessment --mode deep --client claude --dry-run
```

각 후보는 항상 세 독립 역할이 검토합니다. 모드는 시간·세션·소스
컨텍스트의 기본 예산을 조절할 뿐 합의, 승인이나 증거 기준을 약화하지
않습니다. 기업 정책 파일은 선택 기능이며, 기존 명시적 예산 옵션도
그대로 사용 가능합니다. [Light/Deep 사용 가이드](docs/review-modes.ko.md)

오프라인 미리보기의 `prompt_workload`에서 AI별 애플리케이션 프롬프트
바이트, 크기 제한 초과 역할, 체크포인트 재개 시 남은 작업량을 확인합니다.
Light/Deep/사용자 정의 설정을 비교할 수 있지만 실제 공급자 토큰·요금은
측정하지 않습니다.

### 나만의 점검 설정 저장

```bash
magi-sec profile-init --mode light --profile-id my-backend --output my-review.json
magi-sec assessment-run --run-dir runs/synthetic-assessment --profile my-review.json --dry-run
```

생성한 JSON에 후보 선택 방식, 세션·문맥 예산, 기본/역할별
Codex·Claude 클라이언트와 모델을 설정하고 반복 사용합니다.
명시한 CLI 옵션이 우선하며, 설정 파일은 설치·스캔·전송·범위 변경
권한을 부여하지 않습니다. [사용자 정의 점검 프로필](docs/custom-profile.ko.md)

## 통합 보안 평가 워크플로

**AI 소스 직접 탐색 (실험적):** 별도 `magi-discover` 스킬을 Codex 또는 Claude Code에 설치하고 승인된 로컬 소스를 읽기 전용으로 검토한 결과를 `assessment-prepare --tool source-review`로 연결할 수 있습니다. 탐색 결과는 미검증 후보일 뿐 독립 투표가 아니며, 별도의 세 리뷰 세션이 필요합니다. [AI 소스 탐색 가이드](docs/source-discovery.ko.md)

**선택형 CodeGraph 연동 및 컨텍스트 절감:** 승인된 스냅샷 파일만
`source-graph-stage`로 별도 복사하고, CodeGraph·ast-grep 또는 직접 읽기로
선택한 줄을 `source-context`로 묶을 수 있습니다. `source-discover-run`
은 전송 전 바이트 수 확인 및 명시 승인 후 Codex/Claude Code의
도구 비활성 탐색 한 세션을 실행합니다. CodeGraph는 필수 설치가 아닙니다.
도구가 없으면 `magi-setup`으로 정확한 설치 계획을 제시하고 사용자
동의를 받은 후에만 별도 환경에서 설치할 수 있습니다. MCP 설정은
별도 승인 없이는 변경하지 않습니다. 실제 토큰·비용
절감률과 라이브 호환성은 아직 측정하지 않았습니다.
[CodeGraph·ast-grep 사용 가이드](docs/codegraph.ko.md)

**승인된 코드 기반 3인 자동 리뷰 (실험적):** 스냅샷과 정확한 후보
위치에 연결된 봉인 소스 컨텍스트를 `assessment-run --source-context`로
세 독립 세션에 동일하게 전달할 수 있습니다. 후보 한 개씩 명시적으로
선택하고 전송 전에 역할별 프롬프트 바이트를 확인·승인합니다.
[소스 기반 독립 리뷰](docs/source-context-review.ko.md)

**Git 변경 코드 증분 탐색:** `source-context --git-diff`는 직접 생성한
Git 패치에서 승인된 현재 스냅샷의 변경 줄과 주변 문맥만 선택하여
기존 탐색 흐름으로 연결합니다. Git 실행이나 패치 적용 없이 새 쪽
바이트를 검증하며, 누락을 집계하고 부분 탐색으로 유지합니다.
[Git 증분 탐색 가이드 및 프롬프트 바이트 측정](docs/git-diff-review.ko.md)

**여러 소스 후보 일괄 검증:** `source-review-plan`은 기존 승인
스냅샷과 후보 파일에서 후보별 주변 소스 줄을 자동 선택하고, 하나의
봉인 계획과 전체 프롬프트 바이트 예산을 생성합니다.
`assessment-run --source-review-plan`으로 별도 승인 후 각 후보의
독립 3인 리뷰를 실행합니다. [소스 일괄 리뷰 가이드](docs/source-review-plan.ko.md)

**선택 도구 설치 동의:** [magi-setup](docs/optional-tools.ko.md) 스킬을
사용하면 필요한 무료 오픈소스 도구의 정확한 버전·공식 출처·설치 위치와
명령을 확인한 뒤 승인된 설치만 진행할 수 있습니다.

**소스 위치 확인:** Linux의 `source-snapshot`으로 승인된 파일만 기록한 뒤 `assessment-prepare --source-snapshot … --snapshot-root …`로 현재 소스 바이트와 후보 위치를 확인할 수 있습니다. [소스 스냅샷 가이드](docs/source-snapshot.ko.md)

**처음 실제 프로젝트에 적용한다면:** [실사용 시작 가이드](docs/project-quickstart.ko.md)를 참고하세요. 기존 승인 범위와 보안 도구 결과 하나만 있으면 `assessment-prepare --tool …`로 별도의 계획 JSON 없이 통합 평가를 준비할 수 있습니다.

`magi-sec assessment-prepare`로 여러 보안 도구의 승인된 결과를 하나의 계획에 등록하고 후보별 MAGI 리뷰 요청을 생성합니다. 독립 세션의 결과를 수집해 `magi-sec assessment-collect`로 JSON/Markdown 통합 보고서를 생성할 수 있습니다. 두 명령은 오프라인이며 스캐너·AI를 직접 실행하지 않습니다. [사용 방법 및 합성 예제](docs/assessment-workflow.md)

자동 검토를 사용하려면 준비한 워크스페이스에서 전송 대상과 비용을 먼저 확인합니다.

```bash
magi-sec assessment-run --run-dir runs/synthetic-assessment --all-candidates \
  --client codex --auditor claude --max-sessions 24 --max-seconds 600 --dry-run
```

전송 검토 후 `--dry-run` 대신 `--allow-provider-transfer`를 지정하면 독립 세션을 실행하고 통합 보고서를 출력합니다. 전체 대신 `--candidate 후보ID`를 반복해 선택할 수 있습니다. 세션 수와 전체 실행 시간을 제한하지만 API 요청 수나 요금 한도를 보장하지 않습니다. Linux 격리 환경 및 선택한 제공자의 API 인증이 필요하며 실제 호스티드 호환성은 아직 검증되지 않았습니다. [일괄 리뷰 가이드](docs/batch-review.md)

**프레임워크별 검토 지침:** 소스 발견 및 독립 3인 리뷰에 선택형 `--framework django` 또는 `--framework spring`을 적용하여 인증·인가·객체/테넌트 권한·민감 파일 등을 확인할 수 있습니다. 안내 버전과 실제 프롬프트 바이트를 승인·계획에 반영하고, 옵션이 없으면 기존 공통 검토를 유지합니다. [사용법](docs/framework-guidance.ko.md)

**소스 후보 탐지 품질 평가:** `source-benchmark-prepare`로 Spring/Django의 인증·객체 권한·개인 다운로드 캐시 정책에 대한 고정 양성/음성 소스 12개를 준비하고, `source-benchmark-evaluate`로 후보 발견의 정밀도·재현율·오탐·미탐·미해결·중복을 오프라인 비교합니다. [사용법 및 범위](docs/source-benchmark.ko.md) (합성 정적 레이블이며 실제 AI 정확도나 운영 환경 검증을 의미하지 않습니다.)

**중단 후 이어가기:** `assessment-run --checkpoint-dir`으로 역할별 완료 판정을 비공개 저장하고, `--resume-checkpoint --dry-run`으로 남은 역할을 확인한 뒤 상태 봉인을 승인해 재개할 수 있습니다. 미리보기의 `checkpoint.recovery`는 추가 어댑터 시도 상한, 역할별 남은 횟수 및 중단 원인별 확인 사항을 표시합니다. 완료 역할은 다시 호출하지 않고 시도 한도를 소진한 역할은 제외합니다. `assessment-status --report`는 선택하지 않은 후보와 실제 미완료 후보를 구분합니다. 원본 응답·소스 코드를 체크포인트에 저장하지 않습니다. [재개 사용법](docs/batch-review.md#resume-an-interrupted-review-optional)

## 로컬 보안 검증 및 평가 벤치마크

고정된 합성 API의 정책 위반 6개와 정상 대조군 6개를 각각 두 번 실행해
인증 주체, 계정 상태, 객체 소유권, 테넌트 분리, 관리자 권한, 다운로드
캐시 정책의 실제 동작을 검증합니다. 독립 판정 결과와 검증 증거를 비교해
초기 다수결 및 증거 기반 합의의 정밀도·재현율·오탐·미탐·판정 보류를
측정합니다.

```bash
magi-sec benchmark-prepare --output-dir runs/local-benchmark --round-id round-01
magi-sec benchmark-evaluate --run-dir runs/local-benchmark --format markdown
```

준비·수동 평가 명령은 외부 네트워크나 AI를 실행하지 않습니다. 자동 평가를
사용하려면 같은 HMAC 키와 준비된 워크스페이스에서 먼저 실행 계획을 확인합니다.

```bash
magi-sec benchmark-run --run-dir runs/local-benchmark --all-candidates \
  --client codex --auditor claude --max-sessions 36 --max-seconds 600 --dry-run
```

`--dry-run` 대신 `--allow-provider-transfer`를 지정하면 승인된 독립 세션에서
누락·실패·취소를 반영해 역할별, 초기 다수결, 증거 기반 합의의 지표를 출력합니다.
실제 실행에는 기존 Linux 격리 환경과 제공자 API 인증이 필요하며 비용이 발생할 수
있습니다. [벤치마크 사용 방법](docs/local-benchmark.md)

Linux에서는 선택적 Django/DRF 검증 코퍼스도 실행할 수 있습니다. 실제 DRF
토큰 인증·권한 검사, Django ORM 조회 및 파일 응답을 메모리 SQLite와
테스트 클라이언트로 검증합니다. 기본 설치 및 CI에 Django를 추가하지 않습니다.

```bash
python -m pip install '.[django-lab]'
magi-sec benchmark-prepare --corpus django --output-dir runs/django-benchmark --round-id round-01
magi-sec benchmark-evaluate --run-dir runs/django-benchmark --format markdown
```

동일한 HMAC 키 설정과 실행 흐름은 [Django 벤치마크 가이드](docs/django-benchmark.md)를
참고하세요. 내장 합성 데이터만 사용합니다.

선택적 [Spring API 벤치마크](docs/spring-benchmark.md)도 제공합니다.
실제 Spring Boot 3.5 설정, MVC/MockMvc 및 Spring Security JWT 인증을
사용하여 인증, 비활성 계정, 파일 소유자 접근 제어, 테넌트 격리, 관리자 권한,
다운로드 캐시 정책의 정상·결함 사례 12개를 비교합니다. 실제 JWT 서명·만료
검증이 포함되며 서버 리스너나 운영 애플리케이션은 사용하지 않습니다.
가이드에 따라 Java 라이브러리 준비 후 실행할 수 있습니다.

```bash
magi-sec benchmark-prepare --corpus spring --output-dir runs/spring-benchmark --round-id round-01
magi-sec benchmark-evaluate --run-dir runs/spring-benchmark --format markdown
```

기본 CI에 Java·Maven 설치나 신규 작업은 추가되지 않습니다. 운영 시스템,
실제 AI 제공자 호환성 및 AI 탐지 정확도는 아직 검증하지 않았습니다.

## 증분 점검 대상 선별 및 Git 리비전 확인

- `source-snapshot-compare`: 이전·현재 소스 스냅샷에서 변경된 선택
  파일과 선택 목록의 차이를 비교하고 필요할 때 개인용 경로 목록 생성.
- `assessment-revision-check`: 기존 소스 리뷰 보고서의 원래
  스냅샷과 현재 선택한 파일 바이트가 정확한 로컬 Git 커밋과
  일치하는지 확인.

AI·스캐너 호출 없이 진행하며, 선택 영역 밖의 변경이나 과거 투표의
유효성을 인증하지 않습니다. [실제 사용법](docs/assessment-revision.ko.md)

### CodeGraph·수동 관계 힌트를 활용한 관련 코드 선별

`source-context --git-diff ... --relations ... --mode light`는
검증된 변경 줄에 연결되는 호출자·피호출자·import·참조 좌표를
정해진 예산 내에서 추가합니다. Deep은 더 넓은 관계 탐색을 지원하며
CodeGraph가 없어도 수동 좌표 또는 기존 변경 줄 방식으로 진행할 수
있습니다. 자동 도구 실행/설치 및 AI 전송은 없습니다.
[관계 기반 증분 탐색 가이드](docs/source-relations.ko.md)

여러 후보를 검토할 때는 `source-review-plan --relations ...`로
후보별 문맥을 다르게 구성하고, 전체 3역할 프롬프트 예산 안에서
관계 범위를 추가할 수 있습니다. 모든 선택 후보의 기본 문맥을
우선 확보하며 생략된 관련 범위를 계획·보고서에 기록합니다.
[일괄 리뷰 사용법](docs/source-review-plan.ko.md)

## 취약점 평가 이력 및 재검증 비교

동일한 평가 ID·승인 스코프·소스 ID·HMAC 키를 유지하고, 새로운 라운드 ID로
승인된 최신 스캔 결과를 평가합니다. `assessment-collect` 또는 `assessment-run`의
JSON 보고서를 저장한 다음 이전 결과와 비교할 수 있습니다.

```bash
magi-sec assessment-compare --baseline runs/baseline.json \
  --current runs/current.json --format markdown
```

신규 관찰·지속 관찰·재관찰되지 않은 후보·비교 불가를 구분하고, 독립 판정
변화와 소스 실패/스코프/규칙 버전 변경을 표시합니다. 이전 탐지 결과가 사라졌다는
이유만으로 해결 처리하지 않습니다. [전체 실행 예제 및 제한사항](docs/assessment-retest.md)

## 기업 보안 보고서 연동: SARIF 내보내기

```bash
magi-sec assessment-sarif --report runs/assessment-report.json \
  --output runs/assessment-report.sarif
```

기존 봉인된 평가 JSON을 입력하여 SARIF 2.1.0 파일로 변환합니다.
7종 탐지 결과와 MAGI의 독립 판정 정보를 보존하되, 모든 미검증 후보는
사람이 검토할 대상으로 표현합니다. 기본 모드는 경로를 가리고,
봉인된 소스 리뷰 계획과 명시적 동의가 있을 때만 상대 경로·줄 번호를
포함합니다. 스캐너, AI 실행 또는 외부 업로드는 발생하지 않습니다.
GitHub의 실제 경고 등록 호환성은 아직 검증하지 않았습니다.
[사용 방법 및 제한사항](docs/assessment-sarif.ko.md)

`assessment-handoff --report ... --run-dir ... --output ... --format markdown`으로 기존 평가에서 우선 검토 순서, 역할별 근거, 미완료 역할, 조건부 수정 안내를 생성할 수 있습니다. 실제 취약점이나 해결 여부를 확정하지 않습니다. [개발자 작업 목록](docs/assessment-handoff.ko.md) · [1차 기능 동결 및 출시 기준](docs/v0.1-completion.ko.md)

## 기업·프로젝트별 보안 정책 평가

```bash
magi-sec assessment-policy --report runs/assessment-report.json \
  --run-dir runs/assessment --policy examples/project-policy.json \
  --output runs/policy-result.json
```

프로젝트에서 필수 탐지 도구와 승인 스코프, 도구·규칙 버전 및 관찰 시각 제한,
후보 상태별 허용 개수, 도구가 신고한 심각도 차단 기준, 만료일이 있는 후보 예외를
설정합니다. 봉인된 보고서와 원본 평가 디렉터리를 함께 검증하고, 조직의 정책
평가 결과를 별도 JSON으로 저장합니다. 3개 에이전트의 판정은 변경하지 않습니다.
종료 코드 0은 조직 정책 충족일 뿐 보안 안전을 증명하지 않으며, 3은 정책 차단,
2는 입력·검증 실패입니다. 새로운 CI 작업이나 외부 호출은 없습니다.
[정책 설정 및 운영 방법](docs/project-policy.ko.md)

## 다양한 보안 도구의 기존 점검 결과 가져오기

`magi-sec scan-import`는 아래 도구의 승인된 결과를 공통 보고서와 MAGI 리뷰 요청으로 변환합니다.

| 도구 | 분석 영역 | 현재 지원 범위 |
| --- | --- | --- |
| Nuclei | DAST | HTTP(S) JSONL 탐지 결과 |
| Semgrep | SAST | 소스코드 보안 규칙 결과(JSON) |
| Trivy | SCA | OS·라이브러리·컨테이너 취약점 결과(JSON) |
| Gitleaks | Secrets | 현재 파일·Git 이력 비밀 정보 탐지 결과(JSON), 비밀 값 제외 |
| Trivy config / Checkov | IaC | Dockerfile·Kubernetes·Terraform 등 지정된 소스 설정 진단 결과(JSON) |

스캐너 직접 실행이나 외부 AI 호출은 발생하지 않으며 실제 취약점 판정과는 구분합니다.
[다중 도구 가져오기 사용 방법](docs/scanner-import.md) · [기존 Nuclei 가져오기](docs/nuclei-import.md) · [Gitleaks 민감 정보 보호 가이드](docs/gitleaks-import.md) · [IaC 설정 진단 결과 수집](docs/iac-import.md)

## 실제 Semgrep 도구 실행 검증

Linux에서 선택적으로 Semgrep CE 1.190.0을 설치하면 Python/Java의 고정
정적 분석 사례 6개(패턴 일치 3개, 비일치 3개)를 실행하고 기존 MAGI
평가 워크스페이스를 생성할 수 있습니다. 실제 검사 결과를 가져와
3개 미검증 후보의 리뷰 요청을 생성하며 9개 독립 판정 결과를 기대합니다.

```bash
magi-sec scanner-lab --tool semgrep \
  --semgrep-bin .venv-semgrep/bin/semgrep \
  --output-dir runs/semgrep-lab --round-id round-01
```

설치 및 HMAC 키 설정은 [Semgrep 실행 검증 가이드](docs/semgrep-lab.md)를
참고하세요. 현재 이 명령은 내장 합성 소스만 분석하며 임의의
레포지토리·실제 운영 환경 스캔, CVE 확정, AI 호출을 하지 않습니다.
기존 CI에 Semgrep 설치를 추가하지 않습니다.

## 제약된 Nuclei HTTP 실행 검증

Linux amd64의 고정 공식 Nuclei 3.11.1 바이너리와 Bubblewrap을 사용하는
선택적 합성 테스트 실행 기반을 제공합니다. 사전 네트워크 격리 검사
성공 시에만 내장 루프백 응답 2개를 대상으로 읽기 전용 고정 GET
템플릿을 실행합니다.

```bash
magi-sec scanner-lab --tool nuclei \
  --nuclei-bin /path/to/trusted/nuclei --allow-local-http \
  --output-dir runs/nuclei-lab --round-id round-01
```

[설치 및 검증 가이드](docs/nuclei-lab.md)를 참고하세요. 실제 엔진 버전과
템플릿 문법은 확인했지만 개발 환경의 네트워크 격리 권한 부족으로 HTTP
스캔은 실행하지 않았습니다. 격리 미충족 시 실행을 차단하며, 운영 URL·
임의 CVE 템플릿 실행, 실제 취약점 확정은 허용하지 않습니다.
기존 CI에 Nuclei 설치나 신규 작업을 추가하지 않습니다.

## 실제 Trivy SBOM 의존성 검증

공식 Trivy 0.77.0 Linux amd64 바이너리와 직접 준비한 최신 취약점 DB를
사용해 내장 CycloneDX SBOM 2개의 특정 CVE 탐지 여부를 비교합니다.
다른 CVE가 탐지되면 함께 미검증 후보로 보존합니다. 실제 엔진으로
두 사례의 기대 결과와 MAGI 리뷰 요청 생성을 확인했습니다.

```bash
magi-sec scanner-lab --tool trivy --trivy-bin /path/to/trivy \
  --trivy-cache-dir "$HOME/magi-trivy-cache" \
  --output-dir runs/trivy-lab --round-id round-01
```

[설치, DB 준비 및 검증 가이드](docs/trivy-lab.md)를 참고하세요.
임의 소스·이미지·운영 시스템을 검사하거나 취약점을 확정하지 않습니다.
기존 CI에 Trivy 설치나 DB 다운로드 작업을 추가하지 않습니다.

## 공개 보안 권고와 의존성 버전 대조

`magi-sec advisory-check`로 Trivy 의존성 후보와 로컬 OSV 권고 JSON을 비교할 수 있습니다. Python(PyPI)은 PEP 440 버전 범위를, Java(Maven)는 명시된 정확한 버전 목록의 일치 여부를 비교합니다. 일치·불일치·판단 불가·미검증을 구분하며 취약점을 자동 확정하지 않습니다. 외부 API 호출 없이 MAGI 리뷰 근거를 생성할 수 있습니다. [사용 방법 및 제한사항](docs/advisory-check.md)

## 참여 및 라이선스

- [기여 가이드](CONTRIBUTING.md)
- [개발 및 AI 에이전트 규약](AGENTS.md)
- [보안 정책](SECURITY.md)
- [Apache License 2.0](LICENSE)

소유하거나 명시적인 검증 권한을 받은 시스템에서만 사용해야 합니다.

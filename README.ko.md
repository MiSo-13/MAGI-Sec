# MAGI-Sec

**Codex와 Claude Code를 위한 AI 보안 점검 하네스**

[English](README.md) · [문서](docs/README.md) · [보안 정책](SECURITY.md)

MAGI-Sec은 개발자와 보안팀이 승인된 소스 코드와 보안 점검 결과를 검토하고, 세 독립 역할의 판단과 검증 근거로 취약점 여부를 판단하도록 돕습니다. 공통 AI 스킬과 Python CLI를 결합해 후보 수집, 독립 평가, 합의, 보고서, 재검증을 관리합니다.

스킬이 AI에게 **어떻게 검토할지** 알려준다면, 하네스는 **무엇을, 누가, 어떤 제한 안에서 검토하고 결과를 어떻게 합칠지** 관리합니다. 기존 보안 도구를 대체하는 것이 아니라 함께 사용하며, 제로데이 탐지를 보장하지 않습니다.

## MAGI 동작 방식

```mermaid
flowchart LR
    I["코드 또는 스캐너 결과"] --> P["후보 준비"]
    P --> A["MAGI-01 Analyzer"]
    P --> V["MAGI-02 Verifier"]
    P --> U["MAGI-03 Auditor"]
    A --> C["증거 기반 합의"]
    V --> C
    U --> C
    C --> R["보고서 및 재검증"]
```

| 역할 | 담당 |
| --- | --- |
| Analyzer | 소스 코드·설정 및 취약점 후보 분석 |
| Verifier | 재현 가능한 근거와 검증 방법 확인 |
| Auditor | 오탐, 가정 및 증거의 신뢰성 독립 재검토 |

후보마다 세 세션을 분리하여 독립적으로 판단합니다. 기본 합의는 2/3 다수결이지만 검증된 근거가 있어야 취약점을 확정할 수 있습니다. 누락된 판단과 반대 근거도 함께 기록합니다.

## 빠른 시작

### 1. 설치

Python 3.12 이상이 필요합니다. Windows에서 WSL2는 필수가 아닙니다. 네이티브 Windows/macOS의 오프라인 흐름은 Python 3.13 러너에서 검증했습니다. 실제 AI 클라이언트 호출 검증은 남아 있습니다. WSL2는 Linux 소스 스냅샷과 격리 자동 리뷰 조건을 충족하는 데 유용합니다. [Windows PowerShell 설치 및 운영체제별 지원 범위](docs/platforms.ko.md)

아래는 Linux/macOS/WSL2/ChromeOS Linux 터미널용입니다. Windows PowerShell은 [전용 시작 예제](docs/platforms.ko.md#windows)를 사용하세요.

```bash
git clone https://github.com/MiSo-13/MAGI-Sec.git
cd MAGI-Sec
python -m venv .venv
source .venv/bin/activate
python -m pip install .
magi-sec --version
```

오프라인 점검에는 AI 클라이언트, 스캐너 설치 또는 API 키가 필요하지 않습니다.

### 2. 먼저 합성 예제로 익히기

MAGI-Sec 저장소에서 아래 명령을 실행하면 예제 스캐너 결과를 이용해 점검 계획과 진행 상태를 볼 수 있습니다. AI·스캐너는 실제 실행하지 않습니다.

```bash
umask 077
RUN_DIR="$(mktemp -d)"
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

magi-sec assessment-start --plan examples/assessment-plan.json \
  --output-dir "$RUN_DIR/round-01" --mode light --client codex

magi-sec assessment-status --run-dir "$RUN_DIR/round-01"
```

예상 결과는 입력 소스 6개, 취약점 후보 8개, Light 모드 검토 계획 9세션, 전체 후보에서 아직 검토하지 않은 역할 24개(8 × 3)입니다. 선택에서 제외된 후보는 미검토 상태로 남습니다. 상태 확인의 종료 코드 3은 미완료 검토가 있다는 의미이며 예제 실행 실패가 아닙니다. 이 단계에서 취약점은 검증되지 않았습니다.

실제 프로젝트에서 재검증하려면 동일한 평가 키를 비밀 저장소에 보관하세요. 키와 비공개 코드·보고서는 Git에 커밋하지 않습니다.

### 3. 내 프로젝트에서 사용하기

점검 권한이 있는 기존 프로젝트에 공용 스킬을 설치합니다.

```bash
magi-sec install-skill --project /path/to/project --client codex --skill all
```

Claude Code는 `--client claude`, 양쪽 모두 사용하려면 `--client both`를 지정합니다. 기존 스킬을 덮어쓰거나 외부 도구를 자동 설치하지 않습니다.

호스티드 AI를 사용한다면 프로젝트 자료 전송을 먼저 승인하세요. 승인된 프로젝트에서 Codex 또는 Claude Code를 열고 요청합니다.

> magi-assess를 사용해서 Light 모드로 보안 점검을 준비해줘. 점검 범위와 입력을 먼저 확인하고, 외부 도구 설치나 AI 제공자 전송이 필요하면 물어봐줘.

이미 스캐너 결과가 있다면 승인된 결과 파일부터 검토합니다. 스캐너 결과가 없다면 [magi-discover](docs/source-discovery.ko.md)로 읽기 전용 소스 탐색부터 시작할 수 있습니다.

스킬은 `magi-assess`(전체 흐름 안내), `magi-discover`(후보 탐색), `magi-review`(독립 역할 하나), `magi-setup`(선택적 도구 설치 안내)로 구성됩니다. 스킬 설치만으로 세 에이전트가 자동 실행되지는 않습니다. 기존 AI 클라이언트 로그인이나 네이티브 Windows/macOS 환경에서는 [수동 독립 검토](docs/manual-review.md)부터 시작하세요. Linux 격리 환경과 별도 API 인증이 준비되었다면 [실험적 자동 일괄 검토](docs/batch-review.md)를 선택할 수 있습니다.

## 점검 강도 선택

| 모드 | 기본 선택 범위 | 세션 상한 | 전체 시간 상한 |
| --- | --- | ---: | ---: |
| Light | 우선 후보 최대 3개 | 9 | 4분 |
| Deep | 예산 내 전체 후보 (기본 최대 32개) | 96 | 30분 |

두 모드 모두 후보당 세 역할을 유지합니다. Deep은 예산을 초과하면 실행을 거절합니다. [사용자 정의 프로필](docs/custom-profile.ko.md)로 후보, AI 제공자, 모델, 예산을 지정할 수 있습니다.

AI를 호출하지 않고 미리보기:

```bash
magi-sec assessment-run --run-dir "$RUN_DIR/round-01" --mode light --client codex --dry-run
```

`prompt_workload`는 AI별 애플리케이션 프롬프트 바이트를 보여줍니다. 실제 모델 토큰이나 요금은 아닙니다. [모드 상세 안내](docs/review-modes.ko.md)

## 지원 기능

| 분류 | 지원 워크플로 |
| --- | --- |
| AI | Codex, Claude Code, 역할별 혼합 구성 |
| 웹·CVE 후보 | Nuclei |
| 소스 코드 | Semgrep, AI 후보 탐색, 선택적 Spring·Django 가이드 |
| 의존성·보안 권고 | Trivy, 오프라인 OSV 버전 대조 |
| 비밀 값·인프라 | Gitleaks, Trivy config, Checkov |
| 관련 코드 선별 | Git diff, 선택적 CodeGraph·ast-grep |
| 결과 관리 | JSON, Markdown, SARIF, 개발자 작업 목록, 재검증 비교 및 선택적 프로젝트 정책 |

스캐너 연동은 기존 승인된 결과 가져오기가 기본입니다. 선택 도구는 사용자 동의를 받은 후 설치합니다. 관련 코드만 골라 프롬프트를 줄일 수 있지만 실제 토큰 절감률은 아직 측정하지 않았습니다.

## 사용 가이드

- [처음 사용하는 사람을 위한 실전 가이드](docs/project-quickstart.ko.md)
- [스캐너 결과 가져오기](docs/scanner-import.md) · [AI 소스 탐색](docs/source-discovery.ko.md) · [CodeGraph 및 ast-grep](docs/codegraph.ko.md)
- [수동 검토](docs/manual-review.md) · [자동 독립 검토](docs/automated-review.md) · [중단 후 재개](docs/batch-review.md#resume-an-interrupted-review-optional)
- [개발자 작업 목록](docs/assessment-handoff.ko.md) · [재검증](docs/assessment-retest.md) · [전체 문서](docs/README.md)

자동 리뷰는 실험적 기능으로 지원되는 Linux 네이티브 클라이언트, Bubblewrap, API 인증 및 명시적 데이터 전송 승인이 필요합니다. 기존 구독 로그인 저장소는 자동 실행에서 재사용하지 않습니다. 권한 없는 서비스에는 능동 점검을 실행하지 마세요.

**개발 상태:** v0.1 기능 기준 구현 완료, 정식 릴리스 전입니다. 오프라인 패키징과 CLI 흐름은 검증했습니다. 실제 Codex·Claude 스킬 호출, 호스티드 추론, 격리 Nuclei 실행과 실사용 정확도·비용 검증은 남아 있습니다. [출시 기준](docs/v0.1-completion.ko.md)

## 기여

```bash
python -m unittest discover -s tests -v
```

[기여 방법](CONTRIBUTING.md) · [아키텍처](docs/architecture.md) · [로드맵](docs/roadmap.md) · [Apache-2.0 라이선스](LICENSE)

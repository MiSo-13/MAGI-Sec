# 운영체제별 설치와 지원 범위

[English](platforms.md)

MAGI-Sec의 오프라인 기능과 자동 에이전트 실행은 지원 조건이 다릅니다.
Python 3.12 이상이 필요합니다. 네이티브 Windows/macOS 오프라인 흐름은
Python 3.13 호스티드 러너에서 검증했습니다. WSL2·ChromeOS 실제 장치,
다른 OS 버전과 네이티브 Python 3.12 검증은 남아 있습니다.
[검증 결과](release-validation.ko.md#네이티브-운영체제-검증-2027-01-02)

| 환경 | 설치·스킬·오프라인 평가 | 자동 독립 평가 / 격리 실험 |
| --- | --- | --- |
| Linux | 로컬 검증 완료 | 실험적, 실제 제공자 검증 대기 |
| Windows 네이티브 | Windows Server 2025 x64 오프라인 통과 | 네이티브 미지원 |
| macOS 네이티브 | macOS 26 ARM64 오프라인·스냅샷 통과 | 네이티브 미지원 |
| Windows WSL2 | Linux 워크플로 대상, 검증 대기 | Linux 격리 조건 충족 시에만 |
| ChromeOS Linux 개발 환경 | Linux 워크플로 대상, 검증 대기 | Linux 격리 조건 충족 시에만 |

오프라인 평가에는 입력 준비·미리보기·독립 수동 판정 집계·보고서·
재검증이 포함됩니다. 소스 스냅샷은 Linux 및 macOS의 디스크립터
상대 no-follow 열기를 사용하며 네이티브 Windows에서는 미지원입니다.
격리 자동 실행과 능동 스캐너 실험은 기존 Linux 제한을 유지합니다. 네이티브 Windows/macOS에서
스킬 설치가 가능하더라도 실제 AI 클라이언트의 스킬 발견·호출은
별도로 검증해야 합니다.

## Windows

Python 3.13을 권장합니다(3.12도 패키지 요구 버전 충족).
신뢰하는 MAGI-Sec 체크아웃에서 PowerShell로 실행합니다.
가상환경 활성화 정책을 우회할 필요는 없습니다.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\magi-sec.exe --version
.\.venv\Scripts\python.exe tests/release_smoke.py
```

설치 후 `.\.venv\Scripts\magi-sec.exe install-skill --project "C:\work\approved-project" --client codex --skill all`처럼 사용합니다.
경로를 실제 승인된 프로젝트로 바꾸세요.

### Windows에서 첫 점검 (WSL2 없이)

MAGI-Sec 체크아웃에서 새 PowerShell을 열어 다음 합성 예제를 실행합니다.
예제는 평가 키 환경 변수를 임시로 만들고 제거하므로 기존 키가
설정되지 않은 새 세션에서 실행하세요.

```powershell
$Magi = ".\.venv\Scripts\magi-sec.exe"
$Run = Join-Path $env:LOCALAPPDATA ("MAGI-demo-" + [guid]::NewGuid())
$env:MAGI_EVIDENCE_HMAC_KEY = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
& $Magi assessment-start --plan examples/assessment-plan.json --output-dir $Run --mode light --client codex
& $Magi assessment-status --run-dir $Run
& $Magi review --request examples/manual-review/request.json --analyzer examples/manual-review/analyzer.json --verifier examples/manual-review/verifier.json --auditor examples/manual-review/auditor.json
Remove-Item Env:MAGI_EVIDENCE_HMAC_KEY
```

예제 결과는 후보 8개, 검토 계획 9세션, 상태 확인 종료 코드 3(미완료)입니다.
별도의 합성 판정 예제는 POTENTIAL이며 확정 취약점은 아닙니다.
실제 프로젝트에서는 같은 평가 키를 비밀 저장소에 유지하고 세 개의
새 Codex/Claude Code 세션에서 [수동 독립 평가](manual-review.md)를
수행합니다. 오프라인 CLI·스킬 설치는 WSL2·Bash·API 키를 요구하지 않습니다.

평가 데이터는 일반 로컬 경로와 접근 제한된 NTFS 디렉터리에
보관합니다. Python 3.12 Windows는 POSIX의 0700/0600 권한을
그대로 보장하지 않으며, 3.13도 기존 파일·부모 ACL 전체를 검사하는
것은 아닙니다. [Python 권한 동작](https://docs.python.org/3.13/library/os.html#os.mkdir)을
참고하여 실행 전에 디렉터리 접근 권한을 확인하세요. UNC·장치 경로,
드라이브 상대 경로, 예기치 않은 junction/reparse point는 로컬 파일
경계에서 허용하지 않습니다. 보고서 리다이렉션에는 UTF-8을 사용하는
PowerShell 7을 권장합니다. Windows PowerShell 5의 기본 `>` 인코딩은
이 워크플로에 적합하지 않을 수 있습니다.

네이티브 Semgrep/Gitleaks 결과 또는 위치 미검증 AI 소스 후보에 Windows 상대 경로가 포함되면
[스캐너 입력 가이드](scanner-import.md#1-configure-one-scope-per-scan)의
`path_style: windows-relative` 승인 범위를 사용합니다. 절대 경로,
장치명, 상위 경로 이동은 가져오지 않습니다.

### WSL2가 있으면 좋은 점

WSL2는 선택사항입니다. Linux 도구 환경을 사용할 수 있어 승인 소스
스냅샷, Linux 전용 스캐너 실험, 기존 격리 자동 리뷰(doctor 통과 시)에
유리합니다. 네이티브 Codex/Claude Code에서도 수동 리뷰는 가능합니다.
[Codex Windows Sandbox](https://learn.chatgpt.com/docs/windows/windows-sandbox)와
[Claude Code 설치](https://code.claude.com/docs/en/setup)의 자체 보안 기능은
MAGI의 격리 백엔드로 검증하지 않았습니다. Windows Sandbox/VM도
운영자가 관리하는 환경이며 자동 실행 백엔드는 아닙니다.

## macOS, Linux, WSL2, ChromeOS

신뢰하는 체크아웃에서 설치된 Python 버전을 확인합니다.

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
magi-sec --version
python tests/release_smoke.py
```

3.12보다 낮으면 먼저 승인된 Python 3.12/3.13 환경을 준비하세요.
macOS에서 소스 스냅샷을 만들 때는 `pwd -P`로 확인한 실제 프로젝트
경로와 파일시스템에 저장된 정확한 대소문자·유니코드 표기를 사용하세요.
[소스 스냅샷 가이드](source-snapshot.ko.md)를 참고하세요.
WSL2 또는 ChromeOS에서는 Linux 터미널을 사용하고, 공유 드라이브에
점검 산출물을 두지 말고 Linux 홈의 개인 디렉터리를 사용하세요.

자동 리뷰는 macOS 네이티브 환경 대신 Linux VM 등에서 실행할 수
있습니다. WSL2, ChromeOS Linux, Linux VM도 아래 검사 결과가
통과해야 합니다.

```bash
magi-sec doctor --client codex
```

Claude Code만 사용하면 `--client claude`를 선택합니다. Bubblewrap과
네이티브 Linux 클라이언트 등 [기존 격리 조건](automated-review.md)이
충족되지 않으면 수동 평가를 사용하세요. 격리 검사에 실패했을 때
권한이나 격리를 낮춘 우회 실행은 지원하지 않습니다.

## 검증 방법

`tests/release_smoke.py`는 합성 데이터만 사용하는 설치 CLI 검증입니다.
GitHub Actions → CI → Run workflow에서 `runner_os`와 Python 버전을
선택하면 한 운영체제씩 수동 검증할 수 있습니다. Windows/macOS는
오프라인 호환성 테스트와 스모크를 실행하며, macOS는 같은 수동 작업에서
소스 스냅샷 회귀 테스트도 실행합니다. 기본 PR CI는 기존대로
Linux 한 작업만 실행합니다. WSL2·ChromeOS는 실제 장치에서 별도로
검증합니다. 스모크 성공은 실제 AI/스캐너 호출이나 보안 효과의
검증 결과가 아닙니다.

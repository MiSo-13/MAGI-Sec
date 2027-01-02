# 운영체제별 설치와 지원 범위

[English](platforms.md)

MAGI-Sec의 오프라인 기능과 자동 에이전트 실행은 지원 조건이 다릅니다.
Python 3.12 이상이 필요하며, 아직 실제 Windows·macOS·WSL2·ChromeOS
전용 실행 결과를 검증하지 않았습니다.

| 환경 | 설치·스킬·오프라인 평가 | 자동 독립 평가 / 격리 실험 |
| --- | --- | --- |
| Linux | 로컬 검증 완료 | 실험적, 실제 제공자 검증 대기 |
| Windows 네이티브 | 지원 목표, 수동 검증 대기 | 네이티브 미지원 |
| macOS 네이티브 | 지원 목표, 수동 검증 대기 | 네이티브 미지원 |
| Windows WSL2 | Linux 워크플로 대상, 검증 대기 | Linux 격리 조건 충족 시에만 |
| ChromeOS Linux 개발 환경 | Linux 워크플로 대상, 검증 대기 | Linux 격리 조건 충족 시에만 |

오프라인 평가에는 입력 준비·미리보기·독립 수동 판정 집계·보고서·
재검증이 포함됩니다. 소스 스냅샷과 격리 자동 실행, 능동 스캐너
실험은 기존 Linux 제한을 유지합니다. 네이티브 Windows/macOS에서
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

평가 데이터는 일반 로컬 경로와 접근 제한된 NTFS 디렉터리에
보관합니다. Python 3.12 Windows는 POSIX의 0700/0600 권한을
그대로 보장하지 않으며, 3.13도 기존 파일·부모 ACL 전체를 검사하는
것은 아닙니다. [Python 권한 동작](https://docs.python.org/3.13/library/os.html#os.mkdir)을
참고하여 실행 전에 디렉터리 접근 권한을 확인하세요. UNC·장치 경로,
드라이브 상대 경로, 예기치 않은 junction/reparse point는 로컬 파일
경계에서 허용하지 않습니다. 보고서 리다이렉션에는 UTF-8을 사용하는
PowerShell 7을 권장합니다. Windows PowerShell 5의 기본 `>` 인코딩은
이 워크플로에 적합하지 않을 수 있습니다.

네이티브 Semgrep/Gitleaks 결과가 Windows 상대 경로를 포함하면
[스캐너 입력 가이드](scanner-import.md#1-configure-one-scope-per-scan)의
`path_style: windows-relative` 승인 범위를 사용합니다. 절대 경로,
장치명, 상위 경로 이동은 가져오지 않습니다.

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
오프라인 호환성 테스트와 스모크만 실행하고 기본 PR CI는 기존대로
Linux 한 작업만 실행합니다. WSL2·ChromeOS는 실제 장치에서 별도로
검증합니다. 스모크 성공은 실제 AI/스캐너 호출이나 보안 효과의
검증 결과가 아닙니다.

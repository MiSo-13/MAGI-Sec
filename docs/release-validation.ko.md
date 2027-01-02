# 배포물 오프라인 검증

정식 배포 전 Git 체크아웃이 없는 환경에서도 MAGI-Sec 설치 및 기본
작업 흐름을 재현할 수 있어야 한다. 소스 배포물(sdist)은 테스트와
공개 합성 예제, 사용 가이드를 포함한다. wheel은 실행 패키지와 내장
스킬·필수 픽스처만 설치하며, 전체 예제나 문서의 설치를 요구하지 않는다.
공개 소스만 포함하는 깨끗한 체크아웃에서 빌드한다. 실제 점검 결과,
인증 정보, 비공개 보고서가 있는 작업 디렉터리에서 빌드하지 않는다.

## 재현 절차 (Linux)

실제 AI/스캐너 호출과 별개인 수동 배포 검증이다. 기본 PR CI에 별도
빌드 작업을 추가하지 않는다. 아래 명령은 이미 승인 및 설치된
Python 3.12 이상, pip, setuptools 77 이상 및 wheel 빌드 환경을
사용한다. 추가 도구 설치는 운영자의 별도 동의를 받아 수행한다.

깨끗한 소스 사본의 루트에서 다음을 실행한다.

```bash
mkdir -p dist
python -c 'from setuptools.build_meta import build_sdist, build_wheel; build_sdist("dist"); build_wheel("dist")'
tar -tzf dist/magi_sec-*.tar.gz
```

압축 파일에 `docs/`, `examples/`, `skills/`, `tests/`,
`README.ko.md`, 라이선스와 보안 신고 안내가 포함되는지 확인한다.
소스 배포물을 새 디렉터리에 풀고 그 소스에서도 wheel을 빌드한다.

```bash
mkdir -p /tmp/magi-release-source
tar -xzf dist/magi_sec-*.tar.gz -C /tmp/magi-release-source
cd /tmp/magi-release-source/magi_sec-*
python -c 'from setuptools.build_meta import build_wheel; build_wheel("dist")'
```

실제 릴리스마다 충돌하지 않는 새 경로를 사용한다. Python 3.12와
3.13 각각의 가상환경에서 위 wheel을 설치해 검증한다. 아래는 3.12
예시이며, 3.13에서는 실행 파일과 가상환경 경로를 바꾼다.
`/approved/wheelhouse`는 사전에 승인한 의존성 wheel
(`packaging>=24.2`)이 있는 로컬 디렉터리로 변경한다.

```bash
python3.12 -m venv /tmp/magi-release-312
source /tmp/magi-release-312/bin/activate
python -m pip install --no-index --find-links /approved/wheelhouse dist/magi_sec-*.whl
magi-sec --version
python -m unittest discover -s tests -v
python tests/release_smoke.py
deactivate
```

`release_smoke.py`는 설치된 CLI 진입점을 임시 디렉터리에서 호출한다.
실제 사용자 인증 정보, 기존 HMAC 키 또는 PYTHONPATH를 상속하지
않고 일회용 합성 키와 공개 예제를 사용한다. 두 클라이언트의 내장 스킬
설치·재실행·충돌 거부, 6개 도구 결과 준비, Light/Deep 미리보기,
미완료 상태, 합성 수동 판정, 보고서, 개발자 작업 목록, SARIF와 재검증
비교를 확인한다. 기본 회귀 테스트에는 포함하지 않는다.
합성 판정은 실제 AI의 독립성이나 탐지 정확성을 검증하지 않는다.

Windows·macOS 오프라인, WSL2·ChromeOS의 수동 검증은
[운영체제별 안내](platforms.ko.md)를 참고한다. 기존 PR CI를 늘리지
않고 선택한 운영체제만 수동 실행한다.

## 개발 중 검증 기록 (2027-01-02)

소스 배포물에 누락되던 예제 및 가이드를 포함하도록 수정했다.
직접 빌드한 wheel과 sdist에서 재빌드한 wheel의 실행 패키지 파일
내용이 일치하는 것을 확인했다. 빌드에는 사전 설치된 setuptools
84.2.1을 사용했으며, 네트워크 없이 각각 새 가상환경을 만들고
로컬에 이미 설치되어 있던 `packaging`만 복사한 뒤 sdist에서
재빌드한 wheel을 설치했다. 외부 의존성 다운로드/해결 검증은
수행하지 않았다.

| 검증 | Python 3.12.16 (packaging 26.4) | Python 3.13.5 (packaging 25.0) |
| --- | --- | --- |
| 추출된 sdist 전체 회귀 테스트 | 515 통과 / 6 건너뜀 | 515 통과 / 6 건너뜀 |
| 체크아웃 밖 CLI 오프라인 스모크 | 통과 | 통과 |
| Light / Deep 역할 계획 | 9 / 24 | 9 / 24 |
| 합성 판정 집계 | POTENTIAL 8, 확정 0 | POTENTIAL 8, 확정 0 |
| 재검증 비교 | 신규·지속·미재관찰 각 1, 해결 검증 0 | 동일 |

건너뛴 6개는 선택 Django/DRF 실험 2개, Spring 실험 1개 및
실제 Nuclei·Semgrep·Trivy 실험 각 1개다.
아직 실제 Codex/Claude 스킬 발견 및 호출, API 인증·격리, 실제
스캐너 실행, 정확도·토큰 사용, 일반 사용자 환경에서의 설치와
피드백은 검증하지 않았다. 위 기록은 [1차 완료 기준](v0.1-completion.ko.md)의
오프라인 배포 및 CLI 검증 부분에만 해당하며 전체 출시 승인이나
운영 적합성을 선언하지 않는다. 버전·태그·릴리스는 변경하지 않았다.


## 네이티브 운영체제 검증 (2027-01-02)

PR #47 병합 커밋 `9e0224e0c081343ad9df1bffa4f500a8164796d2`에서
기존 CI를 각 운영체제별로 수동 실행했다. Python 3.13.17을 사용했으며
패키지 설치와 실제 호스티드 OS의 오프라인 테스트 결과를 확인했다.
기본 PR CI는 Linux 1개 작업으로 유지한다.

| 검증 | [Windows #50](https://github.com/MiSo-13/MAGI-Sec/actions/runs/53236886621) | [macOS #51](https://github.com/MiSo-13/MAGI-Sec/actions/runs/53237030932) |
| --- | --- | --- |
| 환경 | Windows Server 2025 x64 (10.0.26100) | macOS 26.7.3 ARM64 |
| 패키지 설치 | 통과 | 통과 |
| 플랫폼 테스트 | 11 통과 / 3 건너뜀 | 13 통과 / 1 건너뜀 |
| macOS 소스 스냅샷 회귀 | 적용 대상 아님 | 13 통과 |
| 설치 CLI 오프라인 스모크 | 통과 | 통과 |

Windows에서 실제 junction 거부를 확인했다. Windows에서 건너뛴 3개는
POSIX 디스크립터 테스트이며, macOS에서 건너뛴 1개는 Windows junction
테스트다. 스모크는 합성 데이터의 양쪽 스킬 설치, 후보 준비·미리보기,
수동 판정 집계·보고서·재검증을 확인한다. 별도의 Linux 전체 회귀는
PR #47 [CI #49](https://github.com/MiSo-13/MAGI-Sec/actions/runs/53236364506)에서 통과했다.

이 결과는 위 러너 및 Python 버전의 오프라인 호환성 검증이다. Windows
10/11 개인 PC, 다른 macOS 버전/CPU, 네이티브 Python 3.12, WSL2 및
ChromeOS 실제 장치, AI 클라이언트 호출·격리·스캐너 실행·실제 취약점
탐지 품질은 검증하지 않았다. 네이티브 Windows/macOS 자동 실행은
활성화하지 않는다. 전체 출시 기준은 아직 미완료다.

# AI 소스 코드 취약점 후보 탐색 (실험적)

기존 탐지 도구 결과뿐 아니라 **Codex 또는 Claude Code에서 수행한
읽기 전용 소스 리뷰의 후보**도 MAGI-Sec 검증 절차에 연결할 수 있습니다.
탐색 스킬은 후보를 제안하며, 하네스는 제한된 형식의 후보를 가져와
기존 세 참가자용 요청을 생성합니다.

| 단계 | 담당 | 결과 |
| --- | --- | --- |
| 탐색 | 별도 AI 세션 (magi-discover) | 아직 검증되지 않은 후보 JSON |
| 후보 준비 | MAGI-Sec CLI | 스코프 검증, 후보 ID와 검토 요청 |
| 독립 리뷰 | MAGI-01 / MAGI-02 / MAGI-03 | 서로 독립적인 초기 판정 |
| 합의 | MAGI-Sec 정책 | 근거·투표·한계를 포함한 결과 |

탐색 세션은 네 번째 투표자가 아닙니다. 수동 스킬 탐색 외에
[선택형 CodeGraph 및 자동 탐색](codegraph.ko.md)으로 승인된 최소
소스 컨텍스트의 실험적 단일 세션 실행을 준비할 수 있습니다.
실제 클라이언트의 스킬 로딩 및 추론 호환성은 아직 검증해야 합니다.
[소스 기반 자동 독립 리뷰](source-context-review.ko.md)도 명시 승인된
동결 컨텍스트를 전달할 수 있으며, 원본 프로젝트 파일에는 접근하지
않습니다. 아래 독립 수동 리뷰 경로도 유지됩니다.

## 1. 스킬 설치

신뢰하는 MAGI-Sec Python 패키지를 설치한 후 실행합니다. 내장 스킬을
사용하는 경우 별도의 체크아웃은 필요하지 않습니다.
아래 경로를 실제 승인된 프로젝트 경로로 바꾸세요.

```bash
magi-sec install-skill --project /path/to/approved-project \
  --client codex --skill magi-discover

magi-sec install-skill --project /path/to/approved-project \
  --client codex --skill magi-review
```

Claude Code만 사용하려면 `--client claude`, 양쪽 모두에는
`--client both`를 지정합니다. 두 스킬은 별도 디렉터리에 설치되며
기존 파일을 덮어쓰지 않습니다. `--skill`을 생략한 기존 사용법은
`magi-review` 설치로 유지됩니다.

## 2. 승인 범위 내에서 탐색 스킬 사용

승인된 프로젝트에서 새 클라이언트 세션을 열고 설치한
`magi-discover` 스킬의 사용을 요청합니다.
예시 지시 (경로와 한도는 실제 승인 범위에 맞춰 변경):

> magi-discover 스킬로 보안 후보를 탐색해줘. 승인 범위는 이
> 프로젝트의 src/api 및 src/service 아래 일반 소스 파일만이야.
> 최대 30개 파일, 각 100 KiB 이내에서 읽기 전용 리뷰를 수행해.
> 인증, 인가, 데이터 노출, 신뢰 경계를 중심으로 검토하고
> 테스트·스캐너·네트워크는 실행하지 마. 비밀 파일 및 심볼릭 링크는
> 제외해. 결과는 magi-source-candidates/1 JSON만 반환해.

AI 클라이언트가 호스티드 제공자를 사용하는 경우, 프로젝트 자료
전송에 대한 조직 정책 및 사용자 승인이 별도로 필요합니다.
권한 제한은 해당 클라이언트의 격리 환경과 운영자가 적용해야 합니다.
스킬의 자연어 지시만으로 파일 접근 제한이 강제되지는 않습니다.
AI가 지정한 경로와 라인은 주장일 뿐이므로 사용자가 확인해야 합니다.
Linux 및 macOS(실기 검증 대기)에서는 [소스 스냅샷](source-snapshot.ko.md)으로
승인된 파일 목록과 위치를 대조할 수 있습니다. 네이티브 Windows에서는
위치 미검증 후보를 가져올 수 있습니다. Windows 상대 경로가 필요한 경우
소스 범위에 `"path_style": "windows-relative"`를 명시하세요. 절대 경로,
범위 밖 경로 및 장치 경로는 거부하며 파일을 직접 읽지 않습니다.

출력 JSON을 개인 디렉터리의 `candidates.json`에 저장합니다.
[후보 형식](../skills/magi-discover/references/candidates.md)은 아래처럼
경로, 줄 범위, CWE 또는 UNKNOWN, 잠정 심각도만 허용합니다.
CVE, 취약점 확정 여부, 판정, 실행 명령, 원본 코드, 자유 서술은
포함하지 않습니다. PARTIAL/FAILED 상태는 불완전한 탐색을 기록합니다.

## 3. 후보를 평가에 연결

기존 [소스 범위 JSON](../examples/source-review/scope.json)을
참고하여 실제 경로·승인 참조를 운영자가 직접 선언합니다. AI의 후보
문서가 권한을 부여하거나 스코프를 변경할 수 없습니다.

동일 평가에 사용하는 64자리 16진수 HMAC 키를 안전하게 환경 변수
`MAGI_EVIDENCE_HMAC_KEY`에 주입합니다. 다음은 패키지 설치 후 저장소
루트에서 실행하는 **합성 예제**입니다. 예제 후보는 사람이 작성한
[소스 정책 예제](../examples/source-review/project/src/example.py)의
메타데이터이며 실제 AI 응답이 아닙니다.

```bash
umask 077
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
mkdir -p runs
magi-sec assessment-prepare --tool source-review \
  --assessment-id synthetic-source --round-id round-1 \
  --source-id ai-source \
  --input examples/source-review/candidates.json \
  --scope examples/source-review/scope.json \
  --engine-version synthetic-agent --rules-version checklist-1 \
  --observed-at 2026-01-01T00:00:00Z \
  --output-dir runs/synthetic-source
```

실사용 시 예제 키를 생성하는 대신 지속적인 평가 전용 키를 안전한
비밀 관리 시스템에서 가져오고, 경로·실제 탐색 엔진/모델의 안전한
버전 라벨·체크리스트 버전·관찰 시각을 교체하세요.
다른 도구와 결합하려면 [평가 계획](assessment-workflow.md)에
`tool: source-review`인 소스를 추가하거나, `scan-import --tool
source-review`로 개별 정규화 보고서를 얻을 수 있습니다.

후보 ID는 스코프, 공개용 자산 ID, 상대 경로/줄 범위의 HMAC과 CWE를
결합합니다. 같은 키와 위치/분류의 정확한 중복은 병합합니다. 다른
위치·분류 또는 다른 탐지 도구의 후보는 CWE만 같다는 이유로 합치지
않습니다. 원본 후보 JSON 해시도 키 기반으로 처리하며 원본 경로,
소스 또는 설명은 정규화 보고서에 포함하지 않습니다. CWE 및 위치
등의 제한된 정보도 민감할 수 있으므로 외부 전송 전 점검이 필요합니다.

입력 문서는 최대 64 KiB, 후보 행 최대 256개입니다. 잘못된 행과
범위 밖 행은 제외하고 경고를 기록합니다. PARTIAL과 FAILED도
각각 불완전·실패 탐색 경고로 남습니다(FAILED는 후보가 없어야 함).
다른 소스 처리는 계속할 수 있으며 종료 코드 3은 경고 있는 결과를
나타냅니다. 문서 형식 오류는 입력 실패로 기록됩니다.
COMPLETED/빈 후보 목록도 소스 검토 완전성이나 안전성을 증명하지
않습니다. 기본 입력 방식은 실제 파일/줄 범위를 확인하지 않습니다. [스냅샷 연계 방식](source-snapshot.ko.md)은 운영자가 선택한 파일의 현재 바이트 및 후보 줄 범위를 검증하지만, 유효한 위치에서도 허위 취약점 주장이 있을 수 있습니다.

## 4. 독립 리뷰 세션에 전달하고 결과 수집

준비된 `sources/ai-source.json`의 후보별 `source_refs`(예:
`/candidates/0`)를 통해 개인 디렉터리에 보관한 원본 후보 행을
찾을 수 있습니다. 운영자가 그 경로/줄 및 주장의 타당성을 확인하고,
승인된 최소한의 동일 소스 컨텍스트를 별도 세션에 제공합니다.
원본 파일과 준비된 묶음을 변경하지 말고, 실제 프로젝트 소스가
바뀌었다면 새 라운드를 준비하세요.

각각 새 세션에 설치한 `magi-review` 스킬과 동일 요청 JSON,
할당 역할과 새 run ID를 전달합니다. 탐색 세션의 대화·자유 서술
판정 및 이전 참가자 응답은 제공하지 않습니다. 참가자는 승인된
출처를 스스로 판단하고 근거가 부족하면 ABSTAIN을 제출합니다.
[통합 평가 가이드](assessment-workflow.md#2-review-candidates-independently)에
따라 세 결과를 별도 역할 디렉터리에 보관하고 수집합니다.

```bash
magi-sec assessment-collect --run-dir runs/synthetic-source > runs/source-report.json
```

응답을 제출하지 않은 합성 예제에서는 세 역할이 UNAVAILABLE이며
후보는 INCONCLUSIVE입니다. 세 역할이 모두 VULNERABLE이라 해도
검증된 재현 근거가 없어 POTENTIAL로 남습니다. 소스 제안은
검증된 증거나 독립 투표로 간주하지 않습니다.

[CodeGraph 및 자동 탐색](codegraph.ko.md)은 같은 후보 형식으로
선택한 검증 소스 컨텍스트를 전달하는 실험적 실행 경로입니다.
[승인된 소스 기반 3인 자동 리뷰](source-context-review.ko.md)에서는
스냅샷에 연결된 후보 한 개의 동일 컨텍스트를 세 세션에 전달할 수
있습니다. 실제 호스티드 호출 및 효과는 아직 검증되지 않았으며,
재현 가능한 근거 검증을 대체하지 않습니다.

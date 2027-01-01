# 승인된 최소 코드 기반 3인 자동 리뷰 (실험적)

기존 `assessment-run`은 기본적으로 정규화된 후보 메타데이터만
모델에 제공합니다. 이제 스냅샷에 연결된 AI 소스 후보 한 개에 한해
승인된 **동일한 소스 조각**을 MAGI-01/02/03의 각 격리 세션에
제공할 수 있습니다. 기존 메타데이터 리뷰, 스캐너 및 합의 절차는
그대로 유지합니다. 모델 다수결만으로 취약점이 확정되지는 않습니다.

## 1. 후보와 검토 범위 준비

[소스 스냅샷](source-snapshot.ko.md) 및
[CodeGraph/ast-grep 가이드](codegraph.ko.md)에 따라 승인 파일을
선택하고 컨텍스트를 생성합니다. 아래는 가이드의 합성 예시에서
`runs/source-assessment`를 준비한 상태입니다. 실제 사용에서는
기존 개인 평가 전용 HMAC 키와 승인 스코프를 유지하세요.

모델이 제안한 후보 자체는 미검증입니다. 준비된 워크스페이스의
manifest에서 정확한 candidate ID를 찾고, 개인 후보 JSON에서
후보 위치를 확인하세요. 예제 후보가 `src/example.py:10-11`이면
`4-6`과 `9-11`을 포함한 앞서 만든 컨텍스트를 사용할 수 있습니다.
필요한 호출자/피호출자와 제어 흐름이 부족하다면 새 컨텍스트를
만들어 다시 검토하세요. 후보 범위 자체는 정확히 일치해야 합니다.

## 2. 오프라인 미리보기

아래 EXACT_CANDIDATE_ID와 위치는 실제 평가 manifest의 후보 ID 및 개인 후보 JSON의 위치로 바꿉니다.

```bash
magi-sec assessment-run --run-dir runs/source-assessment \
  --candidate EXACT_CANDIDATE_ID --max-sessions 3 \
  --source-context runs/discovery-context.json \
  --source-location src/example.py:10-11 \
  --client codex --auditor claude --dry-run
```

실행 전에 전체 평가 봉인, 컨텍스트 HMAC, 후보의 승인 스코프,
스냅샷 HMAC, 정확한 상대 경로/줄 위치 HMAC, 그리고 선택된 소스
조각 안에 후보 위치가 포함되는지 검증합니다. 다른 스냅샷, 미검증
위치 가져오기, 스캐너 후보, 여러 후보 또는 `--all-candidates`와
소스 컨텍스트를 함께 사용하면 거절합니다.

출력에는 선택된 바이트/라인 수, `prompt_bytes_by_role`,
`planned_prompt_bytes`(세 요청 텍스트 합계), `context_hmac_sha256`이
포함됩니다. 프롬프트 바이트는 실제 제공자 토큰, 내부 CLI 오버헤드,
출력 토큰 또는 비용 한도가 아닙니다. 미리보기에서는 제공자
자격증명을 읽거나 모델을 호출하지 않습니다.

## 3. 명시 승인 후 세 역할 실행

개인 컨텍스트 파일에 포함된 원본 코드와 경로를 직접 검토하고,
선택한 두 제공자 모두에 대한 조직의 소스 반출 승인을 확인하세요.
기존 [격리 실행 요건](automated-review.md)과 키 설정을 충족해야
합니다. EXACT_CONTEXT_SEAL은 미리보기에 표시된 정확한 값입니다.

```bash
umask 077
magi-sec assessment-run --run-dir runs/source-assessment \
  --candidate EXACT_CANDIDATE_ID --max-sessions 3 \
  --source-context runs/discovery-context.json \
  --source-location src/example.py:10-11 \
  --client codex --auditor claude --max-seconds 600 --timeout 120 \
  --allow-provider-transfer --approved-context EXACT_CONTEXT_SEAL \
  > runs/hosted-source-review.json
```

각 세션은 고유 run ID와 역할별 프롬프트로 동일한 소스 조각을
검토합니다. 이전 탐색 응답이나 다른 참가자의 의견·근거 주장은
제공하지 않습니다. 정규화된 후보 메타데이터와 승인한 코드만
제공하며 원본 프로젝트, CodeGraph/MCP, 스캐너 및 실행 도구에는
접근하지 않습니다. Codex 단독, Claude Code 단독, 역할별 혼합
구성이 가능합니다. 기존 세션/시간 예산과 실패/기권 처리도 유지합니다.

실행 시 원본 파일을 다시 읽는 대신 평가 준비 당시 스냅샷과 동일한
봉인 컨텍스트를 검증하여 그 동결본만 보냅니다. 소스가 변경되었다면
새 스냅샷과 평가 라운드를 준비해야 합니다. 원본과 현재 배포본의
일치 또는 모델 검토 범위의 완전성을 자동 보장하지 않습니다.

## 4. 출력 및 비교

보고서에는 후보에 연결된 컨텍스트 HMAC 및 바이트/줄 수, 역할별
세션 상태와 합의 결과를 포함하되 원본 코드, 경로, 모델 자유 서술은
저장하지 않습니다. 자체 소스 검토로 발견한 새로운 후보도 별도로
탐색/준비해야 합니다. 후보 누락 또는 CONFIRMED 증거로 해석하지
마세요. 재검증 보고서에서 같은 후보의 리뷰 컨텍스트 봉인이
바뀌었거나 메타데이터 방식으로 전환되었다면 판단 결과의 직접
비교는 NOT_COMPARABLE이고 후보 존재 비교는 유지됩니다.

이 가이드의 직접 `--source-context` 모드는 한 후보에 사용합니다.
여러 후보는 [봉인된 소스 일괄 리뷰 계획](source-review-plan.ko.md)으로
후보마다 주변 코드를 자동 구성해 일괄 실행할 수 있습니다. 실제 Codex·Claude 추론 호환성, ast-grep/CodeGraph
실행, 탐지 품질과 토큰 절감률은 실사용 검증이 아직 필요합니다.

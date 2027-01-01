# 후보별 최소 소스 컨텍스트 일괄 리뷰 (실험적)

[단일 후보 소스 리뷰](source-context-review.ko.md)를 확장한 기능입니다.
한 승인된 소스 스냅샷에 연결된 후보 목록에서 각 후보의 줄 범위와
주변 코드만 추출합니다. 매 후보의 코드 전체를 반복해서 읽을 필요
없이 원본 승인 파일을 한 번 검증하고 후보별 코드 조각을 봉인합니다.
모델 제공자 호출, 코드 그래프, 추가 패키지는 계획 생성에 필요하지
않습니다.

## 1. 기존 평가 준비

[소스 스냅샷](source-snapshot.ko.md)과
[AI 소스 탐색](source-discovery.ko.md)으로 승인된 스냅샷 및 개인
후보 JSON을 만들고, `assessment-prepare --tool source-review`에서
`--source-snapshot`, `--snapshot-root`를 지정해 위치를 검증합니다.
아래는 [CodeGraph 사용 가이드](codegraph.ko.md)의 합성
`runs/source-assessment` 평가(소스 ID `ai-source`)를 사용하는 예시입니다.
사용하는 실제 원본 후보 파일, 정확한 승인 범위와 HMAC 키를 유지해야
합니다.

## 2. 후보별 컨텍스트 계획 생성 (오프라인)

```bash
umask 077
magi-sec source-review-plan --run-dir runs/source-assessment \
  --source-id ai-source \
  --project-root examples/source-review/project \
  --scope examples/source-review/scope.json \
  --snapshot runs/source-snapshot.json --proposals runs/proposals.json \
  --all-candidates --surrounding-lines 8 \
  --max-bytes 16384 --max-prompt-bytes 524288 \
  --output runs/source-review-plan.json
```

`--all-candidates`는 지정한 소스 하나에 속한 모든 후보를 선택합니다.
대신 `--candidate EXACT_ID`를 반복해 원하는 후보만 선택할 수
있습니다. 다른 스캐너 후보나 스냅샷에 연결되지 않은 소스는
자동 리뷰 계획에 포함할 수 없습니다.

전체 원본 파일을 스냅샷 기준으로 한 번 검증하고, 동일 소스 범위·
후보 입력·관찰 시각이 평가에 봉인된 정규화 결과와 정확히 일치하는지
확인합니다. 이후 각 후보에 필요한 코드 조각을 동결합니다.
현재 자동 선택은 **동일 파일의 후보 위치와 주변 줄**에 한정되고,
CodeGraph/ast-grep의 호출 관계를 자동 확대 해석하지 않습니다.
필요시 기존 단일 후보의 수동·그래프 기반 컨텍스트로 더 관련 있는
파일과 줄을 선택해 검토하세요.

| 제한 | 기본 | 허용 범위 |
| --- | ---: | --- |
| 후보 수 | 명시 선택 | 1–32개 |
| 후보 위/아래 줄 수 | 각각 8줄 | 0–50줄, 파일 경계 내 |
| 선택 원문 바이트/후보 | 16 KiB | 1바이트–32 KiB |
| 개별 컨텍스트 | — | 기존 64 KiB JSON 및 줄 제한 |
| 모든 역할 프롬프트 합계 | 512 KiB | 1바이트–4 MiB |
| 전체 개인 계획 문서 | — | 2 MiB |

제한은 바이트 수 기준이며 CLI의 숫자는 실제 바이트 단위입니다.
후보 또는 바이트 한도가 초과되면 실패하고 임의로 후보를 누락하거나
코드를 자르지 않습니다. 파일에서 일부 주변 줄이 없는 것은 파일
경계로 제한됩니다. 별도 새 파일에 다시 계획을 생성할 수 있습니다.

개인 계획 파일에는 코드와 경로가 포함되므로 비밀자료로 취급하세요.
stdout은 후보 ID·컨텍스트 봉인·선택 줄/바이트 수와 전체 프롬프트
바이트 수만 표시합니다. 개별 HMAC, 평가 manifest HMAC, 전체 계획
HMAC이 해당 입력을 연결하며 암호화나 보안 판정은 아닙니다.

## 3. 실행 계획 미리보기 및 승인

```bash
magi-sec assessment-run --run-dir runs/source-assessment \
  --source-review-plan runs/source-review-plan.json \
  --client codex --auditor claude --max-sessions 24 --dry-run
```

별도의 `--candidate`나 `--all-candidates`는 사용하지 않습니다.
계획이 선택을 고정합니다. 준비된 전체 평가 및 계획을 다시 검증하고
세션 수(후보당 3), 선택된 소스 바이트와 역할별/전체 프롬프트
바이트 예산을 보여 줍니다. 이 값에는 제공자 내부 오버헤드,
출력 토큰 및 비용이 포함되지 않습니다. 미리보기는 모델 호출이나
제공자 자격증명 접근을 하지 않습니다.

개인 계획에 저장된 모든 코드 조각과 전송 대상 제공자, 조직 반출
정책을 확인하고 전송을 승인한 경우에만 실행합니다.
EXACT_PLAN_SEAL은 미리보기의 정확한 `plan_hmac_sha256` 값입니다.

```bash
magi-sec assessment-run --run-dir runs/source-assessment \
  --source-review-plan runs/source-review-plan.json \
  --client codex --auditor claude --max-sessions 24 --max-seconds 600 \
  --allow-provider-transfer --approved-context-plan EXACT_PLAN_SEAL \
  > runs/hosted-source-batch.json
```

기존 [격리 실행 요건](automated-review.md), 자격증명 구성,
세션 및 시간 예산은 유지합니다. 각 후보마다 동일한 소스 조각을
세 역할에 각각 제공합니다. 다른 후보의 코드를 자동으로 전달하지
않고 다른 역할의 응답도 전달하지 않습니다. 승인 실패나 계획 변조,
평가 manifest 변경, 예산 위반 시 모델 실행 전에 중단합니다.
일부 세션의 실패/타임아웃/기권은 기존 합의 규칙으로 기록합니다.

결과는 기존 봉인된 평가 보고서로 만들어지며 해당 후보의
`source_context_hmac_sha256`, 세 역할 상태 및 전체 계획 봉인과
바이트 수를 기록합니다. 소스 원문·경로·모델 자유 서술은 보고서에
포함하지 않습니다. 계획에 포함되지 않은 나머지 후보는 검증하지
않았음을 명시합니다. 실행 시 현재 소스를 다시 읽지 않고, 승인된
동결본을 검증하여 전달합니다. 코드 변경 시 새 스냅샷과 평가를
준비하세요.

현재 한 계획은 한 소스 ID와 스냅샷에 한정되며 여러 소스 ID는
별도 계획으로 처리합니다. 실제 CodeGraph/ast-grep 실행, 라이브
Codex/Claude 호환성과 토큰 절감·탐지 품질 검증은 아직 필요합니다.

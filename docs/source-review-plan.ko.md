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
기본 자동 선택은 **동일 파일의 후보 위치와 주변 줄**입니다.
추가적인 승인된 코드 관계가 있으면 아래 관계 확장 옵션을 사용할 수
있습니다. 관계 입력이 없어도 기존 방식으로 진행합니다.

| 제한 | 기본 | 허용 범위 |
| --- | ---: | --- |
| 후보 수 | 명시 선택 | 1–32개 |
| 후보 위/아래 줄 수 | 각각 8줄 | 0–50줄, 파일 경계 내 |
| 선택 원문 바이트/후보 | 16 KiB | 1바이트–32 KiB |
| 개별 컨텍스트 | — | 기존 64 KiB JSON 및 줄 제한 |
| 모든 역할 프롬프트 합계 | 512 KiB | 1바이트–4 MiB |
| 전체 개인 계획 문서 | — | 2 MiB |

제한은 바이트 수 기준이며 CLI의 숫자는 실제 바이트 단위입니다.
기본 후보 문맥 또는 계획 문서 한도가 초과되면 실패하고 임의로
후보를 누락하거나 코드를 자르지 않습니다. 관계 확장의 추가
문맥만 예산 내에서 제한하며 별도 경고를 기록합니다. 파일에서 일부 주변 줄이 없는 것은 파일
경계로 제한됩니다. 별도 새 파일에 다시 계획을 생성할 수 있습니다.

개인 계획 파일에는 코드와 경로가 포함되므로 비밀자료로 취급하세요.
stdout은 후보 ID·컨텍스트 봉인·선택 줄/바이트 수와 전체 프롬프트
바이트 수만 표시합니다. 개별 HMAC, 평가 manifest HMAC, 전체 계획
HMAC이 해당 입력을 연결하며 암호화나 보안 판정은 아닙니다.

### 선택: 후보별 호출·참조 관계 확장

[관계 힌트 형식](source-relations.ko.md)에 따라 원래 평가와 같은
현재 승인 스냅샷에 대한 `magi-source-relations/1` 파일을 준비했다면
후보별로 호출자·피호출자·import·참조 위치를 추가할 수 있습니다.

```bash
magi-sec source-review-plan --run-dir runs/source-assessment \
  --source-id ai-source \
  --project-root /path/to/approved-project \
  --scope runs/source-scope.json --snapshot runs/source-snapshot.json \
  --proposals runs/proposals.json \
  --all-candidates --mode light \
  --relations runs/relations.json \
  --relation-depth 1 --max-related-ranges 8 \
  --max-prompt-bytes 98304 --output runs/related-review-plan.json
```

각 후보의 위치 및 주변 범위를 시작점으로 기존 양방향 관계 탐색을
적용합니다. 같은 소스에 속한 다른 후보들의 전체 문맥을 무조건 합치지
않습니다. 연결된 코드가 겹치는 경우 승인된 일부 원문이 여러 후보의
문맥에 포함될 수 있습니다. 모든 관계 endpoint는 처음에 검증하고
승인된 원본 파일은 한 번씩만 읽습니다.

Light/Deep의 기본 깊이는 1/2 hop, 추가 범위의 기본 상한은 후보당
8/24개입니다. 사용자 정의 프로필은 base_mode, source_bytes,
review_lines, prompt_bytes를 적용하며 `--relation-depth` (1–3),
`--max-related-ranges` (1–32)로 직접 조정할 수 있습니다.

정확한 세 역할의 프롬프트 바이트 합계를 계산하고 **모든 선택
후보의 기본 문맥부터 예약**합니다. 이후 남은 전체 프롬프트 예산을
봉인된 후보 순서대로 추가 관계 범위에 할당합니다. 앞 후보가 추가
예산을 먼저 사용하는 결정적 방식이므로 뒤 후보의 관계 범위가
제외될 수 있습니다. 중요 후보만 명시 선택하거나 추가 범위 한도와
전체 예산을 조정해 새 계획을 만드세요. 필수 기본 문맥 합계 자체가
한도를 넘으면 계획 생성에 실패하며 후보를 자동으로 줄이지 않습니다.

추가 관계 범위가 후보별 컨텍스트/전체 프롬프트/깊이/개수 예산을
초과하거나 관계 시작점이 없으면 해당 범위를 제외하고 종료 코드
3으로 경고가 있는 유효한 계획을 기록합니다. 계획의 `relations`
요약은 후보별 `counts`, 기본/추가 소스 바이트, 기본/추가 계획
프롬프트 바이트를 제공하며 `skipped_batch_prompt_budget_nodes`는
전체 프롬프트 예산으로 제외한 endpoint 수입니다. 오프라인 미리보기
역시 경고가 있는 경우 코드 3이며, 계획의 정확한 문맥 및 경고를
확인해야 합니다. 잘못된 입력, 기본 문맥 또는 전체 계획 문서
예산 초과는 코드 2입니다.

관계 옵션이 없는 기존 계획은 `magi-source-review-plan/1` 형식과
봉인을 유지합니다. 관계 옵션은 `magi-source-review-plan/2`를
생성하며 관계 입력 HMAC, 선택 집계·경고·실제 계획된 문맥까지
새 봉인으로 연결합니다. 구버전 MAGI-Sec은 v2 계획을 읽을 수
없으므로 최신 클라이언트로 검토하세요. 원래 그래프 원문과 관계
좌표는 계획의 별도 메타데이터에 저장하지 않으며 그래프 출처는
검증되지 않은 선언값입니다. 실제 전송은 선택된 원문과 대상 위치
등 기존 계약에 제한되며 별도 제공자·정확한 계획 봉인 승인이
여전히 필요합니다.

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
세 역할에 각각 제공합니다. 다른 후보의 전체 문맥이나 다른 역할의 응답은 전달하지 않습니다.
의미 있는 관계가 실제 선택에 포함되었다면 동일 소스 조각이 일부
후보에 중복되어 제공될 수 있으며 그대로 예산에 계상합니다. 승인 실패나 계획 변조,
평가 manifest 변경, 예산 위반 시 모델 실행 전에 중단합니다.
일부 세션의 실패/타임아웃/기권은 기존 합의 규칙으로 기록합니다.

결과는 기존 봉인된 평가 보고서로 만들어지며 해당 후보의
`source_context_hmac_sha256`, 세 역할 상태 및 전체 계획 봉인과
바이트 수를 기록합니다. 소스 원문·경로·모델 자유 서술은 보고서에
포함하지 않습니다. 관계 기반 v2 계획의 경고는 보고서에도 봉인되며
세 역할이 모두 응답했더라도 코드 3, `has_warnings=true`로
기록됩니다. `assessment-status --report ...`에서
`relation_plan_warnings`와 `relation_warning_candidates`를 확인할 수
있습니다. 기존 프로젝트 정책 경고 차단을 우회하지 않습니다.
계획에 포함되지 않은 나머지 후보는 검증하지
않았음을 명시합니다. 실행 시 현재 소스를 다시 읽지 않고, 승인된
동결본을 검증하여 전달합니다. 코드 변경 시 새 스냅샷과 평가를
준비하세요.

현재 한 계획은 한 소스 ID와 스냅샷에 한정되며 여러 소스 ID는
별도 계획으로 처리합니다. CodeGraph/ast-grep 자체 실행 및 인덱스의 정확성은 검증하지
않습니다. 라이브 Codex/Claude 호환성과 실제 토큰·비용·탐지 품질
검증은 아직 필요합니다.

## 선택형 프레임워크 지침

`source-review-plan --framework django` 또는 `--framework spring`을
기존 준비 명령에 추가할 수 있습니다. 선택 시 v3 계획에서 지침의 내용
다이제스트와 정확한 3인 프롬프트 바이트를 함께 봉인합니다. 관계 확장을
사용하더라도 기본 지침 비용을 먼저 확보합니다. 실행 명령에서 지침을
덮어쓸 수 없으며 기존 v1/v2 계획은 그대로 사용 가능합니다.
[프레임워크 지침 사용법](framework-guidance.ko.md)을 참고하십시오.

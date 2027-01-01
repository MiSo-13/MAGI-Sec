# 소스 취약점 후보 탐지 품질 벤치마크

기존 [동작 기반 벤치마크](local-benchmark.md)는 이미 주어진 후보에 대한
세 역할의 판정 및 증거 기반 합의를 평가합니다. 이 벤치마크는 그 앞 단계인
`magi-discover` 또는 `source-discover-run`의 **후보 발견 품질**을 평가합니다.
평가는 오프라인이며 스캐너, 실제 애플리케이션 실행, 모델 호출 또는 CVE 검증을
자동으로 수행하지 않습니다.

## 평가 범위

`magi-source-discovery/1`은 공개된 12개의 합성 소스 스니펫으로 구성됩니다.
프레임워크별로 각 정책을 위반한 사례와 충족한 사례가 하나씩 있습니다.

| 정책 | Django/DRF | Spring Boot/Security |
| --- | --- | --- |
| 인증된 사용자만 비공개 요약 조회 | 2 | 2 |
| 올바른 테넌트 및 소유자만 개인 보고서 조회 | 2 | 2 |
| 개인 다운로드 응답의 캐시 금지 | 2 | 2 |
| 합계 | 6 | 6 |

`--corpus all`은 전체 12개, `--corpus django` 또는 `--corpus spring`은
각각 6개만 사용합니다. 양성/음성은 각 스니펫에 명시된 **해당 정책의 정적
레이블**입니다. 관련 모델/Repository와 보안 설정에 대한 합성 가정은 소스
주석에 포함되어 있습니다. 이 스니펫은 컴파일·실행하지 않으며, 음성 레이블은
다른 취약점이 없다는 뜻이 아닙니다. 실제 런타임 동작은 기존 Django/Spring
벤치마크와 별도로 검증해야 합니다.

## 1. 오프라인 준비

설치된 MAGI-Sec과 신뢰할 수 있는 작업 디렉터리에서 진행합니다.
합성 예제에서는 아래와 같이 새 키를 만들 수 있지만, 평가 완료까지 같은 키를
유지해야 합니다.

```bash
umask 077
mkdir -p runs
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

magi-sec source-benchmark-prepare \
  --corpus all --output runs/source-fixtures.json
```

기존 소스 스냅샷/컨텍스트 생성 경로를 사용하여 설치 패키지에 포함된 고정 소스만
담은 HMAC 봉인 컨텍스트를 생성합니다. 기존 파일은 덮어쓰지 않습니다.
컨텍스트 봉인은 공개 고정 레이블 레지스트리, 매칭 정책과 소스 내용에 바인딩됩니다.
출력 요약에는 파일·행·바이트 수와 기존 발견 프롬프트의 실제 애플리케이션 바이트
수가 포함됩니다. 이것은 토큰 수나 비용이 아닙니다.

## 2. 독립적인 후보 발견

수행할 모델 또는 도구를 명시적으로 선택합니다. 수동으로는 새로운 독립
Codex 또는 Claude 세션에 컨텍스트의 소스 범위만 전달하고
[magi-discover 계약](source-discovery.ko.md)에 맞는 후보 JSON을 받습니다.
답안 레지스트리나 다른 모델의 판정을 읽게 하지 마십시오.

기존 도구 제한형 호스티드 발견 경로를 사용할 수도 있습니다. 먼저 비용·전송 범위를
확인하고 정확한 제공자 및 설정을 승인합니다. 실제 클라이언트 설치와 인증은
[호스티드 리뷰 전제조건](automated-review.md)을 참고하십시오.

```bash
magi-sec source-discover-run \
  --context runs/source-fixtures.json --client codex --dry-run

# 전송 승인 후, 위 preview의 context_hmac_sha256을 지정:
magi-sec source-discover-run \
  --context runs/source-fixtures.json --client codex \
  --allow-provider-transfer --approved-context "$APPROVED_CONTEXT" \
  --output runs/codex-candidates.json
```

Claude Code를 비교하려면 `--client claude`와 새 출력 파일을 사용하여
별도 승인된 새로운 세션을 실행합니다. 동일 컨텍스트를 사용하고 이전 결과를
공유하지 마십시오. 이 단계에서 MAGI-01/02/03 판정이나 실제 취약점 확정은
진행하지 않습니다.

## 3. 오프라인 평가

```bash
magi-sec source-benchmark-evaluate \
  --context runs/source-fixtures.json --input runs/codex-candidates.json \
  > runs/codex-discovery-score.json

magi-sec source-benchmark-evaluate \
  --context runs/source-fixtures.json --input runs/codex-candidates.json \
  --format markdown
```

컨텍스트 봉인뿐 아니라 설치된 고정 코퍼스와 레이블 레지스트리를 다시 생성해
완전히 동일한 컨텍스트인지 확인합니다. 수동으로 재봉인한 임의의 소스, 다른 키,
범위 밖 좌표, 지원하지 않는 후보 형식은 거부됩니다.

후보가 고정 사례의 파일, 허용된 CWE 및 지정된 정책 앵커 행을 모두 일치시키고
제시한 범위가 최대 8행인 경우에만 해당 사례의 탐지로 인정합니다.
허용 CWE는 이 벤치마크의 사전에 선언된 매칭 별칭일 뿐, 모든 맥락에서 CWE가
동일하다는 의미가 아닙니다. 같은 사례를 여러 번 보고해도 한 번만 계산하며,
추가 매칭과 잘못된 CWE, 앵커 미일치 및 지나치게 넓은 범위는 별도로 집계합니다.

| 지표 | 의미 |
| --- | --- |
| TP / FP | 양성 정책 탐지 / 음성 정책에 대한 잘못된 탐지 |
| FN / TN | 완료된 발견에서 양성 정책을 놓침 / 음성 정책에 대한 매칭 없음 |
| Unresolved | 부분 완료, 실패, 결과 없음에서 매칭되지 않은 정책 |
| Precision | TP ÷ (TP + FP), 사례 단위 |
| Recall | TP ÷ 전체 양성 정책 수 (미해결 포함), 보수적 발견율 |
| Strict proposal precision | 고유 양성 정책 탐지 수 ÷ 전체 제출 후보 수 |
| Duplicate matches | 동일 정책을 반복 매칭한 추가 후보 |
| Unmatched proposals | 정책 매칭 기준을 충족하지 못한 후보 |

`Unmatched proposals`는 레이블이 없는 다른 취약점의 보고일 수 있으므로
실제로 오탐이라고 단정하지 않습니다. 다만 엄격한 제출 후보 정밀도에서는
점수에 포함되어 중복이나 불필요한 후보가 점수를 부풀리지 못합니다.
분모가 0이면 해당 비율은 JSON에서 `null`, Markdown에서는 `n/a`입니다.
프레임워크와 정책별 세부 지표 및 사례별 판정도 포함됩니다.

호스티드 제공자 실패 등으로 후보 파일 자체가 만들어지지 않았다면 아래 명령으로
결과가 없었다는 사실을 명시적으로 기록할 수 있습니다. 모든 사례는 미해결로
남으며, 정상 탐지 결과나 음성 판정을 생성하지 않습니다.

```bash
magi-sec source-benchmark-evaluate \
  --context runs/source-fixtures.json --unavailable
```

종료 코드: `0`은 이 작은 고정 정책 세트의 완료 및 일치, `3`은 미탐·오탐·
중복/미매칭 후보 또는 부분/실패/결과 없음, `2`는 입력 또는 컨텍스트 오류입니다.
이 코드는 프로덕션 보안 배포 게이트가 아닙니다.

## 한계와 비교 방법

- 공개 소스 및 레이블이므로 숨겨진 홀드아웃이 아닙니다. 모델이 레이블을 이미
  알 수 있고, 단순화된 사례만 포함합니다. 12개 결과를 일반적인 보안 탐지 정확도,
  제로데이 발견 능력 또는 새 시스템의 안전성으로 해석하지 마십시오.
- 컨텍스트, 제출 파일 및 결과의 로컬 HMAC은 무결성 추적용입니다. 제출 파일이
  실제 특정 제공자/모델/세션에서 생성되었는지는 증명하지 않습니다. 비교할 때는
  각 실행의 클라이언트·모델·설정·실제 사용량 기록을 별도로 보존하십시오.
- 테스트에서는 레이블 기반 합성 후보, 부분/실패/미매칭, 경계 오류를 사용합니다.
  합성 정답의 100% 점수는 채점기 검증일 뿐 실제 AI 정확도 측정이 아닙니다.
- 실제 후보 발견 품질은 같은 고정 컨텍스트를 각 제공자에 독립적으로 입력하고
  여러 차례 반복한 후 비교해야 합니다. 새로운 통제 사례를 추가하는 경우 코퍼스
  버전을 변경하고 이전 결과와 직접 비교하지 마십시오.
- 이 평가에서 생성된 레이블·점수는 MAGI 판정이나 증거 검증/검증 범위 권한을
  부여하지 않습니다. 실제 점검은 기존 독립 3인 검토 및 근거 검증 흐름을 사용합니다.

## 선택형 프레임워크 지침 비교

[프레임워크 지침](framework-guidance.ko.md)을 사용하면 같은 컨텍스트에서
공통 프롬프트와 `--framework django` 또는 `--framework spring`을 각각
별도로 실행할 수 있습니다. 지침이 선택된 발견 결과를 평가할 때
`source-benchmark-evaluate --framework django`처럼 선언하면 버전/다이제스트와
해당 프롬프트 바이트를 기록합니다. 준비 명령의 기본 프롬프트 바이트는 공통
프롬프트 기준이며, 실제 전송 전에는 발견 dry-run 출력의 바이트를 사용하십시오.

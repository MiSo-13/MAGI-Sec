# 프레임워크별 보안 검토 지침

MAGI-Sec은 기본적으로 프레임워크에 독립적인 소스 발견과 3인 검토를 수행합니다.
필요할 때만 `--framework django` 또는 `--framework spring`으로 설치 패키지에
포함된 작은 버전 고정 체크리스트를 선택할 수 있습니다.

| 지침 | 집중 검토 대상 |
| --- | --- |
| django | Django/DRF의 유효 인증·인가 설정, ViewSet 동작별 권한, queryset 객체/테넌트 범위, serializer 입력, 파일 접근 및 민감 응답 |
| spring | Spring MVC/Security 필터 체인·요청/메서드 인가, Controller–Service–Repository의 객체 권한, 입력 바인딩, 파일 접근 및 민감 응답 |
| 옵션 없음 | 기존 공통 프롬프트 (그대로 유지) |

이 지침은 탐지 규칙이나 취약점 확정이 아니라 **코드를 읽을 때 확인할 질문**입니다.
프레임워크 버전과 실제 설정 및 보완 통제를 고려하고, 필요한 코드가 주어지지 않았다면
단정하지 않습니다. 인증과 객체 접근 권한은 별개이며, API·세션 방식에 맞는 CSRF,
안전한 데이터 접근 및 파일 처리 정책을 확인합니다. 임의 지침 파일을 읽거나
프로젝트의 문구로 프레임워크를 자동 선택하지 않습니다.

참고한 공식 문서:
- [Django security](https://docs.djangoproject.com/en/5.2/topics/security/)
- [Django REST Framework permissions](https://www.django-rest-framework.org/api-guide/permissions/)
- [Spring Security request authorization](https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html)

## 1. 후보 발견

기존 [소스 컨텍스트](codegraph.ko.md)가 준비된 상태에서 새 옵션을 추가합니다.

```bash
magi-sec source-discover-run --context runs/context.json \
  --client codex --framework django --dry-run
```

출력의 `framework_guidance`에는 선택한 프레임워크, 안내 버전 및
`guidance_sha256`이 표시되며, `prompt_bytes`에는 추가 안내 문구의 실제 바이트가
포함됩니다. 정확한 소스 컨텍스트 봉인과 안내 다이제스트를 검토한 뒤 별도로 승인합니다.

```bash
magi-sec source-discover-run --context runs/context.json \
  --client codex --framework django --allow-provider-transfer \
  --approved-context "$APPROVED_CONTEXT" \
  --approved-guidance "$APPROVED_GUIDANCE" \
  --output runs/django-candidates.json
```

`--client claude`도 동일한 경로를 사용합니다. 지침은 기존 소스 선택과 모델
응답 형식, 유효 좌표 제한을 바꾸지 않습니다.

## 2. 독립 3인 소스 리뷰

### 여러 후보: 권장 방식

기존 [일괄 소스 리뷰 계획](source-review-plan.ko.md)을 준비할 때
`--framework spring` 또는 `--framework django`를 함께 지정합니다.
예를 들어, 기존 `source-review-plan` 명령의 모든 범위/스냅샷/후보 옵션은
그대로 유지하며 다음 옵션을 추가합니다.

```text
--framework spring --max-prompt-bytes 524288
```

가이드가 선택된 계획은 v3 형식입니다. 고정 지침의 버전·내용 다이제스트가
전체 계획 HMAC에 포함되어, 선택한 지침을 누락하거나 이후 임의로 바꿀 수 없습니다.
`--relations`를 함께 사용할 수 있으며, **모든 후보의 3인 기본 프롬프트와
가이드 비용을 먼저 확보**하고 남은 예산으로 관련 소스 범위를 확장합니다.

실행에서는 기존처럼 `assessment-run --source-review-plan ... --dry-run`으로
계획을 검토합니다. 승인 후 `--approved-context-plan`과 별도의 전송 동의를
지정합니다. 계획에 있는 지침을 자동으로 적용하므로 실행 시 `--framework`나
`--approved-guidance`를 다시 지정하지 않습니다. 지침 변경 시 새로운 계획 및
승인이 필요합니다.

### 단일 후보

기존 [단일 소스 리뷰](source-context-review.ko.md)의
`assessment-run --source-context ... --source-location ... --candidate ...`
명령에 `--framework django`를 추가하고 `--dry-run`으로 확인합니다.
실행 시 기존 `--approved-context`에 더해, 출력
`source_review.framework_guidance.guidance_sha256`을
`--approved-guidance`로 지정해야 합니다. 메타데이터만 전송하는 리뷰에는
프레임워크 지침을 적용할 수 없습니다.

각 역할은 같은 승인된 소스와 프레임워크 체크리스트를 받지만, 고유 역할
관점으로 독립 판단합니다. 다른 역할의 결과는 포함되지 않습니다.

## 3. 호환성과 보고

- 지침 옵션을 생략하면 기존 프롬프트, v1/v2 계획 및 체크포인트 형식은 유지됩니다.
- Light/Deep과 커스텀 프로필의 후보·시간·바이트 예산과 별개로, CLI에서 지침을
  명시적으로 선택합니다. 프로필 파일을 수정할 필요는 없습니다. 여러 프레임워크가
  있는 경우 선택한 프레임워크별로 계획을 나누거나 기존 공통 리뷰를 사용합니다.
- v3 계획은 현재 설치된 지침 참조가 일치해야 읽을 수 있습니다. 안내 문구가
  수정되어 다이제스트가 바뀌면 새 계획을 준비하고 승인해야 합니다.
- 체크포인트는 프레임워크 안내를 포함한 기존 실행 미리보기에 바인딩되므로 다른
  안내로 기존 판정을 재사용하지 않습니다. 재검토 비교도 지침이 바뀌면 판정을
  직접 비교 가능한 결과로 취급하지 않습니다.
- 보고서는 가이드 이름·버전·다이제스트, 후보별 안내 다이제스트 및 프롬프트
  바이트를 보존하고, 원본 소스나 피어 응답을 저장하지 않습니다.

## 4. 품질 평가

[소스 발견 품질 벤치마크](source-benchmark.ko.md)의 같은 컨텍스트에서
기존 공통 지침과 선택한 프레임워크 지침으로 별개의 독립 발견 세션을 진행합니다.
평가 시 `source-benchmark-evaluate --framework django`를 지정하면 선언한
지침과 해당 프롬프트 바이트를 함께 기록합니다. 옵션을 생략한 평가와 비교하여
실제 탐지율, 오탐 및 미해결 결과를 평가하십시오.

이 정보는 실행자의 선언이지 실제 제공자나 프롬프트의 증명이 아닙니다.
프레임워크 지침을 추가했다고 탐지율이 개선되었다고 볼 수 없으며,
실제 Codex/Claude 반복 실행과 더 많은 독립 사례를 통한 평가가 필요합니다.
MAGI의 합의, 증거 검증, 범위 및 전송 정책은 그대로 적용됩니다.

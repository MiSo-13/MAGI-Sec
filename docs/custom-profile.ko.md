# 사용자 정의 점검 프로필

Light/Deep은 기본 프리셋입니다. 개인 프로젝트, 팀별 개발 프로젝트,
기업 보안 검토마다 같은 옵션을 반복 입력하지 않도록 사용자 정의
프로필 JSON을 저장하고 다시 사용할 수 있습니다. 기업 보안
[정책 파일](project-policy.ko.md)과는 목적이 다릅니다. 프로필은 작업량과
클라이언트 기본값이고, 정책은 평가 결과의 조직 기준 충족 여부입니다.

## 처음 만들기 (오프라인)

```bash
magi-sec profile-init --mode light --profile-id my-backend \
  --client codex --output my-review.json
```

생성된 JSON을 텍스트 편집기로 수정하세요. 예를 들어 [개인용 예제](../examples/review-profile.json)는
Light를 기반으로 최대 2개 후보(6개 세션)만 선별합니다.
`--mode deep`으로 집중 검토 설정을 생성할 수도 있습니다.
이 명령에는 스캐너, AI 실행 파일, 공급자 자격 증명 및 HMAC 키가
필요하지 않고 기존 파일은 덮어쓰지 않습니다.

## 사용하기

[시작 가이드](project-quickstart.ko.md)에 따라 승인된 평가 자료를 먼저
준비합니다. 미리보기에서 전송 대상, 역할, 모델, 후보 수와 실제 예산을
확인하세요.

```bash
magi-sec assessment-run --run-dir runs/assessment \
  --profile my-review.json --dry-run
```

같은 파일을 여러 프로젝트에서 사용할 수도 있고 프로젝트마다 별도
프로필을 관리할 수도 있습니다. 프로필에는 승인 범위나 전송 권한을
저장하지 않으므로 각 프로젝트에 별도의 승인된 평가 입력은 여전히
필요합니다. 전송을 승인한 뒤에만 기존 `--allow-provider-transfer`로
실제 리뷰를 실행하세요. 결과는 새 개인용 파일에 보관하세요.

## 편집 가능한 필드 (magi-review-profile/1)

```json
{
  "schema_version": "magi-review-profile/1",
  "profile_id": "personal-backend",
  "base_mode": "light",
  "selection": "triage",
  "client": "codex",
  "roles": {"auditor": "claude"},
  "models": {},
  "budgets": {"max_sessions": 6, "max_seconds": 180, "session_timeout": 45}
}
```

위 예시는 두 클라이언트가 각각 준비되어 있는 경우에만
감사자(Auditor)를 Claude로 설정하는 혼합 구성 예시입니다.
하나만 설치했다면 `roles`를 비우고 `client`에 사용하는 클라이언트를
지정하면 됩니다. `models`에 실제 사용 가능한 모델 식별자를
선택적으로 지정할 수 있습니다(키는 `codex`, `claude`만 지원).
설치 여부나 실제 모델 호환성을 프로필 파일이 보장하지는 않습니다.

| 항목 | 설명 |
| --- | --- |
| `schema_version`, `profile_id`, `base_mode` | 필수. 스키마 버전, 안전한 프로필 식별자, light 또는 deep |
| `selection` | triage(신고 라벨 선별), all(전체 후보), explicit(명시 선택 필요). 생략 시 base_mode에 따름 |
| `client` | 세 역할의 기본 클라이언트: codex 또는 claude. 생략 시 codex |
| `roles` | analyzer/verifier/auditor 별 기본 클라이언트 |
| `models` | 클라이언트별 선택적 모델 식별자 |
| `budgets` | 다음 표의 개별 기본 예산 |

### 예산 조정

| 필드 | 허용 범위 | 의미 |
| --- | --- | --- |
| max_sessions | 3~300 | 독립 세션 상한(후보당 3개) |
| max_seconds | 1~3600 | 배치 전체 초 |
| session_timeout | 1~300 | 세션당 초 |
| source_bytes | 1~32768 | 소스 컨텍스트 바이트 상한 |
| diff_lines | 0~50 | Git 변경 줄 주변 문맥, 한쪽당 줄 수 |
| review_lines | 0~50 | 후보별 소스 검토 주변 문맥, 한쪽당 줄 수 |
| prompt_bytes | 1~4194304 | 소스 리뷰 계획 전체 애플리케이션 프롬프트 바이트 상한 |

생략한 예산은 [기본 모드](review-modes.ko.md)의 값으로 채웁니다.
자동 triage는 세션 상한을 3으로 나눈 몫만큼 선택하고, all은
전체 후보가 예산을 넘을 때 거부합니다. explicit은 명시적 후보
선택을 요구합니다. 미선택 후보가 안전으로 표시되지는 않습니다.
실제 모델 토큰·요금은 위 예산으로 보장되지 않습니다.

## 우선순위 및 기존 모드 호환성

**명시적 CLI 옵션 → 저장 프로필 설정 → 기본 모드 값** 순서로
해석합니다. 명시적으로 `--client claude`를 지정하면 저장된 모든
역할별 클라이언트 기본값도 Claude로 바뀌고, 명시적인 역할별 CLI
옵션(`--auditor` 등)은 다시 그 역할에 대해서만 우선합니다.

```bash
magi-sec assessment-run --run-dir runs/assessment \
  --profile my-review.json --max-sessions 3 --timeout 60 --dry-run
```

`--all-candidates`, `--candidate`, `--source-review-plan`으로
선택을 직접 지정하면 프로필 selection 대신 해당 후보 집합을
검토합니다. 명시 선택은 임의로 잘라내지 않습니다. `--profile`과
`--mode`는 동시에 지정하지 않으며, 기존 명령의 `--mode light`,
`--mode deep` 및 수동 예산 선택은 그대로 사용할 수 있습니다.

## 공통 프로필 사용 범위

| 명령 | 프로필에서 적용되는 기본값 |
| --- | --- |
| assessment-run | 후보 선택, 세션·시간 상한, 역할별 클라이언트 및 모델 |
| source-context | 소스 바이트 및 Git 주변 줄 |
| source-review-plan | 소스 바이트, 후보 주변 줄, 전체 프롬프트 바이트 |
| source-discover-run | 단일 탐색 클라이언트, 모델, 세션 시간 |

각 명령에서 기존의 승인된 입력 경로와 정확한 컨텍스트/계획 승인
절차는 유지합니다. 이미 봉인한 컨텍스트를 프로필이 임의로 확대하거나
축소하지 않습니다. 단일 요청 `run`, 벤치마크, 스캐너 실행 및
수동 `assessment-collect`는 이 프로필의 적용 대상이 아닙니다.

## 신뢰와 재현성

- **명시적 경로만** 읽습니다. 평가 대상 저장소의 설정을 자동 탐색하거나
  모델이 제공한 프로필을 자동 적용하지 않습니다. 신뢰하는 운영자 관리
  파일만 전달하세요.
- 설정에서 승인·범위·자격 증명·실행 파일 경로·명령·평가 대상·합의 규칙을
  지정할 수 없습니다. 미지원 필드, 불리언을 포함한 잘못된 숫자, 중복 JSON 키,
  크기 초과(64 KiB), 심볼릭 링크 등 부적절한 입력은 거부합니다.
- 미리보기 및 평가 보고서는 공식 기본값까지 해석한 프로필의 ID와
  `profile_hmac_sha256`, 실제 적용한 후보 수, 예산, 역할·모델을 표시합니다.
  평가 보고서의 해당 메타데이터는 기존 전체 보고서 봉인에 포함됩니다.
  다른 키를 사용하거나 설정 내용을 변경하면 지문이 달라질 수 있습니다.
  CLI 재정의는 실제 실행 계획에 별도로 표시되며 파일 지문을 바꾸지
  않습니다. 소스 준비 및 탐색 명령은 프로필 ID/지문을 실행 요약에
  표시하고 기존 소스 봉인은 실제 선택 데이터를 그대로 검증합니다.
- 필요하면 `assessment-run` 또는 `source-discover-run` 실제 실행 시
  `--approved-profile`에 미리보기의 `custom_profile.profile_hmac_sha256`
  값을 전달해 프로필 변경을 실행 전에 거부할 수 있습니다. 이는 선택적
  지문 고정 옵션이며 `--allow-provider-transfer` 또는 소스 컨텍스트 승인
  옵션을 대체하지 않습니다.
- 세 독립 역할, 증거 기반 합의, 결과의 `NOT_ATTESTED` 범위 표시,
  경고/중단/미선택 후보 처리 및 조직의 별도 정책은 변경되지 않습니다.

프로필은 보안 정책이나 보안 증거가 아닙니다. 개인과 기업 모두 검토
강도를 조정할 수 있지만, 실제 스캐너 수행 또는 배포 커밋 일치 여부,
실제 안전성, AI 모델 정확도는 별도로 검증해야 합니다.

관계 기반 증분 컨텍스트에서는 신뢰한 프로필의 base_mode가 관계 탐색
깊이/개수의 기본값을 정하고 `source_bytes`, `diff_lines`가 적용됩니다.
`--relation-depth`, `--max-related-ranges`는 개별 명령에서 명시적으로
조정하는 옵션이며 기존 프로필 JSON 스키마와 HMAC 계약은 바꾸지 않습니다.
[관계 기반 증분 탐색](source-relations.ko.md)

`source-review-plan --relations ...`도 base_mode 관계 기본값과
`source_bytes`, `review_lines`, `prompt_bytes`를 적용합니다. 모든
선택 후보의 기본 역할 프롬프트를 먼저 확보하고 추가 범위가 초과하는
경우 v2 계획에 경고를 기록합니다. 프로필 스키마나 HMAC은 기존과
동일합니다. [후보별 리뷰 계획](source-review-plan.ko.md)

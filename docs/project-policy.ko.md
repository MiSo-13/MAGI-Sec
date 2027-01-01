# 프로젝트별 보안 정책 평가

MAGI의 독립 판정 결과와 조직의 검토·배포 기준은 서로 다른 정보입니다.
`assessment-policy`는 기존 봉인 보고서와 동일한 원본 평가 디렉터리를 읽고,
관리자가 정한 기준의 충족 여부만 계산합니다. 스캐너, Codex, Claude Code,
외부 서비스, GitHub Actions 및 배포 시스템을 호출하지 않습니다.

## 시작하기

1. [평가 워크플로](assessment-workflow.md)에 따라 승인된 보고서를 준비하고
   세 역할의 리뷰를 수집합니다. 원본 평가 디렉터리, JSON 보고서와
   동일한 `MAGI_EVIDENCE_HMAC_KEY`가 필요합니다.
2. 보안 담당자가 [예제 정책](../examples/project-policy.json)을 프로젝트에
   맞게 복사·수정합니다. 예제는 `examples/assessment-plan.json`의
   여섯 소스를 대상으로 하므로 다른 평가에는 그대로 사용할 수 없습니다.
3. 평가 결과 저장 디렉터리에 새 파일명을 지정합니다.

```bash
magi-sec assessment-policy \
  --report runs/assessment-report.json \
  --run-dir runs/assessment \
  --policy security/project-policy.json \
  --output runs/policy-result.json
```

| 종료 코드 | 의미 | 조직의 권장 처리 |
| --- | --- | --- |
| 0 | `POLICY_MET` | 설정된 조건 충족. 권한 있는 담당자가 다음 단계 결정 |
| 3 | `POLICY_BLOCKED` | 차단 사유 확인 및 재점검 |
| 2 | 잘못된 입력/봉인/출력 경로 등 | 진행 중단. 정책 결과를 사용하지 않음 |

정책은 CI용 외부 호출 없이도 로컬에서 사용할 수 있습니다. 기존 검토
파이프라인에 연계하는 경우 **종료 코드 0 이외에는 진행하지 않는** 방식으로
운영하세요. 이 명령은 배포 자체를 수행하거나 GitHub 보호 규칙을 수정하지 않습니다.

## 정책 구조 (magi-project-policy/1)

```json
{
  "schema_version": "magi-project-policy/1",
  "policy_id": "backend-release",
  "assessment_id": "team-backend",
  "required_sources": [
    {
      "source_id": "backend-sast",
      "tool": "semgrep",
      "scope_id": "approved-backend",
      "rules_version": "approved-rules-v1",
      "max_age_hours": 24
    },
    {
      "source_id": "backend-sca",
      "tool": "trivy",
      "scope_id": "approved-dependencies",
      "max_age_hours": 24
    }
  ],
  "max_status_counts": {
    "POTENTIAL": 0,
    "INCONCLUSIVE": 0,
    "UNVERIFIED": 0
  },
  "blocked_severities": {
    "semgrep": ["error", "high", "critical"],
    "trivy": ["high", "critical"]
  },
  "exceptions": []
}
```

- 필수 소스: 1~16개, 소스 ID는 대소문자 무관 중복 금지,
  `source_id`·`tool`·`scope_id`는 원본 평가의 정확한 값이어야 합니다.
  지원 도구는 nuclei, semgrep, trivy, gitleaks, trivy-config, checkov,
  source-review입니다. 필요하면 `scope_hmac_sha256`(보고서의
  `source_contexts`에 기록된 값), `engine_version`, `rules_version`,
  `format_version`을 추가해 고정할 수 있습니다. 스코프 ID만 고정하면
  스코프 내용 변경을 감지하지 못하므로 엄격한 운영에서는 승인된 스코프
  HMAC도 고정하세요.
- `max_age_hours`: 선택, 1~8760 정수. 평가 시점의 UTC 시스템 시각에
  비해 관찰 시간이 없거나 너무 오래되었거나 미래이면 차단합니다.
  Nuclei 빈 결과처럼 관찰 시각이 선언되지 않은 보고서는 이 조건을 충족할
  수 없습니다. 미설정 시 보고서 재사용의 신선도를 검증하지 않습니다.
- `max_status_counts`: 상태별 허용 후보 수(0~1000). 생략한 상태는 0입니다.
  활성 예외를 적용한 뒤 전체 평가의 후보 수를 비교합니다. 후보 상태가
  확인된 취약점이나 안전 판정으로 바뀌지는 않습니다.
- `blocked_severities`: 도구별 원본 정규화 심각도. 소문자만 받습니다.
  Nuclei: info/low/medium/high/critical/unknown; Semgrep:
  error/warning/info/low/medium/high/critical/inventory/experiment/unknown;
  Trivy, Trivy config, Checkov, source-review: low/medium/high/critical/unknown;
  Gitleaks: unknown. 지정된 도구의 후보에 해당 값이 하나라도 존재하면
  차단하고, 값 없음 또는 unknown도 차단합니다. 심각도는 도구가 신고한
  라벨일 뿐 MAGI가 검증한 CVSS 점수나 취약점의 실제 위험도가 아닙니다.
  서로 다른 도구 라벨을 임의로 공통 등급으로 변환하지 않습니다.
- `exceptions`: 선택. 최대 1000개, 후보 ID 중복·와일드카드 불허.
  전체 정책 JSON은 64 KiB 이하이며 알 수 없는 필드 및 중복 키를 거절합니다.

### 예외 관리

관리자가 승인한 개별 후보에만 다음 필드를 등록합니다. 실제 평가 보고서에서
`candidate_id`, `source_id`를 확인한 뒤 정확히 복사하세요.

| 필드 | 의미 |
| --- | --- |
| `candidate_id` | 보고서의 정확한 HMAC 기반 후보 ID |
| `source_id` | 해당 후보의 정확한 소스 ID |
| `reference` | 승인 티켓 등 관리용 식별자(예: SEC-1234) |
| `expires_at` | UTC 만료 시각, 예: 2027-01-31T00:00:00Z |

만료 시각에 도달하거나 소스가 다르면 예외는 적용되지 않습니다. 활성 예외는
후보 상태별 개수와 선언 심각도 차단에만 영향을 주며, 원본 상태와 리뷰 완료
여부는 결과에 그대로 남습니다. 예외 ID가 이번 결과에 없으면
`unobserved_exception_ids`에 기록됩니다. 예외 사용은 오탐 확인이나 취약점
해결 증거가 아닙니다.

## 실패 폐쇄 원칙과 결과 관리

- 필수 소스 누락/불완전/불일치, 스코프·버전·관찰 시각 위반, 원본 평가
  경고, 리뷰 미완료, 호스팅 실행 취소/중단은 후보 예외로 해제할 수 없습니다.
  일부 코드만 검토한 source-review처럼 원본에 불완전 경고가 있으면 차단합니다.
- 결과에는 정책 충족 여부, 전체/예외 적용 이후 상태별 개수, 후보 ID,
  차단 사유, 선언 심각도, 예외 상태, 평가 시각, 정책·보고서 HMAC 및 결과
  HMAC을 보존합니다. 모델의 자유 형식 설명이나 소스 경로·코드는 출력하지
  않습니다. 파일은 새로 생성되며 기존 파일을 덮어쓰지 않습니다.
- 정책 파일과 HMAC 키는 검토 대상 코드/PR이나 모델 출력으로부터 독립적으로
  신뢰할 수 있는 보호된 경로에서 관리해야 합니다. 검토 대상 PR 작성자가
  정책이나 키를 수정할 수 있으면 이 게이트는 보안 통제가 아닙니다.
  시각은 신뢰할 수 있는 시스템에서 관리하세요. HMAC은 동일한 키와
  봉인된 로컬 결과의 일치성을 확인하며 실제 스캐너 실행이나 입력의 진위를
  증명하지 않습니다. 스캔 대상과 현재 배포 커밋의 일치 여부는 별도로 확인하세요.
- `POLICY_MET`는 조직의 선언된 조건만 충족했다는 뜻입니다. 후보 0개 및
  모든 역할 완료 상태에서도 탐지 범위, 무취약성, 개선 완료는 증명되지
  않습니다. 결과는 항상 `coverage: NOT_ATTESTED`,
  `provenance_verified: false`입니다. 기존 MAGI 합의 정책은 변경되지 않습니다.

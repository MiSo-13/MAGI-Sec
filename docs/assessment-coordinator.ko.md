# 통합 점검 코디네이터

`magi-assess`는 첫 입력 준비부터 진행 확인까지 안내하는 스킬입니다.
세 독립 역할의 판단을 대신하지 않으며, 스캔·설치·외부 전송에 대한
자동 권한도 부여하지 않습니다.

## 시작하기

[빠른 시작](../README.ko.md#빠른-시작)에서 MAGI-Sec을 설치합니다.
승인된 프로젝트에 공용 스킬을 복사합니다.

```bash
magi-sec install-skill --project /path/to/project --client codex --skill all
```

Claude Code는 `--client claude`, 양쪽은 `--client both`를 사용합니다.
코디네이터만 필요하면 `--skill magi-assess`를 지정합니다.
기존 스킬을 덮어쓰지 않습니다.

> magi-assess로 Light 모드 점검 계획을 준비해줘. 점검 범위와 입력을 먼저 확인하고 외부 도구 설치나 제공자 전송 전에 물어봐줘.

기존 결과나 소스 후보의 입력 준비, 평가 키, 단일/다중 스캐너 명령,
수동/자동 검토 절차는 [실전 가이드](project-quickstart.ko.md)를 따릅니다.
이미 준비된 평가에 `assessment-start`를 반복하지 말고
`assessment-run --dry-run`을 사용해 계획을 조정합니다.

## 진행 상태 확인

```bash
magi-sec assessment-status --run-dir /private/round-01
magi-sec assessment-status --run-dir /private/round-01 --report /private/report.json
```

첫 번째는 수동 판정, 두 번째는 해당 평가의 저장된 보고서를 확인합니다.
두 방식의 투표는 자동 병합하지 않습니다.

| 확인 항목 | 의미 |
| --- | --- |
| `pending_candidates` | 아직 검토하지 못한 후보와 역할 |
| `hosted_review.selected_incomplete_candidates` | 자동 평가에서 실제 선택했으나 미완료인 후보 |
| `hosted_review.unselected_candidates` | Light 등의 선택에서 제외된 후보(실패·재시도 대상 아님) |
| `checkpoint_state: REPORT_SNAPSHOT_ONLY` | 저장 보고서 작성 시점의 기록(현재 체크포인트 상태 아님) |

원래 체크포인트가 있다면 동일한 계획으로
`assessment-run --resume-checkpoint ... --dry-run`을 실행합니다.
`checkpoint.recovery.max_new_session_attempts`와 남은 역할별
시도 횟수를 검토하고, 이미 완료한 역할은 재사용합니다.
소진된 역할은 다시 호출하지 않으며 실제 재개에는 새로운 동의와
정확한 상태 봉인이 필요합니다. [재개 방법](batch-review.md#resume-an-interrupted-review-optional)

`assessment-start`, `assessment-status`의 종료 코드:
0 = 경고 없이 처리됨(안전 판정 아님), 3 = 입력 경고·선택 차단·미완료,
2 = 입력·무결성·운영 오류.

## 추가 작업

[사용자 정의 프로필](custom-profile.ko.md)으로 점검 설정을 재사용하고,
[리비전 비교](assessment-revision.ko.md)와 [관계 기반 문맥](source-relations.ko.md)으로
다음 코드 변경의 승인된 관련 범위를 선별합니다. 과거 투표는 새 평가에
자동 적용하지 않습니다.

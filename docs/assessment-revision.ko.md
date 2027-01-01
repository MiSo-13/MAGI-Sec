# Git 리비전 확인과 증분 점검 대상 선별

MAGI-Sec은 외부 모델을 호출하지 않고 두 가지 작업을 추가로 수행할 수
있습니다. 이전·현재 소스 스냅샷 비교로 변경된 선택 파일을 확인하고,
하나의 소스 기반 평가 보고서가 참조하는 스냅샷의 실제 바이트가
현재 승인된 Git 커밋의 파일과 일치하는지 확인합니다.

## 1. 이전과 현재 소스 스냅샷 비교

같은 승인 범위 및 평가 키를 사용하고, 서로 다른 새 출력 경로에서
[소스 스냅샷](source-snapshot.ko.md)을 생성합니다. 이전 스냅샷은
이미 평가했던 원본을 그대로 보관하세요.

```bash
PRIVATE="$HOME/magi-private"
magi-sec source-snapshot-compare \
  --scope "$PRIVATE/scopes/source.json" \
  --baseline "$PRIVATE/runs/baseline-snapshot.json" \
  --current "$PRIVATE/runs/current-snapshot.json" \
  --output "$PRIVATE/runs/snapshot-delta.json"
```

두 봉인된 스냅샷의 범위와 HMAC을 검증하고 정확한 상대 경로의
키 기반 파일 메타데이터를 비교합니다. 소스 파일, 저장소 전체,
스캐너, Git 프로세스 또는 AI를 읽거나 실행하지 않습니다.

| 분류 | 의미 |
| --- | --- |
| changed | 두 스냅샷에 존재하며 기록한 파일 바이트가 변경됨 |
| unchanged | 선택 파일의 봉인된 메타데이터와 기록한 바이트가 동일함 |
| added_to_selection | 현재 선택 목록에만 존재 |
| removed_from_selection | 이전 선택 목록에만 존재 |

마지막 두 분류는 실제 파일 생성·삭제를 의미하지 않습니다.
출력 요약은 개수만 표시하며, 선택한 `--output`은 상대 경로가 포함된
개인용 HMAC 봉인 JSON을 새로 기록합니다. 경로는 민감할 수 있으므로
외부에 전송하거나 커밋하지 마세요. 선택 목록이 다르면 종료 코드 3입니다.
잘못된 키·범위·봉인·기존 출력 경로는 코드 2입니다. 동일 목록에서
파일 내용이 변경된 것은 정상적인 비교 결과이므로 코드 0입니다.

변경 목록을 검토해 [Git 변경 줄 문맥](git-diff-review.ko.md)이나
[선택형 CodeGraph](codegraph.ko.md)로 다음 리뷰 입력을 좁힐 수 있습니다.
의존 경로, 설정, 인증·인가 정책과 간접 영향을 따로 확인하세요.
변경되지 않은 파일도 주변 코드의 영향으로 새 취약점이 생길 수 있습니다.
스냅샷 비교만으로 현재 작업 트리의 바이트를 확인하지 않으며, 이전
투표를 재사용하거나 취약점을 자동 해결 처리하지 않습니다.

## 2. 평가와 Git 커밋 연결 확인

이 기능은 기존 [스냅샷 기반 AI 소스 탐색](source-discovery.ko.md) 결과로
준비한 `source-review` 소스 한 개에 적용됩니다. Nuclei, Trivy,
Semgrep 등 다른 보고서가 실제로 해당 커밋에서 생성되었는지 확인하는
기능은 아닙니다.

필요한 자료:

- 해당 라운드의 원래 준비 디렉터리와 수집한 봉인 JSON 보고서
- 원래 소스 스냅샷, 정확히 같은 승인 범위 파일 및 평가 키
- 운영자가 신뢰하고 명시적으로 선택한 로컬 Git 체크아웃과 전체
  예상 커밋 SHA (40자리 SHA-1 또는 64자리 SHA-256)

아래 변수 및 파일 경로는 실제 승인된 값으로 바꿉니다. Git 리비전은
점검할 소스가 있는 커밋으로 운영자가 선정해야 하며, 분기 이름이나
짧은 SHA를 전달하지 않습니다.

```bash
PROJECT=/path/to/approved-project
PRIVATE="$HOME/magi-private"
COMMIT=expected_full_commit_object_id

magi-sec assessment-revision-check \
  --run-dir "$PRIVATE/runs/round-01" \
  --report "$PRIVATE/runs/round-01-report.json" \
  --source-id source-review \
  --snapshot "$PRIVATE/runs/current-snapshot.json" \
  --scope "$PRIVATE/scopes/source.json" \
  --project-root "$PROJECT" \
  --commit "$COMMIT" \
  --output "$PRIVATE/runs/round-01-revision.json"
```

`--source-id`는 원래 준비한 정확한 소스 ID입니다. 선택한 보고서와
준비 인벤토리에 대한 HMAC 검증, 후보·역할 메타데이터 검사 및
원래 스냅샷 연결 확인이 먼저 수행됩니다. 이후 Git의 현재 HEAD를
읽고, 명시한 커밋의 일반 파일 blob ID와 기존 스냅샷에 대해 다시
검증한 현재 승인 파일의 Git blob ID를 비교합니다. Git HEAD를
다시 읽어 확인 과정 중 감지된 변경을 별도로 기록합니다.

| revision_state | 의미 |
| --- | --- |
| SELECTED_BYTES_MATCH | 승인한 선택 파일의 바이트가 명시한 현재 Git 커밋의 일반 파일 blob과 모두 일치 |
| HEAD_MISMATCH | 현재 HEAD가 입력한 전체 커밋 ID와 다름; 파일 확인 미실시 |
| SELECTED_BYTES_MISMATCH | 원래 스냅샷과 현재 파일은 일치하지만 해당 커밋에 없는 파일, 일반 blob이 아닌 파일 또는 바이트 불일치 존재 |
| HEAD_CHANGED_DURING_CHECK | 검사 전후 HEAD가 달라짐 |

코드 0은 선택한 파일 일치 및 원래 보고서에 경고가 없음을 의미합니다.
코드 3은 리비전 불일치 또는 원래 보고서 자체의 경고(예: 미완료
독립 리뷰)를 포함합니다. 리비전 일치 상태와 보고서 경고는 분리해서
확인하세요. 원래 스냅샷 파일이 이후 수정되거나 삭제되었거나, 키·보고서
또는 Git 입력 자체가 잘못되면 코드 2이며 결과 파일을 생성하지 않습니다.
새 출력 파일에는 선택 파일 집계, 입력 커밋, 로컬 검사 시각, 보고서·
스냅샷 HMAC과 결과 봉인을 기록하지만 소스 바이트 및 경로는 넣지 않습니다.

## 3. 실행 범위와 한계

- Linux 표준 로컬 Git 체크아웃(`.git` 실제 디렉터리)이 필요합니다.
  기본 Git 경로는 `/usr/bin/git`입니다. 다른 신뢰하는 절대 경로는
  `--git-bin`으로 선택합니다. Git 설치, linked worktree(`.git` 파일),
  bare/원격 저장소나 임의의 신뢰하지 않는 Git 메타데이터 실행은 지원하지
  않습니다.
- Git은 로컬 읽기 전용 객체 조회만 수행합니다. 셸, diff/textconv,
  checkout, fetch, hooks, 사용자 전역 Git 설정 및 인증정보를 사용하지
  않습니다. 대체 객체를 무시하고 프로토콜/지연 fetch를 비활성화합니다.
  신뢰하는 로컬 저장소와 실행 파일이 전제이며 OS 수준 Git 격리는 아닙니다.
  Git의 각 출력은 128 KiB, 전체 Git 조회는 15초 이내로 제한합니다.
- 바이트 일치는 작업 트리 전체, index, 파일 권한, 미선택 파일, 다른
  스캐너 또는 Git 이력/서명의 진위를 확인하지 않습니다. 필터, LFS,
  줄바꿈 변환 등으로 실제 파일 바이트가 blob과 다르면 불일치입니다.
  HEAD 재확인은 순간적인 동시 변경을 완전히 배제하지 못하며 운영자가
  점검 중 파일과 저장소를 안정적으로 유지해야 합니다.
- 이 연결은 기존 보고서가 참조한 소스 인벤토리의 바이트를 비교하는
  것이지 AI가 실제로 해당 원문을 읽었다는 인증, 안전 판정이나 기업
  정책 자동 통과가 아닙니다. 현재 결과는 정책 gate의 필수 조건으로
  자동 적용되지 않습니다. 기존 세 독립 역할과 별도 전송 승인을 유지합니다.

# 개발자 작업 목록

기존의 봉인된 평가 JSON과 원래 준비 디렉터리를 사용하여 검토 순서,
세 역할의 판단과 근거 ID, 미완료 역할, 검토 질문, 조건부 수정 및 재검증
안내를 생성한다. 새로운 AI 세션이나 스캔을 실행하지 않으며 입력
보고서나 대상 시스템도 변경하지 않는다.

```bash
magi-sec assessment-handoff \
  --report runs/assessment-report.json \
  --run-dir runs/assessment-round-1 \
  --format markdown \
  --output runs/developer-handoff.md
```

실제 경로 및 기존 평가의 `MAGI_EVIDENCE_HMAC_KEY`를 사용한다.
출력 경로는 준비 디렉터리 밖의 새 파일이어야 한다. 기존 파일은
덮어쓰지 않는다. stdout에는 요약만 표시한다.

- `REVIEW_FIRST`: 검증되지 않은 양성 다수결 또는 높은 도구 원본 심각도.
- `REVIEW_NEXT`: 높은 우선순위 조건은 없지만 미완료 역할 또는 미상 심각도.
- `ROUTINE_REVIEW`: 그 외 검증되지 않은 후보.

순서는 **검토 편의를 위한 분류**이며 위험 점수나 확정 심각도가 아니다.
모든 후보는 검증되지 않은 상태와 원래 결정 사유를 유지한다.
도구 종류 또는 선언된 소스 CWE에 따른 질문과 조건부 수정 제안은
일반적인 안내로, 실제 원인 분석이나 검증된 해결책이 아니다.
미완료 역할은 원래 범위·예산·전송 승인 등을 확인한 뒤 기존 절차로
검토한다. 체크포인트가 없으면 새 독립 평가를 준비하며, 이전 표와
임의로 합치지 않는다.

## 소스 위치 포함 (별도 옵션)

기본 출력에는 원본 경로·라인·소스·모델 서술·비밀 값이 없다.
앵커링된 후보의 준비된 소스 검토 계획이 있고 경로 공개에 동의하면
다음 옵션을 함께 지정할 수 있다.

```bash
magi-sec assessment-handoff \
  --report runs/assessment-report.json \
  --run-dir runs/assessment-round-1 \
  --include-source-locations \
  --source-review-plan runs/source-review-plan.json \
  --format markdown --output runs/located-handoff.md
```

위치는 계획에서 확인한 후보별 상대 경로·줄 범위에 한정하며 실제
모델이 해당 위치를 읽었는지, 현재 바이트가 동일한지 또는 취약성이
입증됐는지를 의미하지 않는다. Markdown에서 경로는 URI 인코딩한다.
위치가 없는 후보는 그대로 유지하고 요청 위치 누락을 경고한다.
원본 검토 입력과 산출물은 모두 승인된 개인 작업 디렉터리에 보관한다.

기본 `json` 형식은 원본 평가·준비 봉인과 자체 HMAC을 포함한다.
HMAC은 같은 키를 가진 로컬 작업 흐름의 무결성 검증용이지 외부
출처 인증이 아니다. Markdown은 표시용이며 자체 봉인이 없다.
종료 코드: 0 = 작업 목록 생성 및 경고 없음(안전 판정 아님),
3 = 경고를 포함하여 생성(미완료·도구 가져오기 오류·후보 없음 등),
2 = 입력/출력 오류로 생성 실패.

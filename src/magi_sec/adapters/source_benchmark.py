"""Offline source-discovery quality benchmark over fixed public fixtures.

No source execution, provider call, scanner, or trusted evidence authority.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import tempfile

from magi_sec.application.benchmark import Metrics, Prediction
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.framework_guidance import FrameworkGuidance

from .artifact_codec import canonical_json, keyed_digest, sha256_hex
from .artifact_scope import parse_artifact_scope, SCOPE_SCHEMA
from .document_io import read_document, write_new_document
from .source_benchmark_corpus import (
    CORPUS_NAMES, CORPUS_VERSION, MAX_MATCH_LINES, SourceCase, source_cases,
)
from .source_context import (
    LineRange, SourceContext, build_source_context, encode_context, load_source_context,
)
from .source_discovery import discovery_prompt, normalize_discovery_response
from .source_snapshot import create_source_snapshot, encode_snapshot

PREPARE_SCHEMA = "magi-source-benchmark-prepare/1"
REPORT_SCHEMA = "magi-source-benchmark-report/1"
_SCOPE_PREFIX = "magi-source-benchmark-v1-"


def _registry_digest(cases: tuple[SourceCase, ...]) -> str:
    return sha256_hex(canonical_json({
        "corpus_version": CORPUS_VERSION, "max_match_lines": MAX_MATCH_LINES,
        "labels": [case.label() for case in cases],
    }))


def _fixture_context(corpus: str, key: bytes) -> SourceContext:
    cases = source_cases(corpus)
    # The registry digest binds the exact matching policy to the snapshot HMAC,
    # without transmitting labels or anchors in the normal discovery prompt.
    scope = parse_artifact_scope(canonical_json({
        "schema_version": SCOPE_SCHEMA, "scope_id": _SCOPE_PREFIX + corpus,
        "authorization_ref": _registry_digest(cases),
        "kind": "source", "assets": [{"asset_id": "synthetic-source", "path_prefix": "."}],
    }), "source")
    with tempfile.TemporaryDirectory(prefix="magi-source-benchmark-") as temp:
        root = Path(temp)
        for case in cases:
            path = root / case.path
            path.parent.mkdir(parents=True, exist_ok=True)
            write_new_document(path, case.source.encode("utf-8"))
        paths = tuple(case.path for case in cases)
        ranges = tuple(LineRange(case.path, 1, len(case.source.splitlines())) for case in cases)
        snapshot = create_source_snapshot(root, paths, scope, key)
        return build_source_context(encode_snapshot(snapshot), root, scope, key, ranges)


def prepare_source_benchmark(output: Path, key: bytes, corpus: str) -> dict:
    context = _fixture_context(corpus, key)
    write_new_document(output, encode_context(context))
    return {
        **context.summary(), "schema_version": PREPARE_SCHEMA,
        "corpus": corpus, "corpus_version": CORPUS_VERSION,
        "fixture_count": len(source_cases(corpus)), "prompt_bytes": len(discovery_prompt(context)),
        "evaluation_scope": "public_static_fixture_policies_only",
        "source_executed": False, "provider_called": False,
    }


def _matches(case: SourceCase, proposal: dict) -> bool:
    return (
        proposal["cwe_id"] in case.accepted_cwes
        and proposal["end_line"] - proposal["start_line"] + 1 <= MAX_MATCH_LINES
        and proposal["start_line"] <= case.anchor_end
        and proposal["end_line"] >= case.anchor_start
    )


def evaluate_source_benchmark(context_path: Path, proposals_path: Path | None, key: bytes,
                              guidance: FrameworkGuidance | None = None) -> dict:
    context = load_source_context(read_document(context_path), key)
    corpus = next((name for name in CORPUS_NAMES if context.scope_id == _SCOPE_PREFIX + name), None)
    if corpus is None or context != _fixture_context(corpus, key):
        raise DetectorInputError("source benchmark requires an exact built-in fixture context")
    cases = source_cases(corpus)
    if proposals_path is None:
        state, proposals, proposal_digest = "UNAVAILABLE", [], None
    else:
        raw = read_document(proposals_path)
        normalized = normalize_discovery_response(raw, context)
        state, proposals = normalized["state"], normalized["candidates"]
        proposal_digest = keyed_digest(key, b"source-benchmark-proposals/1", raw)

    by_path: dict[str, list[dict]] = defaultdict(list)
    for proposal in proposals:
        by_path[proposal["path"]].append(proposal)
    total = Metrics()
    frameworks: dict[str, Metrics] = defaultdict(Metrics)
    controls: dict[str, Metrics] = defaultdict(Metrics)
    counts = {"matched_positive": 0, "matched_negative": 0,
              "duplicate_matches": 0, "unmatched_proposals": 0}
    results = []
    for case in cases:
        rows = by_path[case.path]
        matches = sum(_matches(case, row) for row in rows)
        unmatched = len(rows) - matches
        duplicate = max(0, matches - 1)
        counts["unmatched_proposals"] += unmatched
        counts["duplicate_matches"] += duplicate
        if matches:
            prediction = Prediction.POSITIVE
            counts["matched_positive" if case.expected_positive else "matched_negative"] += 1
        elif state == "COMPLETED":
            prediction = Prediction.NEGATIVE
        else:
            prediction = Prediction.UNRESOLVED
        for metric in (total, frameworks[case.framework], controls[case.control]):
            metric.add(expected_positive=case.expected_positive, prediction=prediction)
        results.append({
            **case.label(), "prediction": prediction.value, "matched_proposals": matches,
            "unmatched_proposals": unmatched, "duplicate_matches": duplicate,
        })
    metrics = total.report()
    report = {
        "schema_version": REPORT_SCHEMA, "corpus_version": CORPUS_VERSION, "corpus": corpus,
        "context_hmac_sha256": context.context_hmac_sha256,
        "label_registry_sha256": _registry_digest(cases),
        "proposals_hmac_sha256": proposal_digest, "discovery_state": state,
        "evaluation_scope": "public_static_fixture_policies_only",
        "proposal_origin_verified": False, "source_executed": False,
        "runtime_policy_verified": False, "coverage": "NOT_ATTESTED",
        "prompt_bytes": len(discovery_prompt(context, guidance)),
        **({"declared_framework_guidance": guidance.summary()} if guidance is not None else {}),
        "matching_policy": {"max_match_lines": MAX_MATCH_LINES, "requires_anchor_overlap": True,
                            "requires_accepted_cwe": True, "one_match_per_case": True},
        "metrics": metrics,
        "metrics_by_framework": {name: metric.report() for name, metric in sorted(frameworks.items())},
        "metrics_by_control": {name: metric.report() for name, metric in sorted(controls.items())},
        "proposal_counts": {"total": len(proposals), **counts},
        "strict_proposal_precision": counts["matched_positive"] / len(proposals) if proposals else None,
        "cases": results,
        "has_warnings": (state != "COMPLETED" or bool(metrics["false_positive"] or metrics["false_negative"]
                                                    or counts["duplicate_matches"] or counts["unmatched_proposals"])),
    }
    return {**report, "report_hmac_sha256": keyed_digest(key, b"source-benchmark-report/1", canonical_json(report))}


def render_source_benchmark_markdown(report: dict) -> str:
    def display(value):
        return "n/a" if value is None else f"{value:.1%}"

    metrics = report["metrics"]
    counts = report["proposal_counts"]
    lines = [
        "# MAGI source discovery benchmark",
        "", f"Corpus: {report['corpus']} / {report['corpus_version']} · State: {report['discovery_state']}",
        "", "**Public static fixture labels only. Runtime behavior and production coverage NOT_ATTESTED.**",
        "", f"Cases: {metrics['evaluated_cases']} · Proposals: {counts['total']} · "
        f"Duplicate matches: {counts['duplicate_matches']} · Unmatched: {counts['unmatched_proposals']}",
        f"Prompt bytes: {report['prompt_bytes']} (not tokens)",
        "", "| Scope | TP | FP | TN | FN | Unresolved + / - | Precision | Recall |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for label, metric in (("All", metrics), *report["metrics_by_framework"].items(),
                          *report["metrics_by_control"].items()):
        lines.append(f"| {label} | {metric['true_positive']} | {metric['false_positive']} | "
                     f"{metric['true_negative']} | {metric['false_negative']} | "
                     f"{metric['unresolved_positive']} / {metric['unresolved_negative']} | "
                     f"{display(metric['precision'])} | {display(metric['recall'])} |")
    if "declared_framework_guidance" in report:
        lines.extend(["", f"Declared framework guidance: {report['declared_framework_guidance']['framework']}"])
    lines += ["", f"Strict proposal precision: {display(report['strict_proposal_precision'])}",
              "", "| Case | Control | Expected | Prediction | Matched | Unmatched |",
              "| --- | --- | --- | --- | ---: | ---: |"]
    for case in report["cases"]:
        expected = "POLICY_VIOLATION" if case["expected_positive"] else "POLICY_SATISFIED"
        lines.append(f"| {case['case_id']} | {case['control']} | {expected} | {case['prediction']} | "
                     f"{case['matched_proposals']} | {case['unmatched_proposals']} |")
    return "\n".join(lines) + "\n"

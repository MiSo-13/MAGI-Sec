# Multi-detector evidence import (stage 3B)

MAGI-Sec does not depend on a single security product. Each detector supplies
candidate evidence; the three independent MAGI participants evaluate that evidence
through the same versioned review contract. The offline `scan-import` command
normalizes supported results into `magi-detector-report/1`, without launching
scanners, fetching rules/databases, opening assessed files, or calling model APIs.

| Tool | Category | Imported at this stage |
| --- | --- | --- |
| Nuclei | DAST | Authorized HTTP(S) JSONL template matches |
| Semgrep | SAST | Semgrep Code JSON results for authorized source path prefixes |
| Trivy | SCA | Trivy schema 2 JSON vulnerability results (OS and language dependencies) |
| Gitleaks | SECRETS | Metadata from authorized directory and Git-history JSON results |
| Trivy config / Checkov | IAC | Authorized source configuration JSON results for supported frameworks |

The optional [Semgrep CE execution lab](semgrep-lab.md) validates actual
Semgrep 1.190.0 output against a fixed synthetic Python/Java corpus. The
[Trivy SBOM lab](trivy-lab.md) validates Trivy 0.77.0 against two synthetic
SBOMs with a trusted recent database and produces ordinary review requests.
Gitleaks, IaC and real isolated Nuclei HTTP acceptance gates remain open. The [Nuclei fixture launcher](nuclei-lab.md) is implemented
with a fail-closed namespace check, but no successful isolated HTTP scan has
been observed yet. Neither a tool match, a dependency version, a reported fix,
nor matching detector opinions establishes confirmed exposure. Real scanner
integration, on-host source review and authoritative advisory applicability remain
release gates.

For a single assessment combining multiple authorized inputs and optional OSV comparison, use [assessment preparation and collection](assessment-workflow.md). The single-detector commands remain supported.

## 1. Configure one scope per scan

Use a non-sensitive asset alias, scope ID and approval reference. These manifests
are operator declarations, not proof of legal authorization or proof that a
reported scan ran. The import validates reported identity, not actual read paths,
symlink targets, image digests or network activity.

**Nuclei:** use the exact HTTP(S) origin scope in the
[existing Nuclei import guide](nuclei-import.md).

**Semgrep, Gitleaks and IaC:** use `magi-artifact-scope/1` with `kind: source`, and explicitly
approved relative POSIX path prefixes, under one externally approved repository
root:

```json
{
  "schema_version": "magi-artifact-scope/1",
  "scope_id": "source-development-review",
  "authorization_ref": "SEC-APPROVAL-EXAMPLE",
  "kind": "source",
  "assets": [
    {"asset_id": "backend-src", "path_prefix": "src"},
    {"asset_id": "backend-tests", "path_prefix": "tests"}
  ]
}
```

A prefix matches a complete path component (e.g. src does not match src-other).
Use "." only when the entire relative project scope is authorized; overlapping
prefixes or duplicate aliases are rejected. Absolute paths, traversal
components, empty segments and ambiguous path syntax are not imported. The
default POSIX format still rejects backslashes.

For **Semgrep, Gitleaks and unanchored AI source proposals only**, an operator may explicitly add
`"path_style": "windows-relative"` to the source manifest. Repository-relative
Windows separators are then converted to canonical POSIX separators for
scope matching and candidate identity. For example, `src\handlers.py`
and `src/handlers.py` refer to the same reported coordinate. Matching is
exact-case; case-overlapping scope prefixes are refused. Absolute,
drive-relative, UNC, device and traversal paths, alternate streams and
ambiguous Windows filenames remain invalid. No filesystem path is resolved
or opened, and the original scope bytes still bind the manifest. IaC,
anchored AI-source proposals and source snapshots retain their POSIX requirements.
Generate Semgrep and Gitleaks results relative to the approved checkout root;
use separate scopes for different repositories. The importer neither resolves
nor reads the paths. [IaC adapters](iac-import.md) also require a declared original absolute scan root and validate reported paths against it.

**Trivy:** use the same manifest schema with `kind: artifact`, exact
`ArtifactName` and `ArtifactType` from the authorized scan. Prefer a pinned digest
when available and record the actual artifact verification outside the importer.

```json
{
  "schema_version": "magi-artifact-scope/1",
  "scope_id": "dependency-development-review",
  "authorization_ref": "SEC-APPROVAL-EXAMPLE",
  "kind": "artifact",
  "assets": [
    {
      "asset_id": "backend-image",
      "artifact_name": "synthetic/backend:demo",
      "artifact_type": "container_image"
    }
  ]
}
```

One Trivy document declares one artifact. A mismatch rejects the entire document;
no artifact name, registry URL, or dependency target path is copied into the output.
Keep scope files and original scanner reports in a private ignored directory.

## 2. Import into the common inventory

Install MAGI-Sec from a trusted checkout:

```bash
python -m pip install .
mkdir -p runs
```

Use the same dedicated `MAGI_EVIDENCE_HMAC_KEY` (32 bytes, 64 hex characters) for
stable identities across authorized repeat imports. For a disposable synthetic
test only:

```bash
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

Retain real keys in an approved secret manager and reuse them, rather than
regenerating on each scan. Key rotation intentionally changes identities.
The following commands read committed **synthetic** report fixtures, not real
finding claims. Replace paths, observed timestamps, engine versions and
rule/database/catalog revisions with the actual approved scan records.

Semgrep Code:

```bash
magi-sec scan-import --tool semgrep \
  --scope examples/scanner-import/semgrep-scope.json \
  --input examples/scanner-import/semgrep.json \
  --engine-version 1.100.0 --rules-version synthetic-rules \
  --observed-at 2026-01-01T00:00:00Z \
  --requests-dir runs/semgrep-round-1 --round-id round-1 > runs/semgrep-report.json
```

Trivy vulnerability scanner:

```bash
magi-sec scan-import --tool trivy \
  --scope examples/scanner-import/trivy-scope.json \
  --input examples/scanner-import/trivy.json \
  --engine-version 0.69.0 --rules-version synthetic-db \
  --observed-at 2026-01-01T00:00:00Z \
  --requests-dir runs/trivy-round-1 --round-id round-1 > runs/trivy-report.json
```

Nuclei:

```bash
magi-sec scan-import --tool nuclei \
  --scope examples/nuclei-import/scope.json \
  --input examples/nuclei-import/results.jsonl \
  --engine-version v3.4.10 --rules-version synthetic-catalog \
  --requests-dir runs/nuclei-round-1 --round-id round-1 > runs/nuclei-report.json
```

[Gitleaks](gitleaks-import.md) uses the same command with `--tool gitleaks
--gitleaks-mode dir` (or `git` for an approved history report), a source scope,
and the original Gitleaks JSON report. See the dedicated guide for examples and
privacy/identity behavior.

[IaC import](iac-import.md) uses `--tool trivy-config` or `--tool checkov`, a source scope, `--source-root` and the original configuration report.

`--observed-at` is required for Semgrep, Trivy, Gitleaks and IaC because the importer does not
assume their scan timestamps are present or verified. Nuclei uses event timestamps.
Engine and rules/database versions are operator declarations; if the report
provides an engine version and it disagrees, a warning is recorded. The existing
`nuclei-import` command and its original report schema remain supported.
Its candidate identities are unchanged in the neutral report.

Omit `--requests-dir` and `--round-id` for a report-only import. To generate one
review request, use `--review-candidate <candidate-id> --round-id round-1`
instead. Exports require a new directory, never overwrite existing request files
and do not launch any client. An I/O failure may leave a partial new export
directory; inspect it and retry using a new directory. JSON reports may be
redirected to a user-controlled private destination.

## 3. Evidence semantics and privacy

All reports preserve the detector, category, scope approval alias, original file
fingerprint and manifest SHA-256, declared engine/rules versions, per-asset counts, status
counters, stable candidate/evidence IDs, reported severity, CVE/CWE references
and bounded source references (JSON pointers or JSONL line numbers).
They always have `provenance_verified: false`, `coverage: NOT_ATTESTED` and
`UNVERIFIED` candidates with `UNVALIDATED` evidence.

- Nuclei retains template/matcher identity and HMAC of the endpoint, not raw traffic.
- Semgrep retains rule ID and reported line/column coordinates; file paths are
  HMAC-protected. Exact path/coordinates/rule within a scope form the candidate
  identity, so different locations or rules are not merged. Line changes may
  change the identity; cross-revision correlation is not implemented. Explicitly
  ignored findings, non-security categories, and Secrets-specific validation
  states are excluded and counted. Reported scan errors and skipped rules/paths
  are warnings. Modern CE Code JSON with `validation_state: NO_VALIDATOR`
  is accepted only with `engine_kind: OSS` and explicit `security` category;
  other validation states remain excluded. No state grants evidence validation.
  Semgrep results without a category and without validation state are accepted as unvalidated
  rule matches; supply an approved security ruleset.
- Gitleaks discards raw secrets, match text, scanner prose, personal metadata and raw rule IDs outside a small fixed public allowlist. It publishes a source HMAC instead of plain source SHA-256, and uses scoped HMAC location identities for current-file and Git-history results. See [privacy semantics](gitleaks-import.md#privacy-and-review).
- Trivy config and Checkov retain supported framework and failed-rule metadata, keyed report/root/resource identities, and separate reported pass/fail/skip/error counts; raw configuration is not forwarded. See [IaC semantics](iac-import.md).
- Trivy retains the package name, installed version, ecosystem, advisory ID,
  scanner-declared fixed versions and status (e.g. "fixed" is a report label, not
  evidence your deployment is patched). Identity includes HMAC-protected artifact,
  target, class, package path/ID/PURL and version; different installed versions or
  locations remain separate. Only OS/language vulnerability sections are imported.
  Secrets, licenses and misconfiguration sections are counted as unsupported;
  their raw values are never retained. No automatic version-range comparison
  is performed.

Duplicate observations of the same candidate within an import merge counts and
reported classifications without allowing one tool's severity to override
another. **Different detectors are not deduplicated or correlated just because
they mention the same CVE/CWE**; a future cross-tool correlation step must prove
the same affected component/location. The common report schema is per import,
not a multi-report persistent database. Scanner-native severity labels are
not normalized into a final business risk score.

Do not publish internal package names/versions, rule IDs, approval references
or source coordinates without review. These allowlisted metadata fields can be
sensitive; no universal secret detector or anonymization is claimed.
Raw scanner source text, messages, metavariables, secrets, raw package paths,
registry names, target URLs and response bodies are never copied.
To locate original evidence use the private source file checksum and JSON
pointer/line number. Keep original inputs immutable during import.

The standard MAGI request can be consumed by manual `magi-sec review` or
experimental hosted `magi-sec run`; the import itself never transfers data.
A user must review and explicitly consent to any hosted transfer. Unvalidated
scanner observations cannot produce CONFIRMED even with two positive votes.

### Limits and failures

- Scope manifests: 64 KiB, up to 512 selectors, no overlap or duplicates.
- Semgrep/Trivy/Gitleaks/IaC input: 32 MiB, bounded arrays and up to 100,000 vulnerability/result
  records, 10,000 distinct candidates; up to 32 references/versions per candidate,
  five source pointers and 50 diagnostic samples. Malformed top-level JSON,
  duplicate keys, invalid scope, unsupported Trivy schema or any exceeded
  resource budget abort the import. Invalid individual records are counted.
- Nuclei retains the existing 64 MiB/512 KiB per-line bounds; see its guide.
- Exit 0: report produced without exclusions/warnings, not assurance of safety.
  Exit 2: invalid request, scope, input/limit or export error, no partial report.
  Exit 3: report produced with excluded/ignored/malformed results, scanner
  errors/skips, version mismatch or discarded classification data. Inspect
  counts before proceeding. Empty results never certify complete coverage.

## 4. Extension direction

The tool-neutral contract is the integration boundary. Upcoming detector families
should be optional and added where they complement the existing ones:
SBOM and
advisory applicability (CycloneDX/SPDX, OSV/vendor advisories), and controlled
web/API verification. Expand real Semgrep coverage and validate Trivy, Gitleaks, Checkov and Nuclei output against
safe positive and negative fixtures and ensure repeatability; no claim of real
compatibility from synthetic format tests alone.

Official format references:
[Semgrep Code JSON](https://docs.semgrep.dev/semgrep-appsec-platform/json-and-sarif),
[Trivy reporting](https://trivy.dev/docs/latest/guide/configuration/reporting/),
[Nuclei](https://github.com/projectdiscovery/nuclei),
[Gitleaks](https://github.com/gitleaks/gitleaks).

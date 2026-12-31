# Offline Nuclei evidence workflow (stage 3A)

For the optional constrained fixed synthetic HTTP fixture launcher, see
[Nuclei lab](nuclei-lab.md). Its engine/template checks passed, but real
isolated HTTP execution has not yet been verified; this import command
continues to work independently without launching a scanner.

MAGI-Sec imports the JSONL output of an **existing authorized Nuclei scan**, groups
reported matches, redacts raw evidence by construction, and creates standard
review requests for the three MAGI participants. It does not start Nuclei, fetch
templates, scan hosts, resolve DNS, or call AI providers. Scanner results are
untrusted observations, not verified vulnerabilities or extra MAGI votes.

This is the first usable detector-ingestion step. Live scanner execution, CVE
applicability checking and real-client/scanner integration validation are
separate release gates.

## 1. Prepare an approved scope

Use a local manifest with a stable scope ID, a non-sensitive authorization
reference (e.g. approved internal ticket alias) and one asset alias per exact
HTTP(S) origin:

```json
{
  "schema_version": "magi-nuclei-scope/1",
  "scope_id": "development-review",
  "authorization_ref": "SEC-APPROVAL-EXAMPLE",
  "assets": [
    {"asset_id": "api-dev", "origin": "https://api.example.test"},
    {"asset_id": "admin-dev", "origin": "https://admin.example.test:8443"}
  ]
}
```

Origins match normalized scheme, host and effective port exactly, including
IPv6 literals in brackets and default HTTP/HTTPS ports. No wildcard, CIDR,
path, query, fragment, alias collision or implicit subdomain authorization.
DNS is never resolved. If scanner fields identify conflicting origins,
the row is rejected rather than assuming a redirect is authorized.
A manifest is an operator declaration and does not establish legal authorization.
This importer currently accepts Nuclei `type: http` (HTTP/HTTPS URLs) only;
other protocols are counted as unsupported, not silently considered safe.

Keep this manifest private if it contains internal origins. The import output
uses the aliases, scope ID and authorization reference, not the actual origin.

## 2. Import and triage

In your existing authorized scanner workflow, use Nuclei's JSONL output
(`-jsonl` or `-jsonl-export`) and prefer `-omit-raw` and `-omit-template` to
reduce sensitive output. The importer never executes templates, reads extracted
URLs, or interprets requests/responses as instructions. Preserve your private
original source securely for independently authorized investigation. See
[ProjectDiscovery Nuclei output options](https://github.com/projectdiscovery/nuclei).

Set `MAGI_EVIDENCE_HMAC_KEY` to a 32-byte key encoded as 64 hexadecimal characters
in your trusted local environment. The key is used only for keyed stable IDs,
is not sent to model clients, and is never included in the report. For a disposable
synthetic test, generate one with:

```bash
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

For repeatable enterprise use keep the same dedicated key securely in your
secret manager for the same scope, rather than generating it each run.
Key rotation intentionally changes candidate IDs. Never commit a real key.

Run the following from a trusted MAGI-Sec checkout (the example data is entirely
synthetic, not a real scan):

```bash
python -m pip install .
mkdir -p runs
magi-sec nuclei-import \
  --scope examples/nuclei-import/scope.json \
  --input examples/nuclei-import/results.jsonl \
  --engine-version v3.4.10 \
  --template-version synthetic-catalog \
  --requests-dir runs/nuclei-round-1 \
  --round-id round-1 > runs/nuclei-import.json
```

Replace the example paths and declared versions with your approved scan
manifest and original engine/catalog version records. These are retained as
operator declarations, never asserted as verified. The command emits a
`magi-nuclei-import/1` JSON report, including:

- per-asset accepted match and distinct candidate counts (coverage not attested,
  including assets with no matches);
- scanner-declared template and matcher IDs, reported severity labels (including
  conflicting labels), and syntactically valid CVE/CWE references;
- stable candidate/evidence IDs and endpoint HMAC fingerprints, first/last scan
  timestamps and occurrence count;
- SHA-256 of the source file and scope manifest for local integrity correlation,
  bounded first source-line references, declared scanner/catalog versions;
- explicit counters for malformed, out-of-scope, conflicting-origin, non-matching
  and unsupported rows; at most 50 diagnostic row numbers/reasons;
- `UNVERIFIED` candidates with `UNVALIDATED` evidence. Zero matches never means
  the assets are secure or the scan ran completely.

The example has four records: three accepted matches, one non-match, one
duplicate and two candidates. Its two order-path observations share the candidate
because only their query values differ.

### Identity and redaction

The deduplication key is scoped to the asset, exact origin, exact URL path
(empty path becomes /), sorted unique raw query parameter names, template ID and
matcher name. Query values and fragments are excluded; different paths, parameter
names, matchers or templates stay distinct. IDs are deterministic with the same
scope, aliases and HMAC key. Repeated query values/occurrences of the same parameter
name are deliberately grouped; investigate each relevant request in the original
private source if payload-specific distinctions matter. Percent-encoded path/name
spellings are intentionally not decoded, so aliases may remain separate.

Raw hosts, URLs, paths, query values/parameter names, requests, responses,
extracted values, IP metadata, template bodies/paths, arbitrary descriptions and
other non-allowlisted data are never copied to the report or review request.
The allowlisted template/matcher IDs are untrusted scanner metadata; aliases,
authorization reference and declared versions are operator-supplied. Any of these
can identify an organization; review them before publication. Keyed pseudonymization and
structural filtering are not a universal secret detector or anonymization guarantee.
Raw-file hashes support correlation but do not prove scan authenticity. Keep the source and scope immutable during import; the source hash describes the bytes actually consumed.

Limits: one 64 KiB scope document, up to 512 origins, a 64 MiB JSONL file,
512 KiB per physical line, at most 100,000 lines, 10,000 unique candidates,
32 CVE and 32 CWE references per candidate; at most five source line samples per
candidate. Resource-limit violations abort the entire import rather than silently
truncating it. For larger scans split by approved scope, keep the same identity key,
and correlate duplicate IDs across imports in your downstream inventory (cross-file
aggregation and a persistent evidence store are not implemented).
Malformed and excluded records are explicitly counted without raw row content.

## 3. Send selected candidates for independent review

With `--requests-dir` all candidate review JSONs are written to a **new** directory
without overwriting files or launching reviewers. The directory is private on
POSIX; choose a protected parent directory. A disk failure may leave partial
exports: inspect them and retry using a new directory.

If you want just one candidate, retrieve its `candidate_id` from the import report
and rerun the same import using `--review-candidate <candidate-id> --round-id
round-1` instead of `--requests-dir`. This revalidates the original source rather
than trusting a mutable report as evidence.

A generated request is compatible with `magi-sec review --request ...` for sealed
manual verdicts or `magi-sec run --request ...` for the experimental hosted runner.
Review even these filtered fields before consenting to provider transfer.
No provider call is part of this import command. Nuclei matches cannot upgrade
their own validation or coverage: even two positive MAGI votes over the imported
observation produce POTENTIAL, not CONFIRMED.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Import/report produced with no exclusion warnings (not a target safety verdict) |
| 2 | Invalid scope, key, input, request selection, export destination or resource bound; no partial report |
| 3 | Report/selected request produced, but rows or classification values were excluded/discarded; inspect counts and diagnostics |

A false matcher status or blank line is counted but is not an import error.
An interrupted/failed scan or an empty JSONL file does not attest coverage.
If export I/O fails, partial new request files may remain but existing files
are never overwritten. Report and request output are separate from model verdicts.

## Enterprise release evidence still required

- Real Nuclei engine and pinned reviewed templates in a local isolated positive/
  negative fixture; compare results with the importer and record versions.
- Known CVE applicability using authoritative vendor/advisory provenance and
  component/version/configuration evidence; no version-only confirmation.
- Authorization and execution-time target/redirect/egress/budget enforcement
  before any optional live scanner launch.
- Actual Codex-only, Claude-only and mixed client runs, including explicit provider egress and
  source-transfer requirements; retention, access control, retest audit trails,
  false-positive/false-negative measurement and machine-readable reporting.

The local deterministic regression suite does not satisfy these production gates.

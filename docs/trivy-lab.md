# Trivy SBOM acceptance lab (stage 3M)

This optional Linux amd64 gate executes the actual Trivy SCA engine against two
built-in CycloneDX 1.5 SBOMs. It checks the published PyPI `requests` advisory
[CVE-2024-35195 / GHSA-9wx4-h78v-vm56](https://github.com/advisories/GHSA-9wx4-h78v-vm56)
(affected versions before 2.32.0). The lab never installs or executes `requests`.

| Case | SBOM dependency | Expected for this advisory only |
| --- | --- | --- |
| affected | requests 2.31.0 | Match |
| patched | requests 2.32.4 | No match |

A nonmatch for this advisory does **not** mean the package is secure. Other
matches from either fixture are preserved, as separate unvalidated candidates.
Missing package inventory, wrong artifact/package/version, duplicate matches,
missing expected advisory, stale DB and scan failure are not passing tests.

## Prerequisites and commands

1. Install MAGI-Sec with Python 3.12+ (`python -m pip install .`). Install the
   official [Trivy v0.77.0 Linux-64bit release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
   separately; verify the release's SHA-256 checksums before extraction. The lab
   validates the exact executable SHA-256
   `ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37`.
   Archive SHA-256: `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`.
2. On an approved network, use a dedicated cache to download the public
   vulnerability DB (no image or target scan). See the official
   [air-gap guide](https://trivy.dev/docs/latest/guide/advanced/air-gap/)
   and [SBOM scanner](https://trivy.dev/docs/latest/guide/target/sbom/).

   ```bash
   trivy image --download-db-only --cache-dir "$HOME/magi-trivy-cache" \
     --db-repository mirror.gcr.io/aquasec/trivy-db:2 \
     --disable-telemetry --skip-version-check
   ```

   Supply a trusted, quiescent cache containing `db/trivy.db` and
   `db/metadata.json`; don't refresh it concurrently. The lab copies only
   those regular files to a private temporary directory. Allow several GB of
   temporary storage (up to 4 GiB for the DB plus the engine). Set `TMPDIR` to
   an approved directory with sufficient disk space if necessary. No database
   download/update happens inside the lab. Metadata schema 2 with timezone-aware
   `UpdatedAt` within seven days (up to five minutes of future clock skew) and
   a later `NextUpdate` is required. `NextUpdate` passing is not itself a failure
   within that age budget. Refresh the snapshot before a new assessment when
   possible; these timestamps do not attest publisher authenticity.
3. Set a local persistent `MAGI_EVIDENCE_HMAC_KEY` (32 random bytes as hex; see
   [assessment setup](assessment-workflow.md)). Run:

   ```bash
   mkdir -p runs
   magi-sec scanner-lab --tool trivy --trivy-bin /path/to/trivy \
     --trivy-cache-dir "$HOME/magi-trivy-cache" \
     --output-dir runs/trivy-lab --round-id round-01
   magi-sec assessment-collect --run-dir runs/trivy-lab
   magi-sec assessment-run --run-dir runs/trivy-lab --all-candidates \
     --client codex --auditor claude --dry-run
   ```

   The output directory must not exist. The lab emits a JSON receipt with
   engine, database and SBOM digests; DB timestamps; fixture results; and the
   sealed assessment manifest. Collection without judgments is inconclusive
   (exit 3), and the dry run shows three planned sessions per candidate without
   calling the clients. Actual hosted review is separate and requires explicit
   provider-transfer consent; see [batch review](batch-review.md).

## Execution boundary

- Exact pinned executable and internally generated SBOMs only. No arbitrary
  project, package installation, images, registry credentials, URL, shell,
  custom rule/config, scanner flag, or user-supplied SBOM input. Only the
  operator-selected trusted DB and binary are copied; no inherited user
  environment, proxy or token. DB and metadata copies are size-limited and
  hashed, and source files must remain stable during snapshotting.
- Fixed SBOM argv uses `--offline-scan`, `--skip-db-update`,
  `--skip-java-db-update`, `--skip-version-check`, `--disable-telemetry`,
  `--skip-vex-repo-update` and only the vulnerability scanner. Each process
  is bounded to 40 seconds and 256 KiB combined output (Trivy timeout 30s).
  This is not a kernel-enforced network or filesystem sandbox; the caller
  must trust the executable and database. For air-gapped operation, enforce
  egress restrictions externally. The receipt marks network isolation and
  DB publisher verification as unattested.
- Explicit one-package inventory and version are checked before ordinary
  Trivy import and sealed assessment preparation. The lab discards raw
  synthetic reports and copied input files; the retained normal reports
  omit raw advisory descriptions and package locations. Every candidate is
  UNVALIDATED, not an agent vote or verified deployment exposure.
- No general SBOM scanning/production coverage or zero-day discovery claim.
  Authorized existing report import remains available via `scan-import`.

## Observed real engine gate

Development check on 2027-01-01 KST, Linux amd64, Trivy 0.77.0, public DB
obtained from `mirror.gcr.io/aquasec/trivy-db:2` (schema 2, UpdatedAt
2026-12-31T07:08:14Z; SHA-256
`8fc6aee6ac06632189d18e6b1a30ded7aec23b5baca0c7223c8a9976ed11a135`).
Both fixed fixture labels matched expectation. The affected SBOM had three
candidate matches and the patched SBOM had one other match; all four were
imported without warnings and four review requests (12 planned independent participant sessions on dry run)
were prepared.
Counts can change as the DB changes; only the designated advisory labels and
explicit coverage are acceptance expectations. Sample size is two, not an
accuracy estimate. No actual model inference or production scan was performed.

The ordinary unit tests mock process output and exercise input/DB boundaries.
The real test is explicitly opt-in (select both variables), not an added CI job:

```bash
MAGI_TEST_TRIVY_BIN=/path/to/trivy \
MAGI_TEST_TRIVY_CACHE_DIR="$HOME/magi-trivy-cache" \
python -m unittest discover -s tests -p test_trivy_lab.py -v
```

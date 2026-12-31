# Constrained Nuclei HTTP fixture lab (magi-nuclei-http-fixtures/1)

This optional Linux amd64 acceptance command is implemented for the first
constrained active Nuclei integration. **Real isolated HTTP fixture execution
is not yet verified.** The official engine's version, CLI flags and fixed
template validation have been checked; the current development host denied
the network namespace preflight, so no active scan was launched. The
existing [Nuclei JSONL import](nuclei-import.md) is independent of the lab.

The lab accepts only two built-in synthetic loopback endpoints and one
fixed benign HTTP template. It cannot scan an operator-supplied URL,
network, repository, CVE template or template catalog. It tests scanner
integration, not zero-day discovery, production exposure or general model
accuracy.

## Prerequisites and installation

- Linux x86_64, user/network/PID/mount namespaces and a trusted Bubblewrap
  installation supporting `--disable-userns`, `--unshare-net` and bounded
  tmpfs mounts. A standard system Python 3.11+ at `/usr/bin/python3` is used
  inside the isolated worker (available development system interpreter version
  3.13.5); MAGI itself requires Python 3.12+.
- The **official Nuclei v3.11.1 Linux amd64 release binary**, not a custom
  build or arbitrary version. Install outside the MAGI checkout in a trusted
  local tools directory. Obtain the archive from the
  [official release](https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1)
  and verify the published archive checksum before extraction:

  ```text
  ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6  nuclei_3.11.1_linux_amd64.zip
  ```

  The lab checks the extracted executable SHA-256
  `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251`
  and the engine version. The worker rechecks the binary hash after binding.
  It does not download anything or install/update templates at runtime.
- The normal MAGI-Sec installation, and the same private 32-byte HMAC key for
  preparation, collection and later optional independent review. There is
  no new Python package dependency.

```bash
python -m pip install .
umask 077
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
mkdir -p runs

magi-sec scanner-lab --tool nuclei \
  --nuclei-bin /path/to/trusted/nuclei \
  --allow-local-http --round-id round-01 \
  --output-dir runs/nuclei-lab > runs/nuclei-lab-result.json
```

Replace the binary path with your trusted installation (or omit the option
if the pinned binary is on PATH). `--allow-local-http` is mandatory explicit
opt-in to the fixed isolated test. It does not authorize any other scan.
The existing Semgrep command is unchanged.

## Execution boundary

1. The launcher verifies prerequisites and the pinned binary digest.
2. A fresh Bubblewrap probe requires a different network namespace from the
   host, loopback as its only interface, and empty effective, permitted and
   ambient capability sets. It does **not** launch the Nuclei binary.
3. Only after successful preflight, a second independently checked namespace
   starts the trusted worker. Network, PID, user, IPC and UTS isolation,
   dropped capabilities, disabled nested user namespaces and a private
   mount layout are requested. Only the two trusted worker files, pinned
   binary, system interpreter and system runtime libraries are mounted
   read-only; the real project, home, user credentials, HMAC key, host
   resolver configuration and host sockets are not mounted. Temporary
   work/home/tmp are bounded tmpfs. No shared-network fallback exists.
4. Inside the namespace, the worker verifies the version and validates the
   fixed template. It creates two fixed private HTTP servers on distinct
   loopback ports (one with the benign marker header, one without). Only
   the fixed GET path is accepted, with the expected Host header and no
   body. Each server handles at most one connection and admits at most one
   HTTP request, then closes. No host HTTP listener is created by the lab.
5. A single pinned CLI invocation uses the fixed target list and template:
   HTTP protocol only, one request path per target, disabled redirects,
   HTTP probing, external OAST, update checks, stdin and clustering;
   one request per second, concurrency/bulk size one, no retries, four
   second request timeout and 25 second scan deadline. The version,
   template validation and preflight have separate short deadlines, and the
   outer worker is bounded to 60 seconds. Output is bounded; raw response
   and encoded template output are disabled. The engine may start its own
   internal metrics listener, which remains inside the isolated namespace.
   These limits apply to the two fixture requests, not packet counts
   (connection attempts outside the admitted fixture budget may be refused).
6. Success requires both fixture responses to have been served, exactly one
   JSONL match for the expected positive endpoint and template, no unexpected
   classifications, and clean import. A missing negative request is not a
   successful test. The scanner cannot choose a different target or rule
   through JSON output. A failed preflight, process, unexpected match or
   broken normalization does not prepare an assessment.

This is a defense-in-depth boundary for a trusted official binary and fixed
reviewed benign template, not a general hostile-code sandbox or a production
scan runner. It does not accept other templates, protocols, ports, targets,
or custom operator flags. Do not disable isolation to get a passing result.

## Outcome and MAGI handoff

The expected result **on an eligible host** is two tested cases: one
positive marker match and one no-match. The receipt records engine and
template digests, fixed case counts, isolation check status and the
ordinary sealed assessment manifest. The raw synthetic scan output is
discarded after import. The single resulting candidate is informational,
UNVERIFIED and UNVALIDATED: the marker is not a real vulnerability or CVE.
Its negative counterpart is not a MAGI vote. Production coverage remains
NOT_ATTESTED; the ordinary import does not attest scanner provenance.

```bash
magi-sec assessment-collect --run-dir runs/nuclei-lab --format markdown
magi-sec assessment-run --run-dir runs/nuclei-lab --all-candidates \
  --client codex --auditor claude --max-sessions 3 --dry-run
```

Without reviewer verdicts the expected collection is one INCONCLUSIVE
candidate and three UNAVAILABLE roles, exit 3; the hosted dry run would
plan three sessions. These outcomes are verified with **synthetic worker
responses**, not yet real isolated HTTP scanner output. Actual AI use still
requires the [hosted workflow](batch-review.md) or [manual skill](manual-review.md).

## Verification and troubleshooting

The actual official v3.11.1 archive SHA-256 and extracted binary hash were
checked, engine version/flags confirmed and the fixed template passed the
engine's template-only validation mode without any scan target. That
development-only validation emitted a temporary local metrics listener;
no HTTP target scan was performed. The actual lab command on the development
host failed closed with `Nuclei network isolation preflight denied or unavailable;
no scan executed` (exit 2) and no assessment directory. The real isolated
positive/negative HTTP gate remains open until it passes on an eligible host.

Base CI installs no Nuclei, starts no HTTP server and runs only deterministic
boundary, receipt, budget, failure and normal assessment handoff tests. On a
host with the required isolation explicitly enable the real integration test:

```bash
MAGI_TEST_NUCLEI_BIN=/path/to/trusted/nuclei \
  python -m unittest discover -s tests -v
```

The test is skipped if the executable is not explicitly selected, and fails
rather than skipping if selected but isolation is unavailable. Do not run it
with an unsupported binary or weaken security settings. Consult your
approved infrastructure administrator about a suitable isolated Linux VM
if user/network namespaces are blocked. Use existing offline result import
for business targets until constrained execution and the other release
gates are verified.

Exit codes: 0 = expected fixture inventory and clean assessment, 2 =
missing prerequisites/authorization or failed isolation, engine, scan,
validation or normalization, 3 = prepared assessment with warnings, 130 =
cancellation. Existing directories are never overwritten. Interrupted disk
writes can leave a partial directory without a valid seal.

References: [Nuclei CLI usage](https://github.com/projectdiscovery/nuclei),
[official v3.11.1 release](https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1),
[template documentation](https://docs.projectdiscovery.io/templates/introduction).

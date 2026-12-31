# Django/DRF security-policy benchmark (magi-django-drf-api/1)

This optional Linux corpus exercises actual Django and Django REST Framework
components against fixed synthetic application fixtures. It extends the
[local benchmark](local-benchmark.md), not the scanner execution authority.
It is not a scan of the user's Django application or an attestation of security.

## What runs

Each control has one intentionally deficient fixture and one policy-satisfying
counterpart (12 cases total). A fresh trusted worker configures Django with
a private in-memory SQLite database, runs the built-in authentication/token
migrations, creates two synthetic application models and executes each policy
boundary with the real DRF test client. Two fresh transactional seed/probe
passes are rolled back. No HTTP listener, external service, real credential,
application settings, source file or user-supplied target is used.

| Control | Framework operation and fixed policy boundary |
| --- | --- |
| Authenticated principal | DRF TokenAuthentication and IsAuthenticated; no-token and unknown-token checks |
| Active membership | DRF custom permission checks the synthetic tenant membership state (not JWT or disabled Django User) |
| Object ownership | Real Django ORM narrows private report lookup by owner and tenant; same-tenant peer boundary |
| Tenant boundary | Real ORM tenant filter; different-tenant account boundary |
| Administrator role | DRF IsAdminUser checks the real Django staff flag |
| Download cache policy | Django FileResponse streams a fixed in-memory attachment; designated response must contain Cache-Control no-store |

Each pass checks an authorized baseline and the fixed boundary outcome.
The worker returns only booleans and bounded observation labels, plus
runtime versions. The parent derives the evidence direction and validates
repeatability against independently registered labels. Raw response bodies,
tokens and the generated secret key are not exported. This is a deliberately
small public policy corpus, not a hidden holdout, CVE test, exhaustive API
security assessment, JWT integration, TLS/cache proxy test or production
coverage. The tests use standard DRF token credentials, not the host's
login credentials. The cases include deliberately deficient views accessible
only in the in-process test client.

## Install and run

From a trusted MAGI-Sec checkout in a Linux Python 3.12+ virtual environment:

```bash
python -m pip install '.[django-lab]'
umask 077
export MAGI_EVIDENCE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
mkdir -p runs

magi-sec benchmark-prepare --corpus django \
  --output-dir runs/django-benchmark --round-id round-01

magi-sec benchmark-evaluate --run-dir runs/django-benchmark --format markdown
```

The extra selects Django 5.2.x and DRF 3.16.x. Base MAGI-Sec installation
does not install either framework. The bounded trusted subprocess uses
isolation from inherited environment/settings, not an OS sandbox for hostile
code, and has a 60-second timeout. Missing/unsupported dependencies, worker
failure or incomplete preparation fail closed; the default local test
double is never substituted.

The workspace contains requests named `drf-01.json` through `drf-12.json`
under the distinct scope `magi-synthetic-django-drf-api` and per-role verdict
directories. The manifest seals the selected version, scope, request hashes
and exact Django, DRF, Python and SQLite versions. Evaluation reexecutes
the installed corpus and checks the runtime and requests. Changing these
versions requires preparing a new bundle. Keep the same private HMAC key
within the round; do not share it with reviewers.

No votes means 12 validated fixture oracles, 36 UNAVAILABLE participant
results and 12 INCONCLUSIVE decisions (exit 3), not a passing security scan.
Use the shared [manual review skill](manual-review.md) to submit independent
verdicts, or preview the same optional hosted evaluation flow:

```bash
magi-sec benchmark-run --run-dir runs/django-benchmark \
  --all-candidates --client codex --auditor claude \
  --max-sessions 36 --max-seconds 600 --dry-run
```

The sealed manifest selects the corpus automatically on evaluate/run.
Hosted execution requires the [existing Linux prerequisites](automated-review.md)
and explicit `--allow-provider-transfer`; only the regenerated synthetic
policy/observation request is sent, not trusted evidence, labels or tokens.
There is no actual hosted inference in the default workflow. The same
[exit codes and metrics](local-benchmark.md) apply. Runtime versions are
also included in preview and final reports; production coverage remains
NOT_ATTESTED.

## Regression validation

```bash
python -m unittest discover -s tests -v
```

The base CI job runs adapter/schema/manifest/failure tests without the
framework extra; the two real integration tests are explicitly skipped
when the optional Linux dependencies are absent. Install the extra to run
the real framework fixtures and CLI integration including synthetic reviewer
responses. No new CI job, service, network scanner or hosted provider is
required. Actual client and scanner acceptance remain separate gates.

Framework references: [Django test client](https://docs.djangoproject.com/en/5.2/topics/testing/tools/),
[DRF testing](https://www.django-rest-framework.org/api-guide/testing/),
[DRF authentication](https://www.django-rest-framework.org/api-guide/authentication/).

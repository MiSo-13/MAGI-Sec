# Spring API security-policy benchmark (magi-spring-api/1)

Optional Linux corpus using actual Spring Boot 3.5.16 configuration components,
Spring Framework 6.2.19 MVC/MockMvc and Spring Security 6.5.11's servlet
filter chain and JWT resource server. It uses Boot's Jackson auto-configuration
in a mock servlet application context, not a standalone Spring Boot server.
It never listens on a port, opens the user's application, or accesses a database,
network target, real account or user credential. This is a fixed local fixture
gate, not an arbitrary application vulnerability scanner.

## What is evaluated

Each policy has one intentionally deficient synthetic case and one
policy-satisfying counterpart (12 cases). The worker creates an independent
mock WebApplicationContext and new in-memory signing key for each of two
probe sequences per case. The real Nimbus decoder verifies signature, expiry
and configured issuer. Each sequence requires a successful owner JWT baseline
and actual rejection (401 without the synthetic content marker) of both a
wrong-signature JWT and an expired JWT before evaluating its policy boundary.

| Policy | Actual in-process operation |
| --- | --- |
| Authentication | Spring Security `SecurityFilterChain`, bearer JWT vs no token on protected summary |
| Active account | Synthetic application membership policy evaluated on the authenticated principal (not a real directory/account status) |
| Object ownership (BOLA/IDOR) | MVC download path with fixed report ID, owner and same-tenant peer |
| Tenant boundary | MVC tenant-shared report and a different-tenant synthetic principal |
| Administrator role | Spring Security authority gate with scope-derived JWT authorities |
| Download cache | Authorized MVC attachment, exact content marker and Cache-Control `no-store` |

All JWTs are short-lived, locally generated with a fresh random HS256 key for
these fixtures only. No token/key/body/header dump is returned to MAGI. JWT
signature and expiration rejection are required guards, rather than additional
labeled failure pairs; this is not coverage of every JWT configuration, token
issuer, algorithm, key rotation or revocation mechanism. There is no claim of
ORM/JPA, actual file streaming, TLS, proxy/cache or production deployment
verification. The attachment is fixed in-memory content.

## Installation and run

From a trusted MAGI-Sec checkout, use Python 3.12+, a trusted Java 17–25 JDK
with the `jdk.compiler` module and Maven 3.9+ for initial preparation.
Actual integration has been exercised on Java 21; other Java versions in the
supported input range have not been exercised in this gate. See the official
[Spring Boot 3.5 requirements](https://docs.spring.io/spring-boot/3.5/system-requirements.html)
and [Spring Security MockMvc setup](https://docs.spring.io/spring-security/reference/servlet/test/mockmvc/setup.html).

Install dependencies into a **new, dedicated empty directory** using the
packaged [Maven descriptor](../src/magi_sec/adapters/spring_lab/pom.xml) and
strict Maven checksums, on an approved network. This is the only step that
needs Maven/network access; it downloads public Java libraries, not a target
or user application. MAGI never invokes Maven.

```bash
python -m pip install .
mkdir -p "$HOME/magi-spring-libs" runs
mvn -B -C -ntp -f src/magi_sec/adapters/spring_lab/pom.xml \
  org.apache.maven.plugins:maven-dependency-plugin:3.10.0:copy-dependencies \
  -DincludeScope=runtime -DoutputDirectory="$HOME/magi-spring-libs"
export MAGI_SPRING_LIB_DIR="$HOME/magi-spring-libs"
```

On every execution MAGI requires exactly the 27 filenames and SHA-256 values in
its [packaged dependency lock](../src/magi_sec/adapters/spring_lab/dependencies.json).
The checked copies, compiler output and Java source are staged in a private
fresh temporary workspace; injected/missing/modified JARs, symlinks, missing
compiler, invalid worker result and unexpected oracle labels fail closed.
Use a trusted Java installation and reviewed MAGI package; the locks bind
bytes, not an attestation of upstream publisher identity. The lab inherits no
Java options, application configuration, proxy or credentials, invokes the
fixed JDK compiler module with annotation processing disabled (40-second
limit) and executes only the resulting fixed worker (90-second limit). Each
process has a 256 KiB combined output limit and 384 MiB JVM heap setting;
these are not total OS resource limits. The worker is process isolation for
trusted fixture code, not a kernel-enforced network or filesystem sandbox.

Use the same persistent 32-byte local HMAC key as the other benchmark flows
([key setup](local-benchmark.md)). Then:

```bash
magi-sec benchmark-prepare --corpus spring \
  --output-dir runs/spring-benchmark --round-id round-01
magi-sec benchmark-evaluate --run-dir runs/spring-benchmark --format markdown
magi-sec benchmark-run --run-dir runs/spring-benchmark --all-candidates \
  --client codex --auditor claude --max-sessions 36 --max-seconds 600 --dry-run
```

The manifest binds the scope, all 12 regenerated requests, exact Java and
framework versions and source/dependency-lock SHA-256. `evaluate` and `run`
reexecute the selected corpus; changed runtime or source/lock requires a new
bundle. A missing or broken fixture never falls back to a mock. Unvalidated
observations are sent only on separate hosted review with explicit transfer
consent. Fixture-only verified evidence remains separate from independent
participant votes. No votes results in 12 INCONCLUSIVE findings and exit 3;
36 sessions in dry run means planned calls only. Production coverage remains
NOT_ATTESTED.

## Verification

On 2027-01-01 KST, the exact Maven dependency set was retrieved with strict
checksum checking and 12 cases matched their registered labels on Java
21.0.13.1, Spring Boot 3.5.16, Spring Framework 6.2.19 and Spring Security
6.5.11. Both repetitions per case passed signature/expiry rejection, normal
baseline and control observation. This public, small corpus does not measure
AI accuracy or prove coverage against deployed applications.

Base CI only runs the Python oracle/schema/lock/failure tests. Maven/Java
libraries and external downloads are not added to CI. Run the real optional
integration explicitly after dependency preparation:

```bash
MAGI_SPRING_LIB_DIR="$HOME/magi-spring-libs" \
python -m unittest discover -s tests -p test_spring_benchmark.py -v
```

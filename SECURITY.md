# Security policy

MAGI-Sec is in early development; there are currently no supported releases.

## Reporting vulnerabilities in MAGI-Sec

Use GitHub's private vulnerability reporting for this repository if it is enabled:
https://github.com/MiSo-13/MAGI-Sec/security/advisories/new

If private reporting is unavailable, contact the repository maintainer privately to agree on a secure channel before sending sensitive details. Do not publish credentials, customer data, or exploitable findings in a public issue. Include an affected version/commit, a high-level impact description, safe minimal reproduction steps in an isolated fixture, and suggested mitigation if known. Do not include live customer data.

## Authorized assessment

Only assess systems you own or have explicit authorization to test. The planned harness defaults to read-only review; active network checks must be separately enabled, scoped and bounded. Use synthetic data and local development fixtures in the project's own tests. Do not commit secrets, real vulnerability evidence from third-party systems, or sensitive assessment output. Do not enable destructive checks. Review AI findings and evidence before acting on them.

No finding or negative result represents a guarantee of security.

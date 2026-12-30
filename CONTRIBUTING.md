# Contributing to MAGI-Sec

Thanks for contributing. Read [AGENTS.md](AGENTS.md) and the [architecture](docs/architecture.md) first.

1. Check existing issues or open an issue for substantial changes. Do not publicly disclose vulnerabilities in MAGI-Sec; follow [SECURITY.md](SECURITY.md).
2. Create a feature or fix branch from the latest default branch.
3. Implement focused changes and update tests and documentation.
4. Use Python 3.12+ and a virtual environment, install with `python -m pip install -e .`, then run `python -m unittest discover -s tests -v`.
5. Open a pull request against the default branch with the rationale, test results, security implications and known limitations. Wait for maintainer review.

Use synthetic test fixtures; do not require external services or API keys for the default suite. Changes to consensus, scope enforcement, external-provider data flow, dependencies or threat model require explicit discussion and security review.

Contributions are made under the project's [Apache-2.0 license](LICENSE). Only submit material you have rights to contribute.

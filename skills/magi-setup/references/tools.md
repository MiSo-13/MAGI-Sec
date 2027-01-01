# Optional MAGI tool setup candidates

These are separate upstream projects, not dependencies of MAGI-Sec.
The operator must authorize a specific install; no install runs in default
CI, `assessment-run`, or the tool-disabled hosted sessions.

| Purpose | Tool | Official upstream | Package |
| --- | --- | --- | --- |
| Local structural code navigation | CodeGraph | https://github.com/colbymchenry/codegraph | npm `@colbymchenry/codegraph` |
| Read-only syntax-pattern search | ast-grep | https://github.com/ast-grep/ast-grep | npm `@ast-grep/cli` |

Both upstream projects are MIT-licensed. Confirm version-specific licensing
and compatibility at the time of installation and use official release
information. Do not automatically use the latest version.

Upstream documentation:
- https://github.com/colbymchenry/codegraph
- https://ast-grep.github.io/guide/quick-start

An example approval plan can use an isolated npm prefix:

```bash
npm install --prefix /approved/private/magi-tools --save-exact @colbymchenry/codegraph@EXACT_VERSION
/approved/private/magi-tools/node_modules/.bin/codegraph --version
```

```bash
npm install --prefix /approved/private/magi-tools --save-exact @ast-grep/cli@EXACT_VERSION
/approved/private/magi-tools/node_modules/.bin/ast-grep --version
```

These are templates, not commands to execute before substituting an authentic
verified version and a user-approved writable absolute destination.
npm may download and run package installation scripts/dependencies; state
that in the approval request. Review package/release provenance and use the
approved organization's registry and environment policy. Do not pass credentials,
assessed source paths or private evidence to installation commands. Do not
use `codegraph install` or automatic agent configuration as part of binary
installation. If an alternative installation method is needed, present its
exact command/effects for fresh approval. No native installer implementation
or runtime dependency is provided by MAGI.

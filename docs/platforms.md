# Platform setup and compatibility

[한국어](platforms.ko.md)

Python 3.12+ is required. Native Windows and macOS offline workflows passed
Python 3.13 hosted runner checks. WSL2, ChromeOS, other OS versions and
native Python 3.12 checks remain unverified. See the
[recorded acceptance results](release-validation.ko.md#네이티브-운영체제-검증-2027-01-02).

| Environment | Installed skills and offline CLI | Automated independent review |
| --- | --- | --- |
| Linux | Locally validated | Experimental; real hosted validation pending |
| Windows native | Windows Server 2025 x64 offline checks passed | Not supported natively |
| macOS native | macOS 26 ARM64 offline and snapshot checks passed | Not supported natively |
| Windows WSL2 | Linux workflow target, validation pending | Only if isolation checks pass |
| ChromeOS Linux | Linux workflow target, validation pending | Only if isolation checks pass |

Offline includes preparation, previews, manual verdict collection, reports
and retest comparison. Source snapshots target Linux and macOS with
descriptor-relative no-follow support; Windows native does not read source
through that boundary. Hosted isolation and active scanner labs retain their
Linux constraints. Installing skills does not attest
actual client invocation.

## Windows

From a trusted checkout, use PowerShell and a local virtual environment
(Python 3.13 recommended; 3.12 is supported by the package requirement):

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\magi-sec.exe --version
.\.venv\Scripts\python.exe tests/release_smoke.py
```

Use the installed `magi-sec.exe` for the [quickstart](../README.md#quick-start)
commands and replace project paths with your own approved local paths.
Prefer PowerShell 7 for UTF-8 report redirection.

From the MAGI-Sec checkout, try the same synthetic offline demo (the
example key is disposable; real assessment keys belong in a secret store):

```powershell
$Magi = ".\.venv\Scripts\magi-sec.exe"
$Run = Join-Path $env:LOCALAPPDATA ("MAGI-demo-" + [guid]::NewGuid())
$env:MAGI_EVIDENCE_HMAC_KEY = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
& $Magi assessment-start --plan examples/assessment-plan.json --output-dir $Run --mode light --client codex
& $Magi assessment-status --run-dir $Run
& $Magi review --request examples/manual-review/request.json --analyzer examples/manual-review/analyzer.json --verifier examples/manual-review/verifier.json --auditor examples/manual-review/auditor.json
Remove-Item Env:MAGI_EVIDENCE_HMAC_KEY
```

Use a fresh shell: the demo replaces then removes its HMAC environment
variable. Expect eight candidates, nine planned sessions and status exit
code 3 (pending reviews); the standalone synthetic verdict example is
POTENTIAL, not a confirmed finding. Install skills in your approved project
and use three fresh Codex/Claude Code sessions for [manual review](manual-review.md).
The installed skill and offline CLI do not require WSL2, Bash or an API key.

Use a private NTFS directory with appropriate ACLs. POSIX mode arguments do
not guarantee equivalent Windows access controls, especially with Python
3.12; MAGI does not audit or rewrite ACLs. See [Python mkdir behavior](https://docs.python.org/3.13/library/os.html#os.mkdir).
Ordinary local paths are required; ambiguous drive-relative paths,
device namespaces, UNC paths and unexpected junction/reparse points are
rejected at the local document/skill boundaries.

For Windows-relative Semgrep, Gitleaks or unanchored AI source proposals, explicitly configure
`path_style: windows-relative` in the [approved source scope](scanner-import.md#1-configure-one-scope-per-scan).
Absolute and escaping paths are still refused.

### When WSL2 helps

WSL2 is optional. It provides the Linux toolchain for anchored source
snapshots, Linux-only scanner labs and the existing isolated automated
review when its `doctor` probe passes. Native Codex and Claude Code may be
used for manually controlled review. Their own security controls are not
verified as MAGI isolation backends: see [Codex Windows sandbox](https://learn.chatgpt.com/docs/windows/windows-sandbox)
and [Claude Code setup](https://code.claude.com/docs/en/setup). A Windows
Sandbox or VM is an operator-controlled environment, not an automatic MAGI
launcher. Do not bypass isolation to enable hosted execution.

## macOS, Linux, WSL2 and ChromeOS

From a trusted checkout with Python 3.12+:

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
magi-sec --version
python tests/release_smoke.py
```

For macOS snapshots use the physical project path (`pwd -P`) and exact
entry spelling, including on case-insensitive volumes. See the
[source snapshot guide](source-snapshot.ko.md).

Use the Linux terminal on WSL2 or ChromeOS, with private working data in
the Linux home directory rather than a host-shared filesystem. For
automated review on macOS, use an appropriate Linux VM. These environments
must still satisfy the native Linux client and Bubblewrap requirements:

```bash
magi-sec doctor --client codex
```

Select `claude` if needed. If isolation fails, use [manual review](manual-review.md);
do not disable controls to make a probe pass.

## Validate a platform

The offline smoke test uses synthetic input only. Under GitHub Actions →
CI → Run workflow, select one `runner_os` and Python version. On Windows
and macOS, run the portability tests and installed CLI smoke, not the
Linux-only integrations. macOS additionally runs focused snapshot regression
tests in that same manually selected job. PR CI remains a single Linux job. Test WSL2 and
ChromeOS separately on the actual device. A passing offline test does not
establish hosted inference, scanner execution or production readiness.

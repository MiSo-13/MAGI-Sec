# Platform setup and compatibility

[한국어](platforms.ko.md)

Python 3.12+ is required. Native Windows and macOS offline workflows are
compatibility targets; actual runs on Windows, macOS, WSL2 and ChromeOS are
not yet verified.

| Environment | Installed skills and offline CLI | Automated independent review |
| --- | --- | --- |
| Linux | Locally validated | Experimental; real hosted validation pending |
| Windows native | Target, validation pending | Not supported natively |
| macOS native | Target, validation pending | Not supported natively |
| Windows WSL2 | Linux workflow target, validation pending | Only if isolation checks pass |
| ChromeOS Linux | Linux workflow target, validation pending | Only if isolation checks pass |

Offline includes preparation, previews, manual verdict collection, reports
and retest comparison. Source snapshots, hosted isolation and active scanner
labs retain their Linux constraints. Installing skills does not attest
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

Use a private NTFS directory with appropriate ACLs. POSIX mode arguments do
not guarantee equivalent Windows access controls, especially with Python
3.12; MAGI does not audit or rewrite ACLs. See [Python mkdir behavior](https://docs.python.org/3.13/library/os.html#os.mkdir).
Ordinary local paths are required; ambiguous drive-relative paths,
device namespaces, UNC paths and unexpected junction/reparse points are
rejected at the local document/skill boundaries.

For Windows-relative Semgrep or Gitleaks results, explicitly configure
`path_style: windows-relative` in the [approved source scope](scanner-import.md#1-configure-one-scope-per-scan).
Absolute and escaping paths are still refused.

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
Linux-only integrations. PR CI remains a single Linux job. Test WSL2 and
ChromeOS separately on the actual device. A passing offline test does not
establish hosted inference, scanner execution or production readiness.

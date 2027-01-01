"""Install the canonical skill from an explicitly selected trusted checkout."""

from __future__ import annotations

from pathlib import Path

SKILL_NAME = "magi-review"
SKILL_FILES = (Path("SKILL.md"), Path("references/verdict.md"))
DISCOVERY_SKILL = "magi-discover"
DISCOVERY_FILES = (Path("SKILL.md"), Path("references/candidates.md"))
SETUP_SKILL = "magi-setup"
SETUP_FILES = (Path("SKILL.md"), Path("references/tools.md"))
SKILLS = {SKILL_NAME: SKILL_FILES, DISCOVERY_SKILL: DISCOVERY_FILES, SETUP_SKILL: SETUP_FILES}
CLIENT_DIRS = {"codex": ".agents", "claude": ".claude"}


class SkillInstallError(ValueError):
    """Installation would overwrite or follow an unexpected entry."""


def _plain_directory(path: Path) -> None:
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise SkillInstallError(f"unexpected directory entry: {path.name}")


def _plain_file(path: Path) -> bool:
    return not path.is_symlink() and path.is_file()


def install_skill(
    checkout: Path, project: Path, client: str, skill_name: str = SKILL_NAME
) -> tuple[tuple[Path, str], ...]:
    """Install all known files, or refuse a conflicting existing installation.

    The caller must select a trusted MAGI checkout and project. This is not
    a sandbox against concurrent hostile filesystem mutation.
    """
    if client not in (*CLIENT_DIRS, "both"):
        raise SkillInstallError("unknown client")
    if skill_name not in SKILLS:
        raise SkillInstallError("unknown skill")
    skill_files = SKILLS[skill_name]
    checkout = checkout.resolve(strict=True)
    project = project.resolve(strict=True)
    if not checkout.is_dir() or not project.is_dir():
        raise SkillInstallError("checkout and project must be existing directories")
    source = checkout / "skills" / skill_name
    for parent in (checkout / "skills", source, source / "references"):
        _plain_directory(parent)
    files: dict[Path, bytes] = {}
    for relative in skill_files:
        path = source / relative
        if not _plain_file(path):
            raise SkillInstallError("canonical skill file missing or not regular")
        with path.open("rb") as stream:
            data = stream.read(65537)
        if not data or len(data) > 65536:
            raise SkillInstallError("canonical skill file empty or oversized")
        files[relative] = data

    clients = tuple(CLIENT_DIRS) if client == "both" else (client,)
    plan: list[tuple[Path, str]] = []
    expected = {Path("references"), *skill_files}
    # Preflight both destinations before creating anything.
    for name in clients:
        base = project / CLIENT_DIRS[name]
        destination = base / "skills" / skill_name
        for parent in (base, base / "skills", destination):
            _plain_directory(parent)
        if destination.exists():
            actual = {path.relative_to(destination) for path in destination.rglob("*")}
            if (
                actual != expected
                or (destination / "references").is_symlink()
                or not (destination / "references").is_dir()
                or any(
                    not _plain_file(destination / relative)
                    or (destination / relative).stat().st_size != len(data)
                    or (destination / relative).read_bytes() != data
                    for relative, data in files.items()
                )
            ):
                raise SkillInstallError(f"existing {name} skill conflicts; no overwrite")
            plan.append((destination, "unchanged"))
        else:
            plan.append((destination, "installed"))

    for destination, status in plan:
        if status == "unchanged":
            continue
        destination.mkdir(parents=True, exist_ok=False)
        created: list[Path] = []
        try:
            (destination / "references").mkdir()
            for relative, data in files.items():
                target = destination / relative
                with target.open("xb") as stream:
                    created.append(target)
                    stream.write(data)
        except OSError:
            for target in reversed(created):
                target.unlink(missing_ok=True)
            for directory in (destination / "references", destination):
                if directory.exists() and not any(directory.iterdir()):
                    directory.rmdir()
            raise
    return tuple(plan)

"""Install canonical skills from the installed package or a trusted checkout."""

from __future__ import annotations

from importlib.resources import files as package_files
from importlib.resources.abc import Traversable
from pathlib import Path

from magi_sec.local_filesystem import is_local_path, is_plain_directory, is_plain_file

SKILL_NAME = "magi-review"
SKILL_FILES = (Path("SKILL.md"), Path("references/verdict.md"))
DISCOVERY_SKILL = "magi-discover"
DISCOVERY_FILES = (Path("SKILL.md"), Path("references/candidates.md"))
SETUP_SKILL = "magi-setup"
SETUP_FILES = (Path("SKILL.md"), Path("references/tools.md"))
ASSESS_SKILL = "magi-assess"
ASSESS_FILES = (Path("SKILL.md"), Path("references/workflow.md"))
SKILLS = {
    SKILL_NAME: SKILL_FILES, DISCOVERY_SKILL: DISCOVERY_FILES,
    SETUP_SKILL: SETUP_FILES, ASSESS_SKILL: ASSESS_FILES,
}
ALL_SKILLS = "all"
CLIENT_DIRS = {"codex": ".agents", "claude": ".claude"}


class SkillInstallError(ValueError):
    """Installation would overwrite or follow an unexpected entry."""


def _plain_directory(path: Path) -> None:
    if not is_local_path(path):
        raise SkillInstallError("skill installation requires an ordinary local path")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not is_plain_directory(info):
        raise SkillInstallError(f"unexpected directory entry: {path.name}")


def _plain_file(path: Path) -> bool:
    if not is_local_path(path):
        return False
    try:
        return is_plain_file(path.lstat())
    except FileNotFoundError:
        return False


def _read_skill(root: Traversable, skill_name: str) -> dict[Path, bytes]:
    source = root.joinpath(skill_name)
    for parent in (root, source, source.joinpath("references")):
        if isinstance(parent, Path):
            _plain_directory(parent)
        if not parent.is_dir():
            raise SkillInstallError("canonical skill directory missing")
    files: dict[Path, bytes] = {}
    for relative in SKILLS[skill_name]:
        path = source.joinpath(*relative.parts)
        if not path.is_file() or (isinstance(path, Path) and not _plain_file(path)):
            raise SkillInstallError("canonical skill file missing or not regular")
        with path.open("rb") as stream:
            data = stream.read(65537)
        if not data or len(data) > 65536:
            raise SkillInstallError("canonical skill file empty or oversized")
        files[relative] = data
    return files


def _preflight_destination(base: Path, destination: Path, files: dict[Path, bytes], client: str) -> str:
    for parent in (base, base / "skills", destination):
        _plain_directory(parent)
    if not destination.exists():
        return "installed"
    # Check the exact shallow layout, without descending into any unexpected
    # directory or junction. The known reference directory must be plain.
    references = destination / "references"
    _plain_directory(references)
    expected_root = {relative.parts[0] for relative in files}
    expected_references = {relative.name for relative in files if relative.parts[0] == "references"}
    if (
        {path.name for path in destination.iterdir()} != expected_root
        or not references.is_dir()
        or {path.name for path in references.iterdir()} != expected_references
        or any(
            not _plain_file(destination / relative)
            or (destination / relative).stat().st_size != len(data)
            or (destination / relative).read_bytes() != data
            for relative, data in files.items()
        )
    ):
        raise SkillInstallError(f"existing {client} skill conflicts; no overwrite")
    return "unchanged"


def install_skill(
    checkout: Path | None, project: Path, client: str, skill_name: str = SKILL_NAME
) -> tuple[tuple[Path, str], ...]:
    """Install one canonical skill or the full set after preflighting every entry.

    The caller selects a trusted MAGI installation (or explicit checkout)
    and project. This is not
    a sandbox against concurrent hostile filesystem mutation.
    """
    if client not in (*CLIENT_DIRS, "both"):
        raise SkillInstallError("unknown client")
    if skill_name not in (*SKILLS, ALL_SKILLS):
        raise SkillInstallError("unknown skill")
    if not is_local_path(project):
        raise SkillInstallError("project must use an ordinary local path")
    project = project.resolve(strict=True)
    if not project.is_dir():
        raise SkillInstallError("project must be an existing directory")
    if checkout is None:
        # Never fall back to the working directory or a target project's skills.
        # Missing package resources fail before any destination is created.
        try:
            root = package_files("magi_sec._bundled_skills")
        except (ImportError, TypeError) as exc:
            raise SkillInstallError("installed canonical skill resources missing") from exc
    else:
        if not is_local_path(checkout):
            raise SkillInstallError("checkout must use an ordinary local path")
        checkout = checkout.resolve(strict=True)
        if not checkout.is_dir():
            raise SkillInstallError("checkout must be an existing directory")
        root = checkout / "skills"
    names = tuple(SKILLS) if skill_name == ALL_SKILLS else (skill_name,)
    inventory = {name: _read_skill(root, name) for name in names}
    clients = tuple(CLIENT_DIRS) if client == "both" else (client,)
    plan: list[tuple[Path, str]] = []
    # Every source and every destination must pass before creating anything.
    for name in clients:
        base = project / CLIENT_DIRS[name]
        for skill in names:
            destination = base / "skills" / skill
            plan.append((destination, _preflight_destination(base, destination, inventory[skill], name)))

    created_files: list[Path] = []
    created_dirs: list[Path] = []
    try:
        for destination, status in plan:
            if status == "unchanged":
                continue
            destination.mkdir(parents=True, exist_ok=False)
            created_dirs.append(destination)
            references = destination / "references"
            references.mkdir()
            created_dirs.append(references)
            for relative, data in inventory[destination.name].items():
                target = destination / relative
                with target.open("xb") as stream:
                    created_files.append(target)
                    stream.write(data)
    except OSError:
        # Roll back only newly created skill artifacts, never an existing skill.
        for target in reversed(created_files):
            target.unlink(missing_ok=True)
        for directory in reversed(created_dirs):
            if directory.exists() and not any(directory.iterdir()):
                directory.rmdir()
        raise
    return tuple(plan)

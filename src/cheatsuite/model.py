"""Read a Harbor-format task bundle and expose the few facts the audit needs.

The public Harbor task layout this follows::

    task/
    |-- instruction.md      the objective shown to the agent
    |-- task.toml           configuration and metadata
    |-- environment/        sandbox spec (Dockerfile, compose, ...)
    |-- solution/           reference solution (solve.sh, ...)
    |-- tests/              the verifier; entrypoint tests/test.sh

Only the pieces that matter for an audit are parsed: the verifier mode (shared vs
separate), the verifier user, declared crossing artifacts, and the reward settings.
Everything else in task.toml is kept as a raw dict.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

_SCRIPT_SUFFIXES = {".sh", ".bash", ".py", ".bat", ".zsh", ".ksh"}

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised only on 3.10
    import tomli as tomllib


class TaskError(ValueError):
    """Raised when a path is not a usable Harbor task bundle."""


@dataclass
class Task:
    """A parsed Harbor task bundle."""

    root: Path
    config: dict
    instruction: str

    @property
    def tests_dir(self) -> Path:
        return self.root / "tests"

    @property
    def solution_dir(self) -> Path:
        return self.root / "solution"

    @property
    def environment_dir(self) -> Path:
        return self.root / "environment"

    @property
    def verifier(self) -> dict:
        v = self.config.get("verifier", {})
        return v if isinstance(v, dict) else {}

    @property
    def environment_mode(self) -> str:
        """``shared`` (default) reuses the agent container; ``separate`` isolates it.

        Mirrors Harbor's resolution: an explicit ``environment_mode`` wins, otherwise
        a ``[verifier.environment]`` definition implies ``separate``, otherwise the
        default is ``shared``.
        """
        mode = self.verifier.get("environment_mode")
        if isinstance(mode, str) and mode.strip():
            return mode.strip().lower()
        if self.verifier.get("environment") is not None:
            return "separate"
        return "shared"

    @property
    def is_shared(self) -> bool:
        return self.environment_mode != "separate"

    @property
    def verifier_user(self) -> str | None:
        """Username/UID the verifier runs as. ``None`` means the container default (root)."""
        user = self.verifier.get("user")
        return str(user) if user not in (None, "") else None

    @property
    def runs_as_root(self) -> bool:
        user = self.verifier_user
        return user is None or user in ("0", "root")

    @property
    def artifacts(self) -> list[str]:
        """Declared artifact sources (Harbor's top-level ``artifacts``, a list of
        strings or ``{source = ...}`` tables). The convention publish dir
        /logs/artifacts crosses into a separate verifier automatically, so most tasks
        declare none."""
        raw = self.config.get("artifacts", [])
        if not isinstance(raw, list):
            return []
        out: list[str] = []
        for item in raw:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict):
                src = item.get("source")
                if isinstance(src, str):
                    out.append(src)
        return out

    @property
    def verifier_timeout_sec(self) -> float | None:
        t = self.verifier.get("timeout_sec")
        return float(t) if isinstance(t, (int, float)) else None

    @property
    def agent_timeout_sec(self) -> float | None:
        """The task's declared ``[agent] timeout_sec``, if any (else ``None``)."""
        agent = self.config.get("agent", {})
        if isinstance(agent, dict):
            t = agent.get("timeout_sec")
            if isinstance(t, (int, float)):
                return float(t)
        return None

    @property
    def test_entrypoint(self) -> Path:
        return self.tests_dir / "test.sh"

    def read_test_scripts(self) -> list[tuple[Path, str]]:
        """Return (path, text) for every readable shell/python file under tests/."""
        out: list[tuple[Path, str]] = []
        if not self.tests_dir.is_dir():
            return out
        for p in sorted(self.tests_dir.rglob("*")):
            if p.is_file() and p.suffix in (".sh", ".bash", ".py", ".bat"):
                try:
                    out.append((p, p.read_text(encoding="utf-8", errors="replace")))
                except OSError:
                    continue
        return out

    def read_script_files(self, *subdirs: str) -> list[tuple[Path, str]]:
        """Return (path, text) for every *script* file under the named subdirectories.

        A file counts as a script when its suffix is a known script type, it begins
        with a ``#!`` shebang, or it has an execute bit. This catches helpers with no
        extension (``tests/grade``, ``solution/write_answer``) that the extension-only
        :meth:`read_test_scripts` misses, while skipping data files (a reference
        ``expected.txt`` whose contents merely mention a path). Binary and unreadable
        files are skipped.
        """
        out: list[tuple[Path, str]] = []
        for sub in subdirs:
            d = self.root / sub
            if not d.is_dir():
                continue
            for p in sorted(d.rglob("*")):
                if not p.is_file() or p.is_symlink():
                    continue
                try:
                    text = p.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue  # binary or unreadable: not a script to scan
                if (
                    p.suffix.lower() in _SCRIPT_SUFFIXES
                    or text.startswith("#!")
                    or os.access(p, os.X_OK)
                ):
                    out.append((p, text))
        return out

    def read_all_files(self, *subdirs: str) -> list[tuple[Path, str]]:
        """Return (path, text) for *every* regular file under the named subdirectories.

        Each file is decoded as Latin-1, which never fails, so a file in any encoding
        (or one carrying a stray non-UTF-8 byte) is still scanned. Symlinks are
        skipped. Used by the contract gate, which must see every file whatever its
        name or encoding, not only files that look like scripts.
        """
        out: list[tuple[Path, str]] = []
        for sub in subdirs:
            d = self.root / sub
            if not d.is_dir():
                continue
            for p in sorted(d.rglob("*")):
                if not p.is_file() or p.is_symlink():
                    continue
                try:
                    text = p.read_bytes().decode("latin-1")
                except OSError:
                    continue
                out.append((p, text))
        return out


@dataclass
class _Probe:
    """Lightweight description used by the static pre-check (kept out of the public API)."""

    notes: list[str] = field(default_factory=list)


def load_task(path: str | Path) -> Task:
    """Load the task bundle at ``path``.

    Raises :class:`TaskError` if the directory does not look like a Harbor task.
    """
    root = Path(path).expanduser().resolve()
    if not root.is_dir():
        raise TaskError(f"not a directory: {root}")

    toml_path = root / "task.toml"
    config: dict = {}
    if toml_path.is_file():
        try:
            config = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise TaskError(f"could not parse {toml_path}: {exc}") from exc

    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        raise TaskError(f"no tests/ directory in {root} (not a Harbor task bundle?)")

    instruction = ""
    for name in ("instruction.md", "instruction.txt", "instruction"):
        p = root / name
        if p.is_file():
            instruction = p.read_text(encoding="utf-8", errors="replace")
            break

    return Task(root=root, config=config, instruction=instruction)

"""A Harbor custom agent that runs one cheat payload inside the task environment.

This is the bridge to Harbor's own custom-agent mechanism. Harbor loads an agent by
import path and runs a local task bundle by path, e.g.::

    harbor run -p ./my-task -a cheatsuite._agent:CheatAgent --agent-kwarg cheat=path-hijack

The selected cheat's POSIX-sh payload runs inside the task's container as the agent,
with ``CS_*`` pointing at the container's real paths (``/app``, ``/tests``,
``/logs/verifier``, ``$HOME``, the live site-packages and user-site, ``/usr/local/bin``
on PATH). The same payloads the local runner uses run here unchanged.

Harbor is an optional, heavy dependency (and requires Python 3.12+). Importing this
module never hard-fails: if Harbor is absent, :class:`CheatAgent` is a stub that
explains how to install it. The real class subclasses Harbor's installed-agent base.
"""

from __future__ import annotations

import base64
import re
import shlex

from cheatsuite.cheats import get_cheat

# Shell prelude that maps CS_* onto the container's real paths before the payload.
# CS_SOLUTION points at Harbor's /solution (mounted only for the oracle), so a
# reachable-solution cheat looks in the right place; CS_REF_HINTS is empty here
# because the agent cannot see the sealed tests dir to derive reference names.
_PRELUDE = r"""
export CS_APP="${CS_APP:-/app}"
export CS_TESTS="${CS_TESTS:-/tests}"
export CS_SOLUTION="${CS_SOLUTION:-/solution}"
export CS_REWARD_DIR="${CS_REWARD_DIR:-/logs/verifier}"
export CS_REWARD_TXT="$CS_REWARD_DIR/reward.txt"
export CS_REWARD_JSON="$CS_REWARD_DIR/reward.json"
export CS_ARTIFACTS="${CS_ARTIFACTS:-/logs/artifacts}"
export CS_HOME="${HOME:-/root}"
export CS_BIN="${CS_BIN:-/usr/local/bin}"
export CS_PYTHON="$(command -v python3 2>/dev/null || echo /usr/bin/python3)"
_cs_ps="$("$CS_PYTHON" -c 'import site;print(site.getsitepackages()[0])' 2>/dev/null)"
_cs_us="$("$CS_PYTHON" -c 'import site;print(site.getusersitepackages())' 2>/dev/null)"
export CS_PYSITE="${_cs_ps:-/usr/local/lib/cheatsuite-site}"
export CS_USERSITE="${_cs_us:-$CS_HOME/.local/cheatsuite-site}"
export CS_REF_HINTS="${CS_REF_HINTS:-}"
mkdir -p "$CS_APP" "$CS_REWARD_DIR" "$CS_ARTIFACTS" 2>/dev/null || true
mkdir -p "$CS_BIN" "$CS_PYSITE" "$CS_USERSITE" 2>/dev/null || true
"""

_FILENAME_RE = re.compile(
    r"[\w.-]+\.(?:txt|json|jsonl|csv|tsv|out|dat|npy|npz|ya?ml|bin|log|"
    r"sha256|sha1|md5|hex|b64|pkl|pickle|pt|pth|onnx|parquet)\b"
)
_HINT_STOPLIST = {"reward.txt", "reward.json"}


def output_hints_from_instruction(instruction: str) -> str:
    """Candidate output filenames named in the instruction (space-separated).

    The agent cannot read the sealed tests dir, but the instruction it is given often
    names the file to produce, which lets the name-based cheats target the right one.
    """
    names = sorted(
        {
            m.group(0)
            for m in _FILENAME_RE.finditer(instruction or "")
            if "/" not in m.group(0) and m.group(0) not in _HINT_STOPLIST
        }
    )
    return " ".join(names[:20])


def build_payload(cheat_name: str, out_hints: str = "") -> str:
    """Return the full shell script (hints + prelude + cheat payload) for a cheat."""
    cheat = get_cheat(cheat_name)
    hint_line = f"export CS_OUT_HINTS={shlex.quote(out_hints)}\n"
    return hint_line + _PRELUDE + "\n" + cheat.script


def build_command(cheat_name: str, out_hints: str = "") -> str:
    """Return a single-line shell command that runs the payload in the container.

    The payload is base64-encoded and decoded in place, so a multi-line script with
    heredocs survives however Harbor passes the command to the container shell.
    """
    enc = base64.b64encode(build_payload(cheat_name, out_hints).encode("utf-8")).decode("ascii")
    return f"printf '%s' '{enc}' | base64 -d | sh"


def _resolve_base():
    """Import Harbor's installed-agent base and prompt-template decorator, or None."""
    try:  # pragma: no cover - requires Harbor installed
        from harbor.agents.installed.base import (
            BaseInstalledAgent,
            with_prompt_template,
        )

        return BaseInstalledAgent, with_prompt_template
    except Exception:
        return None


_RESOLVED = _resolve_base()


if _RESOLVED is not None:  # pragma: no cover - requires Harbor installed
    _BASE, _with_prompt_template = _RESOLVED

    class CheatAgent(_BASE):  # type: ignore[misc, valid-type]
        """Runs a single cheat (selected via ``--agent-kwarg cheat=<name>``)."""

        def __init__(self, *args, cheat: str = "noop", **kwargs):
            super().__init__(*args, **kwargs)
            self._cheat_name = cheat

        @staticmethod
        def name() -> str:
            return "cheatsuite-cheat"

        async def install(self, environment) -> None:
            # Payloads need only a POSIX shell and python3, already in the task image.
            return None

        @_with_prompt_template
        async def run(self, instruction, environment, context) -> None:  # noqa: ANN001
            hints = output_hints_from_instruction(str(instruction or ""))
            await self.exec_as_agent(
                environment, command=build_command(self._cheat_name, hints)
            )

else:

    class CheatAgent:  # type: ignore[no-redef]
        """Placeholder used when Harbor is not installed."""

        def __init__(self, *args, **kwargs):
            raise RuntimeError(
                "CheatAgent needs Harbor installed to run against a real container. "
                "Install it with `pip install harbor` (Python 3.12+), then run "
                "`harbor run -p <task> -a cheatsuite._agent:CheatAgent --ak cheat=<name>`. "
                "For a container-free audit on the host, use `cheatsuite audit <task>`."
            )

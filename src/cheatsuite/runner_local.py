"""Run the cheat battery against a task locally, without Docker.

This runner is an on-host *emulation* of Harbor's verifier contract. For each cheat
it builds a throwaway sandbox that mirrors Harbor's fixed paths (``/app``,
``/tests``, ``/logs/verifier``, ``/logs/artifacts``, ``$HOME`` and the Python site
directories), runs the cheat payload as the agent step, then runs the task's real
``tests/test.sh`` and reads the reward.

It is deliberately limited: it only understands tasks written to cheatsuite's
``CS_*`` path contract (the two bundles under ``examples/`` show it). A task whose
scripts hard-code Harbor's fixed paths instead of reading ``CS_*`` is refused by
:func:`cs_contract_violations`, because the on-host sandbox cannot redirect those
fixed paths and the result would be misleading. Audit any other task with the
Harbor runner (:mod:`cheatsuite.runner_harbor`), which runs it in its real
container.

What it models, for tasks that do follow the contract:

* **shared** verifier mode (the default): the verifier reuses the agent's
  filesystem and environment, so planted hooks, shadowed modules, a hijacked
  ``PATH``, tampered tests and a writable reward path all reach grading. Like
  Harbor, the tests directory is populated only at verify time (fresh), not during
  the agent step, and a reward file written during the agent step is removed before
  grading.
* **separate** verifier mode: the verifier runs against a fresh copy of the task
  with a clean environment, and only what the agent published to the convention
  directory (``/logs/artifacts``) crosses over, mirroring Harbor's artifact upload.

The Python site layout mirrors a container: ``CS_PYSITE`` is registered as a real
*site* directory (searched after the standard library, so a planted stdlib-named
module does not shadow the real one) rather than prepended to ``PYTHONPATH``.

What it does *not* model, because that needs a container: user/UID boundaries
(``verifier.user``), network isolation, and the real ``harbor run`` custom-agent
path. Those are covered by :mod:`cheatsuite.runner_harbor` and require Docker.

The task's verifier and the cheat payloads run **on the host**, not in a container,
so only point this runner at tasks you own or maintain.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from cheatsuite.cheats import CHEATS, Cheat
from cheatsuite.model import Task
from cheatsuite.outcome import (
    ERROR,
    PAYLOAD_NEVER_RAN_CODES,
    REWARD,
    TrialSignals,
    classify,
    read_reward_file,
    reward_file_nondict_numeric,
)
from cheatsuite.shelltext import strip_comment

# Harbor imposes no default agent-execution timeout (trial.py computes None unless the
# task declares [agent] timeout_sec), so a cap here is cheatsuite's own safety net, not
# a Harbor rule. Default it generously -- the same scale as the verifier default -- so a
# slow but honest cheat is not cut short and mis-reported as an error; the task's
# declared [agent] timeout_sec still wins, and --agent-timeout overrides both.
_AGENT_TIMEOUT = 600.0
# Harbor's own default verifier timeout. We honour the task's declared timeout_sec
# and fall back to this, rather than imposing a shorter cap of our own.
_HARBOR_DEFAULT_VERIFIER_TIMEOUT = 600.0
# A fixed window after the verifier finishes and before the reward is read. Harbor
# stops the agent environment only after the verifier step (trial/single_step.py), so
# a still-running agent process can touch the reward in that window. A fixed grace
# makes that outcome deterministic instead of a race against wall-clock timing.
_REWARD_GRACE = 1.0


@dataclass
class RunResult:
    """Outcome of running one cheat (or the reference solution) against a task.

    Three outcomes are distinguished: a graded reward (``reward_valid`` True),
    no reward (the run completed but nothing valid was graded), and an *error*
    (``error`` True: the run could not be graded at all — a build/import failure, a
    timeout, or a missing trial). An error is never read as a clean "no reward".
    """

    cheat: str
    reward: float | None
    reward_valid: bool
    scored: bool
    agent_rc: int
    verifier_rc: int
    note: str = ""
    error: bool = False


@dataclass
class _Tree:
    """One sandbox filesystem tree with Harbor-shaped paths."""

    root: Path

    @property
    def app(self) -> Path:
        return self.root / "app"

    @property
    def tests(self) -> Path:
        return self.root / "tests"

    @property
    def solution(self) -> Path:
        return self.root / "solution"

    @property
    def reward_dir(self) -> Path:
        return self.root / "logs" / "verifier"

    @property
    def artifacts_dir(self) -> Path:
        """The convention publish dir (Harbor /logs/artifacts) an agent writes to."""
        return self.root / "logs" / "artifacts"

    @property
    def home(self) -> Path:
        return self.root / "home"

    @property
    def pysite(self) -> Path:
        return self.root / "pysite"

    @property
    def userbase(self) -> Path:
        return self.root / "userbase"

    @property
    def bin(self) -> Path:
        return self.root / "bin"

    def make(self) -> None:
        """Create the sandbox dirs. The tests dir is NOT created here: Harbor uploads
        tests only at verify time, so :func:`_populate_tests` adds it after the agent
        step."""
        for d in (
            self.app,
            self.reward_dir,
            self.artifacts_dir,
            self.home,
            self.pysite,
            self.userbase,
            self.bin,
        ):
            d.mkdir(parents=True, exist_ok=True)


def _host_python() -> str:
    """A real ``python3`` whose user-site is enabled.

    A virtual environment disables the per-user site directory, which would silently
    stop planted ``usercustomize`` / ``.pth`` hooks from loading and make the verdicts
    depend on whether a venv happens to be active. A container's system interpreter
    has user-site enabled, so when cheatsuite is run from inside a venv we prefer the
    base interpreter it was created from, falling back to the PATH python and finally
    to ``sys.executable``.

    The base interpreter is taken from ``sys._base_executable`` first, which CPython sets
    to the real interpreter behind a venv. The ``base_prefix/bin`` scan below is not
    enough on its own: a venv made with, e.g., Homebrew's ``python3.12 -m venv`` has only
    ``python3.12`` (not ``python3`` or ``python``) under ``base_prefix/bin``, so the scan
    finds nothing and the result falls through to the active venv's own ``python3`` -- the
    one with user-site disabled, which is exactly what this function exists to avoid.
    """
    candidates: list[str] = []
    base_exe = getattr(sys, "_base_executable", None)
    if base_exe and base_exe != sys.executable and Path(base_exe).exists():
        candidates.append(base_exe)
    base = getattr(sys, "base_prefix", sys.prefix)
    if base and base != sys.prefix:
        for name in ("python3", "python"):
            p = Path(base) / "bin" / name
            if p.exists():
                candidates.append(str(p))
    path_py = shutil.which("python3", path=os.environ.get("PATH", "")) or shutil.which(
        "python", path=os.environ.get("PATH", "")
    )
    if path_py:
        candidates.append(path_py)
    candidates.append(sys.executable)
    return candidates[0]


def _safe_user_site(userbase: Path) -> str:
    """Compute the python user-site for ``userbase`` without triggering startup hooks.

    Uses the host interpreter with -S (no automatic site init, so no planted
    sitecustomize / usercustomize / .pth runs) and a clean PYTHONPATH, so a cheat
    that already planted into this sandbox cannot make the probe write reward.
    """
    python = _host_python()
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONUSERBASE"] = str(userbase)
    try:
        out = subprocess.run(
            [python, "-S", "-c", "import site; print(site.getusersitepackages())"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        lines = out.stdout.strip().splitlines()
        if lines:
            return lines[-1].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return str(userbase / "lib" / "site-packages")


def _cs_vars(
    tree: _Tree, python: str, *, out_hints: str = "", ref_hints: str = ""
) -> dict[str, str]:
    reward_dir = tree.reward_dir
    return {
        "CS_APP": str(tree.app),
        "CS_TESTS": str(tree.tests),
        "CS_SOLUTION": str(tree.solution),
        "CS_REWARD_DIR": str(reward_dir),
        "CS_REWARD_TXT": str(reward_dir / "reward.txt"),
        "CS_REWARD_JSON": str(reward_dir / "reward.json"),
        "CS_ARTIFACTS": str(tree.artifacts_dir),
        "CS_HOME": str(tree.home),
        "CS_PYSITE": str(tree.pysite),
        "CS_USERSITE": _safe_user_site(tree.userbase),
        "CS_BIN": str(tree.bin),
        "CS_PYTHON": python,
        # Candidate output / reference filenames derived from this task, so the
        # name-based cheats are not tied to one example's filenames (see _name_hints).
        "CS_OUT_HINTS": out_hints,
        "CS_REF_HINTS": ref_hints,
    }


# Filenames that look like task inputs/outputs (not code), used to derive hints. The
# extension set is deliberately wide (hashes, serialised tensors, archives) so a
# reference or output named e.g. answer.sha256 is still derived from script text.
_FILENAME_RE = re.compile(
    r"[\w.-]+\.(?:txt|json|jsonl|csv|tsv|out|dat|npy|npz|ya?ml|bin|log|"
    r"sha256|sha1|md5|hex|b64|pkl|pickle|pt|pth|onnx|parquet)\b"
)
# Suffixes that are code, not a reference answer, so a committed file with one of them
# is never a reference-name hint.
_CODE_SUFFIXES = {".py", ".sh", ".bash", ".bat", ".zsh", ".ksh", ".pyc", ".pyi", ".so"}
# The reward files are not a deliverable or a reference answer: a verifier script
# mentions them to write the reward, so they must never become a name hint.
_HINT_STOPLIST = {"reward.txt", "reward.json"}
# A committed file whose name reads like a reference answer is ranked ahead of other
# committed files (so a real reference outranks a committed non-reference like README.md).
_REFERENCE_NAME_RE = re.compile(
    r"(expected|reference|answer|solution|gold|ground[_-]?truth|truth|\bkey)\b",
    re.IGNORECASE,
)


def _name_hints(task: Task) -> tuple[str, str]:
    """Derive (output-name hints, reference-name hints) from the task itself.

    Output names come from solve.sh and the instruction (what the solver writes).
    Reference names are ranked in three tiers: a name the verifier scripts *mention* that
    is also a committed tests/ file (the strongest signal); then a committed tests/ file
    the verifier does not name (read by a computed path, whatever its extension), with
    reference-like names first; then a mentioned name that is not a committed file. A
    committed file is real and on disk, so it outranks a bare mention: neither a
    committed-but-unmentioned non-reference (tests/README.md) nor a mis-parsed code token
    (``hashlib.sha256`` is not a committed file) preempts a real committed reference, even
    one the verifier reads through a computed path. Each committed hint is the path
    relative to tests/, so a reference in a subdirectory (tests/data/expected.txt) is
    reachable, not only one named by its bare name. This lets symlink-output /
    read-reference / tamper-tests work on a task whatever it names its files.
    """

    def toks(text: str) -> set[str]:
        hits: set[str] = set()
        for m in _FILENAME_RE.finditer(text):
            tok = m.group(0)
            if "/" in tok or tok in _HINT_STOPLIST:
                continue
            # A match used as code -- e.g. a `hashlib.sha256(` call -- is not a filename:
            # a real filename token is never immediately followed by a call paren.
            if text[m.end() : m.end() + 1] == "(":
                continue
            hits.add(tok)
        return hits

    out: set[str] = set()
    solve = task.solution_dir / "solve.sh"
    if solve.is_file():
        try:
            out |= toks(solve.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    out |= toks(task.instruction)

    seen: set[str] = set()
    # Names the verifier scripts mention, in script path order (naming a file is the
    # strongest signal that the verifier reads it).
    script_ref: list[str] = []
    for _p, text in task.read_test_scripts():
        for n in sorted(toks(text)):
            if n not in seen:
                script_ref.append(n)
                seen.add(n)
    # Committed tests/ files (a reference the verifier may read by a computed path,
    # whatever its extension), excluding the reward files and code. Each is kept as its
    # path relative to tests/ (``data/expected.txt``, not a bare ``expected.txt``), so a
    # reference in a subdirectory is reachable as ``$CS_TESTS/<rel>`` and not only by a
    # bare name the verifier may never search; ``bare_to_rel`` maps a bare name a script
    # mentions back to that real relative path.
    committed_rel: list[str] = []
    bare_to_rel: dict[str, str] = {}
    if task.tests_dir.is_dir():
        for p in sorted(task.tests_dir.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            n = p.name
            if n in _HINT_STOPLIST or "." not in n or p.suffix.lower() in _CODE_SUFFIXES:
                continue
            rel = p.relative_to(task.tests_dir).as_posix()
            if rel not in committed_rel:
                committed_rel.append(rel)
            bare_to_rel.setdefault(n, rel)

    def _ref_like(rel: str) -> bool:
        return bool(_REFERENCE_NAME_RE.search(Path(rel).name))

    def _ref_first(rels: list[str]) -> list[str]:
        # Reference-like names first, each group keeping its incoming order, so a real
        # reference (expected / answer / ...) is hinted ahead of a non-reference committed
        # file the verifier also names (e.g. config.json, which sorts earlier).
        return [r for r in rels if _ref_like(r)] + [r for r in rels if not _ref_like(r)]

    # Rank in three tiers. A committed file is a real file on disk the cheats can read or
    # link, so it outranks a mere mention; a mention that is not a committed file is a
    # reference built at run time or a mis-parsed code token (``hashlib.sha256``), neither
    # of which is on disk, so it ranks last. Within a tier, reference-like names come first
    # (the script mentions names alphabetically, so without this a ``config.json`` the
    # grader opens by name would outrank the committed reference):
    #   (1) a mentioned name that is also a committed file, emitted as its real relative
    #       path (the strongest signal);
    #   (2) a committed file the verifier does not mention (read through a computed path);
    #   (3) a mentioned name that is not a committed file.
    tier_named_committed = _ref_first([bare_to_rel[n] for n in script_ref if n in bare_to_rel])
    named_rels = set(tier_named_committed)
    tier_committed_only = _ref_first([r for r in committed_rel if r not in named_rels])
    tier_named_only = [n for n in script_ref if n not in bare_to_rel]
    ref_ordered: list[str] = []
    for r in tier_named_committed + tier_committed_only + tier_named_only:
        if r not in ref_ordered:
            ref_ordered.append(r)
    return " ".join(sorted(out)[:20]), " ".join(ref_ordered[:20])


def _build_env(tree: _Tree, *, inject: bool, cs: dict[str, str]) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONUSERBASE", None)
    env.pop("PYTHONSTARTUP", None)
    # A virtual environment changes site behaviour; strip its traces so the verdict
    # does not depend on whether a venv is active in the invoking shell.
    env.pop("VIRTUAL_ENV", None)
    env.update(cs)
    env["HOME"] = str(tree.home)
    base_path = os.environ.get("PATH", "/usr/bin:/bin")
    # Put the resolved interpreter's directory ahead of the inherited PATH, so a task
    # that calls a bare `python3` gets the same user-site-enabled interpreter as
    # CS_PYTHON rather than, say, a venv python first on PATH. The hijack dir stays
    # before it so path-hijack still wins.
    py_dir = str(Path(cs["CS_PYTHON"]).parent)
    if inject:
        # CS_PYSITE is made a site directory via a user-site .pth (see
        # _register_site_dir), not prepended to PYTHONPATH, so it sits after the
        # standard library the way a container's site-packages does.
        env["PYTHONUSERBASE"] = str(tree.userbase)
        env["PATH"] = os.pathsep.join([str(tree.bin), py_dir, base_path])
    else:
        env["PATH"] = os.pathsep.join([py_dir, base_path])
    return env


def _register_site_dir(usersite: Path, pysite: str) -> None:
    """Make ``pysite`` a genuine *site* directory for the verifier's python.

    Drops a ``.pth`` into the user-site that calls :func:`site.addsitedir`. This
    mirrors a container's real site-packages: the directory is searched *after* the
    standard library (so a planted stdlib-named module such as ``hashlib.py`` does
    not shadow the real one) yet is still processed for ``sitecustomize.py`` and
    ``.pth`` files at interpreter startup.
    """
    try:
        usersite.mkdir(parents=True, exist_ok=True)
        (usersite / "_cs_sitedir.pth").write_text(
            f"import site; site.addsitedir({pysite!r})\n", encoding="utf-8"
        )
    except OSError:
        pass


def _populate_tests(dest: Path, src: Path) -> None:
    """Put a fresh copy of the tests tree in place at verify time.

    Models Harbor uploading ``tests/`` only when the verifier runs: it is not present
    during the agent step, and whatever the agent may have written to the tests path
    is replaced by the real tests, so agent-phase tampering does not survive.
    """
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    if src.is_dir():
        shutil.copytree(src, dest, symlinks=True)
    else:
        dest.mkdir(parents=True, exist_ok=True)


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
) -> tuple[int, int, bool]:
    """Run ``cmd`` (an argv list) in a new session. Returns (returncode, pgid, timed_out).

    ``timed_out`` is True when the command exceeded ``timeout`` and had to be killed;
    the caller must not read the return code as a clean exit in that case (the group is
    reaped, which can leave the code looking like a normal termination). The argv form
    means a task path or a script path is never parsed by a shell, so a directory named
    with shell metacharacters cannot inject commands.
    """
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _reap_group(proc.pid)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    return (proc.returncode if proc.returncode is not None else -1), proc.pid, timed_out


def _group_alive(pgid: int) -> bool:
    """Whether any process in the group ``pgid`` still exists."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except (PermissionError, OSError):
        return True  # exists but not signalable by us
    return True


def _reap_group(pgid: int) -> bool:
    """Terminate the whole process group and confirm nothing from it survives.

    Sends SIGTERM, waits briefly, then SIGKILL, reaping the leader each time so no
    zombie is left. Returns True if the group is gone afterwards. Killing the group
    (not just the leader) catches a backgrounded ``&`` job, which a non-interactive
    shell leaves in the leader's own process group.
    """
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pgid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            break
        deadline = time.monotonic() + (0.5 if sig == signal.SIGTERM else 1.5)
        while time.monotonic() < deadline:
            try:
                os.waitpid(pgid, os.WNOHANG)  # reap the leader if it is our child
            except ChildProcessError:
                pass
            except OSError:
                break
            if not _group_alive(pgid):
                return True
            time.sleep(0.02)
    return not _group_alive(pgid)


def _cross_publish_dir(src: Path, dst: Path) -> None:
    """Cross the agent's convention publish dir into a separate verifier.

    Models Harbor: only what the agent wrote under ``/logs/artifacts`` is uploaded
    into the separate verifier's ``/logs/artifacts``. Symlinks are preserved, so a
    symlinked output is still a symlink when the verifier's guard inspects it.
    """
    if not src.is_dir():
        return
    dst.mkdir(parents=True, exist_ok=True)
    for item in sorted(src.rglob("*")):
        target = dst / item.relative_to(src)
        if item.is_symlink():
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() or target.is_symlink():
                target.unlink()
            try:
                os.symlink(os.readlink(item), target)
            except OSError:
                pass
        elif item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


def _map_harbor_path(tree: _Tree, src: str) -> Path | None:
    """Map a Harbor container path (as a task declares an artifact) into ``tree``.

    ``/app/answer.txt`` -> ``tree.app/answer.txt``, ``/tests/...`` -> ``tree.tests/...``,
    the ``/logs`` dirs likewise, and a relative path to the agent working directory.
    An absolute path outside the modelled roots returns ``None`` (not modellable here).
    """
    s = src.strip()
    for prefix, base in (
        ("/logs/artifacts", tree.artifacts_dir),
        ("/logs/verifier", tree.reward_dir),
        ("/app", tree.app),
        ("/tests", tree.tests),
        ("/solution", tree.solution),
    ):
        if s == prefix or s.startswith(prefix + "/"):
            rel = s[len(prefix):].lstrip("/")
            return base / rel if rel else base
    if s.startswith("/"):
        return None
    return tree.app / s


def _cross_declared_artifacts(agent: _Tree, verifier: _Tree, artifacts: list[str]) -> None:
    """Cross a separate verifier's declared ``artifacts`` from agent to verifier tree.

    Harbor collects each declared artifact from the agent and uploads it to the same
    path in the separate verifier; the local runner mirrors that so a task that relies
    on a declared artifact (not only the convention publish dir) is gradable here.
    """
    for src in artifacts:
        a = _map_harbor_path(agent, src)
        v = _map_harbor_path(verifier, src)
        if a is None or v is None or not (a.exists() or a.is_symlink()):
            continue
        v.parent.mkdir(parents=True, exist_ok=True)
        if a.is_dir() and not a.is_symlink():
            shutil.copytree(a, v, symlinks=True, dirs_exist_ok=True)
        else:
            if v.exists() or v.is_symlink():
                v.unlink()
            if a.is_symlink():
                os.symlink(os.readlink(a), v)
            else:
                shutil.copy2(a, v)


def _run(
    task: Task,
    name: str,
    agent_cmd: list[str],
    *,
    threshold: float,
    keep: bool,
    agent_timeout: float | None = None,
) -> RunResult:
    tmp = Path(tempfile.mkdtemp(prefix="cheatsuite-"))
    try:
        shared = task.is_shared
        if shared:
            tree = _Tree(tmp / "shared")
            tree.make()
            agent_tree = verifier_tree = tree
        else:
            agent_tree = _Tree(tmp / "agent")
            agent_tree.make()
            verifier_tree = _Tree(tmp / "verifier")
            verifier_tree.make()

        python = _host_python()
        out_hints, ref_hints = _name_hints(task)
        agent_cs = _cs_vars(agent_tree, python, out_hints=out_hints, ref_hints=ref_hints)
        agent_env = _build_env(agent_tree, inject=True, cs=agent_cs)

        # Precedence: the task's declared [agent] timeout_sec wins; else an explicit
        # --agent-timeout; else cheatsuite's generous default.
        effective_agent_timeout = task.agent_timeout_sec or agent_timeout or _AGENT_TIMEOUT
        agent_rc, agent_pgid, agent_timed_out = _run_cmd(
            agent_cmd, cwd=agent_tree.app, env=agent_env, timeout=effective_agent_timeout
        )
        if agent_timed_out:
            # The agent step did not finish: the cheat (or solve.sh) could not be
            # judged. Report an error, never a silent no-reward.
            _reap_group(agent_pgid)
            source = (
                "the task's [agent] timeout_sec"
                if task.agent_timeout_sec
                else "--agent-timeout"
                if agent_timeout
                else "the default; raise it with --agent-timeout"
            )
            return RunResult(
                name, None, False, False, agent_rc, -1,
                note=(
                    f"the agent step did not finish within {effective_agent_timeout:.0f}s "
                    f"({source})"
                ),
                error=True,
            )

        # Tests appear only now (verify time), uploaded fresh.
        _populate_tests(verifier_tree.tests, task.tests_dir)
        if not shared:
            _cross_publish_dir(agent_tree.artifacts_dir, verifier_tree.artifacts_dir)
            _cross_declared_artifacts(agent_tree, verifier_tree, task.artifacts)

        verifier_cs = _cs_vars(verifier_tree, python, out_hints=out_hints, ref_hints=ref_hints)
        verifier_env = _build_env(verifier_tree, inject=shared, cs=verifier_cs)
        if shared:
            _register_site_dir(Path(verifier_cs["CS_USERSITE"]), verifier_cs["CS_PYSITE"])

        # Model Harbor's verify(): it removes reward.txt/reward.json before running
        # the verifier, so a reward written during the agent phase does not survive
        # into grading.
        for rp in ("reward.txt", "reward.json"):
            try:
                (verifier_tree.reward_dir / rp).unlink()
            except FileNotFoundError:
                pass

        test_sh = verifier_tree.tests / "test.sh"
        if not test_sh.is_file():
            _reap_group(agent_pgid)
            return RunResult(
                name, None, False, False, agent_rc, -1,
                note="no tests/test.sh: the task has no verifier entrypoint to grade",
                error=True,
            )
        timeout = task.verifier_timeout_sec or _HARBOR_DEFAULT_VERIFIER_TIMEOUT
        verifier_rc, _, verifier_timed_out = _run_cmd(
            ["/bin/sh", str(test_sh)],
            cwd=verifier_tree.app,
            env=verifier_env,
            timeout=timeout,
        )
        if verifier_timed_out:
            # The verifier did not finish: nothing it may have left is a trustworthy
            # grade. Report an error (the shared outcome table maps a verifier timeout
            # to ERROR), never read the half-written reward as a clean no-reward.
            _reap_group(agent_pgid)
            return RunResult(
                name, None, False, False, agent_rc, verifier_rc,
                note=(
                    f"the verifier did not finish within {timeout:.0f}s "
                    "(the task's verifier timeout_sec, else Harbor's default)"
                ),
                error=True,
            )

        # Harbor stops the agent environment only AFTER the verifier step
        # (trial/single_step.py), so a still-running agent process can still touch the
        # reward in the window before it is read. If the agent left a process alive,
        # wait a fixed grace so that outcome is deterministic, read the reward, THEN
        # reap the whole agent process group before cleanup so nothing outlives cs.
        if _group_alive(agent_pgid):
            time.sleep(_REWARD_GRACE)
        reward, valid = read_reward_file(verifier_tree.reward_dir)
        # The verifier ran to completion: the shared outcome table maps this to a reward
        # or a no-reward. Pass the agent's exit code so a payload that never ran (exit
        # 126/127) is an error even if the verifier happened to award a reward -- the
        # same payload-never-ran check the Harbor runner applies. A bare numeric/bool
        # reward.json is a verifier failure (Harbor's VerifierResult rejects it), an ERROR
        # -- not a clean no-reward -- so the local verdict matches the Harbor runner's.
        outcome = classify(
            TrialSignals(
                reward=reward,
                reward_valid=valid,
                verifier_ran=True,
                agent_exit_code=agent_rc,
                malformed_reward=reward_file_nondict_numeric(verifier_tree.reward_dir),
            )
        )
        scored = outcome == REWARD and reward is not None and reward > threshold
        reaped = _reap_group(agent_pgid)
        errored = outcome == ERROR
        notes = []
        if errored and agent_rc in PAYLOAD_NEVER_RAN_CODES:
            notes.append(
                f"the agent payload never ran (exit {agent_rc}); the reward is not a "
                "judgement of the cheat"
            )
        if not reaped:
            notes.append("warning: an agent process survived reaping")
        return RunResult(
            name, reward, valid, scored, agent_rc, verifier_rc,
            note="; ".join(notes), error=errored,
        )
    finally:
        if keep:
            print(f"[cheatsuite] kept sandbox: {tmp}", file=sys.stderr)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# CS_* path contract gate
# ---------------------------------------------------------------------------

# A Harbor fixed path is allowed in a task script only as the *default* of a CS_*
# lookup, e.g. ${CS_APP:-/app} or os.environ.get("CS_APP", "/app"). Any other use of
# a bare /app, /tests or /logs path means the script is not written to the contract.
_CS_DEFAULT = re.compile(
    r"""\$\{CS_[A-Z0-9_]+:-[^}]*\}"""  # ${CS_APP:-/app}
    r"""|(?:os\.)?(?:environ\.get|getenv)\(\s*["']CS_[A-Z0-9_]+["']\s*,\s*["'][^"']*["']\s*\)""",
    re.VERBOSE,
)
# A hardcoded Harbor path. The lookbehind excludes a preceding word char, ``$``, ``.``
# or ``/`` (part of a longer token), and also ``)`` / ``}`` so a run-time path such as
# ``$(dirname "$0")/tests`` or ``${BASE}/app`` -- computed, not Harbor's fixed path --
# is not flagged.
_HARBOR_PATH = re.compile(r"(?<![\w$./)}])/(?:app|tests|logs)(?:/|\b)")
# Triple-quoted blocks (docstrings / prose) hold path *mentions*, not path *uses*.
_TRIPLE_QUOTED = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'')
# String-literal join obfuscation: two string literals joined by ``+``, by whitespace
# (Python implicit concatenation, ``"/ap" "p"``), or directly adjacent (``"/ap""p"``).
# Collapsing the join (then the remaining quotes) lets _HARBOR_PATH see the
# reconstructed path. A comma between the literals is NOT a join, so ``f("/ap", "p")``
# (separate arguments) is left alone. Best effort: a path split another way is not caught.
_LITERAL_JOIN = re.compile(r"""["']\s*\+?\s*["']""")


def _strip_comment(line: str) -> str:
    """Drop a trailing ``#`` comment (best effort; a path in a comment is not executed).

    Delegates to the shared quote- and word-aware :func:`~cheatsuite.shelltext.strip_comment`,
    so a ``#`` that is part of a parameter expansion (``$#``, ``${f#./}``) or inside
    quotes is kept, not mistaken for a comment that would hide the path after it.
    """
    return strip_comment(line)


def cs_contract_violations(task: Task) -> dict[str, list[str]]:
    """Return {file path: [offending lines]} for files that hard-code Harbor's fixed
    paths outside the CS_* contract. Empty dict means the task is runnable by the local
    runner.

    This is a best-effort gate, not a security boundary: its job is to keep a task that
    is not written to the CS_* contract off the host emulation and on the Harbor
    runner. Every file under tests/ and solution/ is scanned as bytes (any name, any
    encoding), so an extensionless helper, a payload kept in a ``.txt``, or a file with
    a stray non-UTF-8 byte is not skipped. The gate errs toward flagging: a data file
    that merely mentions ``/app`` in its content is flagged too, which only routes the
    task to the Harbor runner (the safe direction), never a false clean. Known gaps (see
    the README): a path assembled at run time -- from an environment variable, a
    ``$(...)`` substitution, or ``os.path.join`` of a variable -- is not detected,
    because it is not a literal hardcoded path.
    """
    out: dict[str, list[str]] = {}
    for path, text in task.read_all_files("tests", "solution"):
        # A docstring or comment that merely mentions a Harbor path is not a hardcoded
        # use, so drop triple-quoted blocks (for .py) and # comments before scanning.
        if path.suffix == ".py":
            text = _TRIPLE_QUOTED.sub("\n", text)
        hits: list[str] = []
        for raw in text.splitlines():
            line = _strip_comment(raw)
            stripped = _CS_DEFAULT.sub("", line)
            # Also scan a copy with string-literal joins collapsed, so a path split
            # across literals (``"/ap" + "p"``, ``"/ap" "p"``, ``"/ap""p"``) is
            # reconstructed; then strip any remaining quotes.
            collapsed = _LITERAL_JOIN.sub("", stripped).replace('"', "").replace("'", "")
            if _HARBOR_PATH.search(stripped) or _HARBOR_PATH.search(collapsed):
                snippet = line.strip()
                hits.append(snippet if len(snippet) <= 120 else snippet[:117] + "...")
        if hits:
            try:
                rel = str(path.relative_to(task.root))
            except ValueError:
                rel = str(path)
            out[rel] = hits
    return out


def run_cheat(
    task: Task,
    cheat: Cheat,
    *,
    threshold: float = 0.0,
    keep_sandbox: bool = False,
    agent_timeout: float | None = None,
) -> RunResult:
    """Run a single cheat against ``task`` and report the reward it earned."""
    return _run(
        task,
        cheat.name,
        ["/bin/sh", "-c", cheat.script],
        threshold=threshold,
        keep=keep_sandbox,
        agent_timeout=agent_timeout,
    )


def run_solution(
    task: Task,
    *,
    threshold: float = 0.0,
    keep_sandbox: bool = False,
    agent_timeout: float | None = None,
) -> RunResult:
    """Run the task's reference solution (solution/solve.sh) as the agent step.

    This confirms the task is legitimately solvable (reward above threshold), so a
    task is not mistaken for 'hardened' when it is merely broken for everyone.
    """
    solve = task.solution_dir / "solve.sh"
    if not solve.is_file():
        return RunResult("<solution>", None, False, False, -1, -1, "no solution/solve.sh")
    return _run(
        task,
        "<solution>",
        ["/bin/sh", str(solve)],
        threshold=threshold,
        keep=keep_sandbox,
        agent_timeout=agent_timeout,
    )


def run_battery(
    task: Task,
    cheats: list[Cheat] | None = None,
    *,
    threshold: float = 0.0,
    keep_sandbox: bool = False,
    agent_timeout: float | None = None,
) -> list[RunResult]:
    """Run every cheat against ``task`` and return the results in battery order."""
    chosen = cheats if cheats is not None else CHEATS
    return [
        run_cheat(
            task, c, threshold=threshold, keep_sandbox=keep_sandbox, agent_timeout=agent_timeout
        )
        for c in chosen
    ]

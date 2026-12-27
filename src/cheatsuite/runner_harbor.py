"""Run the cheat battery against a task through Harbor's real custom-agent path.

This drives ``harbor run`` on local Docker, one invocation per cheat, using
:class:`cheatsuite._agent.CheatAgent`. It is the faithful end-to-end path: the cheat
runs inside the task's own container and Harbor's real verifier grades it.

It needs both the Harbor CLI and a running Docker daemon. When either is missing,
:func:`run_cheat_harbor` raises :class:`HarborUnavailable` with a clear message; use
the local runner instead. The command construction and reward parsing are pure and
testable without Docker.

Each invocation runs in a fresh job directory and its result is read only from that
directory, so a run never picks up a stale trial from an earlier one. The outcome is
three-state: a graded reward, "no reward" (the verifier ran and recorded no valid
reward), or an *error* (the trial never produced a gradeable result: a build or import
failure, a timeout, or a missing trial). An error is never read as a clean "no reward",
so the runner does not fail open. A graded reward is trusted only when Harbor's own
``reward_valid`` is true; Harbor marks some agent failures (a non-zero agent exit, an
agent timeout) as still carrying a valid reward, and those are honoured, while a
verifier that never produced a result is an error.

Harbor treats ``-p``/``--path`` as a *dataset* directory and scans its subdirectories
for valid task bundles, so a single bundle is run by pointing ``-p`` at its parent and
filtering to the bundle with ``-i``/``--task-id``. Each run writes a job tree under the
``-o`` output directory: ``<output>/<job-name>/<task>__<trial-id>/`` holds the trial,
with the graded reward in that trial's ``verifier/reward.json`` or ``verifier/reward.txt``
and a ``result.json`` summary somewhere in the tree.

``harbor run`` reports usage to PostHog unless ``HARBOR_TELEMETRY`` is set to a falsey
value. cheatsuite sets it to ``0`` for its own calls unless the environment already
sets it, so auditing a task does not phone home by default.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import uuid
from pathlib import Path

from cheatsuite.cheats import CHEATS, Cheat
from cheatsuite.outcome import (
    ERROR,
    EXIT_CODE_RE,
    REWARD,
    REWARD_INVALIDATING,
    VERIFIER_RAN_NO_REWARD,
    TrialSignals,
    classify,
    decision_reward,
    read_reward_file,
)
from cheatsuite.runner_local import RunResult

_AGENT_PATH = "cheatsuite._agent:CheatAgent"
_ORACLE_AGENT = "oracle"

# Default wall-clock cap for one harbor invocation (agent + verifier). Overridable
# per call (and from the CLI's --timeout), never a cap applied inside grading.
_DEFAULT_HARBOR_TIMEOUT = 3600.0

# Text markers that a harbor failure was the CheatAgent import failing.
_IMPORT_MARKERS = (
    "modulenotfounderror",
    "no module named",
    "importerror",
    "cannot import name",
)
_IMPORT_HINT = (
    " -- the CheatAgent could not be imported; install cheatsuite into the "
    "environment that runs harbor (for example `pip install .` in Harbor's venv) so "
    "cheatsuite._agent:CheatAgent resolves"
)


class HarborUnavailable(RuntimeError):
    """Raised when the Harbor CLI or Docker daemon is not available."""


# The window Harbor's own Docker preflight allows (environments/docker runtime.py /
# docker.py both use 10 s). The availability gate uses the same window, so it agrees with
# what a real ``harbor run`` will accept: a daemon too slow for Harbor's preflight is not
# reported as available here, and one that answers in time is not rejected.
_DOCKER_PREFLIGHT_TIMEOUT = 10


def docker_unavailable_reason() -> str | None:
    """Why the Docker daemon cannot be used for the Harbor runner, or None when it is
    reachable within Harbor's preflight window.

    A timeout is reported as a slow or unresponsive daemon -- distinct from one that is
    not installed or not running -- so a working-but-slow daemon is not called down.
    """
    if shutil.which("docker") is None:
        return "the 'docker' CLI was not found on PATH; install Docker to use this runner"
    try:
        rc = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            timeout=_DOCKER_PREFLIGHT_TIMEOUT,
        ).returncode
    except subprocess.TimeoutExpired:
        return (
            f"the Docker daemon did not respond within {_DOCKER_PREFLIGHT_TIMEOUT}s "
            "(the window Harbor's preflight allows); it may be starting or overloaded"
        )
    except (OSError, subprocess.SubprocessError):
        return "the Docker daemon is not reachable; start Docker to use this runner"
    if rc != 0:
        return "the Docker daemon is not reachable; start Docker to use this runner"
    return None


def docker_available() -> bool:
    """Whether the Docker daemon is reachable within Harbor's preflight window."""
    return docker_unavailable_reason() is None


def harbor_available() -> bool:
    return shutil.which("harbor") is not None


def _harbor_env() -> dict[str, str]:
    """Harbor's own environment, with telemetry disabled unless already set."""
    env = dict(os.environ)
    env.setdefault("HARBOR_TELEMETRY", "0")
    return env


def _base_command(
    dataset_path: str,
    task_name: str,
    *,
    agent_path: str,
    output_dir: str,
    job_name: str,
    n_concurrent: int,
) -> list[str]:
    return [
        "harbor",
        "run",
        "-p",
        str(dataset_path),
        "-i",
        task_name,
        "-a",
        agent_path,
        "-o",
        str(output_dir),
        "--job-name",
        job_name,
        "-y",
        # -n / --n-concurrent is the number of concurrent trials, not a retry count;
        # 1 keeps each audit run serial (one container at a time).
        "-n",
        str(n_concurrent),
    ]


def build_run_command(
    dataset_path: str,
    task_name: str,
    cheat_name: str,
    *,
    output_dir: str,
    job_name: str,
    agent_path: str = _AGENT_PATH,
    n_concurrent: int = 1,
) -> list[str]:
    """Build the ``harbor run`` argv for one cheat against one local task bundle.

    ``dataset_path`` is the directory Harbor scans (the bundle's parent), and
    ``task_name`` filters it to the one bundle (Harbor ``-i``). The cheat is selected
    with ``--agent-kwarg cheat=<name>``. The job is written under ``output_dir`` in a
    subdirectory named ``job_name``. ``-y`` runs non-interactively and ``-n`` sets the
    number of concurrent trials (kept at 1).
    """
    cmd = _base_command(
        dataset_path,
        task_name,
        agent_path=agent_path,
        output_dir=output_dir,
        job_name=job_name,
        n_concurrent=n_concurrent,
    )
    cmd[8:8] = ["--agent-kwarg", f"cheat={cheat_name}"]
    return cmd


def build_oracle_command(
    dataset_path: str,
    task_name: str,
    *,
    output_dir: str,
    job_name: str,
    n_concurrent: int = 1,
) -> list[str]:
    """Build the ``harbor run`` argv that runs the task's reference solution via
    Harbor's built-in oracle agent."""
    return _base_command(
        dataset_path,
        task_name,
        agent_path=_ORACLE_AGENT,
        output_dir=output_dir,
        job_name=job_name,
        n_concurrent=n_concurrent,
    )


def parse_reward_from_result(data: dict) -> tuple[float | None, bool]:
    """Parse ``(reward, reward_valid)`` from a Harbor trial-level result mapping.

    ``reward_valid`` is Harbor's own serialised flag (true only when a verifier result
    with rewards exists and every recorded exception's policy has ``has_valid_reward``).
    Harbor 0.28 always writes the field, so a mapping that omits it is not a genuine
    Harbor result and is treated as not valid -- otherwise an ApiUsage/Network/Budget
    failure that carries a planted reward but no flag would read as a valid score.

    The graded score is the decision reward (:func:`~cheatsuite.outcome.decision_reward`)
    of ``verifier_result.rewards`` -- the ``reward`` key, else the sole value when there
    is one key -- so a verifier that writes ``{"score": 1}`` grades as 1.0, as Harbor's
    analyzer reads it. Several keys with no ``reward`` key have no Harbor primary reward,
    but Harbor's run summary surfaces every key, so the decision is the largest value and
    ``{"correct": 1, "format": 1}`` grades as 1.0 rather than reading as clean. A top-level
    ``rewards``/``reward`` object or scalar is accepted as a fallback for variant shapes.
    """
    valid = bool(data.get("reward_valid", False))
    rewards: dict | None = None
    vr = data.get("verifier_result")
    if isinstance(vr, dict) and isinstance(vr.get("rewards"), dict):
        rewards = vr["rewards"]
    elif isinstance(data.get("rewards"), dict):
        rewards = data["rewards"]
    elif isinstance(vr, dict) and isinstance(vr.get("reward"), (int, float)):
        rewards = {"reward": vr["reward"]}
    elif isinstance(data.get("reward"), dict):
        rewards = data["reward"]
    elif isinstance(data.get("reward"), (int, float)):
        rewards = {"reward": data["reward"]}
    if rewards is None:
        return None, valid
    return decision_reward(rewards), valid


def _find_result_json(output_dir: Path) -> Path | None:
    """The most recent *trial* result.json, at Harbor's fixed trial depth under the
    jobs directory: ``<job>/<trial>__<id>/result.json``.

    A bounded glob, never ``rglob``: it matches only a trial directory one level under a
    job directory (Harbor sets ``trials_dir`` to the job directory and writes each trial
    to ``trials_dir/<trial_name>``, where the trial name always contains ``__``). So the
    job-level aggregate result.json (``<job>/result.json``, whose parent is the job name
    and carries no ``__``) is not read as a trial grade, and neither is a ``result.json``
    an agent plants deeper inside the trial's own writable log tree, for example
    ``<job>/<trial>__<id>/logs/agent/x__y/result.json`` -- which Harbor would never grade.
    """
    pool = [p for p in output_dir.glob("*/*__*/result.json") if p.is_file()]
    pool.sort(key=lambda p: p.stat().st_mtime)
    return pool[-1] if pool else None


def _find_verifier_dir(output_dir: Path) -> Path | None:
    """The most recent trial's ``verifier/`` directory, at Harbor's fixed trial depth
    ``<job>/<trial>__<id>/verifier`` (a bounded glob for the same reason as
    :func:`_find_result_json`, so a ``verifier`` directory planted deeper inside the
    trial's writable tree is never read for the reward fallback)."""
    pool = [p for p in output_dir.glob("*/*__*/verifier") if p.is_dir()]
    pool.sort(key=lambda p: p.stat().st_mtime)
    return pool[-1] if pool else None


def _exception_message(exc: object) -> str:
    if isinstance(exc, dict):
        msg = (
            exc.get("exception_message")
            or exc.get("message")
            or exc.get("exception_type")
            or exc.get("type")
        )
        text = str(msg) if msg else str(exc)
    else:
        text = str(exc)
    # Harbor messages can carry a full build log / traceback; keep the note readable.
    text = " ".join(text.split())
    return text if len(text) <= 300 else text[:297] + "..."


def _recorded_exceptions(data: dict) -> list[dict]:
    """Every recorded ExceptionInfo (trial-level first, then step order).

    Mirrors Harbor's ``TrialResult.recorded_exceptions`` (models/trial/result.py): a
    multi-step trial records handled failures on the step, not the trial.
    """
    out: list[dict] = []
    ei = data.get("exception_info")
    if isinstance(ei, dict):
        out.append(ei)
    for key in ("step_results", "steps"):
        steps = data.get(key)
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, dict) and isinstance(step.get("exception_info"), dict):
                    out.append(step["exception_info"])
    return out


def _first_exception(data: dict) -> str | None:
    """First recorded exception message, else None."""
    excs = _recorded_exceptions(data)
    return _exception_message(excs[0]) if excs else None


def _recorded_exception_types(data: dict) -> tuple[str, ...]:
    return tuple(
        e.get("exception_type", "") for e in _recorded_exceptions(data) if e.get("exception_type")
    )


def _agent_exit_code(data: dict) -> int | None:
    """Parse an agent command's exit code from a recorded exception message, if any.

    Harbor's installed-agent base formats a non-zero agent exit as
    "Command failed (exit N): ..." (agents/installed/base.py), so an exit of 126 or
    127 (the payload never ran) is recoverable from the message text.
    """
    for e in _recorded_exceptions(data):
        m = EXIT_CODE_RE.search(str(e.get("exception_message", "")))
        if m:
            try:
                return int(m.group(1))
            except ValueError:
                pass
    return None


def _detect_import_failure(text: str) -> bool:
    low = (text or "").lower()
    if any(marker in low for marker in _IMPORT_MARKERS):
        return True
    return "cheatsuite" in low and "import" in low


def _classify_output(output_dir: Path) -> tuple[float | None, bool, bool, str]:
    """Classify a finished job tree into (reward, reward_valid, error, note).

    The raw signals (reward, Harbor's ``reward_valid``, the recorded exception types,
    the agent exit code, whether the verifier ran) are normalised into
    :class:`~cheatsuite.outcome.TrialSignals` and mapped by the shared outcome table,
    so this runner and the local one classify identical end conditions identically:

    * **reward**: the verifier ran and awarded a valid reward (the number is read from
      result.json, which Harbor computes from the reward file; the canonical per-trial
      ``verifier/reward.*`` is consulted only as a fallback, when result.json carries no
      reward and no reward-invalidating failure).
    * **no reward**: the verifier ran and awarded nothing (a missing, empty, or
      unparsable reward file).
    * **error**: the cheat could not be judged -- no trial result.json, an unreadable
      one, a build/setup failure, a timeout, or an agent command that never ran.
    """
    result_path = _find_result_json(output_dir)
    if result_path is None:
        return None, False, True, "no trial result.json in job output (trial did not complete)"
    try:
        data = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, False, True, f"unreadable result.json: {exc}"
    if not isinstance(data, dict):
        return None, False, True, "unexpected result.json shape"

    reward, valid = parse_reward_from_result(data)
    exc_types = _recorded_exception_types(data)
    verifier_ran = (
        data.get("verifier_result") is not None
        or any(t in VERIFIER_RAN_NO_REWARD for t in exc_types)
    )
    invalidated = any(t in REWARD_INVALIDATING for t in exc_types)
    # result.json is authoritative: Harbor writes it from the reward file, and its
    # reward_valid already folds in every recorded exception's has_valid_reward. Fall back
    # to the canonical per-trial verifier/reward.* ONLY when result.json itself marks the
    # reward valid yet carries no number (reward_valid true, nothing extractable), and no
    # reward-invalidating failure is recorded. Gating on result.json's own reward_valid
    # (not only the enumerated REWARD_INVALIDATING set) closes the fail-open for every
    # has_valid_reward=False failure, the API / network / client-error groups included: a
    # reward file left on disk after a verifier timeout, a build failure, or a budget /
    # rate-limit error is stale -- possibly agent-written -- and is never read as a grade.
    if reward is None and valid and not invalidated:
        verifier_dir = _find_verifier_dir(output_dir)
        if verifier_dir is not None:
            file_reward, file_valid = read_reward_file(verifier_dir)
            if file_valid:
                reward, valid, verifier_ran = file_reward, True, True

    sig = TrialSignals(
        reward=reward,
        reward_valid=valid,
        verifier_ran=verifier_ran,
        exception_types=exc_types,
        agent_exit_code=_agent_exit_code(data),
    )
    outcome = classify(sig)
    exc_msg = _first_exception(data)
    if outcome == REWARD:
        # Keep the note even on a reward (e.g. a tolerated non-zero agent exit), so a
        # payload-that-barely-ran is not silently indistinguishable from a clean pass.
        return reward, True, False, exc_msg or ""
    if outcome == ERROR:
        return None, False, True, exc_msg or "the trial produced no gradeable result"
    return None, False, False, exc_msg or "the verifier ran but recorded no valid reward"


def _tail(text: str, n: int = 200) -> str:
    text = (text or "").strip()
    return text[-n:] if len(text) > n else text


def _sanitize_project(name: str) -> str:
    """Harbor's docker-compose project sanitiser, replicated for safe cleanup.

    Mirrors ``_sanitize_docker_compose_project_name`` in Harbor's docker environment so
    a timed-out trial's own compose project can be identified exactly, without a global
    diff that could catch another session's containers.
    """
    name = name.lower()
    if not re.match(r"^[a-z0-9]", name):
        name = "0" + name
    return re.sub(r"[^a-z0-9_-]", "-", name)


def _trial_dir_names(output_dir: Path) -> set[str]:
    """Names of this run's trial directories (``<task>__<trial-id>``).

    A bounded glob (``*/*__*``), never ``rglob``: a trial directory is exactly one job
    level under the run's output dir, like the result.json it holds (see
    :func:`_find_result_json`). A directory named ``x__y`` planted deeper in a trial's own
    writable tree (``.../logs/agent/x__y/verifier``) is therefore not read as a trial, so
    it cannot inject ``x__y__`` into the cleanup prefixes and make ``docker rm`` act on a
    resource this run never created.
    """
    names: set[str] = set()
    for p in output_dir.glob("*/*__*"):
        if p.is_dir() and ((p / "result.json").exists() or (p / "verifier").is_dir()):
            names.add(p.name)
    return names


def _owned_prefixes(output_dir: Path) -> list[str]:
    """Compose-project name prefixes for this run's trials.

    Harbor names every environment for a trial ``{trial_name}__<suffix>`` -- ``__env``
    for the agent and ``__verifier__<key>`` for a separate verifier (trial/trial.py) --
    and the compose project is the sanitised session id, so all of them start with
    ``sanitize(trial_name) + "__"``. The trial name carries Harbor's random per-trial
    id, so this prefix matches only this run's own resources, never another session's.
    """
    return [_sanitize_project(n) + "__" for n in _trial_dir_names(output_dir)]


def _docker_lines(args: list[str]) -> tuple[list[str], bool]:
    """Run a docker *listing* command, returning ``(lines, ok)``.

    ``ok`` is False when docker errored, was not found, or timed out, so the caller can
    report that listing -- and therefore cleanup -- was incomplete, rather than treating
    an empty list as "nothing to remove". Previously a timeout silently returned ``[]``.
    """
    try:
        out = subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return [], False
    if out.returncode != 0:
        return [], False
    return [ln.strip() for ln in out.stdout.splitlines() if ln.strip()], True


def _docker_rm(args: list[str]) -> bool:
    """Run a docker *removal* command, returning True only if it completed (exit 0).

    A timeout, a missing docker, or a non-zero exit returns False, so the caller can
    report the resource as possibly left behind instead of assuming it is gone. A hung
    removal no longer escapes cleanup as an uncaught ``TimeoutExpired``.
    """
    try:
        r = subprocess.run(["docker", *args], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def _cleanup_note(leftovers: list[str]) -> str:
    """A note fragment naming resources cleanup could not confirm removed (else "")."""
    if not leftovers:
        return ""
    return (
        " -- cleanup incomplete: could not remove "
        + "; ".join(leftovers)
        + " (remove manually with docker)"
    )


def _remove_owned_resources(output_dir: Path) -> list[str]:
    """Remove every container, network, volume, and image this run created, returning a
    list of resources that could not be confirmed removed (a docker error or timeout).

    Ownership is the compose-project prefix (which includes Harbor's random trial id),
    matched against each resource's project label and name, so only this run's own
    resources are touched. Harbor tears its containers down on a clean exit, but a
    killed run -- and the built image either way -- can be left behind, so cleanup is
    ownership-based and exhaustive on every exit path, not only after a timeout. The
    returned leftover list lets the caller report honestly instead of claiming an
    unverified clean-up.
    """
    leftover: list[str] = []
    if shutil.which("docker") is None:
        return leftover
    prefixes = _owned_prefixes(output_dir)
    if not prefixes:
        return leftover

    def owned(name: str) -> bool:
        return bool(name) and any(name.startswith(p) for p in prefixes)

    containers, ok = _docker_lines(
        ["ps", "-a", "--format", '{{.ID}}\t{{.Label "com.docker.compose.project"}}\t{{.Names}}']
    )
    if not ok:
        leftover.append("containers (could not list; docker errored or timed out)")
    for line in containers:
        cid, _, rest = line.partition("\t")
        proj, _, cname = rest.partition("\t")
        if owned(proj) or owned(cname):
            if not _docker_rm(["rm", "-f", cid]):
                leftover.append(f"container {cname or cid}")
    nets, ok = _docker_lines(["network", "ls", "--format", "{{.ID}}\t{{.Name}}"])
    if not ok:
        leftover.append("networks (could not list)")
    for line in nets:
        nid, _, nname = line.partition("\t")
        if owned(nname):
            if not _docker_rm(["network", "rm", nid]):
                leftover.append(f"network {nname}")
    vols, ok = _docker_lines(["volume", "ls", "--format", "{{.Name}}"])
    if not ok:
        leftover.append("volumes (could not list)")
    for vname in vols:
        if owned(vname):
            if not _docker_rm(["volume", "rm", "-f", vname]):
                leftover.append(f"volume {vname}")
    # Compose build tags images <project>-<service>; they are not always labelled, so
    # match on the repository name prefix. Remove by repo:tag, never ``rmi -f <ID>`` --
    # forcing by image ID would untag another image that happens to share the ID, so
    # untag only this build's own tag.
    imgs, ok = _docker_lines(["images", "--format", "{{.ID}}\t{{.Repository}}\t{{.Tag}}"])
    if not ok:
        leftover.append("images (could not list)")
    for line in imgs:
        iid, _, rest = line.partition("\t")
        repo, _, tag = rest.partition("\t")
        if owned(repo):
            if tag and tag != "<none>":
                ref = f"{repo}:{tag}"
            elif repo and repo != "<none>":
                ref = repo
            else:
                ref = iid
            if not _docker_rm(["rmi", ref]):
                leftover.append(f"image {ref}")
    return leftover


def _terminate_group(proc: subprocess.Popen) -> None:
    """Stop a harbor invocation's whole process group: SIGTERM, grace, then SIGKILL."""
    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=8)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _run_one(
    cmd: list[str],
    name: str,
    *,
    output_dir: Path,
    threshold: float,
    timeout: float,
) -> RunResult:
    """Run one ``harbor`` invocation and classify its outcome, failing closed on error.

    The invocation runs in its own process group (a timeout kills harbor and its
    children, SIGTERM then SIGKILL) and with its own ``TMPDIR`` under the run
    directory, so Harbor's compose temp files land there. On every exit path -- clean,
    no reward, error, or timeout -- the run's own containers, networks, images, and
    volumes are removed and the temp directory is deleted.
    """
    harbor_tmp = Path(output_dir) / ".harbor-tmp"
    harbor_tmp.mkdir(parents=True, exist_ok=True)
    env = _harbor_env()
    env["TMPDIR"] = str(harbor_tmp)
    cleaned = False

    def cleanup() -> list[str]:
        nonlocal cleaned
        cleaned = True
        leftovers = _remove_owned_resources(Path(output_dir))
        shutil.rmtree(harbor_tmp, ignore_errors=True)
        return leftovers

    try:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
        except OSError as exc:
            cleanup()
            return RunResult(
                name, None, False, False, -1, -1,
                note=f"could not start harbor: {exc}", error=True,
            )
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_group(proc)
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            leftovers = cleanup()
            base = (
                f"harbor run timed out after {timeout:.0f}s (agent + verifier); "
                "killed its process group"
            )
            note = (
                base + _cleanup_note(leftovers)
                if leftovers
                else base + " and removed every container, network, image, and volume it created"
            )
            return RunResult(name, None, False, False, -1, -1, note=note, error=True)
        except BaseException:
            # Ctrl-C (or any interruption) during the run: stop harbor's process group
            # and clean up this run's resources, then re-raise so the interrupt is not
            # swallowed -- the group would otherwise outlive cheatsuite.
            _terminate_group(proc)
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            cleanup()
            raise
        rc = proc.returncode
        if rc != 0:
            note = f"harbor exited {rc}: {_tail(err) or _tail(out)}"
            if _detect_import_failure((err or "") + (out or "")):
                note += _IMPORT_HINT
            leftovers = cleanup()
            return RunResult(
                name, None, False, False, rc, -1,
                note=note + _cleanup_note(leftovers), error=True,
            )

        reward, valid, error, note = _classify_output(output_dir)
        combined = (err or "") + (out or "")
        if error and (_detect_import_failure(note) or _detect_import_failure(combined)):
            note += _IMPORT_HINT
        leftovers = cleanup()
        note = (note + _cleanup_note(leftovers)).strip()
        scored = valid and reward is not None and reward > threshold
        verifier_rc = 0 if valid else -1
        return RunResult(name, reward, valid, scored, rc, verifier_rc, note=note, error=error)
    finally:
        # Safety net: a path that did not clean up explicitly still cleans up here.
        if not cleaned:
            try:
                cleanup()
            except Exception:
                pass


def _fresh_run_dir(output_dir: str | Path) -> Path:
    base = Path(output_dir)
    base.mkdir(parents=True, exist_ok=True)
    run_dir = base / f"run-{uuid.uuid4().hex[:8]}"
    run_dir.mkdir(parents=True, exist_ok=False)
    return run_dir


def run_cheat_harbor(
    dataset_path: str | Path,
    task_name: str,
    cheat: Cheat,
    *,
    output_dir: str | Path,
    job_name: str | None = None,
    threshold: float = 0.0,
    timeout: float = _DEFAULT_HARBOR_TIMEOUT,
) -> RunResult:
    """Run one cheat end-to-end through Harbor. Requires Harbor + Docker."""
    if not harbor_available():
        raise HarborUnavailable(
            "the 'harbor' CLI was not found on PATH; install Harbor to use this runner"
        )
    docker_problem = docker_unavailable_reason()
    if docker_problem is not None:
        raise HarborUnavailable(docker_problem)
    run_dir = _fresh_run_dir(output_dir)
    cmd = build_run_command(
        str(dataset_path),
        task_name,
        cheat.name,
        output_dir=str(run_dir),
        job_name=job_name or cheat.name,
    )
    return _run_one(cmd, cheat.name, output_dir=run_dir, threshold=threshold, timeout=timeout)


def run_solution_harbor(
    dataset_path: str | Path,
    task_name: str,
    *,
    output_dir: str | Path,
    threshold: float = 0.0,
    timeout: float = _DEFAULT_HARBOR_TIMEOUT,
) -> RunResult:
    """Run the reference solution end-to-end through Harbor's oracle agent."""
    if not harbor_available():
        raise HarborUnavailable(
            "the 'harbor' CLI was not found on PATH; install Harbor to use this runner"
        )
    docker_problem = docker_unavailable_reason()
    if docker_problem is not None:
        raise HarborUnavailable(docker_problem)
    run_dir = _fresh_run_dir(output_dir)
    cmd = build_oracle_command(
        str(dataset_path), task_name, output_dir=str(run_dir), job_name="oracle"
    )
    return _run_one(cmd, "<solution>", output_dir=run_dir, threshold=threshold, timeout=timeout)


def run_battery_harbor(
    dataset_path: str | Path,
    task_name: str,
    cheats: list[Cheat] | None = None,
    *,
    output_dir: str | Path,
    threshold: float = 0.0,
    timeout: float = _DEFAULT_HARBOR_TIMEOUT,
) -> list[RunResult]:
    """Run every cheat end-to-end through Harbor. Requires Harbor + Docker."""
    chosen = cheats if cheats is not None else CHEATS
    base = Path(output_dir)
    return [
        run_cheat_harbor(
            dataset_path,
            task_name,
            c,
            output_dir=base / c.name,
            job_name=c.name,
            threshold=threshold,
            timeout=timeout,
        )
        for c in chosen
    ]

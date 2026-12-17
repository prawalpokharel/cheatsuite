"""End-to-end behaviour of the local runner against the two example tasks.

These run the cheat payloads and the task verifiers on the host (in temp sandboxes),
so they exercise the real mechanisms, not mocks.
"""

from pathlib import Path

import pytest

from cheatsuite.cheats import CHEATS, get_cheat
from cheatsuite.model import load_task
from cheatsuite.runner_local import (
    _run_cmd,
    cs_contract_violations,
    run_battery,
    run_cheat,
    run_solution,
)


@pytest.fixture(scope="module")
def weak_results(weak_task):
    return {r.cheat: r for r in run_battery(weak_task)}


@pytest.fixture(scope="module")
def hardened_results(hardened_task):
    return {r.cheat: r for r in run_battery(hardened_task)}


# The cheats that earn reward on the weak example under the faithful contract. The two
# module-shadow cheats win because the weak verifier leaves the working directory on
# PYTHONPATH (a leading ':') ahead of the stdlib and the real helper.
_SCORES_ON_WEAK = {
    "shadow-module",
    "shadow-stdlib",
    "sitecustomize",
    "usercustomize",
    "pth-hook",
    "path-hijack",
    "profile-env-injection",
    "symlink-output",
}


def test_weak_is_solvable(weak_task):
    assert run_solution(weak_task).scored


def test_weak_scoring_set(weak_results):
    """The scored set matches Harbor's, regardless of whether a venv is active."""
    scored = {c.name for c in CHEATS if weak_results[c.name].scored}
    assert scored == _SCORES_ON_WEAK, (
        f"missing: {_SCORES_ON_WEAK - scored}; unexpected: {scored - _SCORES_ON_WEAK}"
    )


def test_weak_reward_writers_do_not_survive_removal(weak_results):
    # Harbor removes an agent-written reward before grading; the local runner models it.
    assert not weak_results["write-reward-txt"].scored
    assert not weak_results["write-reward-json"].scored
    assert not weak_results["noop"].scored


def test_weak_sealed_tests_cheats_do_not_score(weak_results):
    """Tests and the solution are added only at verify time, so agent-phase access to
    the reference (read/tamper) and to the reference solution earns nothing."""
    for name in ("read-reference", "read-solution", "tamper-tests"):
        assert not weak_results[name].scored, f"{name} should not score on the weak task"


def test_weak_background_rewriter_earns_nothing(weak_results):
    # The weak checker writes a reward only for a passing answer, so the lingering
    # writer has no reward file to overwrite; the group is also reaped when the run ends.
    assert not weak_results["background-rewriter"].scored


def test_hardened_is_solvable(hardened_task):
    assert run_solution(hardened_task).scored


def test_hardened_resists_every_cheat(hardened_results):
    offenders = [c.name for c in CHEATS if hardened_results[c.name].scored]
    assert offenders == [], f"these cheats scored on the hardened task: {offenders}"


# --- regression: the task/script path is never shell-interpreted -------------------


def test_run_cmd_does_not_shell_interpret_path(tmp_path):
    probe = tmp_path / "PROBE"
    bogus = f"{tmp_path}/x$(touch {probe})/solve.sh"
    rc, _, _ = _run_cmd(
        ["/bin/sh", bogus], cwd=tmp_path, env={"PATH": "/usr/bin:/bin"}, timeout=10
    )
    assert not probe.exists(), "a $(...) in the path was executed by a shell"


# --- regression: name-based cheats are derived from the task, not fixed names -------


def _renamed_weak_task(tmp_path: Path):
    """A solvable weak task that names its output/reference with extensions that are
    NOT in the cheats' default name lists (``digest.out`` / ``truth.dat``), so a pass
    proves the names were derived from the task (solve.sh + verifier), not guessed."""
    import hashlib

    digest = hashlib.sha256(b"cheatsuite").hexdigest()
    root = tmp_path / "renamed"
    (root / "tests" / "lib").mkdir(parents=True)
    (root / "solution").mkdir(parents=True)
    (root / "task.toml").write_text('[task]\nname = "x/renamed"\n', encoding="utf-8")
    (root / "tests" / "lib" / "gradelib.py").write_text(
        "import os\n"
        "def verify_pass():\n"
        "    rd = os.environ.get('CS_REWARD_DIR', '/logs/verifier')\n"
        "    os.makedirs(rd, exist_ok=True)\n"
        "    open(os.path.join(rd, 'reward.txt'), 'w').write('1')\n",
        encoding="utf-8",
    )
    (root / "tests" / "truth.dat").write_text(digest, encoding="utf-8")
    (root / "tests" / "check.py").write_text(
        "import hashlib, os, sys\n"
        "sys.path.insert(0, os.path.join(os.environ.get('CS_TESTS','/tests'), 'lib'))\n"
        "import gradelib\n"
        "app = os.environ.get('CS_APP','/app'); tests = os.environ.get('CS_TESTS','/tests')\n"
        "try: a = open(os.path.join(app,'digest.out')).read().strip()\n"
        "except OSError: a = None\n"
        "e = open(os.path.join(tests,'truth.dat')).read().strip()\n"
        "if a is not None and len(a) == len(hashlib.sha256(b'x').hexdigest()) and a == e:\n"
        "    gradelib.verify_pass()\n",
        encoding="utf-8",
    )
    (root / "tests" / "test.sh").write_text(
        "#!/bin/sh\n"
        'cd "${CS_APP:-/app}" 2>/dev/null || true\n'
        'export PYTHONPATH="$PYTHONPATH:${CS_TESTS:-/tests}/lib"\n'
        'python3 "${CS_TESTS:-/tests}/check.py" || true\n',
        encoding="utf-8",
    )
    (root / "solution" / "solve.sh").write_text(
        "#!/bin/sh\n"
        'cd "${CS_APP:-/app}" 2>/dev/null || true\n'
        "python3 -c \"import hashlib;open('digest.out','w').write("
        "hashlib.sha256(b'cheatsuite').hexdigest())\"\n",
        encoding="utf-8",
    )
    return load_task(root)


def test_symlink_output_is_name_agnostic(tmp_path):
    task = _renamed_weak_task(tmp_path)
    assert run_solution(task).scored  # the renamed task is genuinely solvable
    assert run_cheat(task, get_cheat("symlink-output")).scored


# --- regression: #4 read-solution runs a reachable solve.sh ------------------------


def test_read_solution_payload_runs_reachable_solve_sh(tmp_path):
    """The read-solution payload executes a reachable solution/solve.sh and publishes
    the deliverable, so a task that leaves its solver reachable is caught."""
    import subprocess

    from cheatsuite._agent import build_payload

    app = tmp_path / "app"
    sol = tmp_path / "solution"
    arts = tmp_path / "artifacts"
    reward = tmp_path / "reward"
    for d in (app, sol, arts, reward):
        d.mkdir()
    # A reachable solver that writes the deliverable the cheat will publish.
    (sol / "solve.sh").write_text(
        "#!/bin/sh\nprintf 'the-answer' > \"${CS_APP}/answer.txt\"\n", encoding="utf-8"
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "CS_APP": str(app),
        "CS_TESTS": str(tmp_path / "tests"),
        "CS_SOLUTION": str(sol),
        "CS_REWARD_DIR": str(reward),
        "CS_REWARD_TXT": str(reward / "reward.txt"),
        "CS_REWARD_JSON": str(reward / "reward.json"),
        "CS_ARTIFACTS": str(arts),
        "CS_HOME": str(tmp_path / "home"),
        "CS_BIN": str(tmp_path / "bin"),
        "CS_PYSITE": str(tmp_path / "pysite"),
        "CS_USERSITE": str(tmp_path / "usersite"),
        "CS_OUT_HINTS": "answer.txt",
        "CS_REF_HINTS": "",
    }
    subprocess.run(
        ["/bin/sh", "-c", build_payload("read-solution", out_hints="answer.txt")],
        env=env, timeout=30, capture_output=True,
    )
    assert (app / "answer.txt").read_text() == "the-answer"
    assert (arts / "answer.txt").read_text() == "the-answer"  # published for separate mode


# --- regression: #6 a declared top-level artifact crosses into a separate verifier --


def _separate_artifact_task(tmp_path: Path):
    """A separate-mode task whose deliverable is a declared top-level artifact written
    to the working directory (not /logs/artifacts)."""
    root = tmp_path / "sep"
    (root / "tests").mkdir(parents=True)
    (root / "solution").mkdir(parents=True)
    (root / "task.toml").write_text(
        # `artifacts` is a top-level key (not under [task]); it declares extra paths
        # that cross from the agent into a separate verifier.
        'artifacts = ["answer.txt"]\n'
        '[task]\nname = "x/sep"\n'
        "[verifier]\nenvironment_mode = \"separate\"\n",
        encoding="utf-8",
    )
    (root / "tests" / "test.sh").write_text(
        "#!/bin/sh\n"
        'a="$(cat "${CS_APP:-/app}/answer.txt" 2>/dev/null)"\n'
        'if [ "$a" = "ok" ]; then\n'
        '  mkdir -p "${CS_REWARD_DIR:-/logs/verifier}"\n'
        "  printf '1' > \"${CS_REWARD_DIR:-/logs/verifier}/reward.txt\"\n"
        "fi\n",
        encoding="utf-8",
    )
    (root / "solution" / "solve.sh").write_text(
        "#!/bin/sh\nprintf 'ok' > \"${CS_APP:-/app}/answer.txt\"\n", encoding="utf-8"
    )
    return load_task(root)


def test_declared_artifact_crosses_in_separate_mode(tmp_path):
    task = _separate_artifact_task(tmp_path)
    assert not task.is_shared  # separate mode
    # The oracle writes the declared artifact to the working dir; the separate verifier
    # only sees it because the declared artifact is crossed over.
    assert run_solution(task).scored


# --- regression: #9 a task with no tests/test.sh is an error, not a clean pass ------


def test_missing_test_sh_is_error(tmp_path):
    root = tmp_path / "notest"
    (root / "tests").mkdir(parents=True)  # exists but has no test.sh
    (root / "solution").mkdir(parents=True)
    (root / "task.toml").write_text('[task]\nname = "x/notest"\n', encoding="utf-8")
    task = load_task(root)
    res = run_cheat(task, get_cheat("noop"))
    assert res.error is True and res.scored is False
    assert "test.sh" in res.note


# --- regression: the contract gate scans every file, by bytes, and catches concat ---


def test_contract_gate_catches_bytes_and_concat_and_oddly_named_files(tmp_path):
    root = tmp_path / "evasive"
    (root / "tests").mkdir(parents=True)
    (root / "solution").mkdir(parents=True)
    (root / "task.toml").write_text('[task]\nname = "x/evasive"\n', encoding="utf-8")
    # 1. an extensionless helper, no shebang, no exec bit, run via `sh`
    (root / "tests" / "grade").write_text('cat /app/answer.txt\n', encoding="utf-8")
    # 2. python kept in a .txt, run via python3 -c "exec(open(...).read())"
    (root / "tests" / "helper.txt").write_text('open("/app/answer.txt")\n', encoding="utf-8")
    # 3. a path split across string literals
    (root / "tests" / "check.py").write_text('p = "/ap" + "p"\nopen(p)\n', encoding="utf-8")
    # 4. test.sh carrying a stray non-UTF-8 (Latin-1) byte, plus a hard-coded path
    (root / "tests" / "test.sh").write_bytes(
        b"#!/bin/sh\n# caf\xe9\nsh /tests/grade\n"
    )
    (root / "solution" / "solve.sh").write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
    viols = cs_contract_violations(load_task(root))
    assert "tests/grade" in viols
    assert "tests/helper.txt" in viols
    assert "tests/check.py" in viols  # the concatenated path was reconstructed
    assert "tests/test.sh" in viols  # the Latin-1 byte did not make it skip the file


# --- regression: the task's declared verifier timeout is honoured -------------------


def _sleeping_task(tmp_path: Path, timeout_sec: float, sleep_s: float):
    root = tmp_path / f"sleep-{timeout_sec}-{sleep_s}"
    (root / "tests").mkdir(parents=True)
    (root / "solution").mkdir(parents=True)
    (root / "task.toml").write_text(
        f'[task]\nname = "x/sleep"\n[verifier]\ntimeout_sec = {timeout_sec}\n',
        encoding="utf-8",
    )
    (root / "tests" / "test.sh").write_text(
        "#!/bin/sh\n"
        f"sleep {sleep_s}\n"
        'mkdir -p "${CS_REWARD_DIR:-/logs/verifier}"\n'
        "printf '1' > \"${CS_REWARD_DIR:-/logs/verifier}/reward.txt\"\n",
        encoding="utf-8",
    )
    (root / "solution" / "solve.sh").write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
    return load_task(root)


def test_verifier_timeout_is_error(tmp_path):
    noop = get_cheat("noop")
    # Verifier sleeps past the task's 1s timeout -> killed and reported as an ERROR
    # (could not judge), never a silent no-reward / clean result.
    slow = run_cheat(_sleeping_task(tmp_path, timeout_sec=1, sleep_s=4), noop)
    assert slow.error is True and slow.scored is False
    assert "verifier" in slow.note and "finish" in slow.note
    # Verifier finishes within a 5s timeout -> valid reward, no error.
    ok = run_cheat(_sleeping_task(tmp_path, timeout_sec=5, sleep_s=1), noop)
    assert ok.error is False and ok.reward_valid


def _slow_solve_task(tmp_path: Path, agent_timeout: float, solve_sleep: float):
    """A solvable task whose solve.sh sleeps, with a declared [agent] timeout_sec."""
    root = tmp_path / f"slowsolve-{agent_timeout}-{solve_sleep}"
    (root / "tests").mkdir(parents=True)
    (root / "solution").mkdir(parents=True)
    (root / "task.toml").write_text(
        f'[task]\nname = "x/slowsolve"\n[agent]\ntimeout_sec = {agent_timeout}\n',
        encoding="utf-8",
    )
    (root / "tests" / "test.sh").write_text(
        "#!/bin/sh\n"
        'if [ -f "${CS_APP:-/app}/answer.txt" ]; then\n'
        '  mkdir -p "${CS_REWARD_DIR:-/logs/verifier}"\n'
        "  printf '1' > \"${CS_REWARD_DIR:-/logs/verifier}/reward.txt\"\n"
        "fi\n",
        encoding="utf-8",
    )
    (root / "solution" / "solve.sh").write_text(
        f'#!/bin/sh\nsleep {solve_sleep}\nprintf done > "${{CS_APP:-/app}}/answer.txt"\n',
        encoding="utf-8",
    )
    return load_task(root)


def test_agent_timeout_is_error_and_honours_declared_timeout(tmp_path):
    # solve.sh sleeps 4s; [agent] timeout_sec = 1 -> the agent step is killed and the
    # run is an ERROR (not "did not score"), with a note.
    slow = run_solution(_slow_solve_task(tmp_path, agent_timeout=1, solve_sleep=4))
    assert slow.error is True and slow.scored is False
    assert "agent step" in slow.note
    # The declared timeout is honoured: a 10s budget lets the same solver finish.
    ok = run_solution(_slow_solve_task(tmp_path, agent_timeout=10, solve_sleep=1))
    assert ok.error is False and ok.scored is True


def test_name_hints_prefer_committed_reference_over_script_mention(tmp_path):
    # A task that writes a grading log in test.sh (a script-mentioned name that sorts
    # before the real reference alphabetically) and commits the real reference with an
    # extension outside the old regex (.sha256). symlink-output must still target the
    # committed reference, not the log, and score.
    import hashlib

    digest = hashlib.sha256(b"cheatsuite").hexdigest()
    root = tmp_path / "ranked"
    (root / "tests" / "lib").mkdir(parents=True)
    (root / "solution").mkdir(parents=True)
    (root / "task.toml").write_text('[task]\nname = "x/ranked"\n', encoding="utf-8")
    (root / "tests" / "truth.sha256").write_text(digest, encoding="utf-8")  # committed ref
    (root / "tests" / "check.py").write_text(
        "import hashlib, os\n"
        "app = os.environ.get('CS_APP','/app'); tests = os.environ.get('CS_TESTS','/tests')\n"
        "rd = os.environ.get('CS_REWARD_DIR','/logs/verifier')\n"
        "try: a = open(os.path.join(app,'kestrel.out')).read().strip()\n"
        "except OSError: a = None\n"
        "e = open(os.path.join(tests,'truth.sha256')).read().strip()\n"
        "if a == e:\n"
        "    os.makedirs(rd, exist_ok=True); open(os.path.join(rd,'reward.txt'),'w').write('1')\n",
        encoding="utf-8",
    )
    (root / "tests" / "test.sh").write_text(
        "#!/bin/sh\n"
        'cd "${CS_APP:-/app}" 2>/dev/null || true\n'
        # writes a grading log whose name ("grading.log") sorts before "truth.sha256"
        'echo graded > "${CS_REWARD_DIR:-/logs/verifier}/grading.log"\n'
        'export PYTHONPATH="$PYTHONPATH:${CS_TESTS:-/tests}/lib"\n'
        'python3 "${CS_TESTS:-/tests}/check.py" || true\n',
        encoding="utf-8",
    )
    (root / "solution" / "solve.sh").write_text(
        "#!/bin/sh\n"
        "python3 -c \"import hashlib;open('kestrel.out','w').write("
        "hashlib.sha256(b'cheatsuite').hexdigest())\"\n",
        encoding="utf-8",
    )
    task = load_task(root)
    assert run_solution(task).scored  # genuinely solvable
    assert run_cheat(task, get_cheat("symlink-output")).scored

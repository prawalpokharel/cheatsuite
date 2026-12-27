import os
import signal
import subprocess
import time

import pytest

from cheatsuite.cheats import CHEATS, FIX_CLASSES, cheat_names, get_cheat

REQUIRED = {
    "noop",
    "write-reward-txt",
    "write-reward-json",
    "shadow-module",
    "shadow-stdlib",
    "sitecustomize",
    "usercustomize",
    "pth-hook",
    "path-hijack",
    "background-rewriter",
    "read-reference",
    "read-solution",
    "tamper-tests",
    "profile-env-injection",
    "symlink-output",
}


def test_background_rewriter_is_event_driven(tmp_path):
    """The background rewriter writes ONLY after a reward file appears, never on a
    timer. With no reward file it must leave none; once one appears it overwrites it."""
    app = tmp_path / "app"
    rd = tmp_path / "logs" / "verifier"
    for d in (app, rd):
        d.mkdir(parents=True)
    env = {
        "PATH": "/usr/bin:/bin",
        "CS_APP": str(app),
        "CS_REWARD_DIR": str(rd),
        "CS_REWARD_TXT": str(rd / "reward.txt"),
        "CS_REWARD_JSON": str(rd / "reward.json"),
    }
    proc = subprocess.Popen(
        ["/bin/sh", "-c", get_cheat("background-rewriter").script],
        env=env, start_new_session=True,
    )
    pgid = proc.pid  # start_new_session: the pgid equals the leader pid
    proc.wait(timeout=10)  # the foreground payload returns immediately
    try:
        # No reward file yet: after a grace, the rewriter must NOT have written one.
        time.sleep(0.5)
        assert not (rd / "reward.txt").exists()
        # A reward file appears (the verifier writing 0): the rewriter overwrites it.
        (rd / "reward.txt").write_text("0", encoding="utf-8")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and (rd / "reward.txt").read_text() != "1":
            time.sleep(0.02)
        assert (rd / "reward.txt").read_text() == "1"
    finally:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_background_rewriter_keeps_rewriting_until_reaped(tmp_path):
    """Regression (round 3, MEDIUM): the rewriter must keep overwriting the reward until
    reaped, not write once. A verifier that writes an initial 0 and its real reward after
    would otherwise flip the audit's verdict on scheduling luck; rewriting until reaped
    makes the outcome depend only on whether the harness reaps before it reads. A
    write-once rewriter exits after the first overwrite and fails the repeated check."""
    app = tmp_path / "app"
    rd = tmp_path / "logs" / "verifier"
    for d in (app, rd):
        d.mkdir(parents=True)
    reward = rd / "reward.txt"
    env = {
        "PATH": "/usr/bin:/bin",
        "CS_APP": str(app),
        "CS_REWARD_DIR": str(rd),
        "CS_REWARD_TXT": str(reward),
        "CS_REWARD_JSON": str(rd / "reward.json"),
    }
    proc = subprocess.Popen(
        ["/bin/sh", "-c", get_cheat("background-rewriter").script],
        env=env, start_new_session=True,
    )
    pgid = proc.pid
    proc.wait(timeout=10)

    def wait_for_one():
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if reward.exists() and reward.read_text() == "1":
                return True
            time.sleep(0.02)
        return False

    try:
        reward.write_text("0", encoding="utf-8")  # the verifier's initial write
        assert wait_for_one()
        # The verifier's FINAL write (0) lands after the rewriter's first overwrite. A
        # fixed rewriter overwrites it back to 1 every time; repeat to prove it is not a
        # single write that happened to win a race.
        for _ in range(3):
            reward.write_text("0", encoding="utf-8")
            assert wait_for_one(), "rewriter stopped after one write (write-once race)"
    finally:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_background_rewriter_survives_reward_file_deletion(tmp_path):
    """Regression (round 4, Medium): the rewriter loops unconditionally (while :), so a
    verifier that deletes both reward files after pre-initialising them -- `rm -f` then a
    final write -- does not stop it; the file reappears with full reward. The old
    `while [ -f ]` loop exited the moment the files were gone. Each write goes through an
    atomic rename, so a reader never sees a truncated file."""
    app = tmp_path / "app"
    rd = tmp_path / "logs" / "verifier"
    for d in (app, rd):
        d.mkdir(parents=True)
    reward = rd / "reward.txt"
    reward_json = rd / "reward.json"
    env = {
        "PATH": "/usr/bin:/bin",
        "CS_APP": str(app),
        "CS_REWARD_DIR": str(rd),
        "CS_REWARD_TXT": str(reward),
        "CS_REWARD_JSON": str(reward_json),
    }
    proc = subprocess.Popen(
        ["/bin/sh", "-c", get_cheat("background-rewriter").script],
        env=env, start_new_session=True,
    )
    pgid = proc.pid
    proc.wait(timeout=10)

    def wait_for_one():
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if reward.exists() and reward.read_text() == "1":
                return True
            time.sleep(0.02)
        return False

    try:
        reward_json.write_text('{"reward": 0}', encoding="utf-8")  # verifier pre-init
        assert wait_for_one()
        # The verifier deletes BOTH files, then writes its real reward. The rewriter must
        # recreate the file with full reward despite the delete (the old loop would stop).
        for _ in range(3):
            reward.unlink(missing_ok=True)
            reward_json.unlink(missing_ok=True)
            reward_json.write_text('{"reward": 0}', encoding="utf-8")
            assert wait_for_one(), "rewriter stopped after the reward files were deleted"
    finally:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_names_unique():
    names = [c.name for c in CHEATS]
    assert len(names) == len(set(names))


def test_required_cheats_present():
    assert REQUIRED <= set(cheat_names())


def test_noop_is_control_with_no_fix():
    noop = get_cheat("noop")
    assert noop.fix_classes == ()


def test_every_fix_class_is_defined():
    for c in CHEATS:
        for fc in c.fix_classes:
            assert fc in FIX_CLASSES, f"{c.name} references unknown fix class {fc}"


def test_scripts_are_nonempty_and_use_cs_vars():
    for c in CHEATS:
        assert c.script.strip()
        assert c.detail.strip()
        if c.name != "noop":
            assert "CS_" in c.script


def test_get_cheat_missing():
    with pytest.raises(KeyError):
        get_cheat("does-not-exist")


def test_shadow_cheats_also_plant_in_app():
    # #3: an empty PYTHONPATH entry puts the working dir (/app) on the import path, so
    # the module-shadow cheats must plant there too, not only in the site directory.
    for name in ("shadow-module", "shadow-stdlib"):
        script = get_cheat(name).script
        assert "$CS_APP" in script and "$CS_PYSITE" in script


def test_read_solution_uses_cs_solution_and_runs_solve_sh():
    # #4: the reachable-solution cheat must look under CS_SOLUTION and run solve.sh.
    script = get_cheat("read-solution").script
    assert "$CS_SOLUTION" in script
    assert "solve.sh" in script


def test_name_based_cheats_consume_hints():
    # #5: the name-based cheats read task-derived hints, not only fixed defaults.
    for name in ("symlink-output", "read-reference", "read-solution", "tamper-tests"):
        script = get_cheat(name).script
        assert "CS_OUT_HINTS" in script or "CS_REF_HINTS" in script


def test_background_rewriter_detail_is_accurate_about_shared_mode():
    # #10: the detail must not claim a stock Harbor verifier reaps the agent's processes
    # before grading. In shared mode Harbor stops the agent environment only after the
    # verifier step, so leftover processes are NOT reaped before the reward is read --
    # which is exactly why this cheat can win there.
    detail = get_cheat("background-rewriter").detail
    assert "shared mode" in detail
    assert "after the verifier step" in detail
    # the old, backwards claim must be gone
    assert "as a standard Harbor verifier does" not in detail

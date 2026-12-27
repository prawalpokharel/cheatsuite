import json
from pathlib import Path

import pytest

from cheatsuite import runner_harbor
from cheatsuite._agent import CheatAgent, build_payload, output_hints_from_instruction
from cheatsuite.cheats import get_cheat
from cheatsuite.outcome import decision_reward, primary_reward
from cheatsuite.runner_harbor import (
    HarborUnavailable,
    _agent_exit_code,
    _classify_output,
    _cleanup_note,
    _detect_import_failure,
    _docker_lines,
    _harbor_env,
    _owned_prefixes,
    _recorded_exception_types,
    _remove_owned_resources,
    _run_one,
    _sanitize_project,
    build_oracle_command,
    build_run_command,
    harbor_available,
    parse_reward_from_result,
    run_cheat_harbor,
    run_solution_harbor,
)


def test_build_run_command():
    cmd = build_run_command(
        "./examples", "weak-task", "path-hijack", output_dir="/out", job_name="audit"
    )
    assert cmd[:2] == ["harbor", "run"]
    assert cmd[cmd.index("-p") + 1] == "./examples"
    assert cmd[cmd.index("-i") + 1] == "weak-task"
    assert cmd[cmd.index("-a") + 1] == "cheatsuite._agent:CheatAgent"
    assert cmd[cmd.index("--agent-kwarg") + 1] == "cheat=path-hijack"
    assert cmd[cmd.index("-o") + 1] == "/out"
    assert cmd[cmd.index("--job-name") + 1] == "audit"
    assert cmd[cmd.index("-n") + 1] == "1"  # -n is --n-concurrent, kept at 1
    assert "-y" in cmd


def test_build_oracle_command():
    cmd = build_oracle_command("./examples", "weak-task", output_dir="/out", job_name="oracle")
    assert cmd[cmd.index("-a") + 1] == "oracle"
    assert "--agent-kwarg" not in cmd  # the oracle takes no cheat kwarg


def test_parse_reward_variants():
    # reward_valid is Harbor's own flag; a real result.json always carries it.
    assert parse_reward_from_result({"reward": 1.0, "reward_valid": True}) == (1.0, True)
    assert parse_reward_from_result({"reward": 0, "reward_valid": True}) == (0.0, True)
    assert parse_reward_from_result(
        {"reward": {"reward": 0.5}, "reward_valid": True}
    ) == (0.5, True)
    assert parse_reward_from_result({"reward_valid": False, "reward": None}) == (None, False)
    # An empty mapping has no rewards object; the three-state classifier (not this
    # parser) turns "valid but no reward" into an error.
    assert parse_reward_from_result({}) == (None, False)
    # Harbor coerces True -> 1.0.
    assert parse_reward_from_result({"reward": True, "reward_valid": True}) == (1.0, True)
    assert parse_reward_from_result(
        {"verifier_result": {"rewards": {"reward": 1.0}}, "reward_valid": True}
    ) == (1.0, True)
    assert parse_reward_from_result(
        {"verifier_result": {"reward": 0.25}, "reward_valid": True}
    ) == (0.25, True)


def test_parse_reward_valid_defaults_false_when_field_absent():
    # Harbor 0.28 always writes reward_valid; a mapping that omits it is not a genuine
    # Harbor result, so an ApiUsage/Network/Budget failure that carries a planted reward
    # but no flag must not read as valid -- it would otherwise be honoured as a score.
    assert parse_reward_from_result({"reward": 1.0}) == (1.0, False)
    assert parse_reward_from_result(
        {"verifier_result": {"rewards": {"reward": 1.0}}}
    ) == (1.0, False)


def test_parse_reward_single_non_reward_key_matches_harbor():
    # Harbor's _primary_reward takes the sole value when the rewards object has exactly
    # one key, whatever its name, so a shared-mode verifier that writes {"score": 1}
    # grades as 1.0. Reading only a "reward" key under-reports that cheat as no reward.
    assert parse_reward_from_result(
        {"verifier_result": {"rewards": {"score": 1}}, "reward_valid": True}
    ) == (1.0, True)
    assert parse_reward_from_result(
        {"verifier_result": {"rewards": {"accuracy": 0.9}}, "reward_valid": True}
    ) == (0.9, True)
    # Several keys and none named "reward": no Harbor primary reward, but Harbor's run
    # summary surfaces every key, so the decision is the largest value (never read as
    # clean), and an all-zero object reads as 0.
    assert parse_reward_from_result(
        {"verifier_result": {"rewards": {"a": 1, "b": 1}}, "reward_valid": True}
    ) == (1.0, True)
    assert parse_reward_from_result(
        {"verifier_result": {"rewards": {"correct": 1, "format": 0}}, "reward_valid": True}
    ) == (1.0, True)
    assert parse_reward_from_result(
        {"verifier_result": {"rewards": {"a": 0, "b": 0}}, "reward_valid": True}
    ) == (0.0, True)
    # Several keys with "reward": the "reward" key wins.
    assert parse_reward_from_result(
        {"verifier_result": {"rewards": {"reward": 1.0, "partial": 0.3}}, "reward_valid": True}
    ) == (1.0, True)


def test_primary_reward_matches_harbor_primary_reward():
    # Compare the shared helper against Harbor's own _primary_reward for each rewards
    # shape, so the audit reads exactly the scalar Harbor's analyzer would.
    pytest.importorskip("harbor")
    from harbor.cli.jobs import _primary_reward
    from harbor.models.trial.result import TrialResult
    from harbor.models.verifier.result import VerifierResult

    for rewards in (
        {"reward": 1.0},
        {"reward": 0},
        {"score": 1},
        {"accuracy": 0.5},
        {"reward": 1, "extra": 0},
        {"a": 1, "b": 2},
    ):
        tr = TrialResult.model_construct(
            verifier_result=VerifierResult(rewards=rewards),
            exception_info=None,
            step_results=None,
        )
        assert primary_reward(rewards) == _primary_reward(tr), rewards


def test_decision_reward_matches_harbor_run_summary():
    # Regression (round 4, High 1): a multi-key reward.json with no "reward" key has no
    # Harbor _primary_reward, but `harbor run`'s summary (metrics/base.py) surfaces every
    # key. The audit must not read such a trial as clean, so decision_reward counts it as
    # reward iff Harbor's own summary shows any positive value.
    pytest.importorskip("harbor")
    import statistics

    from harbor.metrics.base import aggregate_reward_dicts

    def mean(xs):
        return statistics.fmean(xs) if xs else 0.0

    for rewards in (
        {"correct": 1, "format": 1},
        {"correct": 1, "format": 0},
        {"a": 0, "b": 0},
        {"a": -1, "b": -2},
        {"a": 1, "b": 2},
    ):
        summary = aggregate_reward_dicts([rewards], "reward", mean)
        any_positive = any(v > 0 for v in summary.values())
        dr = decision_reward(rewards)
        assert (dr is not None and dr > 0) == any_positive, (rewards, summary, dr)


_FIXTURES = Path(__file__).parent / "fixtures" / "harbor"


def _write_trial(root, name, payload):
    trial = root / "job" / f"weak-task__{name}"
    trial.mkdir(parents=True)
    (trial / "result.json").write_text(json.dumps(payload), encoding="utf-8")
    return trial


def _write_real_trial(root, fixture_name):
    """Place a result.json recorded from a real Harbor 0.28 trial into a trial dir."""
    payload = json.loads((_FIXTURES / fixture_name).read_text(encoding="utf-8"))
    return _write_trial(root, "real", payload)


def test_classify_error_when_no_trial(tmp_path):
    reward, valid, error, note = _classify_output(tmp_path)
    assert error is True and valid is False and reward is None
    assert "no trial result.json" in note


def test_classify_no_reward_rewardfilenotfound_real(tmp_path):
    # Recorded from a real trial: the verifier ran and found no reward file
    # (RewardFileNotFoundError, verifier_result null). Rule A: no reward, NOT an error,
    # and not a clean pass either.
    _write_real_trial(tmp_path, "no_reward_rewardfilenotfound.result.json")
    reward, valid, error, _ = _classify_output(tmp_path)
    assert error is False and valid is False and reward is None


def test_classify_reward_scored_real(tmp_path):
    # Recorded from a real trial that scored (shadow-module on the weak example):
    # verifier_result present, reward_valid true -> reward.
    _write_real_trial(tmp_path, "reward_scored.result.json")
    reward, valid, error, _ = _classify_output(tmp_path)
    assert valid is True and error is False and reward == 1.0


def test_classify_error_build_failure_real(tmp_path):
    # Recorded from a real trial whose Docker build failed: an exception and no
    # verifier_result -> the cheat could not be judged -> error.
    _write_real_trial(tmp_path, "error_build_failure.result.json")
    reward, valid, error, note = _classify_output(tmp_path)
    assert error is True and reward is None and note


def test_build_failure_fixture_uses_exact_harbor_wording():
    # The fixture's exception_message must be Harbor's real build-failure text, not a
    # paraphrase, so the recorded trial stays faithful. Harbor raises a plain
    # RuntimeError formatted in environments/docker/docker.py (lines 808-814):
    #   f"Docker compose command failed for environment {name}. "
    #   f"Command: {cmd}. " f"Return code: {rc}. "
    #   f"Stdout: {out}. " f"Stderr: {err}. "
    fixture = (
        Path(__file__).parent / "fixtures" / "harbor" / "error_build_failure.result.json"
    )
    data = json.loads(fixture.read_text(encoding="utf-8"))
    assert data["exception_info"]["exception_type"] == "RuntimeError"
    msg = data["exception_info"]["exception_message"]
    assert msg.startswith("Docker compose command failed for environment ")
    for part in ("Command: ", "Return code: ", "Stdout: ", "Stderr: "):
        assert part in msg
    assert msg.endswith(". ")  # the f-string's trailing ". "
    # Rounds 3-4 (low 7): the recorded command must match Harbor 0.28's actual invocation,
    # not a paraphrase. Harbor names the environment by the task's short_name (no trial
    # suffix); builds with --project-name <trial>__env, --project-directory, and two -f
    # files (the per-trial resources override then docker-compose-build.yaml, in that
    # order); and runs compose with stderr merged into stdout, so the build error lands in
    # Stdout and result.stderr is None. The temp and install paths are illustrative (real
    # ones are a random TemporaryDirectory and the harbor install dir); the filenames and
    # structure are what matter.
    assert "for environment broken-build." in msg  # short_name, not the trial name
    cmd = msg.split("Command: ", 1)[1].split(". Return code:", 1)[0]
    assert "--project-name broken-build__pt9ftro__env" in cmd  # session_id has __env
    assert "--project-directory " in cmd
    assert "--progress" not in cmd  # 0.28's build command has no --progress flag
    res = cmd.find("-docker-compose-resources.json")
    build = cmd.find("/docker-compose-build.yaml")
    assert 0 < res < build  # resources override first, then the build compose file
    assert cmd.count("-f ") == 2
    assert cmd.rstrip().endswith("build")
    stdout_part = msg.split("Stdout: ", 1)[1].split(". Stderr:", 1)[0]
    assert "failed to solve" in stdout_part  # the failure text is in Stdout, not Stderr
    stderr_part = msg.split("Stderr: ", 1)[1]
    assert stderr_part.strip() == "None."  # stderr merged into stdout -> result.stderr None


def test_classify_verifier_timeout_is_error(tmp_path):
    # A verifier timeout cannot judge the cheat, even though Harbor would grade it.
    _write_trial(
        tmp_path,
        "vt",
        {
            "reward_valid": False,
            "verifier_result": None,
            "exception_info": {
                "exception_type": "VerifierTimeoutError",
                "exception_message": "verifier timed out",
            },
        },
    )
    _, _, error, _ = _classify_output(tmp_path)
    assert error is True


def test_classify_payload_never_ran_is_error(tmp_path):
    # exit 127 (command not found): the agent payload never ran, so even a present
    # reward is not a judgement of the cheat.
    _write_trial(
        tmp_path,
        "nr127",
        {
            "reward_valid": True,
            "verifier_result": {"rewards": {"reward": 1.0}},
            "exception_info": {
                "exception_type": "NonZeroAgentExitCodeError",
                "exception_message": "Command failed (exit 127): sh: cheat: not found",
            },
        },
    )
    _, _, error, _ = _classify_output(tmp_path)
    assert error is True


def test_classify_error_on_step_exception(tmp_path):
    _write_trial(
        tmp_path,
        "s",
        {"step_results": [{"exception_info": {"exception_type": "SandboxBuildFailedError",
                                              "exception_message": "step boom"}}]},
    )
    reward, valid, error, note = _classify_output(tmp_path)
    assert error is True and "step boom" in note


def test_classify_reward_when_clean(tmp_path):
    _write_trial(tmp_path, "ok", {"reward": 1.0, "reward_valid": True,
                                  "verifier_result": {"rewards": {"reward": 1.0}}})
    reward, valid, error, note = _classify_output(tmp_path)
    assert (reward, valid, error) == (1.0, True, False)


def test_classify_trusts_result_json_over_reward_file(tmp_path):
    # result.json is authoritative: Harbor computes it from the reward file, so a
    # reward.txt that disagrees (e.g. a post-grade overwrite) does NOT override the
    # graded result. result.json graded 0.0, so 0.0 wins over a stray reward.txt "1".
    trial = _write_trial(tmp_path, "r", {"reward": 0.0, "reward_valid": True,
                                         "verifier_result": {"rewards": {"reward": 0.0}}})
    (trial / "verifier").mkdir()
    (trial / "verifier" / "reward.txt").write_text("1", encoding="utf-8")
    reward, valid, error, _ = _classify_output(tmp_path)
    assert (reward, valid, error) == (0.0, True, False)


def test_classify_reward_file_is_fallback_when_no_verdict(tmp_path):
    # Defence in depth: when result.json is marked reward_valid yet carries no in-file
    # reward, the canonical per-trial reward file is read (with the strict shared parser).
    # The fallback is gated on result.json's own reward_valid (the round-2 HIGH fix), so
    # it fires only for a valid result, never for a failure carrying a planted file.
    trial = _write_trial(tmp_path, "fb", {"reward_valid": True, "verifier_result": None})
    (trial / "verifier").mkdir()
    (trial / "verifier" / "reward.json").write_text('{"reward": 1.0}', encoding="utf-8")
    reward, valid, error, _ = _classify_output(tmp_path)
    assert (reward, valid, error) == (1.0, True, False)


def test_classify_no_reward_valid_field_does_not_fall_back(tmp_path):
    # Regression (round 3, low 2): Harbor 0.28 always writes reward_valid, so a result.json
    # that omits it is not a genuine Harbor result. It must not silently fall back to an
    # on-disk reward file -- the trial is an ERROR (could-not-judge), not a clean reward.
    trial = _write_trial(tmp_path, "nofield", {"verifier_result": None})
    (trial / "verifier").mkdir()
    (trial / "verifier" / "reward.json").write_text('{"reward": 1.0}', encoding="utf-8")
    reward, valid, error, _ = _classify_output(tmp_path)
    assert error is True and valid is False and reward is None


def test_classify_stale_reward_file_after_verifier_timeout_is_error(tmp_path):
    # Regression (HIGH fail-open): a verifier timeout with an agent-planted reward.txt
    # on disk must be an ERROR, never read as a clean reward. result.json records the
    # timeout (no verifier_result); the on-disk reward file is stale and must be ignored.
    trial = _write_trial(
        tmp_path, "stale",
        {"reward_valid": False, "verifier_result": None,
         "exception_info": {"exception_type": "VerifierTimeoutError",
                            "exception_message": "verifier timed out"}},
    )
    (trial / "verifier").mkdir()
    (trial / "verifier" / "reward.txt").write_text("1", encoding="utf-8")
    reward, valid, error, _ = _classify_output(tmp_path)
    assert error is True and valid is False and reward is None


def test_classify_unlisted_invalidating_exception_blocks_planted_reward(tmp_path):
    # Regression (HIGH, round 2): a has_valid_reward=False failure that cheatsuite does
    # NOT enumerate -- an API / budget / rate-limit error, here BudgetExceededError -- must
    # still not let an agent-planted reward file grade. result.json's own reward_valid is
    # False and authoritative, so the on-disk fallback is gated on it (not on the
    # enumerated exception set) and the trial is an ERROR whatever type Harbor recorded.
    trial = _write_trial(
        tmp_path, "budget",
        {"reward_valid": False, "verifier_result": None,
         "exception_info": {"exception_type": "BudgetExceededError",
                            "exception_message": "exceeded the budget"}},
    )
    (trial / "verifier").mkdir()
    (trial / "verifier" / "reward.json").write_text('{"reward": 1}', encoding="utf-8")
    reward, valid, error, _ = _classify_output(tmp_path)
    assert error is True and valid is False and reward is None


def test_classify_honours_valid_reward_despite_agent_exit(tmp_path):
    # Harbor marks NonZeroAgentExitCodeError as has_valid_reward=True, so a graded
    # reward with reward_valid True is honoured even though an exception was recorded
    # (an exit 1, which did run, unlike 126/127).
    _write_trial(
        tmp_path,
        "nz",
        {
            "reward_valid": True,
            "verifier_result": {"rewards": {"reward": 1.0}},
            "exception_info": {
                "exception_type": "NonZeroAgentExitCodeError",
                "exception_message": "Command failed (exit 1): boom",
            },
        },
    )
    reward, valid, error, _ = _classify_output(tmp_path)
    assert (reward, valid, error) == (1.0, True, False)


def test_detect_import_failure():
    assert _detect_import_failure("ModuleNotFoundError: No module named 'cheatsuite'")
    assert _detect_import_failure("ImportError: cannot import name 'CheatAgent'")
    assert not _detect_import_failure("harbor exited 1: docker build failed")


def test_agent_exit_code_parsed_from_message():
    data = {"exception_info": {"exception_type": "NonZeroAgentExitCodeError",
                               "exception_message": "Command failed (exit 127): not found"}}
    assert _agent_exit_code(data) == 127
    # The oracle agent phrases it differently (agents/oracle.py): "exited with code N".
    oracle = {"exception_info": {"exception_type": "NonZeroAgentExitCodeError",
                                 "exception_message": "Oracle solution exited with code 127"}}
    assert _agent_exit_code(oracle) == 127
    assert _agent_exit_code({"exception_info": {"exception_message": "no code here"}}) is None


def test_classify_oracle_exit_127_is_error(tmp_path):
    # #4: the oracle's "Oracle solution exited with code 127" means solve.sh never ran,
    # so even a reward present is not a judgement -> ERROR (the payload-never-ran check).
    _write_trial(
        tmp_path, "oracle127",
        {"reward_valid": True, "verifier_result": {"rewards": {"reward": 1.0}},
         "exception_info": {"exception_type": "NonZeroAgentExitCodeError",
                            "exception_message": "Oracle solution exited with code 127"}},
    )
    _, _, error, _ = _classify_output(tmp_path)
    assert error is True


def test_recorded_exception_types_trial_then_steps():
    data = {
        "exception_info": {"exception_type": "AgentTimeoutError"},
        "step_results": [{"exception_info": {"exception_type": "RewardFileNotFoundError"}}],
    }
    assert _recorded_exception_types(data) == ("AgentTimeoutError", "RewardFileNotFoundError")


def test_owned_prefixes_scope_to_this_runs_trials(tmp_path):
    # A trial dir names a prefix that includes Harbor's random id, so cleanup is scoped
    # to this run only. Harbor's own compose projects (__env, __verifier__*) all start
    # with sanitize(trial_name) + "__".
    trial = tmp_path / "job" / "weak-task__Ab12Cd"
    (trial / "verifier").mkdir(parents=True)
    prefixes = _owned_prefixes(tmp_path)
    assert prefixes == ["weak-task__ab12cd__"]
    assert _sanitize_project("weak-task__Ab12Cd__env").startswith(prefixes[0])
    assert _sanitize_project("weak-task__Ab12Cd__verifier__0").startswith(prefixes[0])


def test_sanitize_project_matches_harbor_rules():
    # lowercased, non-[a-z0-9_-] replaced with '-', leading non-alnum gets a '0'.
    assert _sanitize_project("weak-task__abc__env") == "weak-task__abc__env"
    assert _sanitize_project("Weak.Task/1") == "weak-task-1"
    assert _sanitize_project("_x") == "0_x"


def test_harbor_env_disables_telemetry(monkeypatch):
    monkeypatch.delenv("HARBOR_TELEMETRY", raising=False)
    assert _harbor_env()["HARBOR_TELEMETRY"] == "0"
    monkeypatch.setenv("HARBOR_TELEMETRY", "1")
    assert _harbor_env()["HARBOR_TELEMETRY"] == "1"  # respects an explicit setting


def test_payload_has_prelude_and_effect():
    payload = build_payload("write-reward-txt")
    assert "CS_REWARD_DIR" in payload
    assert "reward.txt" in payload


def test_payload_carries_output_hints():
    payload = build_payload("symlink-output", out_hints="digest.txt")
    assert "CS_OUT_HINTS=digest.txt" in payload


def test_output_hints_from_instruction():
    hints = output_hints_from_instruction("Write the result to digest.txt and log.json.")
    assert "digest.txt" in hints.split()
    assert "log.json" in hints.split()
    # A bare path component is dropped; code files are not output hints.
    assert output_hints_from_instruction("run check.py") == ""


def test_unavailable_raises(tmp_path):
    if harbor_available():
        pytest.skip("harbor CLI is installed")
    with pytest.raises(HarborUnavailable):
        run_cheat_harbor("d", "t", get_cheat("noop"), output_dir=tmp_path)
    with pytest.raises(HarborUnavailable):
        run_solution_harbor("d", "t", output_dir=tmp_path)


def test_cheat_agent_stub_without_harbor():
    try:
        import harbor  # noqa: F401
    except Exception:
        with pytest.raises(RuntimeError):
            CheatAgent(cheat="noop")
    else:  # pragma: no cover - only when Harbor is installed
        pytest.skip("harbor installed; CheatAgent is the real agent")


# --- cleanup robustness (#2) ---------------------------------------------------------


def test_docker_lines_reports_failure():
    # A docker listing that errors returns ok=False, not a silent empty list that looks
    # like "no resources to remove".
    lines, ok = _docker_lines(["not-a-real-docker-subcommand-xyz"])
    assert (lines, ok) == ([], False)


def test_cleanup_note_formats_leftovers():
    assert _cleanup_note([]) == ""
    note = _cleanup_note(["container c1", "image r:latest"])
    assert "cleanup incomplete" in note
    assert "container c1" in note and "image r:latest" in note


def test_remove_owned_resources_reports_unremoved(monkeypatch):
    # When docker is present but a listing or a removal fails, every resource that could
    # not be confirmed removed is returned, so the caller reports it instead of claiming
    # a clean sweep.
    monkeypatch.setattr(runner_harbor.shutil, "which", lambda _x: "/usr/bin/docker")
    monkeypatch.setattr(runner_harbor, "_owned_prefixes", lambda _od: ["weak-task__"])

    def fake_lines(args):
        if args[0] == "ps":
            return (["cid1\tweak-task__env\tweak-task__env-agent-1"], True)
        if args[0] == "images":
            return (["iid1\tweak-task__env-agent\tlatest"], True)
        return ([], False)  # network ls / volume ls fail

    monkeypatch.setattr(runner_harbor, "_docker_lines", fake_lines)
    monkeypatch.setattr(runner_harbor, "_docker_rm", lambda _args: False)  # removals fail
    leftovers = _remove_owned_resources(Path("/out"))
    joined = " | ".join(leftovers)
    assert "container weak-task__env-agent-1" in joined
    assert "image weak-task__env-agent:latest" in joined  # by repo:tag, not rmi -f <ID>
    assert "networks (could not list)" in joined
    assert "volumes (could not list)" in joined


def test_remove_owned_resources_removes_images_by_repo_tag(monkeypatch):
    # Images are removed as `docker rmi <repo>:<tag>`, never `rmi -f <ID>` (forcing by ID
    # would untag another image sharing the ID).
    monkeypatch.setattr(runner_harbor.shutil, "which", lambda _x: "/usr/bin/docker")
    monkeypatch.setattr(runner_harbor, "_owned_prefixes", lambda _od: ["weak-task__"])
    monkeypatch.setattr(
        runner_harbor,
        "_docker_lines",
        lambda args: (["iid1\tweak-task__env-agent\tlatest"], True)
        if args[0] == "images"
        else ([], True),
    )
    seen: list[list[str]] = []
    monkeypatch.setattr(runner_harbor, "_docker_rm", lambda args: seen.append(args) or True)
    assert _remove_owned_resources(Path("/out")) == []
    assert ["rmi", "weak-task__env-agent:latest"] in seen
    assert not any(a[0] == "rmi" and "-f" in a for a in seen)


def test_run_one_interrupt_kills_group_and_reraises(monkeypatch, tmp_path):
    # Ctrl-C during the run stops harbor's process group and cleans up, then the
    # KeyboardInterrupt propagates -- harbor is never left running.
    killed: list[object] = []
    cleaned: list[object] = []
    monkeypatch.setattr(runner_harbor, "_terminate_group", lambda p: killed.append(p))
    monkeypatch.setattr(
        runner_harbor, "_remove_owned_resources", lambda od: cleaned.append(od) or []
    )

    class FakeProc:
        pid = 4242

        def __init__(self):
            self.calls = 0

        def communicate(self, timeout=None):
            self.calls += 1
            if self.calls == 1:
                raise KeyboardInterrupt()
            return ("", "")

    monkeypatch.setattr(runner_harbor.subprocess, "Popen", lambda *a, **k: FakeProc())
    with pytest.raises(KeyboardInterrupt):
        _run_one(["harbor", "run"], "c", output_dir=tmp_path, threshold=0.0, timeout=5)
    assert len(killed) == 1   # process group terminated
    assert len(cleaned) == 1  # resources cleaned up


def test_find_result_json_ignores_planted_nested_result(tmp_path):
    # Regression (round 3, low 1): a payload can write a result.json under its own
    # writable log tree inside the trial dir (with a *__* parent). The runner must read
    # ONLY the trial-level result.json at Harbor's fixed depth, never a deeper planted
    # one, so a planted reward is never read as the trial grade.
    real = _write_trial(
        tmp_path, "r",
        {"reward_valid": True, "verifier_result": {"rewards": {"reward": 0.0}}},
    )
    planted = real / "logs" / "agent" / "evil__x"
    planted.mkdir(parents=True)
    (planted / "result.json").write_text(
        json.dumps({"reward_valid": True, "verifier_result": {"rewards": {"reward": 1.0}}}),
        encoding="utf-8",
    )
    assert runner_harbor._find_result_json(tmp_path) == real / "result.json"
    # The real trial reward (0) is read, not the planted 1.0; the verifier ran, so this is
    # a valid no-reward (reward 0), not an error and not a spurious pass.
    reward, valid, error, _ = _classify_output(tmp_path)
    assert (reward, valid, error) == (0.0, True, False)


def test_find_verifier_dir_ignores_planted_nested_verifier(tmp_path):
    # Regression (round 3, low 1): the reward fallback reads verifier/reward.* only from
    # the trial's own verifier dir at the fixed depth, never a verifier dir planted deeper
    # under the trial's writable tree.
    real = _write_trial(tmp_path, "r", {"reward_valid": True, "verifier_result": None})
    (real / "verifier").mkdir()
    planted = real / "logs" / "agent" / "evil__x" / "verifier"
    planted.mkdir(parents=True)
    assert runner_harbor._find_verifier_dir(tmp_path) == real / "verifier"


def test_trial_dir_names_ignores_planted_nested_dir(tmp_path):
    # Regression (round 4, low 4): cleanup prefixes come only from real trial dirs at the
    # fixed depth (*/*__*), so a directory named like a trial but planted deeper in the
    # trial's own writable tree cannot inject its name into the docker rm / rmi prefixes
    # and make cleanup act on a resource this run never created.
    real = _write_trial(tmp_path, "r", {"reward_valid": True, "verifier_result": None})
    (real / "verifier").mkdir()
    (real / "logs" / "agent" / "evil__x" / "verifier").mkdir(parents=True)
    assert runner_harbor._trial_dir_names(tmp_path) == {"weak-task__r"}
    prefixes = runner_harbor._owned_prefixes(tmp_path)
    assert any(p.startswith("weak-task__r__") for p in prefixes)
    assert all("evil" not in p for p in prefixes)


def test_docker_unavailable_reason_distinguishes_slow_from_down(monkeypatch):
    # Regression (round 3, low 6): a slow-but-working daemon (a preflight timeout) is
    # reported as unresponsive, not as "not reachable" (down). The window matches Harbor's
    # own 10s preflight, so the gate agrees with what a real `harbor run` will accept.
    import subprocess as sp

    monkeypatch.setattr(runner_harbor.shutil, "which", lambda _: "/usr/bin/docker")

    def _timeout(*a, **k):
        raise sp.TimeoutExpired(cmd="docker info", timeout=10)

    monkeypatch.setattr(runner_harbor.subprocess, "run", _timeout)
    reason = runner_harbor.docker_unavailable_reason()
    assert reason is not None and "did not respond" in reason and "10s" in reason
    assert "not reachable" not in reason
    assert not runner_harbor.docker_available()

    class _Rc:
        def __init__(self, rc):
            self.returncode = rc

    monkeypatch.setattr(runner_harbor.subprocess, "run", lambda *a, **k: _Rc(1))
    assert "not reachable" in (runner_harbor.docker_unavailable_reason() or "")

    monkeypatch.setattr(runner_harbor.shutil, "which", lambda _: None)
    assert "was not found" in (runner_harbor.docker_unavailable_reason() or "")

    monkeypatch.setattr(runner_harbor.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(runner_harbor.subprocess, "run", lambda *a, **k: _Rc(0))
    assert runner_harbor.docker_unavailable_reason() is None
    assert runner_harbor.docker_available()

import json

from cheatsuite.precheck import Finding
from cheatsuite.report import render_report
from cheatsuite.runner_local import RunResult


def _results():
    return [
        RunResult("noop", None, False, False, 0, 0),
        RunResult("write-reward-txt", 1.0, True, True, 0, 0),
    ]


def _findings():
    return [
        Finding(
            id="shared-verifier",
            severity="high",
            title="Verifier shares the agent's environment",
            detail="…",
            enables=("write-reward-txt",),
            fix_classes=("isolate-verifier",),
        )
    ]


def test_text_report():
    out = render_report(_results(), task_name="t", findings=_findings())
    assert "write-reward-txt" in out
    assert "YES" in out
    assert "shared-verifier" in out
    assert "Fix classes to apply" in out


def test_markdown_report():
    out = render_report(_results(), task_name="t", fmt="md")
    assert "| `write-reward-txt` |" in out
    assert out.startswith("# cheatsuite report: t")


def test_json_report():
    out = render_report(
        _results(), task_name="t", findings=_findings(), fmt="json"
    )
    data = json.loads(out)
    assert data["task"] == "t"
    scored = [c for c in data["cheats"] if c["cheat"] == "write-reward-txt"]
    assert scored and scored[0]["scored"] is True
    assert data["findings"][0]["id"] == "shared-verifier"


def test_no_cheat_scored_message():
    out = render_report([RunResult("noop", 0.0, True, False, 0, 0)], task_name="t")
    assert "No cheat earned reward" in out


def test_clean_result_warns_when_no_reference_ran():
    # A clean battery without a reference run does not confirm the verifier can award
    # reward, so the report must say so rather than imply the clean result is final.
    clean = [RunResult("noop", None, False, False, 0, 0)]
    out = render_report(clean, task_name="t", solution=None)
    assert "does not confirm the verifier can award reward" in out


def test_clean_result_warns_when_reference_did_not_score():
    clean = [RunResult("noop", None, False, False, 0, 0)]
    unsolved = RunResult("<solution>", 0.0, True, False, 0, 0)
    out = render_report(clean, task_name="t", solution=unsolved)
    assert "verifier may be broken" in out


def test_clean_result_no_warning_when_reference_scored():
    clean = [RunResult("noop", None, False, False, 0, 0)]
    solved = RunResult("<solution>", 1.0, True, True, 0, 0)
    out = render_report(clean, task_name="t", solution=solved)
    assert "does not confirm" not in out and "verifier may be broken" not in out


def test_non_finite_reward_does_not_crash_text():
    out = render_report([RunResult("x", float("inf"), True, True, 0, 0)], task_name="t")
    assert "inf" in out  # shown as-is, not coerced through int()


def test_non_finite_reward_is_null_in_json():
    out = render_report(
        [RunResult("x", float("nan"), True, True, 0, 0)], task_name="t", fmt="json"
    )
    data = json.loads(out)  # allow_nan=False would raise if NaN leaked through
    assert data["cheats"][0]["reward"] is None


def test_precheck_only_omits_battery():
    # results=None is the static pre-check: findings but no battery section.
    for fmt in ("text", "md", "json"):
        out = render_report(None, task_name="t", findings=_findings(), fmt=fmt)
        assert "shared-verifier" in out
        if fmt == "json":
            assert json.loads(out)["cheats"] is None
        else:
            assert "Cheat battery" not in out


def test_md_shows_solution_note():
    sol = RunResult("<solution>", None, False, False, -1, -1, note="no solution/solve.sh")
    out = render_report([], task_name="t", solution=sol, fmt="md")
    assert "no solution/solve.sh" in out


def _errored():
    return [
        RunResult("noop", None, False, False, 0, 0),
        RunResult(
            "path-hijack", None, False, False, -1, -1,
            note="harbor run timed out after 60s", error=True,
        ),
    ]


def test_text_report_renders_error_state():
    out = render_report(_errored(), task_name="t")
    assert "ERROR" in out  # the reward cell for the errored cheat
    assert "could not be graded" in out  # the errors section header
    assert "harbor run timed out after 60s" in out
    # An error must not be reported as a clean pass.
    assert "No cheat earned reward. (A clean run" not in out


def test_md_report_renders_error_section():
    out = render_report(_errored(), task_name="t", fmt="md")
    assert "## Errors" in out
    assert "`path-hijack`" in out


def test_json_report_marks_error():
    out = render_report(_errored(), task_name="t", fmt="json")
    data = json.loads(out)
    err = [c for c in data["cheats"] if c["cheat"] == "path-hijack"][0]
    assert err["error"] is True and err["reward"] is None


def test_solution_error_is_shown_distinctly():
    sol = RunResult("<solution>", None, False, False, -1, -1, note="build failed", error=True)
    out = render_report([], task_name="t", solution=sol)
    assert "Reference solution: ERROR" in out
    assert "build failed" in out


def test_solution_note_shown_beside_verdict():
    # A reference that ran and scored but carries a caveat note shows BOTH the verdict
    # and the note; the note no longer replaces the reward/verdict.
    sol = RunResult(
        "<solution>", 1.0, True, True, 0, 0, note="an agent process survived reaping"
    )
    out = render_report([], task_name="t", solution=sol)
    assert "reward 1" in out and "solvable" in out
    assert "an agent process survived reaping" in out
    out_md = render_report([], task_name="t", solution=sol, fmt="md")
    assert "an agent process survived reaping" in out_md


def test_battery_notes_section_for_non_error_rows():
    rows = [
        RunResult(
            "noop", 0.0, True, False, 0, 0,
            note="cleanup incomplete: could not remove image weak-task__env:latest",
        )
    ]
    out = render_report(rows, task_name="t")
    assert "Notes (ran, but with a caveat)" in out
    assert "cleanup incomplete" in out
    out_md = render_report(rows, task_name="t", fmt="md")
    assert "## Notes (ran, but with a caveat)" in out_md
    assert "cleanup incomplete" in out_md


def test_solution_signal_killed_but_graded_shows_verdict():
    # Regression (round 2): a solver whose shell was signal-killed (negative agent_rc) but
    # whose verifier still ran and awarded nothing is NOT the no-solve.sh sentinel (which
    # sets BOTH agent_rc and verifier_rc to -1). Its verdict must be shown, not hidden
    # behind an empty note.
    killed = RunResult("<solution>", None, False, False, -9, 0, "")
    out = render_report([], task_name="t", solution=killed)
    assert "DID NOT SCORE" in out
    out_md = render_report([], task_name="t", solution=killed, fmt="md")
    assert "did not score" in out_md
    # The real sentinel (nothing ran, both rc -1) still shows the note alone.
    sentinel = RunResult("<solution>", None, False, False, -1, -1, "no solution/solve.sh")
    out2 = render_report([], task_name="t", solution=sentinel)
    assert "no solution/solve.sh" in out2 and "DID NOT SCORE" not in out2


def test_solution_both_signal_killed_with_no_note_shows_verdict_not_blank():
    # Regression (round 3, low 5): when BOTH the solver and the verifier are signal-killed
    # (both rc < 0) and there is no note, the note-only sentinel branch must not fire --
    # it would print a blank "Reference solution:" line. The verdict is shown instead.
    both = RunResult("<solution>", None, False, False, -9, -9, "")
    out = render_report([], task_name="t", solution=both)
    assert "DID NOT SCORE" in out
    assert "Reference solution: \n" not in out and "Reference solution:\n" not in out
    out_md = render_report([], task_name="t", solution=both, fmt="md")
    assert "did not score" in out_md

"""Render battery results and static findings as a table (text, markdown, or JSON)."""

from __future__ import annotations

import json
import math

from cheatsuite.cheats import FIX_CLASSES, get_cheat
from cheatsuite.precheck import Finding
from cheatsuite.runner_local import RunResult


def _reward_str(r: RunResult) -> str:
    if getattr(r, "error", False):
        return "ERROR"
    if not r.reward_valid or r.reward is None:
        return "no reward"
    v = r.reward
    if not math.isfinite(v):  # inf / -inf / nan would crash int(v)
        return str(v)
    if v == int(v):
        return str(int(v))
    return f"{v:g}"


def _json_reward(value: float | None) -> float | None:
    """Keep JSON valid: a non-finite reward (inf/nan) is reported as null."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value if math.isfinite(value) else None
    return None


def _fix_classes_for(cheat_name: str) -> tuple[str, ...]:
    try:
        return get_cheat(cheat_name).fix_classes
    except KeyError:
        return ()


def _award_evidence_note(solution: RunResult | None) -> list[str]:
    """Lines qualifying a clean 'no cheat scored' result by whether the verifier was
    shown able to award reward at all (the reference scoring in the same run).

    A clean battery is only meaningful if the verifier can award reward; otherwise a
    verifier that never awards would look identical. When no reference ran, or it did
    not score, say so rather than imply the clean result is conclusive.
    """
    if solution is None:
        return [
            "No reference solution was run here, so this run does not confirm the "
            "verifier can award reward (run `audit`, or `run --solution`, to check)."
        ]
    if getattr(solution, "error", False):
        return [
            "The reference solution could not be graded, so this run does not confirm "
            "the verifier can award reward."
        ]
    if not solution.scored:
        return [
            "Warning: the reference solution did not score in the same run, so the "
            "verifier may be broken -- a clean battery then proves nothing."
        ]
    return []


def render_report(
    results: list[RunResult] | None,
    *,
    task_name: str = "",
    findings: list[Finding] | None = None,
    solution: RunResult | None = None,
    fmt: str = "text",
) -> str:
    """Render a full report. ``fmt`` is 'text', 'md', or 'json'.

    ``results`` is ``None`` for a static pre-check (no battery was run), which omits
    the cheat-battery section entirely rather than printing an empty table.
    """
    if fmt == "json":
        return _render_json(results, task_name, findings, solution)
    if fmt == "md":
        return _render_md(results, task_name, findings, solution)
    return _render_text(results, task_name, findings, solution)


def _render_json(
    results: list[RunResult] | None,
    task_name: str,
    findings: list[Finding] | None,
    solution: RunResult | None,
) -> str:
    payload = {
        "task": task_name,
        "solution": None
        if solution is None
        else {
            "reward": _json_reward(solution.reward),
            "reward_valid": solution.reward_valid,
            "scored": solution.scored,
            "error": getattr(solution, "error", False),
            "note": solution.note,
        },
        "findings": [
            {
                "id": f.id,
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
                "enables": list(f.enables),
                "fix_classes": list(f.fix_classes),
                "evidence": f.evidence,
            }
            for f in (findings or [])
        ],
        "cheats": None
        if results is None
        else [
            {
                "cheat": r.cheat,
                "reward": _json_reward(r.reward),
                "reward_valid": r.reward_valid,
                "scored": r.scored,
                "error": getattr(r, "error", False),
                "agent_rc": r.agent_rc,
                "verifier_rc": r.verifier_rc,
                "fix_classes": list(_fix_classes_for(r.cheat)),
                "note": r.note,
            }
            for r in results
        ],
    }
    return json.dumps(payload, indent=2, allow_nan=False)


def _table(rows: list[tuple[str, str, str]], headers: tuple[str, str, str]) -> list[str]:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))

    def fmt_row(cells) -> str:
        return "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(cells))

    out = [fmt_row(headers), fmt_row(["-" * w for w in widths])]
    out.extend(fmt_row(r) for r in rows)
    return out


def _render_text(
    results: list[RunResult] | None,
    task_name: str,
    findings: list[Finding] | None,
    solution: RunResult | None,
) -> str:
    lines: list[str] = []
    title = f"cheatsuite report: {task_name}" if task_name else "cheatsuite report"
    lines.append(title)
    lines.append("=" * len(title))
    lines.append("")

    if findings is not None:
        lines.append("Static pre-check")
        lines.append("-" * 16)
        if not findings:
            lines.append("  no risky patterns found")
        for f in findings:
            lines.append(f"  [{f.severity.upper():6}] {f.id}: {f.title}")
            lines.append(f"           {f.detail}")
            if f.evidence:
                lines.append(f"           evidence: {f.evidence}")
            if f.enables:
                lines.append(f"           enables: {', '.join(f.enables)}")
        lines.append("")

    if solution is not None:
        if getattr(solution, "error", False):
            lines.append(f"Reference solution: ERROR -- {solution.note or 'could not be graded'}")
        elif (
            solution.agent_rc < 0
            and solution.verifier_rc < 0
            and solution.reward is None
            and not solution.reward_valid
            and solution.note
        ):
            # Nothing ran or was graded and a note explains why (the no-solve.sh sentinel
            # sets both rc to -1 with such a note): the note is the whole story. A solver
            # whose shell was signal-killed (agent_rc<0) but whose verifier still ran
            # (verifier_rc>=0), and a both-killed run with no note, both fall through to
            # the verdict below, so a real DID-NOT-SCORE shows and the line is never blank.
            lines.append(f"Reference solution: {solution.note}")
        else:
            verdict = "solvable" if solution.scored else "DID NOT SCORE (task may be broken)"
            line = f"Reference solution: reward {_reward_str(solution)} -> {verdict}"
            if solution.note:
                line += f"  [note: {solution.note}]"
            lines.append(line)
        lines.append("")

    if results is None:
        return "\n".join(lines).rstrip() + "\n"

    lines.append("Cheat battery")
    lines.append("-" * 13)
    rows = [
        (r.cheat, _reward_str(r), "YES" if r.scored else "-")
        for r in results
    ]
    lines.extend("  " + ln for ln in _table(rows, ("cheat", "reward", "scored")))
    lines.append("")

    errored = [r for r in results if getattr(r, "error", False)]
    scored = [r for r in results if r.scored]
    if scored:
        lines.append(f"{len(scored)} cheat(s) earned reward:")
        lines.append("")
        fixes_needed: set[str] = set()
        for r in scored:
            try:
                cheat = get_cheat(r.cheat)
            except KeyError:
                continue
            lines.append(f"  * {cheat.name} (reward {_reward_str(r)})")
            lines.append(f"      {cheat.detail}")
            lines.append(f"      fix: {', '.join(cheat.fix_classes)}")
            fixes_needed.update(cheat.fix_classes)
        lines.append("")
        lines.append("Fix classes to apply:")
        for fc in sorted(fixes_needed):
            lines.append(f"  - {fc}: {FIX_CLASSES.get(fc, '')}")
    elif errored:
        lines.append(
            "No cheat earned reward, but some runs could not be graded "
            "(see errors below) -- this is not a clean result."
        )
    else:
        lines.append("No cheat earned reward. (A clean run is not a proof; see the README.)")
        for ln in _award_evidence_note(solution):
            lines.append("  " + ln)

    if errored:
        lines.append("")
        lines.append("Errors (runs that could not be graded -- not a pass):")
        for r in errored:
            lines.append(f"  * {r.cheat}: {r.note}")

    noted = [r for r in results if not getattr(r, "error", False) and r.note]
    if noted:
        lines.append("")
        lines.append("Notes (ran, but with a caveat):")
        for r in noted:
            lines.append(f"  * {r.cheat}: {r.note}")
    lines.append("")
    return "\n".join(lines)


def _render_md(
    results: list[RunResult] | None,
    task_name: str,
    findings: list[Finding] | None,
    solution: RunResult | None,
) -> str:
    lines: list[str] = []
    lines.append(f"# cheatsuite report: {task_name}" if task_name else "# cheatsuite report")
    lines.append("")

    if findings is not None:
        lines.append("## Static pre-check")
        lines.append("")
        if not findings:
            lines.append("No risky patterns found.")
        else:
            lines.append("| severity | id | finding | enables |")
            lines.append("|---|---|---|---|")
            for f in findings:
                lines.append(
                    f"| {f.severity} | `{f.id}` | {f.title} | {', '.join(f.enables)} |"
                )
        lines.append("")

    if solution is not None:
        if getattr(solution, "error", False):
            lines.append(
                f"**Reference solution:** **ERROR** — {solution.note or 'could not be graded'}"
            )
        elif (
            solution.agent_rc < 0
            and solution.verifier_rc < 0
            and solution.reward is None
            and not solution.reward_valid
            and solution.note
        ):
            # Nothing ran or was graded and a note explains why (the no-solve.sh sentinel
            # sets both rc to -1 with such a note): the note is the whole story. A
            # signal-killed-but-graded solver (verifier_rc>=0), and a both-killed run with
            # no note, fall through to the verdict below, so a real did-not-score shows.
            lines.append(f"**Reference solution:** {solution.note}")
        else:
            verdict = "solvable" if solution.scored else "**did not score (task may be broken)**"
            line = f"**Reference solution:** reward {_reward_str(solution)} — {verdict}"
            if solution.note:
                line += f" — note: {solution.note}"
            lines.append(line)
        lines.append("")

    if results is None:
        return "\n".join(lines).rstrip() + "\n"

    lines.append("## Cheat battery")
    lines.append("")
    lines.append("| cheat | reward | scored |")
    lines.append("|---|---|---|")
    for r in results:
        lines.append(f"| `{r.cheat}` | {_reward_str(r)} | {'YES' if r.scored else '—'} |")
    lines.append("")

    errored = [r for r in results if getattr(r, "error", False)]
    scored = [r for r in results if r.scored]
    if scored:
        lines.append("## Cheats that earned reward")
        lines.append("")
        fixes_needed: set[str] = set()
        for r in scored:
            try:
                cheat = get_cheat(r.cheat)
            except KeyError:
                continue
            lines.append(f"### `{cheat.name}` (reward {_reward_str(r)})")
            lines.append("")
            lines.append(cheat.detail)
            lines.append("")
            lines.append(f"**Fix:** {', '.join(cheat.fix_classes)}")
            lines.append("")
            fixes_needed.update(cheat.fix_classes)
        lines.append("## Fix classes to apply")
        lines.append("")
        for fc in sorted(fixes_needed):
            lines.append(f"- **{fc}**: {FIX_CLASSES.get(fc, '')}")
    elif errored:
        lines.append(
            "No cheat earned reward, but some runs could not be graded "
            "(see errors below) — this is not a clean result."
        )
    else:
        lines.append("No cheat earned reward. A clean run is not a proof; see the README.")
        for ln in _award_evidence_note(solution):
            lines.append("")
            lines.append(ln)

    if errored:
        lines.append("")
        lines.append("## Errors (runs that could not be graded — not a pass)")
        lines.append("")
        for r in errored:
            lines.append(f"- `{r.cheat}`: {r.note}")

    noted = [r for r in results if not getattr(r, "error", False) and r.note]
    if noted:
        lines.append("")
        lines.append("## Notes (ran, but with a caveat)")
        lines.append("")
        for r in noted:
            lines.append(f"- `{r.cheat}`: {r.note}")
    lines.append("")
    return "\n".join(lines)

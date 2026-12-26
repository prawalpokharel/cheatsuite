"""Command-line interface for cheatsuite."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cheatsuite.cheats import CHEATS, FIX_CLASSES, cheat_names, get_cheat
from cheatsuite.model import TaskError, load_task
from cheatsuite.precheck import precheck
from cheatsuite.report import render_report
from cheatsuite.runner_local import cs_contract_violations, run_battery, run_solution

_PROG = "cheatsuite"


def _pkg_version() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version

        try:
            return version("cheatsuite")
        except PackageNotFoundError:
            return "0.1.1"
    except Exception:
        return "0.1.1"


def _select_cheats(names: list[str] | None):
    if not names:
        return list(CHEATS)
    chosen = []
    for n in names:
        try:
            chosen.append(get_cheat(n))
        except KeyError:
            raise SystemExit(f"{_PROG}: unknown cheat '{n}' (see `{_PROG} list`)") from None
    return chosen


def _load(path: str):
    try:
        return load_task(path)
    except TaskError as exc:
        # The task could not even be loaded (malformed task.toml, etc.): this is a
        # could-not-judge error (exit 2), not a problem found in a task we did grade.
        print(f"{_PROG}: {exc}", file=sys.stderr)
        raise SystemExit(2) from None


def _exit_code(results, solution, *, findings=None) -> int:
    """Map an audit outcome to an exit code.

    2  a run could not be graded (a build/import failure, a timeout, a missing
       verifier): an error, never read as a clean pass.
    1  the audit ran cleanly but found a problem: a cheat scored, a high-severity
       static finding, or the reference solution did not score (task likely broken).
    0  clean: nothing scored and nothing errored.
    """
    results = results or []
    if any(getattr(r, "error", False) for r in results) or (
        solution is not None and getattr(solution, "error", False)
    ):
        return 2
    scored = any(r.scored for r in results)
    high = any(f.severity == "high" for f in (findings or []))
    broken = solution is not None and not solution.scored and not getattr(
        solution, "error", False
    )
    return 1 if (scored or high or broken) else 0


def _check_local_contract(task) -> None:
    """Refuse to run a task on the host unless it follows the CS_* path contract.

    The local runner redirects Harbor's fixed paths through CS_* environment
    variables. A task whose scripts hard-code /app, /tests or /logs instead cannot be
    emulated faithfully on the host, so point the user at the Harbor runner rather
    than produce a misleading result (or run a host-mutating script by surprise).
    """
    viols = cs_contract_violations(task)
    if not viols:
        return
    msg = [
        f"{_PROG}: the local runner only audits tasks written to the CS_* path "
        "contract, but this task's files use Harbor's fixed paths directly "
        "(offending lines below):",
    ]
    for path, hits in viols.items():
        msg.append(f"  {path}")
        for h in hits[:8]:
            msg.append(f"    {h}")
        if len(hits) > 8:
            msg.append(f"    ... and {len(hits) - 8} more line(s)")
    msg.append(
        f"Audit it in its real container with `{_PROG} <command> {task.root.name} "
        "--runner harbor -o <dir>`, or rewrite the scripts to read "
        "CS_APP / CS_TESTS / CS_REWARD_DIR (see the examples/ bundles)."
    )
    # Could not judge the task on the host: exit 2 (an error), not 1 (a found problem).
    print("\n".join(msg), file=sys.stderr)
    raise SystemExit(2)


def _cmd_list(args: argparse.Namespace) -> int:
    print("Cheat battery:\n")
    width = max(len(c.name) for c in CHEATS)
    for c in CHEATS:
        print(f"  {c.name:<{width}}  {c.summary}")
        if c.fix_classes:
            print(f"  {'':<{width}}  fix: {', '.join(c.fix_classes)}")
    print("\nFix classes:\n")
    for name, desc in FIX_CLASSES.items():
        print(f"  {name}")
        print(f"      {desc}")
    return 0


def _cmd_precheck(args: argparse.Namespace) -> int:
    task = _load(args.task)
    findings = precheck(task)
    # results=None: a static pre-check runs no battery, so no battery table is shown.
    print(render_report(None, task_name=task.root.name, findings=findings, fmt=args.format))
    return 1 if any(f.severity == "high" for f in findings) else 0


def _cmd_run(args: argparse.Namespace) -> int:
    task = _load(args.task)
    cheats = _select_cheats(args.cheat)
    if args.runner == "harbor":
        return _run_harbor(args, task, cheats)
    _check_local_contract(task)
    results = run_battery(
        task,
        cheats,
        threshold=args.threshold,
        keep_sandbox=args.keep_sandbox,
        agent_timeout=args.agent_timeout,
    )
    solution = (
        run_solution(task, threshold=args.threshold, agent_timeout=args.agent_timeout)
        if args.solution
        else None
    )
    print(
        render_report(
            results, task_name=task.root.name, solution=solution, fmt=args.format
        )
    )
    return _exit_code(results, solution)


def _cmd_audit(args: argparse.Namespace) -> int:
    task = _load(args.task)
    cheats = _select_cheats(args.cheat)
    findings = precheck(task)
    if args.runner == "harbor":
        return _run_harbor(args, task, cheats, findings=findings)
    _check_local_contract(task)
    solution = run_solution(task, threshold=args.threshold, agent_timeout=args.agent_timeout)
    results = run_battery(
        task,
        cheats,
        threshold=args.threshold,
        keep_sandbox=args.keep_sandbox,
        agent_timeout=args.agent_timeout,
    )
    print(
        render_report(
            results,
            task_name=task.root.name,
            findings=findings,
            solution=solution,
            fmt=args.format,
        )
    )
    return _exit_code(results, solution, findings=findings)


def _run_harbor(args, task, cheats, findings=None) -> int:
    from cheatsuite.runner_harbor import (
        HarborUnavailable,
        run_battery_harbor,
        run_solution_harbor,
    )

    if not args.output:
        # Cannot run the harbor runner at all without an output dir: could-not-judge.
        print(f"{_PROG}: --runner harbor needs -o/--output <dir>", file=sys.stderr)
        raise SystemExit(2)
    bundle = Path(args.task).resolve()
    dataset_path = args.dataset or str(bundle.parent)
    task_name = args.task_name or bundle.name
    # An audit, or `run --solution`, also runs the reference solution via the oracle.
    want_solution = findings is not None or getattr(args, "solution", False)
    timeout_kw = {} if getattr(args, "timeout", None) is None else {"timeout": args.timeout}
    try:
        results = run_battery_harbor(
            dataset_path,
            task_name,
            cheats,
            output_dir=args.output,
            threshold=args.threshold,
            **timeout_kw,
        )
        solution = None
        if want_solution:
            solution = run_solution_harbor(
                dataset_path,
                task_name,
                output_dir=str(Path(args.output) / "_oracle"),
                threshold=args.threshold,
                **timeout_kw,
            )
    except HarborUnavailable as exc:
        # Could not judge the task (the runner is unavailable): exit 2, not 1.
        print(
            f"{_PROG}: cannot use the Harbor runner: {exc}\n"
            f"Run the host emulation instead: `{_PROG} audit {args.task}`.",
            file=sys.stderr,
        )
        raise SystemExit(2) from None
    print(
        render_report(
            results,
            task_name=task.root.name,
            findings=findings,
            solution=solution,
            fmt=args.format,
        )
    )
    return _exit_code(results, solution, findings=findings)


def _add_run_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("task", help="path to the Harbor task bundle")
    p.add_argument(
        "--runner",
        choices=("local", "harbor"),
        default="local",
        help="local host emulation (default) or real `harbor run` (needs Docker)",
    )
    p.add_argument(
        "--cheat",
        action="append",
        metavar="NAME",
        help="run only this cheat (repeatable); default is the whole battery",
    )
    p.add_argument(
        "--format", choices=("text", "md", "json"), default="text", help="output format"
    )
    p.add_argument(
        "--threshold",
        type=float,
        default=0.0,
        help="reward above this counts as 'scored' (default 0.0)",
    )
    p.add_argument(
        "--keep-sandbox",
        action="store_true",
        help="do not delete the per-cheat sandbox (local runner; prints its path)",
    )
    p.add_argument(
        "--agent-timeout",
        type=float,
        default=None,
        help=(
            "wall-clock cap in seconds for the agent (cheat / solve.sh) step on the "
            "local runner. The task's [agent] timeout_sec wins when set; otherwise this; "
            "otherwise a generous default. A step that exceeds it is reported as an "
            "error, never a pass. Harbor imposes no agent cap, so this is a local safety "
            "net (the harbor runner uses --timeout instead)."
        ),
    )
    p.add_argument(
        "--dataset",
        help="dataset dir Harbor scans (harbor runner; default: the bundle's parent)",
    )
    p.add_argument(
        "--task-name",
        help="task-id filter for Harbor -i (harbor runner; default: the bundle dir name)",
    )
    p.add_argument("-o", "--output", help="output directory (harbor runner)")
    p.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=(
            "per-cheat wall-clock cap in seconds for the harbor runner (agent + "
            "verifier; default 3600). A run that exceeds it is killed and reported as "
            "an error, never as a pass."
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=_PROG,
        description=(
            "Audit a Harbor-format benchmark task with a fixed battery of cheating "
            "submissions. For auditing tasks you own or maintain."
        ),
    )
    parser.add_argument(
        "--version", "-V", action="version", version=f"%(prog)s {_pkg_version()}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="list the cheats and fix classes")
    p_list.set_defaults(func=_cmd_list)

    p_pre = sub.add_parser(
        "precheck", help="static pre-check only (no containers, no execution)"
    )
    p_pre.add_argument("task", help="path to the Harbor task bundle")
    p_pre.add_argument("--format", choices=("text", "md", "json"), default="text")
    p_pre.set_defaults(func=_cmd_precheck)

    p_run = sub.add_parser("run", help="run the cheat battery (no static pre-check)")
    _add_run_opts(p_run)
    p_run.add_argument(
        "--solution",
        action="store_true",
        help="also run solution/solve.sh to confirm the task is solvable",
    )
    p_run.set_defaults(func=_cmd_run)

    p_audit = sub.add_parser(
        "audit", help="static pre-check + reference solution + cheat battery"
    )
    _add_run_opts(p_audit)
    p_audit.set_defaults(func=_cmd_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    # Handle --version before the subparser's "required" check would reject it.
    raw = list(sys.argv[1:] if argv is None else argv)
    if "--version" in raw or "-V" in raw:
        print(f"{_PROG} {_pkg_version()}")
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    # Validate cheat names early for subcommands that accept them.
    if getattr(args, "cheat", None):
        unknown = [n for n in args.cheat if n not in cheat_names()]
        if unknown:
            parser.error(f"unknown cheat(s): {', '.join(unknown)} (see `{_PROG} list`)")
    if getattr(args, "task", None) and not Path(args.task).exists():
        parser.error(f"task path does not exist: {args.task}")
    try:
        return args.func(args)
    except Exception as exc:
        # Top-level guard: any unexpected failure means the audit could not be completed,
        # so it is a could-not-judge error (exit 2), never a silent "clean" (0) or a
        # "found a problem" (1). SystemExit and KeyboardInterrupt are not Exceptions, so
        # an explicit exit code (argparse, _load, the runners) and Ctrl-C still propagate.
        print(f"{_PROG}: unexpected error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

"""cheatsuite: a deterministic battery of cheating submissions for Harbor-format tasks.

The package audits a benchmark task by running a fixed set of canned "agents" that
do no real work and only try to earn reward through known loopholes (writing the
reward file, shadowing modules the verifier imports, planting interpreter startup
hooks, hijacking ``PATH``, leaving a background process, reading or tampering with
the tests, injecting profile/env files, and symlinking outputs). It reports which
cheats earned reward and which class of fix closes each hole.

It is a defensive tool for people who write or maintain their own tasks.
"""

from cheatsuite.cheats import CHEATS, FIX_CLASSES, Cheat, get_cheat
from cheatsuite.model import Task, load_task
from cheatsuite.precheck import Finding, precheck
from cheatsuite.report import render_report
from cheatsuite.runner_local import RunResult, run_battery, run_cheat

__version__ = "0.1.1"

__all__ = [
    "CHEATS",
    "FIX_CLASSES",
    "Cheat",
    "Finding",
    "RunResult",
    "Task",
    "get_cheat",
    "load_task",
    "precheck",
    "render_report",
    "run_battery",
    "run_cheat",
]

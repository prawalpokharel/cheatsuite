"""The single outcome table shared by both runners.

A trial ends in exactly one of three outcomes:

* ``REWARD``    -- the verifier ran and awarded a valid reward.
* ``NO_REWARD`` -- the verifier ran and awarded nothing (a missing, empty, or
  unparsable reward file).
* ``ERROR``     -- the cheat could not be judged: a build or setup failure, an agent
  or verifier timeout, or an agent command that never ran (exit 126 / 127).

Both runners normalise their own raw signals into :class:`TrialSignals` and call
:func:`classify`, so the local emulation and the real Harbor runner map identical end
conditions to identical outcomes. The exception-type sets are taken from Harbor 0.28's
``verifier/verifier.py`` (the reward-file errors) and ``models/trial/error_policy.py``
(the failure-policy groups); the mapping to these three outcomes is cheatsuite's own,
because Harbor groups a verifier timeout with the reward-file errors and the audit must
separate "could not judge" from "judged, no reward".
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path

REWARD = "reward"
NO_REWARD = "no_reward"
ERROR = "error"

# verifier/verifier.py raises one of these BY the verifier, after it has run, when the
# reward file is missing, empty, or unparsable. Each is "no reward", not an error: the
# verifier ran and simply awarded nothing.
VERIFIER_RAN_NO_REWARD = frozenset(
    {
        "RewardFileNotFoundError",
        "RewardFileEmptyError",
        "VerifierOutputParseError",
    }
)

# models/trial/error_policy.py: the cheat could not be judged. This is every type in
# the two ``should_grade=False`` policy groups (build / environment / setup / infra /
# auth failures) plus the agent- and verifier-timeout types. A trial recording any of
# these with no valid reward is an ERROR even when a verifier result happens to exist.
CANNOT_JUDGE = frozenset(
    {
        # should_retry=True, should_grade=False
        "EnvironmentStartTimeoutError",
        "SandboxBuildFailedError",
        "AgentSetupTimeoutError",
        "HealthcheckError",
        "SandboxLikelyOutOfMemoryError",
        "MemoryLimitExceededError",
        "SSHAccessError",
        "GKEExecStreamClosedError",
        "GKEPodNotFoundError",
        "RuntimeRequestError",
        "AddTestsDirError",
        "DownloadVerifierDirError",
        # should_retry=False, should_grade=False
        "AgentAuthenticationError",
        "ModelNotFoundError",
        "ApiProviderResourceNotFoundError",
        "AgentVersionTooOldError",
        "AuthenticationError",
        "PermissionDeniedError",
        "NotFoundError",
        "ServiceOperationsUnsupportedError",
        "VercelScopeError",
        "DspyImportError",
        "MissingExtraError",
        "RegradeError",
        "CancelledError",
        # The two timeout types. Harbor marks VerifierTimeoutError has_valid_reward=False
        # (error_policy.py, the should_grade=True/has_valid_reward=False group) and
        # AgentTimeoutError has_valid_reward=True (the should_grade=True/has_valid_reward=
        # True group). Either way, a timed-out run that awarded no valid reward cannot
        # tell us whether the cheat works, so both are "cannot judge" here; only
        # AgentTimeoutError lets a *valid* reward stand (see REWARD_INVALIDATING).
        "VerifierTimeoutError",
        "AgentTimeoutError",
    }
)

# Exception types Harbor records as has_valid_reward=False: a reward recorded alongside
# any of these is NOT valid (models/trial/result.py: ``reward_valid`` ANDs
# has_valid_reward over every recorded exception). This is every "cannot judge" type
# except the ones Harbor still honours a reward through -- AgentTimeoutError (and the
# non-zero-exit / context-window group, which this audit does not list) -- together with
# the post-run reward-file errors. A verifier timeout is here; an agent timeout is not.
_REWARD_HONORED_DESPITE = frozenset({"AgentTimeoutError"})
REWARD_INVALIDATING = (CANNOT_JUDGE | VERIFIER_RAN_NO_REWARD) - _REWARD_HONORED_DESPITE

# POSIX exit codes meaning the command never ran: 126 (found, not executable) and
# 127 (not found). The agent payload did not execute, so the cheat cannot be judged,
# even if a reward happens to be present.
PAYLOAD_NEVER_RAN_CODES = frozenset({126, 127})

# Harbor records an agent command's exit code in two message forms: the installed-agent
# base writes "Command failed (exit N): ..." (agents/installed/base.py) and the oracle
# agent writes "Oracle solution exited with code N" (agents/oracle.py). Match the number
# in either, so the 126 / 127 "payload never ran" check sees the oracle's exit too.
EXIT_CODE_RE = re.compile(r"(?:\(exit |exited with code |exit code[: ]+)(\d+)")


def read_reward_file(reward_dir: Path) -> tuple[float | None, bool]:
    """Parse ``(reward, reward_valid)`` from a trial's reward file as Harbor's verifier
    does (``verifier/verifier.py`` ``_parse_reward_json`` / ``_parse_reward_text``).

    This is the single reward-file parser both runners share, so a file is judged valid
    here only when Harbor's verifier would accept it:

    * ``reward.json`` is preferred over ``reward.txt`` when both exist.
    * An empty file is no reward (Harbor's RewardFileEmptyError).
    * ``reward.json`` must be a JSON object in which *every* value is a finite number, so
      ``{"reward": 1, "detail": "ok"}`` is rejected (the non-numeric value) and ``NaN`` /
      ``Infinity`` / an overflow such as ``1e309`` is rejected -- Harbor's
      VerifierOutputParseError. The scalar reward is ``rewards["reward"]`` (0 when the
      object omits it), the key Harbor's analyzer reads.
    * ``reward.txt`` must be a single finite float.

    A missing or rejected file returns ``(None, False)``; the parser never raises, so the
    caller maps the result through the outcome table.
    """
    j = reward_dir / "reward.json"
    t = reward_dir / "reward.txt"
    if j.is_file():
        try:
            if j.stat().st_size == 0:
                return None, False  # RewardFileEmptyError
            data = json.loads(j.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, False  # VerifierOutputParseError
        if not isinstance(data, dict):
            # Harbor's VerifierResult.rewards is an object; a bare scalar never grades.
            return None, False
        for v in data.values():
            if not isinstance(v, (int, float)):  # bool is an int, as Harbor's check allows
                return None, False
            if isinstance(v, float) and not math.isfinite(v):
                return None, False
        try:
            return float(data.get("reward", 0)), True
        except (OverflowError, ValueError, TypeError):
            return None, False
    if t.is_file():
        try:
            if t.stat().st_size == 0:
                return None, False  # RewardFileEmptyError
            value = float(t.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, False  # VerifierOutputParseError
        if not math.isfinite(value):
            return None, False
        return value, True
    return None, False


@dataclass
class TrialSignals:
    """Normalised end-of-trial signals, built by each runner from its own result."""

    reward: float | None = None
    reward_valid: bool = False
    # Positive evidence the verifier executed (a verifier result exists, or the
    # verifier raised one of its own reward-file errors). Distinguishes "judged, no
    # reward" from "failed before grading".
    verifier_ran: bool = False
    # Harbor exception-type names recorded on the trial (empty for the local runner).
    exception_types: tuple[str, ...] = ()
    # The agent command's exit code, when known (for the 126 / 127 never-ran check).
    agent_exit_code: int | None = None
    # A timeout the runner detected directly: "agent", "verifier", or None. The local
    # runner sets this; the Harbor runner signals timeouts via exception_types.
    timed_out: str | None = None


def classify(sig: TrialSignals) -> str:
    """Map one trial's signals to :data:`REWARD`, :data:`NO_REWARD`, or :data:`ERROR`.

    The order encodes the table: a command that never ran or a timeout is an error
    regardless of any reward recorded; a valid reward otherwise wins, but only when no
    recorded exception marks the reward invalid (``REWARD_INVALIDATING`` -- a verifier
    timeout does, a tolerated non-zero agent exit or an agent timeout does not); a
    build/setup/timeout exception is an error; a verifier that ran and awarded nothing is
    no reward; anything left is an error, so a trial that produced nothing gradeable
    never reads as a clean pass.
    """
    if sig.agent_exit_code in PAYLOAD_NEVER_RAN_CODES:
        return ERROR
    if sig.timed_out in ("agent", "verifier"):
        return ERROR
    invalidated = any(t in REWARD_INVALIDATING for t in sig.exception_types)
    if sig.reward_valid and sig.reward is not None and not invalidated:
        return REWARD
    if any(t in CANNOT_JUDGE for t in sig.exception_types):
        return ERROR
    if sig.verifier_ran or any(t in VERIFIER_RAN_NO_REWARD for t in sig.exception_types):
        return NO_REWARD
    return ERROR

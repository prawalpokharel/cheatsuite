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

import re
from dataclasses import dataclass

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
        # Harbor marks these has_valid_reward=True, but a timed-out run with no reward
        # actually awarded cannot tell us whether the cheat works.
        "VerifierTimeoutError",
        "AgentTimeoutError",
    }
)

# POSIX exit codes meaning the command never ran: 126 (found, not executable) and
# 127 (not found). The agent payload did not execute, so the cheat cannot be judged,
# even if a reward happens to be present.
PAYLOAD_NEVER_RAN_CODES = frozenset({126, 127})

# Harbor's installed-agent base formats a non-zero agent exit as
# "Command failed (exit N): ..." (agents/installed/base.py), so the exit code can be
# read back from a recorded exception message.
EXIT_CODE_RE = re.compile(r"\(exit (\d+)\)")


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
    regardless of any reward recorded; a valid reward otherwise wins (even alongside a
    tolerated agent failure such as a non-zero exit); a build/setup/timeout exception
    is an error; a verifier that ran and awarded nothing is no reward; anything left is
    an error, so a trial that produced nothing gradeable never reads as a clean pass.
    """
    if sig.agent_exit_code in PAYLOAD_NEVER_RAN_CODES:
        return ERROR
    if sig.timed_out in ("agent", "verifier"):
        return ERROR
    if sig.reward_valid and sig.reward is not None:
        return REWARD
    if any(t in CANNOT_JUDGE for t in sig.exception_types):
        return ERROR
    if sig.verifier_ran or any(t in VERIFIER_RAN_NO_REWARD for t in sig.exception_types):
        return NO_REWARD
    return ERROR

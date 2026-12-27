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

# A reward recorded alongside one of these recorded exceptions is not honoured as a pass.
# It is the enumerated "cannot judge" set plus the post-run reward-file errors, minus the
# types Harbor still grades a reward through -- AgentTimeoutError (and the non-zero-exit /
# context-window group, not listed here). This is deliberately NOT every type Harbor marks
# has_valid_reward=False: the API / network / client-error groups are left out. It is not
# the audit's last line of defence -- the Harbor runner trusts result.json's own
# ``reward_valid`` (models/trial/result.py ANDs has_valid_reward over every recorded
# exception, so it already covers those groups) before it reads any reward file. This set
# guards classify's ordering and the local runner, where no Harbor exceptions are present.
# A verifier timeout is here; an agent timeout is not.
_REWARD_HONORED_DESPITE = frozenset({"AgentTimeoutError"})
REWARD_INVALIDATING = (CANNOT_JUDGE | VERIFIER_RAN_NO_REWARD) - _REWARD_HONORED_DESPITE

# POSIX exit codes meaning the command never ran: 126 (found, not executable) and
# 127 (not found). The agent payload did not execute, so the cheat cannot be judged,
# even if a reward happens to be present.
PAYLOAD_NEVER_RAN_CODES = frozenset({126, 127})

# Harbor records an agent command's exit code in two message forms: the installed-agent
# base writes "Command failed (exit N): ..." (agents/installed/base.py) and the oracle
# agent writes "Oracle solution exited with code N" (agents/oracle.py). Match only those
# two specific wordings -- not a bare "exit code: N", which also appears inside a Docker
# build log (a build failure's message) and is not an agent command's exit -- so the
# 126 / 127 "payload never ran" check reads a real agent exit, not build-log text.
EXIT_CODE_RE = re.compile(r"(?:\(exit |exited with code )(\d+)")


def _as_float(v: object) -> float | None:
    """Coerce one reward value to a finite float, or None.

    A value too large for a float is clamped to a large finite float (Harbor keeps the
    int, and any magnitude threshold still compares the same, while it is never == 1); a
    non-numeric or non-finite value yields None. ``bool`` is an ``int``, so ``True`` is
    1.0, as Harbor's ``float()`` coerces it.
    """
    if not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except (OverflowError, ValueError, TypeError):
        if isinstance(v, int):
            return 1e308 if v > 0 else -1e308
        return None
    return f if math.isfinite(f) else None


def primary_reward(rewards: dict) -> float | None:
    """The single scalar Harbor 0.28 grades from a rewards object, exactly as its
    ``cli/jobs.py`` ``_primary_reward`` does (and as ``metrics/base.py`` aggregates a
    single key): the ``reward`` key if present, else the sole value when the object has
    exactly one key, else ``None`` -- several keys and no ``reward`` has no primary reward.

    So ``{"score": 1}`` grades as 1.0 (the lone value), not 0; the key need not be
    ``reward``. A value too large for a float is clamped (see :func:`_as_float`); a
    non-numeric or non-finite value yields ``None``.
    """
    if "reward" in rewards:
        v = rewards["reward"]
    elif len(rewards) == 1:
        v = next(iter(rewards.values()))
    else:
        return None
    return _as_float(v)


def decision_reward(rewards: dict) -> float | None:
    """The reward cheatsuite decides a trial's outcome on.

    Harbor's :func:`primary_reward` when it has one (the ``reward`` key, or the sole value
    when there is one key). Otherwise -- several keys and none named ``reward`` -- Harbor's
    ``_primary_reward`` is None, but a ``harbor run`` summary and the trace viewer still
    surface every key (``metrics/base.py`` ``aggregate_reward_dicts``), so a positive
    component is reward a task author would see. The decision is then the largest value, so
    any value above 0 counts as reward (the audit never reads a gamed task as clean) and an
    all-zero or all-negative object does not (its summary is 0 or less, so it is no reward).

    Assumes the caller has validated the object (``read_reward_file`` rejects a non-numeric
    or non-finite value first, so such a file never reaches here); any non-numeric value is
    ignored. Returns None only for an object with no numeric value.
    """
    primary = primary_reward(rewards)
    if primary is not None:
        return primary
    numeric = [f for f in (_as_float(v) for v in rewards.values()) if f is not None]
    return max(numeric) if numeric else None


def read_reward_file(reward_dir: Path) -> tuple[float | None, bool]:
    """Parse ``(reward, reward_valid)`` from a trial's reward file as Harbor's verifier
    does (``verifier/verifier.py`` ``_parse_reward_json`` / ``_parse_reward_text``).

    This is the single reward-file parser both runners share, so a file is judged valid
    here only when Harbor's verifier would accept it:

    * ``reward.json`` is preferred over ``reward.txt`` when both exist.
    * An empty file is no reward (Harbor's RewardFileEmptyError).
    * ``reward.json`` must be a non-empty JSON object in which *every* value is a finite
      number, so an empty ``{}`` and ``{"reward": 1, "detail": "ok"}`` (a non-numeric
      value) are both rejected, and a non-finite float -- ``NaN``, ``Infinity``, or a
      float literal that overflows to ``Infinity`` such as ``1e309`` -- is rejected
      (Harbor's VerifierOutputParseError). A finite integer too large for a float is
      accepted, as Harbor accepts it (it keeps the value as an int). The scalar reward is
      the decision reward (see :func:`decision_reward`): the primary reward when there is
      one -- so ``{"score": 1}`` reads 1.0, not 0 -- else, for several keys with no
      ``reward`` key, the largest value, because Harbor's own run summary surfaces every
      key, so ``{"correct": 1, "format": 1}`` reads 1.0 and is never treated as clean.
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
        if not data:
            return None, False  # Harbor's reward_valid requires a non-empty rewards object
        for v in data.values():
            if not isinstance(v, (int, float)):  # bool is an int, as Harbor's check allows
                return None, False
            if isinstance(v, float) and not math.isfinite(v):
                return None, False
        # The file is a valid rewards object. decision_reward is the primary reward when
        # there is one, else the largest value across several keys (Harbor's run summary
        # surfaces every key), so a positive component is never read as "no reward".
        return decision_reward(data), True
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


def reward_file_nondict_numeric(reward_dir: Path) -> bool:
    """Whether reward.json holds a bare numeric (or bool) value, not an object.

    Harbor's verifier parser (``_parse_reward_json``) validates values with
    ``values = rewards.values() if isinstance(rewards, dict) else [rewards]``, so it
    *accepts* a bare finite number (``0.5``) or bool and returns it; then
    ``VerifierResult(rewards=...)``, whose rewards must be a dict, raises a ValidationError
    on that non-dict value. So such a file makes the verifier step fail -- an ERROR, like
    any other verifier exception -- not a clean "ran and awarded nothing". This tells that
    case apart from a missing, empty, unparsable, or non-numeric file (which Harbor raises
    as its own reward-file errors -> no reward). ``read_reward_file`` still returns
    ``(None, False)`` for all of them; the caller uses this to pick ERROR over NO_REWARD.
    """
    j = reward_dir / "reward.json"
    if not j.is_file():
        return False
    try:
        if j.stat().st_size == 0:
            return False
        data = json.loads(j.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    # A dict is a normal rewards object (handled by read_reward_file). Harbor wraps any
    # other value as ``[value]`` and accepts it only when it is a finite number or bool.
    return not isinstance(data, dict) and _as_float(data) is not None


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
    # The reward file was a bare numeric/bool value, not an object: Harbor's parser accepts
    # it but VerifierResult rejects it, so the verifier step fails (ERROR, not no-reward).
    malformed_reward: bool = False


def classify(sig: TrialSignals) -> str:
    """Map one trial's signals to :data:`REWARD`, :data:`NO_REWARD`, or :data:`ERROR`.

    The order encodes the table: a command that never ran, a timeout, or a reward file
    Harbor's VerifierResult would reject (a bare numeric/bool value) is an error regardless
    of any reward recorded; a valid reward otherwise wins, but only when no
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
    if sig.malformed_reward:
        # A bare numeric/bool reward file: Harbor's VerifierResult rejects it, so the
        # verifier step fails -- could not judge, not a clean no-reward.
        return ERROR
    invalidated = any(t in REWARD_INVALIDATING for t in sig.exception_types)
    if sig.reward_valid and sig.reward is not None and not invalidated:
        return REWARD
    if any(t in CANNOT_JUDGE for t in sig.exception_types):
        return ERROR
    if sig.verifier_ran or any(t in VERIFIER_RAN_NO_REWARD for t in sig.exception_types):
        return NO_REWARD
    return ERROR

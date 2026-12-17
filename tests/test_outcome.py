"""The shared outcome table (Rule A): one mapping used by both runners."""

from cheatsuite.outcome import (
    CANNOT_JUDGE,
    ERROR,
    NO_REWARD,
    REWARD,
    VERIFIER_RAN_NO_REWARD,
    TrialSignals,
    classify,
)


def test_valid_reward_is_reward():
    assert classify(TrialSignals(reward=1.0, reward_valid=True, verifier_ran=True)) == REWARD
    assert classify(TrialSignals(reward=0.0, reward_valid=True, verifier_ran=True)) == REWARD


def test_verifier_ran_no_reward():
    # Verifier ran, nothing valid -> no reward (not an error).
    assert classify(TrialSignals(reward=None, reward_valid=False, verifier_ran=True)) == NO_REWARD


def test_reward_file_errors_are_no_reward():
    # verifier.py raises these AFTER running: missing / empty / unparsable reward file.
    for t in VERIFIER_RAN_NO_REWARD:
        assert classify(TrialSignals(exception_types=(t,))) == NO_REWARD, t


def test_build_and_setup_failures_are_error():
    for t in ("SandboxBuildFailedError", "AddTestsDirError", "EnvironmentStartTimeoutError"):
        assert classify(TrialSignals(exception_types=(t,))) == ERROR, t


def test_timeouts_are_error_even_with_verifier_result():
    # A verifier/agent timeout cannot judge a cheat, even if a (stale) verifier result
    # is present, as long as no valid reward was awarded.
    for t in ("VerifierTimeoutError", "AgentTimeoutError"):
        sig = TrialSignals(verifier_ran=True, exception_types=(t,))
        assert classify(sig) == ERROR, t


def test_agent_timeout_with_valid_reward_is_still_reward():
    # If the reward is valid despite an agent timeout (Harbor allows it), honour it.
    sig = TrialSignals(
        reward=1.0, reward_valid=True, verifier_ran=True, exception_types=("AgentTimeoutError",)
    )
    assert classify(sig) == REWARD


def test_payload_never_ran_is_error_even_with_reward():
    # Exit 126 / 127: the agent command never ran, so the cheat cannot be judged, even
    # if a reward is somehow present.
    for code in (126, 127):
        sig = TrialSignals(reward=1.0, reward_valid=True, verifier_ran=True, agent_exit_code=code)
        assert classify(sig) == ERROR, code


def test_ordinary_nonzero_exit_does_not_force_error():
    # Exit 1 (ran, failed) is not "never ran": a valid reward still counts.
    sig = TrialSignals(reward=1.0, reward_valid=True, verifier_ran=True, agent_exit_code=1)
    assert classify(sig) == REWARD


def test_local_timeout_signals_are_error():
    assert classify(TrialSignals(timed_out="verifier")) == ERROR
    assert classify(TrialSignals(timed_out="agent")) == ERROR


def test_nothing_gradeable_is_error():
    # No reward, no verifier-ran evidence, no recognised exception -> error, never a
    # clean no-reward (so the runner never fails open).
    assert classify(TrialSignals()) == ERROR


def test_tables_are_disjoint():
    assert not (VERIFIER_RAN_NO_REWARD & CANNOT_JUDGE)

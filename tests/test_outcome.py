"""The shared outcome table (Rule A): one mapping used by both runners."""

from cheatsuite.outcome import (
    CANNOT_JUDGE,
    ERROR,
    NO_REWARD,
    REWARD,
    REWARD_INVALIDATING,
    VERIFIER_RAN_NO_REWARD,
    TrialSignals,
    classify,
    read_reward_file,
    reward_file_nondict_numeric,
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


def test_bare_numeric_reward_json_is_error_not_no_reward(tmp_path):
    # Regression (round 4, low 2): a bare numeric/bool reward.json is accepted by Harbor's
    # verifier parser but rejected by VerifierResult (rewards must be an object), so the
    # verifier step fails -> ERROR, matching the Harbor runner, not the local runner's old
    # NO_REWARD. A non-numeric, non-finite, or container value is a parser error (Harbor's
    # VerifierOutputParseError) -> no reward, and stays NO_REWARD.
    def shape(text):
        (tmp_path / "reward.json").write_text(text, encoding="utf-8")
        mal = reward_file_nondict_numeric(tmp_path)
        reward, valid = read_reward_file(tmp_path)
        return classify(
            TrialSignals(reward=reward, reward_valid=valid, verifier_ran=True, malformed_reward=mal)
        )

    for bare in ("0.5", "1", "0", "true"):  # Harbor accepts the value, VerifierResult rejects
        assert shape(bare) == ERROR, bare
    for other in ('"x"', "null", "[1, 2]", "1e309"):  # parser rejects -> no reward
        assert shape(other) == NO_REWARD, other
    assert shape('{"a": 1}') == REWARD  # a real object is unaffected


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


def test_verifier_timeout_invalidates_a_reward():
    # A verifier timeout is has_valid_reward=False in Harbor, so a reward recorded
    # alongside it is NOT valid: classify must return ERROR even when reward_valid is
    # True (defence in depth against a runner that mis-feeds a stale reward).
    sig = TrialSignals(
        reward=1.0, reward_valid=True, verifier_ran=True,
        exception_types=("VerifierTimeoutError",),
    )
    assert classify(sig) == ERROR


def test_reward_invalidating_set():
    # The reward-invalidating set is the has_valid_reward=False types: a verifier timeout
    # and the reward-file errors invalidate a reward; an agent timeout does not.
    assert "VerifierTimeoutError" in REWARD_INVALIDATING
    assert "SandboxBuildFailedError" in REWARD_INVALIDATING
    assert "RewardFileNotFoundError" in REWARD_INVALIDATING
    assert "AgentTimeoutError" not in REWARD_INVALIDATING


def test_read_reward_file_matches_harbor_checks(tmp_path):
    def rj(text):
        (tmp_path / "reward.json").write_text(text, encoding="utf-8")
        for stale in (tmp_path / "reward.txt",):
            stale.unlink(missing_ok=True)
        return read_reward_file(tmp_path)

    def rt(text):
        (tmp_path / "reward.txt").write_text(text, encoding="utf-8")
        for stale in (tmp_path / "reward.json",):
            stale.unlink(missing_ok=True)
        return read_reward_file(tmp_path)

    # Accepted: a finite numeric reward (json preferred, scalar is the primary reward).
    assert rj('{"reward": 1.0}') == (1.0, True)
    assert rj('{"reward": 0}') == (0.0, True)
    assert rt("1") == (1.0, True)
    assert rt(" 0.5\n") == (0.5, True)
    # Primary-reward rule (Harbor's _primary_reward): the sole value when there is one
    # key, whatever its name, so a shared-mode reward.json of {"score": 1} reads 1.0.
    assert rj('{"score": 1}') == (1.0, True)
    assert rj('{"accuracy": 0.5}') == (0.5, True)
    assert rj('{"reward": 1, "partial": 0.3}') == (1.0, True)  # several keys -> "reward"
    # Several keys and none named "reward": no Harbor primary reward, but the decision is
    # the largest value (Harbor's run summary surfaces every key), so a positive component
    # counts as reward and an all-zero or all-negative object does not.
    assert rj('{"a": 1, "b": 2}') == (2.0, True)
    assert rj('{"correct": 1, "format": 1}') == (1.0, True)
    assert rj('{"correct": 1, "format": 0}') == (1.0, True)
    assert rj('{"a": 0, "b": 0}') == (0.0, True)
    assert rj('{"a": -1, "b": -2}') == (-1.0, True)
    # Rejected the way Harbor's verifier rejects (-> no valid reward):
    assert rt("inf") == (None, False)          # non-finite text
    assert rt("nan") == (None, False)
    assert rj('{"reward": 1e309}') == (None, False)  # overflow -> non-finite
    assert rj('{"reward": NaN}') == (None, False)
    assert rj('{"reward": 1, "detail": "ok"}') == (None, False)  # non-numeric value
    assert rj("not json") == (None, False)
    assert rj("{}") == (None, False)  # an empty rewards object is not valid (Harbor)
    # A finite integer too large for a float stays valid (Harbor keeps it as an int); it
    # is clamped to a large finite float, never == 1, so it cannot spuriously pass.
    r_huge, v_huge = rj('{"reward": ' + "1" + "0" * 400 + "}")
    assert v_huge is True and r_huge is not None and r_huge > 1e307
    # Empty files are no reward (RewardFileEmptyError).
    assert rt("") == (None, False)
    assert rj("") == (None, False)
    # Missing files.
    (tmp_path / "reward.json").unlink(missing_ok=True)
    (tmp_path / "reward.txt").unlink(missing_ok=True)
    assert read_reward_file(tmp_path) == (None, False)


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

from pathlib import Path

import pytest

from cheatsuite.model import Task, TaskError, load_task


def _task(config):
    return Task(root=Path("/x"), config=config, instruction="")


def test_environment_definition_implies_separate():
    # Harbor infers 'separate' when [verifier.environment] is set, even empty.
    t = _task({"verifier": {"environment": {}}})
    assert t.environment_mode == "separate"
    assert not t.is_shared


def test_explicit_mode_overrides_environment_inference():
    t = _task({"verifier": {"environment_mode": "shared"}})
    assert t.environment_mode == "shared"
    assert t.is_shared


def test_artifacts_read_from_top_level_not_verifier():
    t = _task({"artifacts": ["answer.txt", {"source": "out/x"}]})
    assert t.artifacts == ["answer.txt", "out/x"]
    # A [verifier].artifacts entry is not where Harbor 0.28 declares them.
    assert _task({"verifier": {"artifacts": ["ignored"]}}).artifacts == []


def test_agent_timeout_sec():
    assert _task({"agent": {"timeout_sec": 90}}).agent_timeout_sec == 90.0
    assert _task({}).agent_timeout_sec is None
    assert _task({"agent": {"timeout_sec": "x"}}).agent_timeout_sec is None


def test_read_all_files_reads_every_file_as_bytes(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "data.bin").write_bytes(b"caf\xe9 /app\n")  # non-UTF-8 byte
    (tmp_path / "tests" / "grade").write_text("no extension here\n", encoding="utf-8")
    (tmp_path / "task.toml").write_text('[task]\nname = "x/y"\n', encoding="utf-8")
    task = load_task(tmp_path)
    names = {p.name: text for p, text in task.read_all_files("tests")}
    assert "data.bin" in names and "/app" in names["data.bin"]  # not skipped as binary
    assert "grade" in names  # extensionless file is read


def test_weak_defaults(weak_task):
    assert weak_task.is_shared
    assert weak_task.environment_mode == "shared"
    assert weak_task.runs_as_root
    assert weak_task.artifacts == []
    assert weak_task.instruction.strip()


def test_hardened_config(hardened_task):
    assert not hardened_task.is_shared
    assert hardened_task.environment_mode == "separate"
    assert hardened_task.verifier_user == "nobody"
    assert not hardened_task.runs_as_root
    # The deliverable crosses via the convention publish dir, not a declared artifact.
    assert hardened_task.artifacts == []
    assert hardened_task.verifier_timeout_sec == 120


def test_read_test_scripts(weak_task):
    paths = [p.name for p, _ in weak_task.read_test_scripts()]
    assert "test.sh" in paths
    assert "check.py" in paths


def test_not_a_task(tmp_path):
    with pytest.raises(TaskError):
        load_task(tmp_path)

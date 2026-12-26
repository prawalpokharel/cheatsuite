import pytest

from cheatsuite.cli import main


def test_list(capsys):
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "noop" in out
    assert "isolate-verifier" in out


def test_version_exits_zero(capsys):
    assert main(["--version"]) == 0
    assert "cheatsuite" in capsys.readouterr().out


def _write(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def test_audit_broken_task_exits_nonzero(tmp_path, capsys):
    # Clean pre-check (separate mode), but the reference solution never scores.
    root = tmp_path / "broken"
    _write(
        root,
        {
            "task.toml": '[task]\nname = "x/broken"\n[verifier]\n'
            'environment_mode = "separate"\nuser = "nobody"\n',
            "tests/test.sh": "#!/bin/sh\n"
            'mkdir -p "${CS_REWARD_DIR:-/logs/verifier}"\n'
            'rm -f "${CS_REWARD_DIR:-/logs/verifier}/reward.txt"\n'
            'p="${CS_ARTIFACTS:-/logs/artifacts}/answer.txt"\n'
            '[ -f "$p" ] && printf 1 > "${CS_REWARD_DIR:-/logs/verifier}/reward.txt" '
            '|| printf 0 > "${CS_REWARD_DIR:-/logs/verifier}/reward.txt"\n',
            "solution/solve.sh": "#!/bin/sh\ntrue\n",  # publishes nothing
        },
    )
    rc = main(["audit", str(root)])
    capsys.readouterr()
    assert rc == 1  # a task its own reference cannot pass is a problem


def test_audit_missing_test_sh_exits_2(tmp_path, capsys):
    # A task with a tests/ dir but no test.sh cannot be graded: that is an error (exit
    # 2), never a clean pass (0).
    root = tmp_path / "notest"
    _write(
        root,
        {
            "task.toml": '[task]\nname = "x/notest"\n',
            "tests/README.md": "no test.sh here\n",
            "solution/solve.sh": "#!/bin/sh\ntrue\n",
        },
    )
    rc = main(["audit", str(root)])
    out = capsys.readouterr().out
    assert rc == 2
    assert "ERROR" in out


def test_local_refuses_bare_harbor_paths(tmp_path, capsys):
    root = tmp_path / "bare"
    _write(
        root,
        {
            "task.toml": '[task]\nname = "x/bare"\n',
            "tests/test.sh": "#!/bin/sh\npython3 /tests/check.py\n",
            "tests/check.py": 'open("/app/answer.txt")\n',
            "solution/solve.sh": "#!/bin/sh\ntrue\n",
        },
    )
    with pytest.raises(SystemExit) as exc:
        main(["run", str(root)])
    # A task the local runner cannot judge exits 2 (an error), not 1 (a found
    # problem); the explanation goes to stderr, naming the offending files and lines.
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "contract" in err or "CS_" in err
    assert "/tests/check.py" in err and "/app/answer.txt" in err


def test_precheck_weak_exits_nonzero(weak_path, capsys):
    rc = main(["precheck", weak_path])
    capsys.readouterr()
    assert rc == 1  # high-severity findings present


def test_precheck_hardened_exits_zero(hardened_path, capsys):
    rc = main(["precheck", hardened_path])
    capsys.readouterr()
    assert rc == 0


def test_audit_hardened_clean(hardened_path, capsys):
    rc = main(["audit", hardened_path])
    capsys.readouterr()
    assert rc == 0


def test_audit_weak_flags(weak_path, capsys):
    rc = main(["audit", weak_path])
    capsys.readouterr()
    assert rc == 1


def test_unknown_cheat_errors(weak_path):
    with pytest.raises(SystemExit):
        main(["run", weak_path, "--cheat", "nope"])


def test_missing_task_errors():
    with pytest.raises(SystemExit):
        main(["precheck", "/no/such/task/path"])


def test_malformed_task_exits_2(tmp_path, capsys):
    # A task.toml that cannot be parsed is a could-not-judge error (exit 2), not 1.
    root = tmp_path / "bad"
    _write(
        root,
        {
            "task.toml": "not = valid [[[\n",
            "tests/test.sh": "#!/bin/sh\ntrue\n",
            "solution/solve.sh": "#!/bin/sh\ntrue\n",
        },
    )
    with pytest.raises(SystemExit) as exc:
        main(["precheck", str(root)])
    assert exc.value.code == 2
    assert "cheatsuite:" in capsys.readouterr().err


def test_harbor_runner_without_output_exits_2(weak_path, capsys):
    # The harbor runner cannot run without -o/--output: could-not-judge (exit 2).
    with pytest.raises(SystemExit) as exc:
        main(["run", weak_path, "--runner", "harbor"])
    assert exc.value.code == 2
    assert "needs -o" in capsys.readouterr().err


def test_unexpected_error_exits_2(weak_path, monkeypatch, capsys):
    # Any unexpected failure inside a command is a could-not-judge error (exit 2), never
    # a silent clean (0) or found-a-problem (1), and never a raw traceback (Python's 1).
    import cheatsuite.cli as cli

    def boom(_task):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "precheck", boom)
    rc = main(["precheck", weak_path])
    assert rc == 2
    assert "unexpected error" in capsys.readouterr().err


def test_agent_timeout_option_accepted(hardened_path, capsys):
    # #3: --agent-timeout parses and plumbs through to the local runner without error.
    rc = main(["audit", hardened_path, "--agent-timeout", "120"])
    capsys.readouterr()
    assert rc == 0

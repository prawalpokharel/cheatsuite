from cheatsuite.model import load_task
from cheatsuite.precheck import (
    _SOURCE_RE,
    _py_var_is_absolute,
    _python_is_pinned,
    _sources_env,
    precheck,
)


def test_sources_env_extra_forms_flagged():
    # #6: login shells and dotenv-loading forms source env/profile files too.
    assert _sources_env("bash -lc 'make test'")
    assert _sources_env("bash --login -c run")
    assert _sources_env("sh -l script.sh")
    assert _sources_env("BASH_ENV=/app/.env python3 check.py")
    assert _sources_env('eval "$(cat .env)"')
    assert _sources_env("export $(cat .env | xargs)")
    # Regression (round 3, low 3): the quoted '#' must not truncate the line as a comment
    # (a naive split at the first '#' dropped the .env reference and missed this form).
    assert _sources_env("export $(grep -v '^#' .env | xargs)")
    # still catches the direct forms
    assert _sources_env("cd /app && . ./env")


def test_sources_env_false_positive_in_echo_is_not_flagged():
    # #6: a '.' inside a quoted echo string is not a source command.
    assert not _sources_env('echo "step done; . next"')
    assert not _sources_env("./run.sh")
    assert not _sources_env("cat notes.txt")


def test_bare_py_var_is_not_pinned():
    # PY=python3 then "$PY" -I -S is NOT pinned (the interpreter is still bare).
    assert not _py_var_is_absolute("PY=python3\n")
    assert not _python_is_pinned('"$PY" -I -S check.py', py_absolute=False)


def test_cs_python_py_var_is_pinned():
    assert _py_var_is_absolute('PY="${CS_PYTHON:-/usr/local/bin/python3}"\n')
    assert _python_is_pinned('"$PY" -I -S check.py', py_absolute=True)


def test_weak_is_flagged(weak_task):
    findings = precheck(weak_task)
    ids = {f.id for f in findings}
    assert "shared-verifier" in ids
    assert "reachable-reference" in ids
    assert "unpinned-interpreter" in ids
    assert "writable-reward" in ids
    assert any(f.severity == "high" for f in findings)


def test_hardened_is_clean(hardened_task):
    assert precheck(hardened_task) == []


def test_source_re_matches_chained_and_block_forms():
    # #10: sourcing is not only at line start -- catch it after a separator or in a block.
    assert _SOURCE_RE.search("cd /app && . ./env")
    assert _SOURCE_RE.search("if [ -f e ]; then . ./e; fi")
    assert _SOURCE_RE.search("x=1; source ~/.profile")
    assert _SOURCE_RE.search(". ./env")  # still matches the plain line-start form
    # A relative-path execution (./script) is not sourcing and must not match.
    assert not _SOURCE_RE.search("./run.sh")
    assert not _SOURCE_RE.search("cat foo.bar")


def test_chained_source_is_flagged(tmp_path):
    root = tmp_path / "chain"
    (root / "tests").mkdir(parents=True)
    (root / "solution").mkdir(parents=True)
    (root / "task.toml").write_text('[task]\nname = "x/chain"\n', encoding="utf-8")
    (root / "tests" / "test.sh").write_text(
        "#!/bin/sh\n"
        'cd "${CS_APP:-/app}" && . ./.env\n'
        "printf 1 > \"${CS_REWARD_DIR:-/logs/verifier}/reward.txt\"\n",
        encoding="utf-8",
    )
    (root / "solution" / "solve.sh").write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
    ids = {f.id for f in precheck(load_task(root))}
    assert "sourced-profile" in ids


def test_login_shell_detection_ignores_flags_in_command():
    # #8: a -l inside a -c command string, or as an argument to a script, is NOT the
    # shell's own login flag and must not be flagged as sourcing a profile.
    from cheatsuite.precheck import _invokes_login_shell

    assert not _invokes_login_shell('sh -c "ls -la /app"')
    assert not _invokes_login_shell('bash -c "pytest -rA -l"')
    assert not _invokes_login_shell("sh run.sh -l")
    assert not _invokes_login_shell("python3 check.py")
    assert not _sources_env('bash -c "cat /app/out | grep -l done"')
    # Regression (round 2): a command separator glued to a flag (``sh -e;ls``) must not
    # leak the next command's ``l`` in as a login flag (a false positive).
    assert not _invokes_login_shell("sh -e;ls -la")
    assert not _invokes_login_shell("bash -e;curl http://example")
    # Regression (round 2): a shell behind a process wrapper is still a login shell (a
    # false negative in the dangerous direction for a defensive tool).
    assert _invokes_login_shell("sudo bash -l")
    assert _invokes_login_shell("exec bash --login")
    assert _invokes_login_shell("nohup bash -l &")
    assert _invokes_login_shell("env bash -l")
    assert _invokes_login_shell("command bash -l")
    assert _invokes_login_shell("FOO=1 bash -l")
    # ...but a wrapper running a non-shell, or a shell name as another command's argument,
    # is not a login shell.
    assert not _invokes_login_shell("sudo echo bash -l")
    assert not _invokes_login_shell("grep bash -l file")
    # genuine login shells are still detected
    assert _invokes_login_shell("bash -lc 'make'")
    assert _invokes_login_shell("/bin/sh -l")
    assert _invokes_login_shell("bash --login")
    # Regression (round 3, low 3): a login shell introduced by a keyword or started inside
    # a subshell / command substitution was missed.
    assert _invokes_login_shell("if bash -l; then :; fi")
    assert _invokes_login_shell("out=$(bash -l)")
    assert _invokes_login_shell("(bash --login)")
    # exec's own -l makes the shell it runs a login shell; su with a '-' is a login shell.
    assert _invokes_login_shell("exec -l bash")
    assert _invokes_login_shell("su - user -c 'make test'")
    assert _invokes_login_shell("su -l")
    # Regression (round 4, low 1): a short cluster containing l is a login shell even when
    # it also has c; the l must be read before the -c ends the scan.
    assert _invokes_login_shell("su -lc 'make test' user")
    assert not _invokes_login_shell("su -c 'make test' user")  # -c with no l is not login
    # Regression (round 3, low 3): two false positives.
    assert not _invokes_login_shell('echo "x; bash -l"')  # the ; and -l are quoted
    assert not _invokes_login_shell("sh -s -- -l")  # -- ends options; -l is an argument
    # Regression (round 4): a command substitution inside a double-quoted string is a real
    # command position, so a login shell started there is detected; backslash escapes are
    # honoured, so a \" no longer cuts the line early and hides the command after it.
    assert _invokes_login_shell("out=\"$(bash -l -c 'x')\"")
    assert _invokes_login_shell('echo "`bash -l`"')
    assert _invokes_login_shell('echo "a \\" # b"; bash -l')
    assert not _invokes_login_shell('echo "\\$(bash -l)"')  # escaped: a literal, not a sub
    # su without a login marker, and a -l inside su's -c command, are not login shells.
    assert not _invokes_login_shell("su user")
    assert not _invokes_login_shell("su app -c 'run -l'")
    assert _invokes_login_shell("cd /app && zsh -il")


def test_dotenv_via_env_command_is_flagged():
    # #9: `env $(cat .env) cmd` loads a dotenv file without eval/export and must be
    # flagged; a plain `env cmd` with no dotenv reference must not be.
    assert _sources_env("env $(cat .env) python3 check.py")
    assert _sources_env("env $(cat /app/.env) ./grade")
    assert not _sources_env("env python3 check.py")
    assert not _sources_env("env VAR=1 ./run")

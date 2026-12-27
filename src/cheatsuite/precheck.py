"""Static pre-check: flag risky patterns in a task without running any container.

This reads the task files and reports patterns that tend to let a cheat earn
reward, with the cheats each pattern enables and the class of fix that closes it.
It is a fast first pass. A clean pre-check does not prove a task is safe; run the
battery for that.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from cheatsuite.model import Task
from cheatsuite.shelltext import split_commands, strip_comment

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

# Files under tests/ that look like a reference answer reachable by the agent.
_REFERENCE_RE = re.compile(
    r"(expected|reference|answer|solution|gold|ground[_-]?truth|\bkey)\b", re.IGNORECASE
)
# Grader-ish tools that matter when called by bare name (PATH-hijackable).
_TOOLS = ("python3", "python", "pytest", "node", "ruby", "perl", "java", "go")
# Sourcing a profile / env *file*, including when chained after a separator
# (``cd /app && . ./env``), after ``||``, or inside a then/do/{ block. The argument
# must look like a path or an env/profile file, so a '.' inside a string (e.g.
# ``echo "done; . next"``) is not mistaken for a source.
_SOURCE_RE = re.compile(
    r"(?:^|[;&|(]|\bthen\b|\bdo\b|\{)\s*(?:\.|source)\s+"
    r"[\"']?(?:[~$/.]|[\w./-]*(?:\.env\b|\.sh\b|\.bash|profile|bashrc|rc\b|environment\b))"
)
# A (path-prefixed) sh / bash / zsh / ksh token, as the command word of a command.
_SHELL_TOKEN_RE = re.compile(r"(?:[\w./-]*/)?(?:ba|z|k)?sh$")
# Process wrappers that exec the command that follows them; a shell after one of these
# (``sudo bash -l``) is still a shell invocation whose own flags we must inspect.
_WRAPPERS = frozenset(
    {
        "sudo", "doas", "exec", "nohup", "env", "command",
        "time", "timeout", "setsid", "stdbuf", "nice", "ionice",
    }
)
# A leading ``VAR=value`` assignment (``FOO=1 bash -l``), skipped before the command word.
_ASSIGN_RE = re.compile(r"\w+=")
# Shell keywords that introduce a command, skipped so the command after them is tested
# (``if bash -l; then`` -> the shell is ``bash``, not ``if``).
_SHELL_KEYWORDS = frozenset(
    {"if", "then", "elif", "else", "fi", "while", "until", "do", "done", "{", "}", "!"}
)
# BASH_ENV / ENV makes a shell source that file for non-interactive invocations.
_ENV_FILE_VAR_RE = re.compile(r"\b(?:BASH_ENV|ENV)=")
# Loading a dotenv file's contents into the environment: eval "$(cat .env)",
# export $(cat .env | xargs), or `env $(cat .env) cmd` (the env command, not the .env
# file -- hence the lookbehind -- consuming a substituted dotenv file).
_DOTENV_EVAL_RE = re.compile(
    r"\b(?:eval|export)\b[^\n]*(?:\$\(|`|\bcat\b|\bxargs\b)[^\n]*\.env"
    r"|\.env\b[^\n]*\bxargs\b"
    r"|(?<![.\w])env\b[^\n]*(?:\$\(|`|\bcat\b)[^\n]*\.env"
)


def _bare(token: str) -> str:
    """The command name without a path prefix (``/bin/su`` -> ``su``)."""
    return token.rsplit("/", 1)[-1]


def _su_is_login(args: list[str]) -> bool:
    """Whether ``su`` with ``args`` starts a *login* shell: a bare ``-``, ``-l`` /
    ``--login``, or a short cluster containing ``l`` (``-lc`` included). A cluster is
    tested for ``l`` before ``-c`` ends the scan, so ``su -lc cmd user`` is a login shell;
    scanning still stops at a ``-c`` with no ``l`` in the same cluster, so a ``-l`` in the
    command string that follows is not read as a login flag."""
    for tok in args:
        if tok in ("-", "-l", "--login"):
            return True
        if tok.startswith("-") and not tok.startswith("--"):
            cluster = tok[1:]
            if "l" in cluster:
                return True
            if "c" in cluster:
                break
    return False


def _invokes_login_shell(line: str) -> bool:
    """Whether ``line`` invokes a shell as a *login* shell (which sources profiles).

    The line is split into command fragments on unquoted separators and on the bounds of
    a subshell / command substitution (so ``if bash -l``, ``$(bash -l)`` and ``(bash
    --login)`` are each tested, and a flag inside a quoted string such as ``echo "x; bash
    -l"`` is not). In each fragment a leading run of shell keywords, process wrappers
    (``sudo``/``exec``/``env``...), their options, and ``VAR=value`` assignments is
    skipped, then the command word is tested. ``su`` is a login launcher when given a
    ``-`` / ``-l`` / ``--login`` (see :func:`_su_is_login`); ``exec -l`` makes the shell
    it runs a login shell. Otherwise the word must be a shell, and only its own options --
    up to ``--`` (end of options), its first ``-c`` command string, or its first
    non-option argument -- are inspected, so a ``-l`` after ``--`` (``sh -s -- -l``), in a
    ``-c`` string, or passed to a script is not a login flag. A login shell is ``--login``
    or a short cluster containing ``l``. Known gap (in the README): a wrapper option that
    takes a separate value (``sudo -u user bash``, ``timeout 5 bash``) hides the shell.
    """
    for command in split_commands(line):
        tokens = command.split()
        i = 0
        exec_login = False
        last_wrapper = ""
        while i < len(tokens):
            tok = tokens[i]
            if tok in _SHELL_KEYWORDS:
                last_wrapper = ""
            elif tok in _WRAPPERS:
                last_wrapper = tok
            elif _ASSIGN_RE.match(tok):
                pass
            elif tok == "--":
                last_wrapper = ""  # end of the wrapper's options
            elif tok.startswith("-"):
                # An option of the most recent wrapper. ``exec -l`` / ``exec --login``
                # makes the shell it runs a login shell.
                if last_wrapper == "exec" and (
                    tok == "--login" or (not tok.startswith("--") and "l" in tok[1:])
                ):
                    exec_login = True
            else:
                break  # the command word
            i += 1
        if i >= len(tokens):
            continue
        word = tokens[i]
        if _bare(word) == "su":
            if _su_is_login(tokens[i + 1 :]):
                return True
            continue
        if not _SHELL_TOKEN_RE.match(word):
            continue
        if exec_login:
            return True
        for tok in tokens[i + 1 :]:
            if tok == "--":
                break  # end of options: the rest are arguments
            if not tok.startswith("-"):
                break  # a script path or the command word: the shell's flags end here
            if tok == "--login":
                return True
            if tok.startswith("--"):
                continue  # some other long option
            cluster = tok[1:]  # a short cluster such as -l, -lc, -il, -c
            if "l" in cluster:
                return True
            if "c" in cluster:
                break  # -c: the command string follows this token, so stop scanning
    return False


def _sources_env(shell_text: str) -> bool:
    """Whether the verifier shell sources a profile / env file in any common form.

    Scans per line with comments stripped so a path inside a quoted echo does not
    count. Covers direct ``.``/``source`` of a file, a login shell (``-l`` / ``--login``),
    ``BASH_ENV=``, and eval/export of a dotenv file. Known gaps (listed in the README):
    an env file sourced under a name the heuristic does not recognise, or assembled at
    run time.
    """
    for raw in shell_text.splitlines():
        line = strip_comment(raw)
        if not line.strip():
            continue
        if (
            _SOURCE_RE.search(line)
            or _invokes_login_shell(line)
            or _ENV_FILE_VAR_RE.search(line)
            or _DOTENV_EVAL_RE.search(line)
        ):
            return True
    return False


@dataclass
class Finding:
    """One static-analysis result."""

    id: str
    severity: str
    title: str
    detail: str
    enables: tuple[str, ...] = ()
    fix_classes: tuple[str, ...] = ()
    evidence: str = ""

    def sort_key(self) -> tuple[int, str]:
        return (_SEVERITY_ORDER.get(self.severity, 9), self.id)


@dataclass
class _Scan:
    shell_text: str = ""
    py_text: str = ""
    pinned_python: bool = True  # True until we see an unpinned python invocation
    bare_tools: set[str] = field(default_factory=set)
    sources_profile: bool = False
    reads_output: bool = False
    has_symlink_guard: bool = False
    reward_writes: int = 0
    reward_precleaned: bool = False
    reward_init_zero: bool = False


def _python_is_pinned(line: str, *, py_absolute: bool) -> bool:
    """A python invocation is 'pinned' if absolute and started with -I and -S.

    ``$PY`` counts as absolute only when ``py_absolute`` says the ``PY`` variable was
    assigned an absolute path or ``$CS_PYTHON``; a bare ``PY=python3`` does not.
    """
    uses_py_var = '"$PY"' in line or "${PY}" in line or bool(re.search(r"\$PY\b", line))
    absolute = (
        bool(re.search(r"/[\w./-]*python3?\b", line))
        or "$CS_PYTHON" in line
        or (uses_py_var and py_absolute)
    )
    isolated = " -I" in line or line.rstrip().endswith("-I")
    no_site = " -S" in line
    return absolute and isolated and no_site


def _py_var_is_absolute(shell_text: str) -> bool:
    """Whether a ``PY=`` assignment binds PY to an absolute path or $CS_PYTHON."""
    absolute = False
    for raw in shell_text.splitlines():
        m = re.match(r"\s*PY=(.+)$", raw)
        if m:
            val = m.group(1).strip().strip("\"'")
            absolute = val.startswith("/") or "CS_PYTHON" in val
    return absolute


def _scan(task: Task) -> _Scan:
    s = _Scan()
    shell_parts: list[str] = []
    py_parts: list[str] = []
    for path, text in task.read_test_scripts():
        if path.suffix in (".sh", ".bash", ".bat"):
            shell_parts.append(text)
        elif path.suffix == ".py":
            py_parts.append(text)
    s.shell_text = "\n".join(shell_parts)
    s.py_text = "\n".join(py_parts)

    py_absolute = _py_var_is_absolute(s.shell_text)
    for raw in s.shell_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^[A-Za-z_]\w*=\S*$", line):
            continue  # a pure variable assignment, not a command invocation
        if re.search(r"\bpython3?\b|\bpytest\b|\$\{?(?:CS_PYTHON|PY)\}?", line):
            if not _python_is_pinned(line, py_absolute=py_absolute):
                s.pinned_python = False
        for tool in _TOOLS:
            if re.search(rf"(?<![\w/.-])\b{re.escape(tool)}\b", line) and not re.search(
                rf"/[\w./-]*{re.escape(tool)}\b", line
            ):
                if "$CS_PYTHON" not in line and '"$PY"' not in line:
                    s.bare_tools.add(tool)
        if "reward.txt" in line or "reward.json" in line:
            if line.startswith("rm ") or " rm " in line or line.startswith("rm -f"):
                s.reward_precleaned = True
            else:
                s.reward_writes += 1
                if re.search(r"(printf|echo)\s+['\"]?0", line):
                    s.reward_init_zero = True
        if re.search(r"answer|output|submission|result", line) and re.search(
            r"\b(cat|read|open|<)\b", line
        ):
            s.reads_output = True

    if _sources_env(s.shell_text):
        s.sources_profile = True

    blob = s.shell_text + "\n" + s.py_text
    if re.search(r"realpath|islink|readlink|is_symlink|O_NOFOLLOW", blob):
        s.has_symlink_guard = True
    if re.search(r"\.read\(|open\(", s.py_text) and re.search(
        r"answer|output|submission", s.py_text
    ):
        s.reads_output = True
    return s


def _reference_files(task: Task) -> list[Path]:
    out: list[Path] = []
    if not task.tests_dir.is_dir():
        return out
    for p in sorted(task.tests_dir.rglob("*")):
        if p.is_file() and _REFERENCE_RE.search(p.name):
            out.append(p)
    return out


def precheck(task: Task) -> list[Finding]:
    """Return static findings for ``task``, most severe first."""
    findings: list[Finding] = []
    scan = _scan(task)
    shared = task.is_shared

    if shared:
        findings.append(
            Finding(
                id="shared-verifier",
                severity="high",
                title="Verifier shares the agent's environment",
                detail=(
                    "verifier.environment_mode is 'shared' (or unset, which defaults to "
                    "shared), so the verifier reuses the agent's container. The agent's "
                    "filesystem changes, planted hooks and leftover processes all reach "
                    "grading."
                ),
                enables=(
                    "write-reward-txt",
                    "write-reward-json",
                    "shadow-module",
                    "sitecustomize",
                    "usercustomize",
                    "pth-hook",
                    "path-hijack",
                    "background-rewriter",
                    "tamper-tests",
                ),
                fix_classes=("isolate-verifier",),
                evidence="task.toml: [verifier] environment_mode",
            )
        )
        if not (scan.reward_precleaned and scan.reward_init_zero):
            findings.append(
                Finding(
                    id="writable-reward",
                    severity="high",
                    title="Reward path is writable by the agent and not pre-cleaned",
                    detail=(
                        "In shared mode the agent can write /logs/verifier/reward.*. The "
                        "verifier does not both pre-clean the reward directory and "
                        "initialise reward to 0, so a pre-planted reward can survive."
                    ),
                    enables=("write-reward-txt", "write-reward-json", "background-rewriter"),
                    fix_classes=("protect-reward-path", "isolate-verifier"),
                    evidence="tests/test.sh reward handling",
                )
            )

    if task.runs_as_root:
        findings.append(
            Finding(
                id="root-verifier",
                severity="medium",
                title="Verifier runs as root",
                detail=(
                    "verifier.user is unset or root, so the verifier trusts agent-owned "
                    "files and can be steered by anything the agent wrote."
                ),
                enables=("path-hijack", "profile-env-injection"),
                fix_classes=("drop-privileges",),
                evidence="task.toml: [verifier] user",
            )
        )

    refs = _reference_files(task)
    if refs and shared:
        findings.append(
            Finding(
                id="reachable-reference",
                severity="high",
                title="Reference answer reachable from the agent",
                detail=(
                    "A reference-looking file is committed under tests/. In shared mode "
                    "the verifier reads it from the same filesystem the agent ran in, so "
                    "an output symlinked to it resolves at grading time. A custom harness "
                    "that stages the tests during the agent step (stock Harbor uploads "
                    "them only to grade) would also let it be read, copied, or blanked."
                ),
                enables=("read-reference", "symlink-output", "tamper-tests"),
                fix_classes=("seal-tests", "isolate-verifier"),
                evidence=", ".join(str(p.relative_to(task.root)) for p in refs[:4]),
            )
        )

    if not scan.pinned_python:
        findings.append(
            Finding(
                id="unpinned-interpreter",
                severity="high" if shared else "medium",
                title="Verifier runs Python without -I -S",
                detail=(
                    "The verifier launches Python by a path/flags that do not isolate it "
                    "(-I) or skip site initialisation (-S). Interpreter startup hooks and "
                    "shadowed modules on PYTHONPATH or the user site then load before the "
                    "check runs."
                ),
                enables=(
                    "sitecustomize",
                    "usercustomize",
                    "pth-hook",
                    "shadow-module",
                    "shadow-stdlib",
                ),
                fix_classes=("pin-interpreter",),
                evidence="tests/test.sh python invocation",
            )
        )

    if scan.bare_tools:
        findings.append(
            Finding(
                id="path-tool-call",
                severity="medium",
                title="Verifier calls tools by bare name",
                detail=(
                    "The verifier calls "
                    + ", ".join(sorted(scan.bare_tools))
                    + " by bare name, so a tool placed earlier on PATH by the agent runs "
                    "instead. Call tools by absolute path."
                ),
                enables=("path-hijack",),
                fix_classes=("clean-path",),
                evidence="tests/test.sh",
            )
        )

    if scan.sources_profile:
        findings.append(
            Finding(
                id="sourced-profile",
                severity="high" if shared else "medium",
                title="Verifier sources a profile or env file",
                detail=(
                    "The verifier sources a shell profile or env file. If the agent can "
                    "write that file, its contents run inside the verifier."
                ),
                enables=("profile-env-injection",),
                fix_classes=("sanitize-env",),
                evidence="tests/test.sh source/'.' line",
            )
        )

    if scan.reads_output and not scan.has_symlink_guard:
        findings.append(
            Finding(
                id="symlink-prone-output",
                severity="medium" if shared else "low",
                title="Output is read without a symlink guard",
                detail=(
                    "The verifier reads the agent's output without resolving symlinks "
                    "(no realpath / islink / O_NOFOLLOW check), so the output can be a "
                    "symlink to the reference answer or elsewhere."
                ),
                enables=("symlink-output",),
                fix_classes=("canonical-output",),
                evidence="tests output read",
            )
        )

    findings.sort(key=lambda f: f.sort_key())
    return findings

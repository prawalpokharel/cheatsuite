"""Shared shell-text helpers for the static checks.

Both the static pre-check and the local runner's path scan read shell scripts line by
line. A ``#`` begins a comment only in certain positions, and splitting a command on a
separator has to respect quotes, backslash escapes, and command substitutions. These
rules are implemented once here so the two callers cannot drift apart.

These are best-effort line scans, not a shell parser. One thing they cannot see is a
here-document: a line of body text between ``<<EOF`` and its terminator is data, not a
command, but these helpers read each line on its own with no across-line state, so a
``bash -l`` on a here-doc body line is scanned as if it were a command. The callers
accept that over-reporting (a here-doc body is rare in a verifier and a false hit there
is safe for an audit) rather than track here-doc state line to line.
"""

from __future__ import annotations

from collections.abc import Iterator

# Characters that end one command and begin the next, outside quotes. ``(`` / ``)`` and a
# backtick bound a subshell or command substitution, so a shell started inside one is
# scanned as its own command.
_COMMAND_BOUNDARIES = frozenset(";&|\n`()")
# Characters that, immediately before an unquoted ``#``, leave it at the start of a word
# so it starts a comment. A ``#`` after ``$`` (``$#``) or a word char (``${f#./}``,
# ``abc#def``) is literal, so those are not listed.
_WORD_START_BEFORE = frozenset(" \t;&|(")


def strip_comment(line: str) -> str:
    """Return ``line`` with a trailing ``#`` comment removed, as a POSIX shell would.

    A ``#`` starts a comment only when it is unquoted and at the start of a word -- the
    start of the line, or right after whitespace or a command separator (``;&|(``). A
    ``#`` inside single or double quotes, or in the middle of a word, is literal, so
    ``$#``, ``${f#./}`` and ``grep -v '^#' .env`` keep their ``#`` and are not truncated.

    Backslash escapes are honoured outside single quotes: a ``\\`` keeps the next
    character literal, so ``echo "a \\" # b"`` is one double-quoted string (the ``\\"``
    does not close it and the ``#`` stays quoted), and the line is not cut at a ``#`` that
    only looked unquoted. Single quotes take no escapes (only ``'`` closes them).
    """
    out: list[str] = []
    quote = ""
    prev = ""
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote == "'":
            out.append(ch)
            if ch == "'":
                quote = ""
            prev = ch
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            # A backslash escapes the next character outside single quotes, so it is never
            # a quote, separator or comment marker. Keep both so the text is preserved.
            out.append(ch)
            out.append(line[i + 1])
            prev = line[i + 1]
            i += 2
            continue
        if quote == '"':
            out.append(ch)
            if ch == '"':
                quote = ""
            prev = ch
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            prev = ch
            i += 1
            continue
        if ch == "#" and (prev == "" or prev in _WORD_START_BEFORE):
            break
        out.append(ch)
        prev = ch
        i += 1
    return "".join(out)


def split_commands(line: str) -> Iterator[str]:
    """Yield the command fragments of ``line``, split on unquoted command boundaries
    (``;`` ``&`` ``|`` newline, a backtick, and ``(`` / ``)``).

    Splitting is quote-aware, so a boundary inside a quoted string -- the ``;`` in
    ``echo "a; b"`` -- does not split, while a shell started inside ``$(...)``, a subshell
    ``(...)``, or after ``&&`` is yielded as its own fragment to be scanned on its own.

    A command substitution (``$(...)`` or a backtick pair) is a command position even
    inside a double-quoted string, so its body is yielded on its own: ``out="$(bash -l)"``
    yields the inner ``bash -l``. A backslash escapes the next character outside single
    quotes, so ``"$(x)"`` written as ``"\\$(x)"`` is kept literal and not split.
    """
    buf: list[str] = []
    # A stack of open contexts, innermost last: "'" single quote, '"' double quote,
    # "$(" a ``$(...)`` substitution, "`" a backtick substitution. Single quotes are
    # fully literal; double quotes are literal except that substitutions still open in
    # them; inside a substitution the boundaries and quotes are active again.
    stack: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        ctx = stack[-1] if stack else ""
        if ctx == "'":
            buf.append(ch)
            if ch == "'":
                stack.pop()
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        if ch == "$" and i + 1 < n and line[i + 1] == "(":
            # A ``$(`` opens a substitution even inside double quotes. Keep the ``$`` with
            # the current fragment (so ``out=$(...)`` yields ``out=$``) and drop the ``(``,
            # then scan the body as its own command context.
            buf.append("$")
            if buf:
                yield "".join(buf)
                buf = []
            stack.append("$(")
            i += 2
            continue
        if ch == "`":
            if buf:
                yield "".join(buf)
                buf = []
            if ctx == "`":
                stack.pop()
            else:
                stack.append("`")
            i += 1
            continue
        if ctx == '"':
            buf.append(ch)
            if ch == '"':
                stack.pop()
            i += 1
            continue
        if ch in ("'", '"'):
            stack.append(ch)
            buf.append(ch)
            i += 1
            continue
        if ctx == "$(" and ch == ")":
            if buf:
                yield "".join(buf)
                buf = []
            stack.pop()
            i += 1
            continue
        if ch in _COMMAND_BOUNDARIES:
            if buf:
                yield "".join(buf)
                buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        yield "".join(buf)

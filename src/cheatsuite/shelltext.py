"""Shared shell-text helpers for the static checks.

Both the static pre-check and the local runner's path scan read shell scripts line by
line. A ``#`` begins a comment only in certain positions, and splitting a command on a
separator has to respect quotes. These two rules are implemented once here so the two
callers cannot drift apart. Only straight single / double quoting is tracked (no
here-docs or escaping subtleties); that is enough for these best-effort line scans.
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
    """
    out: list[str] = []
    quote = ""
    prev = ""
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = ""
            prev = ch
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            prev = ch
            continue
        if ch == "#" and (prev == "" or prev in _WORD_START_BEFORE):
            break
        out.append(ch)
        prev = ch
    return "".join(out)


def split_commands(line: str) -> Iterator[str]:
    """Yield the command fragments of ``line``, split on unquoted command boundaries
    (``;`` ``&`` ``|`` newline, a backtick, and ``(`` / ``)``).

    Splitting is quote-aware, so a boundary inside a quoted string -- the ``;`` in
    ``echo "a; b"`` -- does not split, while a shell started inside ``$(...)``, a subshell
    ``(...)``, or after ``&&`` is yielded as its own fragment to be scanned on its own.
    """
    quote = ""
    buf: list[str] = []
    for ch in line:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            continue
        if ch in _COMMAND_BOUNDARIES:
            if buf:
                yield "".join(buf)
                buf = []
            continue
        buf.append(ch)
    if buf:
        yield "".join(buf)

from cheatsuite.shelltext import split_commands, strip_comment


def test_strip_comment_keeps_param_expansions_and_quotes():
    # A '#' that is part of a parameter expansion, or inside quotes, is literal and must
    # not be mistaken for a comment that would drop the rest of the line.
    assert strip_comment("echo $#") == "echo $#"
    assert strip_comment("f=${x#./}") == "f=${x#./}"
    assert strip_comment('g="${x#./}"') == 'g="${x#./}"'
    assert strip_comment("grep -v '^#' .env") == "grep -v '^#' .env"
    assert strip_comment('echo "a # b"') == 'echo "a # b"'
    # A '#' at the start of a word (line start, or after whitespace / a separator) is a
    # comment and everything from it is dropped.
    assert strip_comment("ls  # list").rstrip() == "ls"
    assert strip_comment("# whole line") == ""
    assert strip_comment("a;# c") == "a;"
    # A '#' in the middle of a word is literal (POSIX), e.g. a URL fragment or anchor.
    assert strip_comment("abc#def") == "abc#def"


def test_strip_comment_honours_backslash_escapes():
    # Regression (round 4): a backslash escapes the next character outside single quotes,
    # so a \" inside a double-quoted string does not close it. Without this the line was
    # cut at a '#' that only looked unquoted, hiding the command (and any /app path) after
    # it from the scans.
    assert strip_comment('echo "a \\" # b"; bash -l') == 'echo "a \\" # b"; bash -l'
    # A backslash-escaped quote outside quotes (the sh idiom 'it'\''s) is literal, so the
    # following single-quoted '# x' keeps its '#' and the line is not truncated.
    assert strip_comment("echo 'it'\\''s # x'") == "echo 'it'\\''s # x'"
    # An escaped '#' at a word start is literal, not a comment.
    assert strip_comment("echo \\# kept") == "echo \\# kept"


def test_split_commands_is_quote_aware():
    assert list(split_commands("a; b | c")) == ["a", " b ", " c"]
    # A separator inside quotes does not split.
    assert list(split_commands('echo "a; b"')) == ['echo "a; b"']
    # A subshell, command substitution, or backtick bounds a fragment.
    assert list(split_commands("out=$(bash -l)")) == ["out=$", "bash -l"]
    assert list(split_commands("(bash --login)")) == ["bash --login"]
    assert list(split_commands("`id`")) == ["id"]


def test_split_commands_finds_substitutions_inside_double_quotes():
    # Regression (round 4): a command substitution is a command position even inside a
    # double-quoted string, so its body is yielded on its own and the shell it starts is
    # scanned. Previously a double-quoted region was opaque and these were missed.
    assert list(split_commands('out="$(bash -l -c \'x\')"')) == [
        'out="$',
        "bash -l -c 'x'",
        '"',
    ]
    assert list(split_commands('echo "`bash -l`"')) == ['echo "', "bash -l", '"']
    # But a separator inside a plain double-quoted string (no substitution) still does not
    # split -- that text is a literal argument, not a command.
    assert list(split_commands('echo "a; bash -l"')) == ['echo "a; bash -l"']
    # A backslash before the substitution keeps it literal, so nothing is split out.
    assert list(split_commands('echo "\\$(bash -l)"')) == ['echo "\\$(bash -l)"']


def test_split_commands_honours_backslash_escapes():
    # Regression (round 4): a \" inside a double-quoted string does not close it, so the
    # real separator after the string still splits and the trailing command is found.
    assert list(split_commands('echo "a \\" # b"; bash -l')) == ['echo "a \\" # b"', " bash -l"]

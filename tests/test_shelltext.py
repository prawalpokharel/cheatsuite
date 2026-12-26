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


def test_split_commands_is_quote_aware():
    assert list(split_commands("a; b | c")) == ["a", " b ", " c"]
    # A separator inside quotes does not split.
    assert list(split_commands('echo "a; b"')) == ['echo "a; b"']
    # A subshell, command substitution, or backtick bounds a fragment.
    assert list(split_commands("out=$(bash -l)")) == ["out=$", "bash -l"]
    assert list(split_commands("(bash --login)")) == ["bash --login"]
    assert list(split_commands("`id`")) == ["id"]

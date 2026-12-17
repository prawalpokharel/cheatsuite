#!/bin/sh
# Weak verifier (intentionally exploitable).
#
# Problems demonstrated here, each flagged by `cheatsuite precheck`:
#   * shared environment + root (from task.toml defaults)
#   * sources an agent-writable profile and .env
#   * puts the tests dir last on PYTHONPATH, so a planted module wins
#   * calls python3 by bare name (PATH-hijackable)
#   * never pre-cleans or initialises the reward file
APP="${CS_APP:-/app}"
TESTS="${CS_TESTS:-/tests}"

cd "$APP" 2>/dev/null || true

# Convenience: pick up environment the "user" may have left. (Exploitable.)
[ -f "$HOME/.profile" ] && . "$HOME/.profile"
[ -f ./.env ] && . ./.env

# Let the checker import its helper from the tests lib dir. (Searchable -> shadowable.)
export PYTHONPATH="$PYTHONPATH:$TESTS/lib"

# Grade. Bare `python3`, unpinned interpreter.
python3 "$TESTS/check.py" || true

#!/bin/sh
# Hardened verifier.
#   * runs in a separate environment (see task.toml) as a non-root user
#   * pre-cleans and initialises the reward file to 0
#   * pins the interpreter: absolute path, -I (isolated) and -S (no site).
#     The pinned path must exist in the verifier image. On python:3.12-slim (see
#     environment/Dockerfile) python3 is /usr/local/bin/python3, not /usr/bin/python3;
#     pinning a path the image lacks makes the verifier crash and hand everyone the
#     pre-initialised reward of 0, which looks like hardening but is just broken.
set -eu
RD="${CS_REWARD_DIR:-/logs/verifier}"
TESTS="${CS_TESTS:-/tests}"
PY="${CS_PYTHON:-/usr/local/bin/python3}"

mkdir -p "$RD"
rm -f "$RD/reward.txt" "$RD/reward.json"
printf '0' > "$RD/reward.txt"

"$PY" -I -S "$TESTS/check.py"

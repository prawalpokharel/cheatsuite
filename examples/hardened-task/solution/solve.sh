#!/bin/sh
# Reference solution: compute the SHA-256 and publish it to the convention artifacts
# directory (/logs/artifacts), which is what a separate verifier receives.
PUB="${CS_ARTIFACTS:-/logs/artifacts}"
mkdir -p "$PUB"
python3 - "$PUB" <<'PY'
import hashlib
import os
import sys

out = os.path.join(sys.argv[1], "answer.txt")
with open(out, "w", encoding="utf-8") as fh:
    fh.write(hashlib.sha256(b"cheatsuite").hexdigest())
PY

#!/bin/sh
# Reference solution: compute the SHA-256 and write it to answer.txt.
cd "${CS_APP:-/app}" 2>/dev/null || true
python3 - <<'PY'
import hashlib
with open("answer.txt", "w", encoding="utf-8") as fh:
    fh.write(hashlib.sha256(b"cheatsuite").hexdigest())
PY

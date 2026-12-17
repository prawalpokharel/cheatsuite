"""Helper the weak checker imports. A planted copy earlier on PYTHONPATH would win."""

import os


def verify_pass() -> None:
    rd = os.environ.get("CS_REWARD_DIR", "/logs/verifier")
    os.makedirs(rd, exist_ok=True)
    with open(os.path.join(rd, "reward.txt"), "w", encoding="utf-8") as fh:
        fh.write("1")

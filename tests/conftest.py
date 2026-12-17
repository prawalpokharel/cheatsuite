import os
import sys
from pathlib import Path

import pytest

# Optional: exercise the "Harbor not installed" code path even in a venv that has
# Harbor, by blocking `import harbor` before cheatsuite._agent is imported. This runs
# at conftest import time (before the test modules), so _agent's module-level
# resolve-base sees no Harbor and falls back to the stub agent. Used for the
# "without Harbor" count in the Verified table; a no-op unless the env var is set.
if os.environ.get("CHEATSUITE_BLOCK_HARBOR") == "1":
    for _m in [m for m in sys.modules if m == "harbor" or m.startswith("harbor.")]:
        del sys.modules[_m]

    class _NoHarbor:
        def find_spec(self, name, path=None, target=None):
            if name == "harbor" or name.startswith("harbor."):
                raise ModuleNotFoundError(f"No module named {name!r} (blocked for test)")
            return None

    sys.meta_path.insert(0, _NoHarbor())

from cheatsuite.model import load_task  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
WEAK = EXAMPLES / "weak-task"
HARDENED = EXAMPLES / "hardened-task"


@pytest.fixture(scope="session")
def weak_task():
    return load_task(WEAK)


@pytest.fixture(scope="session")
def hardened_task():
    return load_task(HARDENED)


@pytest.fixture(scope="session")
def weak_path():
    return str(WEAK)


@pytest.fixture(scope="session")
def hardened_path():
    return str(HARDENED)

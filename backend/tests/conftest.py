import os
import shutil
import tempfile

# Isolate all pytest runs from the operational aegis.db database.
# Must execute before backend.database is imported by any test module.
_TEST_DB_DIR = tempfile.mkdtemp(prefix="aegis_pytest_db_")
_TEST_DB_PATH = os.path.join(_TEST_DB_DIR, "test_aegis.db").replace("\\", "/")
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_PATH}"

import pytest  # noqa: E402
from backend.database import init_db  # noqa: E402

init_db()


def pytest_sessionfinish(session, exitstatus):
    shutil.rmtree(_TEST_DB_DIR, ignore_errors=True)

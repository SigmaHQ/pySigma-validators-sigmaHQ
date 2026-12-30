import shutil
import tempfile
from pathlib import Path

import pytest

_MITRE_TEST_CACHE_DIR: Path | None = None


def pytest_configure(config):
    global _MITRE_TEST_CACHE_DIR
    tools_dir = Path(__file__).resolve().parent.parent / "tools"

    from sigma.data import mitre_attack

    from sigma.validators.sigmahq.data import (
        data_filename,
        data_taxonomy,
        data_windows_eventid,
        data_windows_provider,
    )

    data_windows_eventid.set_url(str(tools_dir / "sigmahq_windows_eventid.json"))
    data_windows_provider.set_url(str(tools_dir / "sigmahq_windows_provider.json"))
    data_filename.set_url(str(tools_dir / "sigmahq_filename.json"))
    data_taxonomy.set_url(str(tools_dir / "sigmahq_taxonomy.json"))

    mitre_fixture = tools_dir / "mitre_attack_enterprise.json"
    if not mitre_fixture.is_file():
        raise pytest.UsageError(f"Missing MITRE ATT&CK test fixture: {mitre_fixture}")
    # Use an isolated cache directory so the test run neither wipes the user's
    # MITRE ATT&CK cache nor stores the fixture under the URL-agnostic cache key.
    _MITRE_TEST_CACHE_DIR = Path(tempfile.mkdtemp(prefix="pysigma-mitre-test-"))
    mitre_attack.set_cache_dir(str(_MITRE_TEST_CACHE_DIR))
    mitre_attack.set_url(str(mitre_fixture))


def pytest_unconfigure(config):
    global _MITRE_TEST_CACHE_DIR
    if _MITRE_TEST_CACHE_DIR is None:
        return
    from sigma.data import mitre_attack

    # Close the cache handle before removing the directory (required on Windows).
    mitre_attack.set_cache_dir(str(_MITRE_TEST_CACHE_DIR))
    shutil.rmtree(_MITRE_TEST_CACHE_DIR, ignore_errors=True)
    _MITRE_TEST_CACHE_DIR = None

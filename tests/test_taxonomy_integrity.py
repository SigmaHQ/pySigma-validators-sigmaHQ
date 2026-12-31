import json
from pathlib import Path

import pytest

TAXONOMY_PATH = Path(__file__).resolve().parent.parent / "tools" / "sigmahq_taxonomy.json"
# `redundant` marks fields already covered by the logsource; it intentionally
# mirrors entries in native/custom, so it is excluded from duplicate checks.
DUPLICATE_ARRAYS = ("native", "custom")


def taxonomy_duplicate_cases():
    """Exact field names repeated within a logsource (native + custom combined).

    Field names are case-sensitive: ``Image`` and ``image`` are two distinct
    valid names and are not flagged. An exact spelling repeated — within one
    array or across native/custom — turns the CI red.
    """
    taxonomy = json.loads(TAXONOMY_PATH.read_text())
    cases = []
    for entry_key, entry in taxonomy.get("taxonomy", {}).items():
        first_seen = {}
        for array_name in DUPLICATE_ARRAYS:
            for field in entry.get("field", {}).get(array_name, []):
                if field in first_seen:
                    cases.append((entry_key, array_name, first_seen[field], field))
                else:
                    first_seen[field] = array_name
    return cases


DUPLICATE_CASES = taxonomy_duplicate_cases()


def test_taxonomy_has_no_duplicates(pytestconfig):
    __tracebackhide__ = True
    if not DUPLICATE_CASES:
        return
    summary = f"{len(DUPLICATE_CASES)} duplicate field(s) found in taxonomy."
    if pytestconfig.getoption("verbose") > 0:
        detail = "\n".join(
            f"  [{entry}] '{field}' in {arr} (also in {first})"
            for entry, arr, first, field in DUPLICATE_CASES
        )
        pytest.fail(f"{summary}\n{detail}")
    else:
        brief = "\n".join(f"  '{field}' in [{entry}]" for entry, _, _, field in DUPLICATE_CASES)
        pytest.fail(f"{summary} Run with -v for details.\n{brief}")

import json
from pathlib import Path

import pytest

TAXONOMY_PATH = Path(__file__).resolve().parent.parent / "tools" / "sigmahq_taxonomy.json"
FIELD_ARRAYS = ("native", "custom", "redundant")


def taxonomy_duplicate_cases():
    taxonomy = json.loads(TAXONOMY_PATH.read_text())
    cases = []
    for entry_key, entry in taxonomy.get("taxonomy", {}).items():
        for array_name in FIELD_ARRAYS:
            fields = entry.get("field", {}).get(array_name, [])
            seen = set()
            for field in fields:
                if field in seen:
                    cases.append((entry_key, array_name, field))
                seen.add(field)
    return cases


DUPLICATE_CASES = taxonomy_duplicate_cases()


def test_taxonomy_has_no_duplicates(pytestconfig):
    __tracebackhide__ = True
    if not DUPLICATE_CASES:
        return
    summary = f"{len(DUPLICATE_CASES)} duplicate field(s) found in taxonomy."
    if pytestconfig.getoption("verbose") > 0:
        detail = "\n".join(
            f"  [{entry}] {arr}: '{field}'"
            for entry, arr, field in DUPLICATE_CASES
        )
        pytest.fail(f"{summary}\n{detail}")
    else:
        brief = "\n".join(
            f"  '{field}' in [{entry}]"
            for entry, _, field in DUPLICATE_CASES
        )
        pytest.fail(f"{summary} Run with -v for details.\n{brief}")

# Contributing

## How to update the validator data

The validators rely on the JSON files located in the `tools/` directory.

- `sigmahq_taxonomy.json` - Sigma taxonomy data
- `sigmahq_filename.json` - Sigma rule filename prefix patterns
- `sigmahq_windows_eventid.json` - Windows event ID categories
- `sigmahq_windows_provider.json` - Windows provider names
- `mitre_attack_enterprise.json` - trimmed MITRE ATT&CK Enterprise STIX test fixture
  (see below)

These files are validated against JSON schemas in `json-schema/`. After updating
any JSON file, run the schema validation:

```bash
poetry run check-jsonschema \
    --schemafile ./json-schema/schema_sigmahq_taxonomy.json \
    ./tools/sigmahq_taxonomy.json
poetry run check-jsonschema \
    --schemafile ./json-schema/schema_sigmahq_filename.json \
    ./tools/sigmahq_filename.json
poetry run check-jsonschema \
    --schemafile ./json-schema/schema_sigmahq_windows_eventid.json \
    ./tools/sigmahq_windows_eventid.json
poetry run check-jsonschema \
    --schemafile ./json-schema/schema_sigmahq_windows_provider.json \
    ./tools/sigmahq_windows_provider.json
```

### MITRE ATT&CK fixture

`tools/mitre_attack_enterprise.json` is a trimmed extract of the MITRE ATT&CK
Enterprise STIX collection (Enterprise ATT&CK v20.1, snapshot modified
2026-11-05) from
<https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack.json>.
It only keeps the `x-mitre-collection` object, the `x-mitre-tactic` objects and
the `attack-pattern` objects needed by the tests (`T1027.004`, `T1027.005`),
reduced to the fields read by `sigma.data.mitre_attack`.

The test suite loads it through `sigma.data.mitre_attack.set_url()` with an
isolated cache directory (see `tests/conftest.py`), so it does not depend on
network access or on pySigma's MITRE ATT&CK cache. `tests/test_mitre_attack_fixture.py`
checks the fixture structure and version and that it loads without network.

To refresh the fixture, run:

```bash
poetry run python tools/update_mitre_attack_fixture.py
# optionally add techniques needed by new tests:
poetry run python tools/update_mitre_attack_fixture.py \
    --techniques T1027.004 T1027.005 T1059
```

The script can also take a local snapshot with
`--url /path/to/enterprise-attack.json`.

ATT&CK® is a registered trademark of The MITRE Corporation. The ATT&CK data is
© 2026 The MITRE Corporation and is reproduced with its permission; the full
license text is in `tools/mitre_attack_enterprise.LICENSE.txt`.

## Markdown lint

The Markdown files are checked with [markdownlint-cli2](https://github.com/igorshubovych/markdownlint-cli2),
with the settings of `.markdownlint.yaml` at the repository root. Run this check
before opening a pull request that changes documentation:

```bash
npx --yes markdownlint-cli2 "*.md" "docs/**/*.md"
```

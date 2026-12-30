# CHANGELOG

## 2026-12-30 - v0.40.0

- Add `SigmahqRelatedIdExistenceValidator` in
  `sigma/validators/sigmahq/related.py` (issue `SigmahqRelatedIdExistenceIssue`,
  `MEDIUM`) to check that `related.id` references exist in the known SigmaHQ
  corpus. The index is corpus-aware: it can be configured via `known_ids`,
  `index_path`, or `corpus_paths`; when unconfigured it auto-discovers SigmaHQ
  repositories from the validated rules' `rule.source.path` and indexes `rules*`,
  `deprecated`, and `unsupported` (including `deprecated/deprecated.json`). The
  auto-discovered index is the union of every repository root seen, so rules from
  several checkouts are all validated and one undiscoverable rule does not
  disable the check for the others. When no usable index can be resolved — or an
  explicitly configured source resolves to an empty index — the check is skipped
  with a one-time warning, to avoid false positives outside a corpus context
  (`known_ids=[]` remains an explicitly empty authoritative set that reports
  every related id).
- Robustness: index `id:` scanning accepts optional quotes and trailing inline
  comments on the `id:` line, indexes every top-level `id:` of multi-document
  YAML files, extracts ids recursively from index manifests, skips corpus files
  that are neither YAML nor JSON with a warning, warns on manifest load failures,
  and tolerates unreadable directories and malformed source paths during
  repository discovery.
- **Impact:** the validator auto-registers, so SigmaHQ's `sigma check` CI
  (`- all`) will report the dangling `related.id` references that already
  exist in the corpus (measured: 25 references across 21 files on master)
  and fail `--fail-on-issues` until they are fixed or excluded via
  `tests/sigma_cli_conf.yml`.
- Add `SigmahqReferencesAlphabeticalOrderValidator` in
  `sigma/validators/sigmahq/references.py` (`sigmahq_references_alphabetical_order`,
  `LOW`) to check that `references` are sorted alphabetically (case-insensitive);
  the issue reports the expected order.
- Add `SigmahqTagsAlphabeticalOrderValidator` in
  `sigma/validators/sigmahq/tags.py` (`sigmahq_tags_alphabetical_order`, `LOW`)
  to check that `tags` are sorted by namespace, then name (case-insensitive,
  two-level alphabetical order); the issue reports the expected order.
- Test suite: replace the MITRE ATT&CK download with a trimmed local STIX
  fixture (`tools/mitre_attack_enterprise.json`, Enterprise ATT&CK v20.1,
  18 objects, ~7 KB; refresh with `tools/update_mitre_attack_fixture.py`;
  provenance and license in `CONTRIBUTING.md` /
  `tools/mitre_attack_enterprise.LICENSE.txt`). Tests load it via
  `sigma.data.mitre_attack.set_url()` with an isolated cache directory, making
  the pytest suite independent of MITRE data downloads and 504 errors.
- **Impact:** both alphabetical-order validators auto-register, so SigmaHQ's
  `sigma check` CI (`- all`) will report existing rules until the corpus is
  sorted or the validators are excluded via `tests/sigma_cli_conf.yml`
  (`-sigmahq_references_alphabetical_order`,
  `-sigmahq_tags_alphabetical_order`). Measured on SigmaHQ/sigma master
  `7421f5e4f` (3807 `rules*` rules): `sigmahq_references_alphabetical_order`
  flags 1440 rules (37.8%) and `sigmahq_tags_alphabetical_order` flags 1356
  rules (35.6%).
- Add Windows path validators (`sigma/validators/sigmahq/windows.py`, `HIGH`):
  - `SigmahqWindowsPathNotAbsoluteValidator` (`sigmahq_windows_path_not_absolute`):
    exact match on a path field with a value that is not an absolute path
  - `SigmahqWindowsPathFolderValidator` (`sigmahq_windows_path_folder`): exact
    match on a path field with a value ending in a path separator
  - `SigmahqWindowsPathStartswithValidator` (`sigmahq_windows_path_startswith`):
    `|startswith` on a path field with a value that cannot start a path
  - `SigmahqWindowsCommandLineWhitespaceValidator`
    (`sigmahq_windows_command_line_whitespace`): exact match on
    `CommandLine`/`ParentCommandLine` with leading or trailing whitespace
  - `SigmahqWindowsOriginalFileNamePathValidator`
    (`sigmahq_windows_original_file_name_path`): `OriginalFileName` value
    containing a path separator
- **Impact:** the Windows path validators auto-register, but on SigmaHQ/sigma
  master `7421f5e4f` `sigma check ... rules*` reports 0 issues across 3807
  rules; 13 issues across 3 rules are only in `deprecated/` and `unsupported/`
  (outside the `rules*` CI scope). They can be excluded via
  `tests/sigma_cli_conf.yml` (`-sigmahq_windows_path_not_absolute`,
  `-sigmahq_windows_path_folder`, `-sigmahq_windows_path_startswith`,
  `-sigmahq_windows_command_line_whitespace`,
  `-sigmahq_windows_original_file_name_path`).

## 2026-11-07 - v0.30.0

- **Breaking:** require pySigma 2.x (`pysigma >=2.0.0,<3.0.0`)
- **Breaking:** drop Python 3.10 support; require `>=3.11,<4.0` (matches pySigma 2.x)
- Replace the `diskcache` dependency with `diskcache-community`, imported as
  `diskcache_community`, as required by pySigma 2.x
- Test the unsupported-regex-group-construct validator with `TrustedPolicy`
  (Python regex engine) so lookahead/lookbehind rules stay parseable under the
  default RE2 policy
- Tooling: target Python 3.11 for ruff and mypy; remove 3.10 from the CI matrix
- Add UUID v4 identifier validators
- Add file event and PowerShell file name data
- Add missing taxonomy log sources and the ADFS Windows logsource
- Add a security policy with private vulnerability reporting

## 2026-08-21 - v0.21.1

- Harden data loading: warn on http:// URLs, validate local file paths
- Remove mutable state from detection item validators
- Performance: single-pass technique/tactic check, hoisted constants
- Lint: replace magic-value noqas with named constants

## 2024-08-09

- Update taxonomy
- Use json for data instead of config.py
- Use diskcache for caching remote data
- Fix invalid sigma syntax
- Move field validators to validator files

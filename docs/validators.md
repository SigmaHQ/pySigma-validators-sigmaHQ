# Validators

This package provides the pySigma validators that enforce the conventions of
the SigmaHQ rules repository. `sigma check`, the rule checker of
[sigma-cli](https://github.com/SigmaHQ/sigma-cli), loads them automatically once
the package is installed in the same environment.

Each validator has an identifier derived from its class name:
`SigmahqReferencesAlphabeticalOrderValidator` becomes
`sigmahq_references_alphabetical_order`. Use the identifier to exclude a
validator from a check:

- in the validation configuration passed to `--validation-config`: a
  `validators` list that starts with `all` and removes validators with a
  leading `-`;
- or, when no configuration file is given, with one `--exclude <identifier>`
  per validator. sigma-cli ignores `--exclude` when `--validation-config` is
  set.

A configuration that enables every validator except `sigmahq_references_alphabetical_order`:

```yaml
validators:
    - all
    - -sigmahq_references_alphabetical_order
```

The severity column is the level reported with the issue: `HIGH`, `MEDIUM` or
`LOW`.

Several validators compare a rule with reference data. That data lives in the
JSON files of the `tools/` directory, and [CONTRIBUTING.md](../CONTRIBUTING.md)
explains how to update it.

## Rule metadata

| Identifier | Severity | Checks |
| --- | --- | --- |
| `sigmahq_title_length` | MEDIUM | `title` is longer than 120 characters. |
| `sigmahq_title_start` | MEDIUM | `title` starts with the word `Detect` or `Detects`. |
| `sigmahq_title_end` | MEDIUM | `title` ends with a dot. |
| `sigmahq_title_case` | MEDIUM | A word of `title` is lower case and is not in the list of accepted short words (`a`, `and`, `of`, `to`…). Words that contain `.`, `/` or `_`, or that start with a digit, are accepted. |
| `sigmahq_description_existence` | MEDIUM | `description` is missing. |
| `sigmahq_description_length` | MEDIUM | `description` is shorter than 16 characters. |
| `sigmahq_link_in_description` | MEDIUM | `description` contains `http://`, `https://` or `internal research`, while `references` is empty. The link belongs in `references`. |
| `sigmahq_date_existence` | MEDIUM | `date` is missing. |
| `sigmahq_modified_date_order` | MEDIUM | `modified` is older than `date`. |
| `sigmahq_modified_without_date` | HIGH | `modified` is set and `date` is missing. A new rule only has a `date`. |
| `sigmahq_redundant_modified` | MEDIUM | `modified` has the same value as `date`. |
| `sigmahq_author_existence` | MEDIUM | `author` is missing. |
| `sigmahq_level_existence` | MEDIUM | `level` is missing. |
| `sigmahq_status_existence` | MEDIUM | `status` is missing. |
| `sigmahq_status` | HIGH | `status` is `deprecated` or `unsupported`. Rules with these statuses belong in the matching folder of the repository. |
| `sigmahq_status_to_high` | MEDIUM | The status is higher than the rule's age allows: without `regression_tests_path`, only `experimental` is accepted during the first 60 days; with it, `test` is accepted at any age and `stable` is reported while `date` is today or later. |
| `sigmahq_identifier_existence` | MEDIUM | `id` is missing. It is mandatory for a rule and optional for a correlation rule. |
| `sigmahq_identifier` | MEDIUM | `id` is not a valid UUID v4. |
| `sigmahq_fields_existence` | MEDIUM | The rule uses the deprecated `fields` attribute. |
| `sigmahq_unknown_field` | MEDIUM | The rule has a custom attribute other than `regression_tests_path` and `simulation` (`correlation` is also accepted on a correlation rule). |

## Log source

| Identifier | Severity | Checks |
| --- | --- | --- |
| `sigmahq_logsource_unknown` | HIGH | The `product_category_service` combination of `logsource` is not registered in `tools/sigmahq_taxonomy.json`. |
| `sigmahq_sysmon_missing_eventid` | HIGH | A rule with the `sysmon` service has no detection item on `EventID`. |

## Detection

| Identifier | Severity | Checks |
| --- | --- | --- |
| `sigmahq_category_event_id` | MEDIUM | A detection item uses `EventID` in a Windows log source category that does not require it (`tools/sigmahq_windows_eventid.json`). |
| `sigmahq_category_windows_provider_name` | MEDIUM | A detection item uses `Provider_Name` in a Windows log source category that does not require it (`tools/sigmahq_windows_provider.json`). |
| `sigmahq_unsupported_regex_group_construct` | HIGH | A regular expression uses a lookaround (`(?=`, `(?!`, `(?<=`, `(?<!`) or an atomic group (`(?>`). |
| `sigmahq_ofthem_condition` | LOW | The condition uses `of them` while the detection defines a single selection. |
| `sigmahq_ofselection_condition` | LOW | The condition uses `All/X of <name>` while `<name>` is a wildcard such as `sel_*` that matches fewer than two selections. |
| `sigmahq_missing_asterisk_condition` | MEDIUM | The condition uses `1 of <name>` or `all of <name>` while `<name>` is not a wildcard such as `sel_*`. |
| `sigmahq_space_field_name` | HIGH | A field name contains a space instead of an underscore. |
| `sigmahq_fieldname_cast` | HIGH | A field name differs from a field of the log source only by its case. |
| `sigmahq_invalid_fieldname` | HIGH | A field name is not a field of the log source, as listed in `tools/sigmahq_taxonomy.json`. |
| `sigmahq_field_user` | HIGH | A field whose name contains `user` has a single value that contains `AUTORI` or `AUTHORI`. The validator targets localized spellings of the `NT AUTHORITY` account. |
| `sigmahq_invalid_hash_kv` | HIGH | A `Hashes` or `Hash` value of the form `Hash_Type=Hash_Value` has an unknown hash type, or a value with the wrong length for its type (`MD5`, `SHA1`, `SHA256`, `IMPHASH`). |
| `sigmahq_redundant_field` | HIGH | A field name is in the list of fields that the log source already implies (`tools/sigmahq_taxonomy.json`). |
| `sigmahq_field_duplicate_value` | HIGH | The value list of a field contains the same value twice, case-insensitively. |
| `sigmahq_invalid_all_modifier` | HIGH | The `all` modifier is used on a single value. |

## Tags and references

| Identifier | Severity | Checks |
| --- | --- | --- |
| `sigmahq_tags_alphabetical_order` | LOW | `tags` are not sorted by namespace, then name, case-insensitively. |
| `sigmahq_tags_detection` | LOW | A rule in the `dfir`, `emerging-threats` or `threat-hunting` folder has no `detection.<name>` tag for that folder. |
| `sigmahq_tags_tlp` | HIGH | A `tlp` tag other than `tlp.clear` is used. |
| `sigmahq_tags_unique_tlp` | HIGH | More than one `tlp` tag is set. |
| `sigmahq_tags_unique_detection` | HIGH | More than one `detection` tag is set. |
| `sigmahq_tags_techniques_without_tactics` | MEDIUM | An `attack.<technique>` tag is set without one of the `attack.<tactic>` tags that MITRE ATT&CK lists for that technique. |
| `sigmahq_references_alphabetical_order` | LOW | `references` are not sorted alphabetically, case-insensitively. |
| `sigmahq_github_link` | MEDIUM | A reference points to a file on GitHub without a commit hash. Use a permalink. |
| `sigmahq_mitre_link` | MEDIUM | A reference points to `attack.mitre.org`. Use the matching `attack.<technique>` tag instead. |

## File name and correlation rules

| Identifier | Severity | Checks |
| --- | --- | --- |
| `sigmahq_filename_convention` | MEDIUM | The file name does not match `[a-z0-9_]{10,90}.yml` or contains no underscore. |
| `sigmahq_filename_prefix` | MEDIUM | The file name does not start with the prefix of its log source, as listed in `tools/sigmahq_filename.json` (for example `proc_creation_win_`). |
| `sigmahq_correlation_filename_prefix` | MEDIUM | The file name of a correlation rule does not start with `correlation_`. |
| `sigmahq_correlation_rules_minimum` | HIGH | A correlation rule of type `temporal` or `temporal_ordered` references fewer than two rules. |
| `sigmahq_correlation_group_by_existence` | HIGH | A correlation rule of type `event_count`, `value_count`, `temporal` or `temporal_ordered` has no `group-by`. |

## False positives and related rules

| Identifier | Severity | Checks |
| --- | --- | --- |
| `sigmahq_falsepositives_capital` | MEDIUM | A `falsepositives` entry starts with a lower-case letter. |
| `sigmahq_falsepositives_banned_word` | MEDIUM | A word of a `falsepositives` entry is `none`, `pentest` or `penetration`. |
| `sigmahq_falsepositives_typo_word` | MEDIUM | A word of a `falsepositives` entry is one of the typos listed in `sigma/validators/sigmahq/falsepositive.py` (misspellings of `unknown` and `legitimate`). |
| `sigmahq_related_identifier` | MEDIUM | An `id` of the `related` list is not a valid UUID v4. |
| `sigmahq_related_id_existence` | MEDIUM | An `id` of the `related` list is not in the known SigmaHQ corpus. The corpus index is discovered from the validated rule paths; when no index can be found, the check is skipped with a warning. |

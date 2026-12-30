# pySigma_validators_sigmaHQ

![Tests](https://github.com/SigmaHQ/pySigma-validators-sigmaHQ/actions/workflows/test.yml/badge.svg)
![Coverage Badge](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/frack113/b27ee1cbe964fb1a299cc20c3403f8c8/raw/pySigma-validators-sigmaHQ.json)
![Status](https://img.shields.io/badge/Status-pre--release-orange)

## 🌟 Purpose

Create all validators specific to the requirements of the SigmaHQ rules repository

## 🏗️ Validators

Validator identifiers are derived from the validator class name; e.g.
`SigmahqReferencesAlphabeticalOrderValidator` is identified as
`sigmahq_references_alphabetical_order`.

The alphabetical-order validators check the `references` and `tags` ordering
conventions:

- `sigmahq_references_alphabetical_order` - `references` sorted alphabetically (case-insensitive)
- `sigmahq_tags_alphabetical_order` - `tags` sorted by namespace, then name (case-insensitive)

If a rule repository does not enforce these ordering conventions yet, exclude
them from `sigma check` in the validation configuration:

```yaml
validators:
    - all
    - -sigmahq_references_alphabetical_order
    - -sigmahq_tags_alphabetical_order
```

The Windows path validators flag Windows path conditions that can never match
(issue #86):

- `sigmahq_windows_path_not_absolute` - exact match on a path field with a value that is not an absolute path
- `sigmahq_windows_path_folder` - exact match on a path field with a value ending in a path separator
- `sigmahq_windows_path_startswith` - `|startswith` on a path field with a value that cannot start a path
- `sigmahq_windows_command_line_whitespace` - exact match on `CommandLine`/`ParentCommandLine` with leading or trailing whitespace
- `sigmahq_windows_original_file_name_path` - `OriginalFileName` value containing a path separator

They can be excluded the same way in the validation configuration.

## 🧬 Data

All the data value are in the json files in the tools directory

## 📜 Maintainer

This pipeline is currently maintained by:

* [François Hubaut (@frack113)](https://twitter.com/frack113)
* [Christian Burkard (@phantinuss)](https://twitter.com/phantinuss)

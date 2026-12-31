# pySigma-validators-sigmaHQ

![Tests](https://github.com/SigmaHQ/pySigma-validators-sigmaHQ/actions/workflows/test.yml/badge.svg)
![Coverage Badge](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/frack113/b27ee1cbe964fb1a299cc20c3403f8c8/raw/pySigma-validators-sigmaHQ.json)
![Status](https://img.shields.io/badge/Status-pre--release-orange)

## 🌟 Purpose

This package provides the pySigma validators for the conventions of the SigmaHQ
rules repository. They check the metadata, log source, detection, tags,
references and file name of a rule.

## 🚀 Usage

Install [sigma-cli](https://github.com/SigmaHQ/sigma-cli) and this package in
the same environment (Python 3.11 or later). `sigma check` then loads the
validators automatically:

```sh
pip install sigma-cli pySigma-validators-sigmahq

# Check every rule of a directory; the command fails on validation issues
sigma check --fail-on-issues rules/
```

## 🏗️ Validators

Every validator runs on each rule, and `sigma check` reports the checks that fail.
The full list, with the severity and the check of each validator, is in
[Validators](docs/validators.md).

Each validator has an identifier derived from its class name:
`SigmahqReferencesAlphabeticalOrderValidator` is `sigmahq_references_alphabetical_order`.
A repository that does not enforce a convention can exclude the matching
validator. In the file passed to `sigma check --validation-config`, a
`validators` list that starts with `all` enables every validator, and a
leading `-` disables one:

```yaml
validators:
    - all
    - -sigmahq_references_alphabetical_order
```

Without a configuration file, pass one `--exclude <identifier>` option per
validator to `sigma check`.

## 🧬 Data

The validators compare rules with reference data: log sources and their fields,
rule filename prefixes, Windows event ID categories and Windows provider names.
This data is in the JSON files of the `tools/` directory;
[CONTRIBUTING.md](CONTRIBUTING.md) explains how to update it.

## 📜 Maintainer

This pipeline is currently maintained by:

- [François Hubaut (@frack113)](https://twitter.com/frack113)
- [Christian Burkard (@phantinuss)](https://twitter.com/phantinuss)

## 🤝 Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) to update the validator data. Report
security issues privately, as described in [SECURITY.md](SECURITY.md).

## 📄 License

LGPL-2.1-only, see [LICENSE](LICENSE).

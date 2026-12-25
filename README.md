[![PyPI](https://img.shields.io/pypi/v/credactor)](https://pypi.org/project/credactor/)
[![CI](https://github.com/rxb06/credactor/actions/workflows/ci.yml/badge.svg)](https://github.com/rxb06/credactor/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/rxb06/credactor/blob/main/LICENSE)

# Credactor

Credactor finds hardcoded secrets in source code and replaces them in place. It
runs on your machine, as a pre-commit hook, or in CI. It can also fix findings
from Gitleaks, TruffleHog and Betterleaks reports.

<img alt="Credactor finds hardcoded secrets and replaces them in place. In config.py, a password and an AWS key become os.environ lookups." src="https://raw.githubusercontent.com/rxb06/credactor/main/docs/assets/credactor-banner.png" width="100%" />

**[Try it in your browser](https://credactor.dev/try/)**, with sample files and nothing to install.

## Install

```bash
pip install credactor
```

Or `uv tool install credactor`, or `brew install rxb06/tap/credactor`. Needs
Python 3.11 or newer and has no required dependencies.

## Quick start

```bash
credactor --dry-run .     # report only, changes nothing
credactor .               # ask before each fix
credactor --fix-all .     # fix everything after one confirmation
```

```text
  FILE: config.py
  ------------------------------------------------------------
  Line    3  [HIGH]  [variable:db_password]
           db_password = "h8Tq[REDACTED]"
  Line    4  [CRITICAL]  [pattern:AWS access key]
           aws_key = "AKIA[REDACTED]"
```

- **Read the report first.** `--fix-all` rewrites false positives too. Put
  `# credactor:ignore` on a line to keep it.
- **Delete the backups.** Each changed file gets a `.bak` copy next to it, which
  still holds the secret. Do not commit it.
- **Rotate the secret.** Credactor cleans the files, not the git history, and
  it does not revoke anything.

## What it writes

| `--replace-with` | `db_password = "h8Tq2vKp9mRz4Wd"` becomes |
|---|---|
| `sentinel` (default) | `db_password = "REDACTED_BY_CREDACTOR"` |
| `env` | `db_password = os.environ["DB_PASSWORD"]` |
| `mask` | `db_password = "h8....Wd"` |
| `custom --replacement REMOVED` | `db_password = "REMOVED"` |

`env` follows the language of the file, and you add the import if it is missing.
Private key blocks that Credactor finds are reported, not rewritten.

## What it finds

- Keys and tokens from AWS, Google Cloud, Azure, GitHub, GitLab, OpenAI,
  Anthropic, Slack, Stripe and [others](https://github.com/rxb06/credactor/blob/main/docs/manual.md#detection--severity)
- Private keys, JWTs, webhook URLs and passwords in connection strings
- Values of variables with names such as `password` or `api_key`

A clean run does not prove that there are no secrets. Files in `.gitignore` are
skipped, which often includes `.env`, and JSON needs `--scan-json`. The manual
lists the [limits](https://github.com/rxb06/credactor/blob/main/docs/manual.md#limitations).

## With another scanner

For wider coverage, let Credactor fix what another scanner found:

```bash
gitleaks dir . -f json -r ../gitleaks.json
credactor --from-gitleaks ../gitleaks.json --fix-all .
```

There is also `--from-trufflehog` and `--from-betterleaks`. The
[manual](https://github.com/rxb06/credactor/blob/main/docs/manual.md#external-scanner-ingestion)
has the commands for each. A report holds the secrets in plaintext, so delete it
afterwards.

## Pre-commit and CI

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/rxb06/credactor
    rev: v2.8.0
    hooks:
      - id: credactor
```

```yaml
# GitHub Actions
steps:
  - uses: actions/checkout@v7
  - uses: rxb06/credactor@v2.8.0
```

Both block on findings and never rewrite your files. Elsewhere, run
`credactor --ci .`: it exits 0 when it finds nothing, 1 on findings and 2 on an
error. The [CI guide](https://github.com/rxb06/credactor/blob/main/docs/ci_integration.md)
covers GitLab and SARIF reports for GitHub Code Scanning.

## Supply chain security

Credactor reads your source code, so its own releases have to be trustworthy.

- **No required dependencies.** `pip install credactor` installs nothing else.
- **Checked against the source.** Before an upload, every Credactor file in the
  wheel and sdist is compared byte for byte with the tagged commit. An extra
  module or an added dependency stops the release.
- **Pinned build.** Build tools are installed with `--require-hashes`, and every
  external GitHub Action is pinned to a commit SHA.
- **Signed, with no stored token.** Releases go to PyPI through trusted
  publishing (OIDC) and carry Sigstore attestations.
- **Isolated Action.** The GitHub Action installs Credactor outside your checkout
  and runs Python in isolated mode.

The [security model](https://github.com/rxb06/credactor/blob/main/docs/security.md#supply-chain-hardening)
has the details, the limits and the command to verify a release.

## Documentation

- [Manual](https://github.com/rxb06/credactor/blob/main/docs/manual.md): every option, what is detected, and the limits
- [Examples](https://github.com/rxb06/credactor/blob/main/docs/examples.md): common tasks with their output
- [Setup](https://github.com/rxb06/credactor/blob/main/docs/setup.md): installation and `.credactor.toml`
- [CI integration](https://github.com/rxb06/credactor/blob/main/docs/ci_integration.md): hooks, the GitHub Action and other CI systems
- [Security model](https://github.com/rxb06/credactor/blob/main/docs/security.md): threat model and how releases are built and checked
- [Disclaimer](https://github.com/rxb06/credactor/blob/main/docs/DISCLAIMER.md), [changelog](https://github.com/rxb06/credactor/blob/main/CHANGELOG.md) and [contributing](https://github.com/rxb06/credactor/blob/main/CONTRIBUTING.md)

Report a vulnerability [privately](https://github.com/rxb06/credactor/security/advisories/new),
not in a public issue.

Apache 2.0. See [LICENSE](https://github.com/rxb06/credactor/blob/main/LICENSE).

[![PyPI](https://img.shields.io/pypi/v/credactor)](https://pypi.org/project/credactor/)
[![CI](https://github.com/rxb06/credactor/actions/workflows/ci.yml/badge.svg)](https://github.com/rxb06/credactor/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/rxb06/credactor/blob/main/LICENSE)

# Credactor

Credactor finds hardcoded secrets in source code and replaces them in place. It
runs on your machine, as a pre-commit hook, or as a CI gate. It can also fix
findings from Gitleaks, TruffleHog and Betterleaks 1.x reports.

<img alt="Credactor finds hardcoded secrets and replaces them in place. In config.py, a password and an AWS key become os.environ lookups." src="https://raw.githubusercontent.com/rxb06/credactor/main/docs/assets/credactor-banner.png" width="100%" />

```python
# Before
db_password = "h8Tq2vKp9mRz4Wd"

# credactor --fix-all .   (default: a sentinel that fails loudly at runtime)
db_password = "REDACTED_BY_CREDACTOR"

# credactor --replace-with env --fix-all .   (read it from the environment)
db_password = os.environ["DB_PASSWORD"]
```

> **Redaction cleans your working tree.** It does not revoke the credential and
> does not touch git history. If a secret was ever committed or shared, rotate
> it, and rewrite history if you need it gone from there too (for example with
> `git filter-repo`).

## Why Credactor

- **Rewrites in place.** A secret is replaced with a sentinel, your own marker,
  an environment-variable lookup in the file's own language, or a mask that
  keeps a few characters. Private key blocks are reported, not rewritten.
- **Careful writes.** Each edit is planned in memory, backed up first (mode
  `0600`, unless you pass `--no-backup`), written to a temp file and renamed
  into place. A file that changed during the run, a path that leaves the scan
  root, or a private key block is skipped with a warning, and its finding stays
  reported.
- **Reads other scanners' reports.** Give it a Gitleaks, TruffleHog or
  Betterleaks 1.x report and it fixes their findings and its own in one
  deduplicated pass.
- **CI and pre-commit.** A read-only `--ci` gate with exit codes, SARIF 2.1.0
  with line and column locations for GitHub Code Scanning, a GitHub Action and a
  pre-commit hook. Detected secrets are masked in every report format, and text
  output is cleaned so a scanned file cannot inject escape sequences or CI
  workflow commands into your terminal or log.
- **Releases checked against their source.** Pure Python 3.11+ standard
  library with no runtime dependencies. Before a release reaches PyPI, every
  Credactor file in the wheel and sdist is compared byte for byte with the
  tagged source, and the package name, version and dependencies must match it
  too (see [Supply-chain hardening](#supply-chain-hardening)).

Where it is not the right tool on its own: its built-in rules cover the
providers listed under [What it detects](#what-it-detects), not hundreds of
them, and it does not check whether a secret is live. A clean run means nothing
matched its rules, not that the code holds no secrets. Pair it with a dedicated
scanner for breadth (see [Bring your own scanner](#bring-your-own-scanner)).

## Install

```bash
pip install credactor
```

With [uv](https://docs.astral.sh/uv/), install it as a tool, or run it once
without installing:

```bash
uv tool install credactor
uvx credactor --dry-run .
```

Or with Homebrew on macOS and Linux:

```bash
brew install rxb06/tap/credactor
```

Needs Python 3.11 or newer. Tested in CI on Linux and Windows, Python 3.11 to
3.13. For files in encodings other than UTF-8, Latin-1 or simple UTF-16, add
the optional extra: `pip install 'credactor[encoding]'` or
`uv tool install 'credactor[encoding]'` (the Homebrew formula includes it).

## Quick start

**1. See what it finds.** Nothing is changed.

```bash
credactor --dry-run .
```

```text
======================================================================
  CREDENTIAL SCAN REPORT  --  2 finding(s) in 1 file(s)
======================================================================

  FILE: config.py
  ------------------------------------------------------------
  Line    3  [HIGH]  [variable:db_password]
           db_password = "h8Tq[REDACTED]"
  Line    4  [CRITICAL]  [pattern:AWS access key]
           aws_key = "AKIA[REDACTED]"
```

Reports show at most the first four characters of a secret that was found. The
text report prints the rest of the line as it is, so a second secret on that line
that Credactor does not recognise is shown in full.

**2. Fix them.** Review the findings first: `--fix-all` rewrites every one,
false positives included. To keep one, add `# credactor:ignore` to its line
(see [Suppress false positives](#suppress-false-positives)) or fix
interactively and answer `n`. Before each file is changed, a `.bak` copy is
written beside it so you can undo.

```bash
credactor .                          # ask y/N for each finding (needs a terminal)
credactor --fix-all .                # fix all after one confirmation
credactor --fix-all --yes .          # fix all, no prompt (scripts; does not skip --replace-with mask confirmation)
credactor --replace-with env --fix-all .   # environment lookups instead of the sentinel
```

Env mode writes the lookup, not the import: add `import os` or your language's
equivalent if the file lacks it. On Windows Git Bash, run the interactive mode
as `winpty credactor .`.

**3. Check, then clean up the backups.** Each `.bak` still holds the original
secret, and Credactor never edits your `.gitignore`, so a plain `git add .`
would stage it. The backup of a `.env` file (`.env.bak`) is scanned like any
`.env.*` file: until you delete it or ignore `*.bak`, the next scan reports it.
A `.bak` file is never rewritten, so the next `--fix-all` leaves it as it is,
counts the finding as failed and exits 1.

```bash
diff config.py.bak config.py         # check what changed
cp config.py.bak config.py           # undo
```

Add `*.bak` and `*.credactor.tmp` to `.gitignore` and delete the backups once
you are happy. To keep backups out of the tree from the start, pass
`--secure-backup-dir DIR` (a directory outside the repository) on the fix run.
`--secure-delete` wipes each backup instead, which leaves git as your only
undo.

## Commands at a glance

| Command | What it does | Changes files |
|---|---|---|
| `credactor --dry-run .` | Report findings | No |
| `credactor .` | Review and fix one finding at a time | Yes, on `y` |
| `credactor --fix-all .` | Fix all findings after one confirmation, except private key blocks | Yes |
| `credactor --ci .` | Gate: exit 1 on findings | Never |
| `credactor --staged --ci .` | Gate only what is staged for commit | Never |
| `credactor --scan-history .` | Scan the last 100 file-changing commits | Never |
| `credactor --ci -f sarif . > results.sarif` | SARIF 2.1.0 for Code Scanning | Never |
| `credactor --ci -f json . > findings.json` | Machine-readable report | Never |

The [Manual](https://github.com/rxb06/credactor/blob/main/docs/manual.md) covers
every flag and how flags combine.

## Use it in pre-commit and CI

### Pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/rxb06/credactor
    rev: v2.8.0
    hooks:
      - id: credactor
```

```bash
pre-commit install
```

Each `git commit` then scans the staged files of the supported types and is
blocked if Credactor finds a credential. `git commit --no-verify` skips the hook.
The hook never rewrites files. It needs pre-commit 3.2.0 or newer; without the
framework, see the
[standalone hook](https://github.com/rxb06/credactor/blob/main/docs/ci_integration.md#standalone-git-hook).

### GitHub Action

```yaml
steps:
  - uses: actions/checkout@v7
  - uses: rxb06/credactor@v2.8.0
```

The Action always runs with `--ci`, so Credactor never redacts files in the
checkout. Findings fail the step, and so does an error (exit 2). A file that
cannot be read is only a warning unless you set `fail-on-error: true`. To report
to Code Scanning instead of failing:

```yaml
permissions:
  contents: read
  security-events: write
  actions: read   # needed in private repositories

steps:
  - uses: actions/checkout@v7
  - uses: rxb06/credactor@v2.8.0
    with:
      format: sarif
      upload-sarif: true
      fail-on-findings: false
```

The [CI integration guide](https://github.com/rxb06/credactor/blob/main/docs/ci_integration.md)
lists every Action input and output and covers GitLab CI and plain shell steps.

## Bring your own scanner

Credactor reads reports from Gitleaks, TruffleHog and Betterleaks 1.x, and fixes
their findings together with its own, deduplicated (on a duplicate, the higher
severity is kept). Reports from Betterleaks 2.x are not supported. Preview with
`--dry-run` first, as for a native scan.

```bash
gitleaks dir . -f json -r gl.json
credactor --from-gitleaks gl.json --fix-all --yes .

trufflehog filesystem . --no-verification --json > th.json
credactor --from-trufflehog th.json --fix-all --yes .

betterleaks dir . -f json -r bl.json   # Betterleaks 1.x
credactor --from-betterleaks bl.json --fix-all --yes .
```

Point Credactor at the same directory the scanner ran on, and regenerate the
report after the tree changes. In a git repository TruffleHog also reads `.git`:
findings there are reported but never rewritten, so the run exits 1. The
[Manual](https://github.com/rxb06/credactor/blob/main/docs/manual.md#external-scanner-ingestion)
shows how to leave them out. A report holds every secret it found in
plaintext and is not scanned itself (`.json` needs `--scan-json`), so write it
outside the repository or delete it after the run. A finding Credactor cannot
place safely (no valid line number, a path under `.git`, a value too short to
match on its own) stays reported and is never written. The manual also has the
supported versions.

## What it detects

| Category | Examples | Severity |
|---|---|---|
| AI providers | OpenAI (`sk-proj-…`, `sk-svcacct-…`, `sk-admin-…`), Anthropic (`sk-ant-api03-…`, `sk-ant-admin01-…`), Hugging Face (`hf_…`, `api_org_…`), Groq (`gsk_…`) | Critical |
| Source control, CI and registries | GitHub (`ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`, `github_pat_`), GitLab (`glpat-`, `gldt-`, `glrt-`, `glft-`, `glsoat-`, `glffct-`, `glimt-`, `glagent-`, `gloas-`, `glcbt-`, `glptt-`), npm (`npm_`), PyPI (`pypi-AgE…`), Atlassian (`ATATT3…`), Docker Hub (`dckr_pat_…`, `dckr_oat_…`) | Critical |
| Cloud and infrastructure | AWS (`AKIA…`, `ASIA…`, `ABIA…`, `ACCA…`), GCP (`AIza…`), Google OAuth (`GOCSPX-…`), Azure AD (`…Q~…`) and storage (`AccountKey=…`), DigitalOcean (`doo_v1_…`, `dop_v1_…`, `dor_v1_…`), Vercel (`vcp_…`, `vca_…`, `vcr_…`, `vci_…`, `vck_…`), Cloudflare (`cfut_…`, `cfat_…`), Databricks (`dapi…`), Vault (`hvs.…`, `hvb.…`, `hvr.…`), Terraform Cloud (`….atlasv1.…`) | Critical |
| Messaging and email | Slack (`xoxb-…`, `xoxp-…`, `xoxe-…`, `xoxo-…`, `xoxr-…`, `xapp-…`), Telegram (`…:AA…`), SendGrid (`SG.…`), Twilio (`SK…`, `SK…:secret`, `AC…:secret`) | Critical |
| Payments and commerce | Stripe live (`sk_live_…`, `rk_live_…`) and webhook (`whsec_…`), Square (`sq0atp-…`, `sq0csp-…`, and `EAAA…` on a line that mentions Square or `Bearer`), Shopify (`shpat_…`, `shpca_…`, `shppa_…`, `shpss_…`) | Critical |
| Observability and dev tools | Sentry (`sntryu_…`, `sntrys_…`), New Relic (`NRAK-…`, `NRII-…`, `NRJS-…`), Grafana (`glsa_…`, `glc_…`), Postman (`PMAK-…`), Notion (`ntn_…`) | Critical |
| Private keys | PEM blocks (`-----BEGIN … PRIVATE KEY-----`, encrypted ones included), PGP private key blocks | Critical |
| JWTs | `eyJ…` three-segment tokens | High |
| Connection strings | URLs with inline credentials (`scheme://user:pass@host`) | High |
| Webhook URLs | Slack (`hooks.slack.com/…`), Discord (`discord.com/api/…/webhooks/…`) | High |
| Credential variables | `password = "…"`, `api_key = "…"`, `secret_key = "…"` | High, Medium or Low |
| XML attributes | `<add key="Password" value="…" />` | High, Medium or Low |
| Stripe test keys | `sk_test_…` | Medium |
| High-entropy strings | quoted hex (32 to 64 characters) or Base64 (60 or more) | Medium or Low |

Tokens rated Critical, and the webhook URLs, are matched by their format, so
they are found even in comments and whatever their randomness. JWTs, connection
strings and Stripe test keys are not looked for on a line that is only a `#` or
`//` comment. Heuristic matches must also look random enough, and a bare hex or
Base64 value is reported only when it is quoted or assigned to a
credential-named variable, which spares git SHAs and checksums. Placeholders
such as `changeme`, environment lookups and template references are not flagged.
A plain word such as `changeme` as the password in a URL
(`postgres://admin:changeme@localhost/app`) is flagged.

**Good to know:**

- **Private key blocks are reported, not rewritten.** Rotate the key and delete
  the block by hand; `--fix-all` counts it as failed. One exception: a whole key
  on a single line, as in a service-account JSON file, is replaced when an
  ingested report names it.
- **History is read-only and capped.** `--scan-history` covers the 100 most
  recent file-changing commits, and warns when there are older ones.
- **A fixed set of file types** is scanned: 29 code, config and text
  extensions plus `.env.*` and SSH key files (`id_rsa` and friends). JSON needs
  `--scan-json`, and anything else needs `extra_extensions` in
  `.credactor.toml`. A file you name directly is always scanned.
- **Gitignored files are skipped when walking a directory**, and that usually
  includes a local `.env`. The text report lists them, but `-f json` and
  `-f sarif` say nothing about them. To check one, name it directly:
  `credactor --dry-run .env`. Some folders, such as `build`, `dist` and
  `node_modules`, are also skipped when walking a directory, and no report lists
  them. `--staged` and `--scan-history` do scan them, and so does naming one as
  the target.
- **Most unprefixed keys are matched by variable name only**: AWS secret access
  keys (unprefixed Base64), UUIDs and unquoted hex. Quoted hex of 32 to 64
  characters is also reported under other names when it looks random enough, but
  not under names for checksums and commits such as `sha256` or `git_sha`.
- **Not every variable name is known**: `DB_PASSWORD` is, `ADMIN_PASSWORD` and
  `user_password` are not (see the limitations in the manual).
- **Out of scope:** secrets built at runtime, and values under 8 characters unless you
  lower `min_value_length`. A password in a URL is reported even when it is
  shorter.

The full rules are in the
[Manual](https://github.com/rxb06/credactor/blob/main/docs/manual.md#detection--severity),
and the threat model is in the
[Security doc](https://github.com/rxb06/credactor/blob/main/docs/security.md).

## How it rewrites

| `--replace-with` | Result | Use it when |
|---|---|---|
| `sentinel` (default) | `"REDACTED_BY_CREDACTOR"` | You want anything still using the secret to fail loudly |
| `env` | `os.environ["DB_PASSWORD"]` | The value should come from the environment |
| `custom` | `"<your marker>"` via `--replacement` | You have your own convention |
| `mask` | `"ghp_....e4Io"` | You need to identify which stored secret belongs in each variable |

Env mode writes the lookup in the file's language: `os.environ[…]` in Python,
`process.env[…]` in JavaScript and TypeScript, `ENV[…]` in Ruby, and the native
form in Go, Java, Kotlin and PHP. Every other file type gets a `${VAR}`
placeholder, which is a real lookup only where something expands it (a shell
script, a `.env` loader, many config tools). In `.sh`, `.bash`, `.env`, and
`.env.*` files, a standalone single-quoted secret becomes `"${VAR}"` and one
inside a longer single-quoted string becomes `REDACTED_BY_CREDACTOR`. In C# it
stays a plain string, and in Terraform it reads as a reference that does not
exist, so the config fails to validate; use the sentinel for both. Where a lookup
would break the code (inside a larger string, say), the sentinel is used instead.

The name comes from the finding: `db_password` becomes `DB_PASSWORD`, and a known
token type gets its own name, so an AWS key becomes `AWS_ACCESS_KEY` whatever the
variable was called. Two secrets of the same type get the same name, without a
warning, so rename one by hand.

Mask mode (`--replace-with mask`) keeps at most 4 characters per side, 2 for
values under 24 characters and 1 under 12. `--keep-start` and `--keep-end` lower
that. Some values become `REDACTED_BY_CREDACTOR` instead: those under 8
characters, hex under 24, low-entropy values, values with characters such as `$`,
`:` or `@`, Slack and Discord webhook URLs, and most passwords and query values in
URLs. Mask mode asks for confirmation at a terminal on every run that writes
(`--yes` does not skip it), and masked values re-scan clean.

## Suppress false positives

On the line itself, in a `#`, `//`, `/* */` or `<!-- -->` comment:

```python
example_key = "AKIAIOSFODNN7EXAMPLE"  # credactor:ignore
```

Or in a `.credactorignore` at the scan root:

```text
tests/fixtures/*
app/settings.py:42
```

An entry can be a glob, a `file:line`, or an exact value. A value that contains
`.`, `/`, `?` or `*` (a URL, a JWT, Base64) must be written as
`value:<literal>`, or it is read as a glob and has no effect. Findings from an
ingested report are filtered by `.credactorignore` only: an inline
`credactor:ignore` does not stop them. Thresholds, skipped directories and
extra file types go in a
[`.credactor.toml`](https://github.com/rxb06/credactor/blob/main/docs/setup.md).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings, or all of them fixed |
| `1` | Findings left unresolved |
| `2` | Error, such as a bad path, an invalid flag combination, an unreadable report or explicit `--config`, or `--staged` / `--scan-history` outside a git repository |

A finding that is reported and not fixed exits 1. Findings of an ingested report
that point to a missing file or outside the target are skipped with a warning,
and the run can still exit 0. A file Credactor could not read is only a warning
by default, so add `--fail-on-error` to a gate where that should exit 2. The
full list is in the
[Manual](https://github.com/rxb06/credactor/blob/main/docs/manual.md#exit-codes).

## Supply-chain hardening

Credactor reads your source code, so a tampered release could do real harm.
Several popular packages have shipped malicious releases after an attacker got
into their build or publishing pipeline: a tampered build dependency, a stolen
upload token, or a file slipped into the release archive. Credactor's release
pipeline has a measure against each of those. The limits are at the end of this
section.

- **No runtime dependencies.** `pip install credactor` installs Credactor and
  nothing else (the optional `[encoding]` extra adds `charset-normalizer`).
- **Every release is checked against its source.** In CI and again before
  publishing, `scripts/audit_wheel.py` compares every file in the wheel and
  sdist that comes from the repository byte for byte (sha256) with the
  committed source. The package name, version, dependencies and extras must
  match the source as well, and a file that is neither in git nor named like a
  setuptools metadata file is rejected. An extra or altered module, an injected
  dependency or a repointed command fails the release.
- **Hash-pinned builds.** CI and release builds install their tools with
  `pip install --require-hashes`, build backend included, so a file that was
  replaced after it was pinned is not installed. A hash does not tell whether a
  version was good when it was pinned. Installs that build from source, such as
  Homebrew and the pre-commit framework, use the setuptools release that is
  current at that time.
- **No upload token in the pipeline.** Releases go to PyPI through OIDC trusted
  publishing from a dedicated `pypi` environment, with Sigstore attestations,
  and only when the package version matches the release tag. The pipeline
  stores no long-lived PyPI token.
- **Locked-down CI.** Every GitHub Action is pinned to a commit SHA, workflow
  tokens default to read-only, checkouts keep no credentials, and Dependabot
  proposes updates monthly.
- **The Action installs outside your checkout.** The GitHub Action installs
  Credactor from the runner's temp directory. Its own steps run Python in
  isolated mode (`python -I`), so neither the current directory nor
  `PYTHONPATH` can make them import Python files from your checkout. pip still
  follows the `PIP_*` variables and `pip.conf` of the runner.

If the build tools are honest, these checks show that what is published matches
the source committed at the release tag. They cannot make that source
trustworthy, and they do not protect against a compromised build tool, build
machine or maintainer account; the
[Security doc](https://github.com/rxb06/credactor/blob/main/docs/security.md#supply-chain-hardening)
has the full detail and limits.

## Security

Report a vulnerability privately through
[GitHub Security Advisories](https://github.com/rxb06/credactor/security/advisories/new),
not a public issue. [SECURITY.md](https://github.com/rxb06/credactor/blob/main/SECURITY.md)
lists the supported versions, and the
[Security doc](https://github.com/rxb06/credactor/blob/main/docs/security.md)
covers the threat model, each hardening measure and the known limits.

## Docs

| Document | What is in it |
|---|---|
| [Manual](https://github.com/rxb06/credactor/blob/main/docs/manual.md) | All flags, modes and how they combine |
| [Setup](https://github.com/rxb06/credactor/blob/main/docs/setup.md) | Installation and `.credactor.toml` |
| [CI integration](https://github.com/rxb06/credactor/blob/main/docs/ci_integration.md) | Pre-commit, the GitHub Action, other CI systems, ingestion |
| [Examples](https://github.com/rxb06/credactor/blob/main/docs/examples.md) | Common workflows with output |
| [Security](https://github.com/rxb06/credactor/blob/main/docs/security.md) | Threat model, hardening, known limits |
| [Disclaimer](https://github.com/rxb06/credactor/blob/main/docs/DISCLAIMER.md) | Safe usage and warranty |
| [Changelog](https://github.com/rxb06/credactor/blob/main/CHANGELOG.md) | Version history |
| [Contributing](https://github.com/rxb06/credactor/blob/main/CONTRIBUTING.md) | Development setup and pull requests |

## Licence

Apache 2.0. See [LICENSE](https://github.com/rxb06/credactor/blob/main/LICENSE).

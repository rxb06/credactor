# Credactor Manual

Complete reference for every flag, mode, and combination. 
Reflects Credactor 2.8.0 (see the [CHANGELOG](../CHANGELOG.md)). For installation see [Setup](setup.md).
For limitations and safe usage see the
[Disclaimer](DISCLAIMER.md); for the threat model see [Security](security.md).

---

## Synopsis

```
credactor [options] [target]
```

- `target`: a **directory** or a **single file** to scan. Default: `.` (current
  directory). A directory is walked recursively; a single named file is scanned
  directly even if its extension is not in the default scan list.
- With no mode flag, Credactor runs **interactive** mode (prompts per finding).

```bash
credactor .                 # interactive scan of the current directory
credactor --dry-run src/    # preview only
credactor path/to/file.py   # scan one file
```

---

## Flag quick reference

| Flag | Group | Effect |
|------|-------|--------|
| `--version` | (none) | Print version, exit 0 |
| `-h`, `--help` | (none) | Print help, exit 0 |
| `--ci` | mode | Read-only gate: report, exit 1 on findings, no prompts; **forces `--dry-run`**, **blocks `--fix-all`** |
| `--dry-run` | mode | Report findings, modify nothing |
| `--fix-all` | mode | Batch-redact all findings after one confirmation |
| `--yes`, `-y` | mode | Skip the `--fix-all` confirmation (required non-interactively; does not skip the `--replace-with mask` confirmation) |
| `--staged` | mode | Scan only git-staged files; **read-only (forces dry-run)** |
| `--scan-history` | mode | Scan up to 100 commits of git history; **read-only (forces dry-run)** |
| `--format`, `-f` | output | `text` (default) \| `json` \| `sarif` |
| `--no-color` | output | Strip ANSI colour from text output |
| `--replace-with` | replace | `sentinel` (default) \| `env` \| `custom` \| `mask` |
| `--keep-start N` | replace | Max leading chars kept in `mask` mode, `0` to `4` (default `4`) |
| `--keep-end N` | replace | Max trailing chars kept in `mask` mode, `0` to `4` (default `4`) |
| `--replacement` | replace | The replacement string for `sentinel`/`custom` |
| `--no-backup` | replace | Do not create `.bak` backups |
| `--secure-backup-dir DIR` | replace | Move `.bak` backups into `DIR` |
| `--secure-delete` | replace | Wipe `.bak` backups after redaction |
| `--config PATH` | config | Use an explicit `.credactor.toml` |
| `--scan-json` | config | Also scan `.json` files |
| `--fail-on-error` | config | Exit 2 if any file could not be scanned |
| `--verbose`, `-v` | config | Log scan/suppression activity on stderr |
| `--from-gitleaks FILE` | ingest | Ingest a Gitleaks JSON report |
| `--from-trufflehog FILE` | ingest | Ingest a TruffleHog NDJSON report |
| `--from-betterleaks FILE` | ingest | Ingest a Betterleaks 1.x JSON report (a 2.x report exits 2) |

---

## Detection & severity

Every finding carries a severity, used for triage. Verified assignments (scan
with `-f json` and read the `severity` field):

| Severity | What earns it | Examples (verified) |
|----------|---------------|---------------------|
| **critical** | Deterministic provider prefixes and PEM private-key blocks: unambiguous, **no entropy floor** | AWS `AKIA…`/`ASIA…`/`ABIA…`/`ACCA…`, GCP `AIza…`, Google OAuth `GOCSPX-…`, Azure AD `…Q~…` and storage `AccountKey=…`, OpenAI `sk-proj-…`/`sk-svcacct-…`/`sk-admin-…`, Anthropic `sk-ant-…`, Hugging Face `hf_…`/`api_org_…`, Groq `gsk_…`, GitHub `ghp_`/`gho_`/`ghs_`/`ghu_`/`ghr_`/`github_pat_`, GitLab `glpat-`/`gldt-`/`glrt-`/`glft-`/`glsoat-`/`glffct-`/`glimt-`/`glagent-`/`gloas-`/`glcbt-`/`glptt-`, Atlassian `ATATT3…`, Docker Hub `dckr_pat_…`/`dckr_oat_…`, DigitalOcean `doo_v1_…`/`dop_v1_…`/`dor_v1_…`, Vercel `vcp_…`/`vca_…`/`vcr_…`/`vci_…`/`vck_…`, Cloudflare `cfut_…`/`cfat_…`, Databricks `dapi…`, Vault `hvs.…`/`hvb.…`/`hvr.…`, Terraform Cloud `….atlasv1.…`, Slack tokens `xox…`/`xapp-…`, Telegram `…:AA…`, SendGrid `SG.…`, Twilio `SK…`, `SK…:secret`, `AC…:secret` (32+ hex), Stripe live `sk_live_…`/`rk_live_…` and webhook `whsec_…`, Square `sq0atp-…`/`sq0csp-…`/`EAAA…` (the last only on a line that mentions Square or `Bearer`), Shopify `shpat_…`/`shpca_…`/`shppa_…`/`shpss_…`, Sentry `sntryu_…`/`sntrys_…`, New Relic `NRAK-…`/`NRII-…`/`NRJS-…`, Grafana `glsa_…`/`glc_…`, Postman `PMAK-…`, Notion `ntn_…`, npm `npm_`, PyPI `pypi-AgE…`, `-----BEGIN … PRIVATE KEY-----` (encrypted ones included), `-----BEGIN PGP PRIVATE KEY BLOCK-----` |
| **high** | JWTs, connection strings, webhook URLs (scoped to one channel rather than a whole account), and credential variables whose name implies a secret | `eyJ…` JWT, `postgresql://user:pass@host`, Slack `hooks.slack.com/…`, Discord `discord.com/api/…/webhooks/…`, `password`/`api_key`/`token`/`secret_key`/`access_key` `= …` |
| **medium** | Heuristic value matches and generic credential variables | quoted hex (32 to 64 chars), Stripe **test** key `sk_test_…`, and names such as `secret`, `client_secret`, `webhook_secret`, `pwd`, `signing_key`, `ssh_key`, `encryption_key`, `database_url` `= …` |
| **low** | Weak heuristics and ID-type variables | quoted Base64 (≥60 chars), `client_id` / `tenant_id` / `app_id` |

Also critical: AWS `AROA…`, `AIDA…`, `ANPA…`, `ANVA…` and `AIPA…` ids, the older
OpenAI `sk-…T3BlbkFJ…` key, and GitHub `ghs_<number>_<JWT>` tokens. `rk_test_…` is
medium, like `sk_test_…`.

In text output, severities are colour-coded: critical **bright magenta**
(distinct from high so the top two severities differ at a glance), high
**red**, medium **yellow**, low **cyan** (`--no-color`, the `NO_COLOR`
environment variable, or a non-terminal stdout disables this).

Several vendor rule shapes follow the Gitleaks (MIT) and Betterleaks (MIT)
default rule sets.

### Entropy model

- **Deterministic matches have no entropy floor.** Provider prefixes and PEM
  blocks flag regardless of randomness, so most *format-valid example keys also
  flag* (suppress via `.credactorignore`). The exceptions are a token whose whole
  body is placeholder words (`your-token-here`) or a run of `x`, and an `ACCA…`
  key whose body holds only the letters A, C, G and T (it reads as DNA). Verified:
  a `ghp_…` token is found even with `entropy_threshold = 6.0`. These are also
  scanned **inside comments**, so a commented-out live-shaped key is still caught.
  Slack and Discord webhook URLs are deterministic too, so they are scanned with
  no entropy floor and found inside comments. The finding covers the whole URL,
  `https://` included, so `--replace-with env` swaps it for a single variable.
- **Each heuristic value detector has its own fixed floor, independent of the
  config threshold:** JWT 3.3, connection string 2.5, hex 3.5, Base64 3.8,
  Stripe-test 3.0 (bits/char). Verified: a JWT and a connection string are still
  found with `entropy_threshold = 6.0`. Unlike the deterministic matches, these
  are **not** scanned inside comments, where "comment" means a **full line
  starting with `#` or `//`**: a value in a `/* … */` block, on a ` * `
  continuation line, or in a trailing comment after code still flags.
  Assignments to a credential name (`# password = "…"`) are reported in full-line
  comments too.
- **`entropy_threshold` (default 3.5) gates only variable-assignment and
  XML-attribute findings**: those caught by the *variable name* rather than a
  value pattern. Password-family **variable assignments** (`password`, `passwd`,
  `passphrase`, `private_key`, `secret_key`, and names such as `db_password`,
  `DB_PASSWORD` and `smtp_password`, but not `pwd`; the clamp does *not* apply to
  XML pairs such as `<add key="Password" value="…"/>`, but it does to an attribute
  that has such a name itself, `<user password="…"/>`) use a lower floor of
  `min(entropy_threshold, 3.0)`: verified, `password = "Summer2024!"` (entropy ≈
  3.1) is flagged **high** even at `entropy_threshold = 6.0` (the floor clamps at
  3.0), so a memorable password below the default 3.5 is still caught.

Standalone hex/Base64 fires **only when the value is quoted**; an unquoted
high-entropy value is caught only when assigned to a credential-named variable
(verified: unquoted hex on `api_key = …` → `variable:api_key`; the same value
bare → nothing). This deliberately spares unquoted git SHAs and checksums.

---

## Scan modes

Exactly one *behaviour* applies per run; the precedence/forcing rules are in
[Flag combinations](#flag-combinations--precedence).

### Interactive (default)

`credactor <target>` with no mode flag walks each finding and prompts
`Replace? [y/N]`. `y` redacts that finding (creating a `.bak`), `n`/Enter skips.
Requires a TTY once there are findings to prompt for: piped stdin is then rejected
with exit 1, while a clean tree still reports and exits 0 (use `--dry-run`/`--ci`
to report, or `--fix-all --yes` to redact unattended; mask mode cannot run
unattended). Git Bash/mintty on Windows is seen as a pipe by native Python; run
`winpty credactor …` there. Exit code is **1** if any finding is left unresolved,
and **0** if all are resolved or none were found.

Each finding is shown before its prompt (verified output):

```text
  [1/2]  config.py  --  line 1
  Type     : pattern:Stripe live key
  Severity : critical
  Value    : sk_l[REDACTED]

  Replace? [y/N]:
```

`y`/`yes` prints `-> Replaced.`; `n`/Enter prints `-- Skipped.`; any other answer
re-prompts (`Please enter 'y' or 'n'.`); Ctrl-C or EOF stops and reports how many
replacements were already applied. After Ctrl-C or EOF, findings without an answer
count in the total but not under `skipped`. The session opens with a banner naming
the prompt count (deduplicated, so it can be lower than the report's finding
count) and closes with a `Summary: X replaced | Y skipped | Z total` block, plus a
rotate-credentials reminder when at least one value was replaced; the first
approval also prints a `[WARN] Plaintext backup created…` pointer at
`--secure-delete`/`--secure-backup-dir`. Answering `y` on a **private key block**
finding is refused (see [Multi-line findings](#multi-line-findings)): it prints
`-> Replacement failed -- skipping.`, is counted under `skipped` in the summary
(`--fix-all` labels the same refusal `failed`), and the run exits 1.

### `--dry-run`

Reports findings and **modifies nothing**. Verified: a directory with one secret
exits **1** and the file is unchanged; a clean directory exits **0**.

```bash
credactor --dry-run .          # exit 1 if anything found, 0 if clean
```

### `--ci`

Pipeline gate. Forces read-only (`--dry-run`), suppresses prompts, exits 1 on
findings. Verified: `--ci` on a secret exits **1** and leaves the file unchanged.
**`--ci` + `--fix-all` is rejected with exit 2** (read-only by design).

```bash
credactor --ci .                       # exit 1 on findings, 0 clean
credactor --ci --fail-on-error .       # also exit 2 if files were unreadable
```

### `--fix-all` (+ `--yes`)

Batch-redacts every finding in one pass. Prints a summary and asks for **one**
confirmation (`Proceed? [y/N]`) before writing. With `--replace-with mask` there
are two: the mask question first, then `Proceed?`. Verified:

- `--fix-all --yes` redacts the secret and exits **0** (no per-finding prompts).
  With `--replace-with mask`, `--yes` does not answer the mask confirmation.
- Without `--yes`, a non-TTY stdin (pipe / CI / `</dev/null`) **aborts**. Pass
  `--yes` to proceed unattended.
- `--fix-all` acts on **every** finding, including false positives (see
  [Limitations](#limitations)). Always `--dry-run` first.
- **Private key blocks are refused** (warned, counted failed, exit 1); see
  [Multi-line findings](#multi-line-findings).
- **`.bak` files are refused** (warned, counted failed, exit 1); see
  [Backup & safety](#backup--safety).

```bash
credactor --fix-all .            # interactive confirm, then redact
credactor --fix-all --yes .      # unattended (CI / scripts)
```

### `--staged`

Scans only files staged in git (`git diff --cached`), reading the **staged index
blob**. **Read-only: it forces dry-run even with `--fix-all`** (a pre-commit hook
must never rewrite the tree mid-commit). Verified: `--staged --fix-all --yes` on a
staged secret exits **1** and leaves the working file **unmodified**.

- **Errors.** Exits **2** in a non-git directory (see below), when git cannot list
  the staged files (a damaged index, say) or when it cannot read one of them, with
  or without `--fail-on-error`: a hook cannot call a commit clean that it could not
  read. A **file** target and `--staged` with `--scan-history` are rejected (exit 2).
- **Target.** Only staged files inside the target directory are scanned. Others are
  skipped with a run-level `[WARN]` naming the count. Run `--staged` from the
  **repository root** (as the shipped hooks do) to gate every staged change.
- **File types.** Staged `.json` files are scanned only with `--scan-json`, otherwise
  skipped with a warning naming the file. Other staged files whose type is not in the
  scan list, such as `.md`, `.sql` or a `Dockerfile`, are skipped without a notice,
  and the run can exit 0. Files that `.gitignore` names and files in skipped folders
  such as `node_modules` are scanned too once they are staged.
- **Damaged UTF-16.** A staged UTF-16 file with an odd number of bytes cannot be
  read. A `[WARN]` names it and the run exits 2, with or without `--fail-on-error`.
  Save the file again, best as UTF-8. A directory scan warns about such a file too,
  and exits 2 only with `--fail-on-error`. If the odd byte is not at the end, or is
  an extra NUL, it can exit 0 even then. A line such as `TOKEN=<token>` in plain text
  that was appended to a UTF-16 file (`echo >>`) is treated the same way by `--staged`.
  When the number of bytes stays even, a line without a name and a `=` or `:` in front
  of the secret is not noticed there either. A directory scan reads
  it as Chinese characters when the number of bytes stays even: it finds no secret in
  it and exits 0 without a warning. Look at such a line before you save the file again.
- **Secrets beside a file that cannot be read.** `--staged` lists what it found in the
  other files and then exits 2. A file that `.credactorignore` names is not read.
- **UTF-32, and UTF-16 with little ASCII text.** `--staged` does not find secrets in
  these, even with the `[encoding]` extra installed. A `[WARN]` says that the encoding
  could not be confirmed, and the run can exit 0. A damaged file of this kind may get
  only that warning too. A directory scan with the extra reads the undamaged ones.
- **Config files.** Staging `.credactor.toml` or `.credactorignore`, with or without
  code, triggers `[WARN] Suppression/config files staged alongside code changes:
  <names>. Review these for detection-bypass attempts.`
- **Same scan as the working tree.** That includes PEM blocks and secrets inside
  triple-quoted and template-literal strings.

A secret inside such a string is reported at the line that holds it, not the line
that opens the string, so `--fix-all` can replace it there. This holds for every
scan mode:

- A `.credactorignore` `path:line` entry for the opening line suppresses bare values
  inside the string. A provider token or named credential on an inner line is still
  reported unless that line has its own entry.
- A `path:line` entry for another line, or a `credactor:ignore` comment on it,
  suppresses the copy on that line.
- A bare value found only in hash fields is not reported. When the same bare value
  also stands outside a hash field, it is reported at the first line that holds it,
  even if that line is the hash field, and again at a hash field that comes later.
  Other bare copies are not listed. Values in their own quotes outside a hash field,
  provider tokens and named credentials are reported on each line that holds them. A
  provider token is reported in a hash field too.

```bash
credactor --staged --ci          # canonical pre-commit gate
```

### `--scan-history`

Scans up to the 100 most recent **file-changing** commits of `git log -p`,
reporting the commit hash where each secret was introduced. Verified: finds a
secret that was committed then removed from the working tree. **Read-only: it
forces dry-run even with `--fix-all`**, because history findings are committed
content, not files on disk. To purge a committed secret, rewrite history (e.g.
`git filter-repo`) and rotate the key.

What is covered:

- **Branch.** Only the history of the checked-out branch is read. A secret that was
  committed only on another branch is not found, and no notice says so. Check out
  each branch you want to scan.
- **Target.** The whole repository is scanned, also when the target is a
  subdirectory. This differs from `--staged`. A **file** target is rejected (exit 2).
- **More than 100 commits.** A `[WARN]` states that only the most recent 100 were
  scanned. Empty commits, merges and commits that only delete files do not count
  toward the 100 and do not cause the warning. The exit code does not change.
- **Shallow and partial clones.** A shallow clone (`git clone --depth N`) gets no
  notice: only the commits it holds are scanned, and the run exits 0 when they are
  clean. A partial clone (`--filter=blob:none`) with missing objects exits 2, because
  git fetches nothing. Scan a full clone.
- **File types.** Text files of any type are scanned, `.json` without `--scan-json`
  included. Files that git treats as binary are not. A `[WARN]` names those whose
  type is in the scan list, so not a `.json`, `.sql` or `.ipynb` file.
- **Merges.** Changes made while resolving a merge are not scanned, and the run does
  not say so.
- **Multi-line strings.** A bare value inside one is found only when both the opening
  and closing quotes are inside the diff hunk (3 lines of context), so one added in
  the middle of a long docstring is not seen. A `diff.context` setting below 3
  narrows this further, and a higher one widens it. Provider tokens and named
  credentials on added lines are found either way.
- **Git settings.** Prefix, colour, external diff and signature settings of the
  repository have no effect.
- **Ignore rules.** `.credactorignore` filename and `file:line` rules apply. A
  `file:line` rule matches by line number in every scanned commit, where that line
  may have held something else. A `[WARN]` says how many lines of older commits such
  rules hid.

Exit code and output:

- Exits **2** in a non-git directory and when `git log` fails, except in a repository
  with no commits on any branch, which has nothing to scan and exits **0**.
- In `-f json` output the `file` field has the form `path (commit <hash>)`, and the
  hash is also in the separate `commit` field, so join pipelines on `commit`, not
  `file`. The hash is cut to 12 characters. `-f sarif` output has no `commit` field:
  the hash is only in the `uri`, in the same form.

```bash
credactor --scan-history .
```

> **Non-git hard error:** `--staged` and `--scan-history` exit **2** when the
> target is not a git repository (verified), a deliberate guard against a
> false-clean exit 0. `--scan-history` still works on a *bare* repository.

---

## Replacement strategies

Apply to `--fix-all` and interactive redaction. Verified outputs for the line
`api_key = "ghp_…"`:

| `--replace-with` | result | notes |
|------------------|--------|-------|
| `sentinel` (default) | `api_key = "REDACTED_BY_CREDACTOR"` | fails loudly at runtime; stays quoted |
| `env` | `api_key = os.environ["GITHUB_TOKEN"]` | language-aware reference (quotes consumed) |
| `custom` (+`--replacement X`) | `api_key = "X"` | your own string |
| `mask` | `api_key = "ghp_....e4Io"` | keeps a few edge chars around `....`; needs terminal confirm |

- **`--replacement` works in `sentinel` mode too**: it overrides the sentinel
  string (verified: `--replacement JUSTREPL` → `api_key = "JUSTREPL"`).
- **Re-scan with the same `--replacement`.** A URL whose password was replaced
  by your own string is reported again by a plain `--ci`, which cannot know the
  string. Pass the same `--replacement`, or set `replacement` in
  `.credactor.toml`.
- **Choose a replacement that no password holds.** With `--replacement changeme` a
  password such as `changeme@123` counts as replaced already and is not found.
- **Env-mode variable naming derives from the finding**, not always the variable
  name: a *variable* finding `api_key = …` → `os.environ["API_KEY"]`; a *pattern*
  finding (a `ghp_…` token) → `os.environ["GITHUB_TOKEN"]`; a finding that only an
  ingested report has → the rule id (`github-pat` → `GITHUB_PAT`). Different
  secrets of the same kind get the same name, without a warning. Give them
  different names by hand. Vendor pattern rules write the vendor's usual variable
  name (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `HF_TOKEN`, `SENDGRID_API_KEY`,
  `SLACK_WEBHOOK_URL`, and similar). Verified for Python (`os.environ[...]`), JS
  (`process.env[...]`), Ruby (`ENV[...]`) and Kotlin (`System.getenv(...)`, the
  same form as Java); the Java, Go and PHP forms are covered by the test suite. A
  name that would share 8 letters or digits in a row with the secret itself, or
  hold the whole of a shorter one (case and separators ignored; only the secret
  part of a URL or PEM value is compared), becomes `CREDENTIAL`, so the rewritten
  line cannot hold a copy of the secret.
- **Replacement is validated** (allowlist `[A-Za-z0-9_-]+`): in sentinel, custom
  and mask mode a dangerous value (`bad;rm -rf`, markup, newlines, control
  chars) is **rejected with exit 2** (verified). Env mode ignores
  `--replacement`, an empty one included, prints a `[WARN]` and does not check
  the value. This guards against injection into rewritten files. An **empty**
  `--replacement` (e.g. from an unset shell variable) is **also rejected with
  exit 2**: the allowlist requires `+` (one or more), so an empty value cannot
  silently excise the secret with no marker.
- For a secret in quotes, env mode keeps code in the languages below parseable. A
  false alarm on unquoted code can still break a line: `password = self._users[
  auth["name"] ]` became `password = REDACTED_BY_CREDACTOR auth["name"] ]`. Several
  thousand Python,
  JavaScript, TypeScript, Ruby and Go files with secrets put into their strings
  were run through it, and each still parsed afterwards. The Java forms below were
  compiled with JDK 25. The Kotlin and PHP forms are covered by the test suite only,
  without a compiler. Types are not checked: Go refuses `os.Getenv(…)` where the
  literal became a named string type (`var t Token = "<token>"`). Note it emits an
  env **reference** (e.g. `os.environ["KEY"]`), not the import it needs. Add the matching import (e.g. `import os`) if the file
  doesn't already have one, or it will raise `NameError` at runtime.
- **Env mode falls back to the sentinel** where an expression is not allowed or
  would change the meaning. The quotes stay and the value becomes
  `REDACTED_BY_CREDACTOR`:
  - a secret inside a longer string: a `Bearer` header, a connection URL, a JSON
    document in single quotes, a quoted secret on a line of a multi-line string or
    heredoc, or code inside a template or f-string (`${f("<token>")}`);
  - a literal joined to another one without an operator, before or after it, on the
    same line or on the next (`"head-" "<token>"`). With `+` it gets the reference;
  - a literal with a string prefix such as `b"…"`, `r"…"` or `f"…"`;
  - a string in a comment or a docstring, and a bare token on its own line;
  - Python: a `case` pattern, a type annotation and `Literal["…"]`;
  - JavaScript and TypeScript: an object key, a path in `import`, `export … from` or
    `require(…)`, a JSX attribute (`<Login token="<token>" />`; with braces,
    `token={"<token>"}`, it gets the reference), a type, also as a type argument
    (`Pick<A, "<token>">`), and an `enum` member;
  - Ruby: a `"<token>": 1` key, a `:"<token>"` symbol and an `in` pattern;
  - Go: a `const`, an import path, a struct tag and the length of an array type;
  - Java and Kotlin: an annotation argument or its default, a `const val`, and a
    Java constant that the same file uses in an annotation or a `case`, directly or
    through another constant. A constant used in the
    annotation of another file is not seen: it gets the reference, and that file no
    longer compiles;
  - PHP: a `const`, the default of a property or parameter, a `static` variable, an
    attribute, and HTML outside the PHP tags;
  - a `case` label in any of these languages except Ruby. Two of them in one `switch`
    are then the same, which Go refuses to compile;
  - any string in a file that cannot be read to its end (a string or template that is
    never closed) or that is longer than 2,000,000 characters.

  A connection URL falls back only when the quoted string holds more than the URL
  (`"connect postgresql://…"`). When the URL is the whole quoted value, as in `conn = "postgresql://…"`, the finding is a
  standalone assignment and becomes `os.environ["CONNECTION_STRING"]`. This
  sentinel fallback applies to the **language file types**, whose env reference is
  a code expression: `os.environ[…]` in `.py`, `process.env[…]` in
  `.js`/`.ts`/`.jsx`/`.tsx`, `ENV[…]` in `.rb`, `os.Getenv(…)` in `.go`,
  `System.getenv(…)` in `.java`/`.kt`, and `getenv(…)` in `.php`. Every other file
  type (`.sh`, `.env`, `.yaml`, `.txt`, `.cs`, `.tf` and so on) gets a `${VAR}`
  placeholder instead of the sentinel: a bare token there is rewritten to `${VAR}`
  (e.g. `${GITHUB_TOKEN}`), and in a quoted assignment the placeholder goes inside
  the existing quotes (`token = "${GITHUB_TOKEN}"`). This includes `.mjs`, `.cjs`,
  `.mts`, `.cts`, `.kts` and `.pyi`, where `"${VAR}"` is only a plain string. Use
  the sentinel for those files. A directory scan skips these six types unless
  `extra_extensions` names them. In `.sh`, `.bash`, `.env`, and `.env.*` files, a
  secret in its own single quotes becomes `"${VAR}"` so it expands at runtime,
  while a secret inside a longer single-quoted string becomes
  `REDACTED_BY_CREDACTOR`. In `.sh` and `.bash` files, a secret inside a heredoc
  or a string that spans lines becomes `${VAR}` where the shell expands it and
  `REDACTED_BY_CREDACTOR` where it does not. In a shell script
  `DB_PASSWORD='<secret>'` becomes `DB_PASSWORD="${DB_PASSWORD}"`. If the variable
  is not set, the script goes on with an empty value and no error, unless it uses
  `set -u`. In `.sh`, `.bash` and `.env` files a provider token in `$'…'` quotes
  becomes `REDACTED_BY_CREDACTOR`. Any other secret in `$'…'`, such as
  `PASSWORD=$'<password>'`, is not reported. Backtick-quoted values in Go raw
  strings and JS template literals keep their backticks across replacement modes.
  In env mode the secret inside them becomes `REDACTED_BY_CREDACTOR`, also when it
  is the whole literal. Such findings still count as *replaced*. `${VAR}` is a
  real lookup only where something expands it (a shell script, a `.env` loader,
  many config tools). In C# or Terraform it is not a working environment lookup,
  so use the sentinel for those files. The duplicate-copy sweep also uses the
  sentinel in env mode, so a single env-mode run can legitimately leave a mix of
  `os.environ[…]` / `${…}` and sentinel styles in one file.
- **The duplicate-copy sweep never overrides an adjudication.** When a
  rewritten file still holds exact copies of a redacted value beyond the
  adjudicated findings (e.g. a detector deduplicated a repeated value, or a
  second occurrence sits on the finding's own line), they are cleared in the
  same pass and a `[WARN]` states how many. Adjudication owns the **line**:
  answering `n` in interactive review preserves that finding's whole line,
  including any copy of a *different* redacted value on it (recoverable from
  the `.bak`), and the `replaced/skipped` summary always matches the file
  state. Two same-value findings on one line are prompted **once**; the
  answer covers every occurrence there. One edge: when a line carries both a
  skipped and an approved finding, the approval releases the line for the
  sweep of *approved* values (disclosed by the `[WARN]`); the skipped
  finding's own value is never cleared.
- **A password cut out of a URL is swept only on its own line.** When a URL
  also holds a provider token, its password is replaced on that line and not in
  the rest of the file, where the same text can be an ordinary word. A
  connection string without a token is replaced whole, and the sweep looks for
  copies of the whole string, not of the password. Search the file for other
  copies of a URL password after a fix.
- **The sweep works per file.** The sweep covers only the file that holds the
  finding. A copy in another file stays when the scan does not report it there,
  and there is no warning. Search the repository for other copies after a fix.
- **The sweep never rewrites a suppressed line.** A line carrying
  `credactor:ignore`, or one named by a `.credactorignore` `file:line` entry,
  is left as it is by the sweep, in `--fix-all` and in interactive review, even
  when it holds a copy of a value redacted elsewhere. (An ingested finding on
  an inline-ignored line is still redacted itself; see
  [Suppression layers and ingested findings](#suppression-layers-and-ingested-findings).)
- **The sweep keeps a copy in a hash, commit or revision field.** This holds for
  any value, a password with punctuation included, not only hex or Base64. A copy
  of a redacted value whose own key reads like a hash, digest, checksum, commit,
  revision or integrity field (`revision = "<hex>"`, `commit: <hex>`) is left in
  place, by the same rule the scanner uses to not report such a value, and a
  `[WARN]` states how many were kept. A credential keyword in the key
  (`api_key_rev`) still wins, and a known-format token (a `ghp_` or `AKIA` key, a
  JWT, a connection string) is cleared under any key, so those copies are cleared.

### Partial mask

`--replace-with mask` rewrites a secret as up to `--keep-start` leading
characters, the fixed filler `....`, and up to `--keep-end` trailing
characters (default `4` and `4`, capped at `4` per side). Values that do not
qualify fall back to `REDACTED_BY_CREDACTOR`.

How a value is masked, in order:

1. **Plain token.** Every character must belong to `[A-Za-z0-9_\-+/=.]`.
   Whitespace, quotes, backslashes, `$`, `:`, `@`, `%`, and non-ASCII text
   get `REDACTED_BY_CREDACTOR`, so connection strings, `id:secret` pairs
   and passwords with punctuation are fully replaced. A multi-line private key
   is not rewritten in any mode: the run warns, counts it as failed and exits 1. Slack
   and Discord webhook URLs (both `https://` and scheme-less forms) and the password
   and query parts that a `connection string` finding covers also fall back to
   `REDACTED_BY_CREDACTOR`. A provider token inside a URL is masked like any other
   token, also as the password or a query value (`?access_token=ghp_....ulqB`).
2. **Length tier.** Trailing `=` padding is stripped first. The remaining
   length sets the most characters each side may keep:

   | Core length | Max kept per side |
   |-------------|-------------------|
   | 24 or more  | 4                 |
   | 12 to 23    | 2                 |
   | 8 to 11     | 1                 |
   | under 8     | `REDACTED_BY_CREDACTOR` |

3. **Short hex.** A value under 24 characters made only of hex digits (including
   plain decimal digits) gets `REDACTED_BY_CREDACTOR`.
4. **Entropy.** Shannon entropy must be at least `min(3.0, 0.8 * log2(length))`
   bits per character (3.0 from 14 characters up, lower below 14). Repeated
   patterns such as `passwordpasswordpassword1` get `REDACTED_BY_CREDACTOR`.
5. **Kept characters.** `--keep-start` and `--keep-end` can only shrink the
   tier window. Only `[A-Za-z0-9_-]` characters are kept; `+`, `/`, or `.`
   stops the kept run at the edge. If both sides end up empty, the value gets
   `REDACTED_BY_CREDACTOR`.

Properties and rules:

- **Confirmation on every write run.** Whenever `--replace-with mask` is about
  to modify files (either `--fix-all` or interactive review), it prints the
  tier limits and asks `Keep these fragments in the files? [y/N]:` at a
  terminal. `--yes` does not answer or skip this prompt, and there is no flag,
  config key, or environment variable that does. Without a terminal, the run
  aborts with exit **1**. Prompts, the `--fix-all` banner, the `--no-backup`
  warning and the `Aborted:` line go to stderr when stdout is redirected (in
  every mode), buffered input is flushed before reading the mask answer, and
  mask mode aborts unless the prompt stream is a terminal. Mask mode cannot run
  unattended in a script or pipeline.
- **Fixed windows and deterministic output.** The mask depends only on the
  value and the two keep counts, so the same secret gets the same mask across
  files and runs. Repeated runs with different flags cannot expose more than
  the tier's first and last characters. If your external store displays the
  last four characters of each secret, pass `--keep-start 0` to keep only the
  tail in the file.
- **CLI only.** Mask mode and the keep counts cannot be set in
  `.credactor.toml`, so a repository config file cannot weaken `--fix-all`
  into leaving secret fragments behind.
- **`--replacement` is ignored.** Passing `--replacement` with `--replace-with
  mask` logs a warning; non-maskable values always get `REDACTED_BY_CREDACTOR`.
- **Copy sweep.** Duplicate copies cleared by the sweep get the same mask as
  their matching value, or `REDACTED_BY_CREDACTOR` if not maskable.

Residual risks to weigh before keeping fragments in files:

- Up to 8 characters of a secret become public in the file. Scan reports
  already show the first 4 characters; combined with the file, someone holding
  both sees 4 + 2 characters of a 12-to-23-character secret and 5 of 8
  characters of an 8-character secret.
- Human-chosen passwords of letters and digits from 8 characters up (such as
  `Winter2024` -> `W....4`) usually pass the entropy rule and are then masked,
  unless they hold punctuation or spaces.
- Short tiers collide more often, especially when provider tokens share a
  prefix. Identical masks do not prove identical secrets, and different masks
  do not prove a secret is live.
- Long dictionary-style values with no spaces are eligible, and their edge
  characters can hint at words.
- Secrets already committed stay in git history. Hand-typed values matching
  `abcd....wxyz`, including space-padded mask shapes inside quotes such as
  `" abcd....wxyz "`, are treated as masks and ignored.

---

## Backup & safety

By default Credactor writes a `.bak` copy of each modified file before changing
it. Verified behaviour:

| Flags | `.bak` beside file? | backup location | after redaction |
|-------|--------------------|------------------|-----------------|
| *(default)* | yes (contains the original secret) | next to the file | kept; delete manually |
| `--no-backup` | **no** | (none) | original is lost unless in git |
| `--secure-backup-dir DIR` | no | written into `DIR` as `<name>.<hash>.bak` | kept in `DIR` |
| `--secure-delete` | created then wiped | next to the file | overwritten with random bytes, deleted |

- **`--secure-backup-dir` fails closed.** If the directory is unwritable, or its
  path resolves through a symlink (leaf or any ancestor), Credactor refuses to
  leave an in-repo plaintext `.bak`: it **skips the file** (no backup, no
  redaction) and exits 1. The macOS system link `/tmp` is accepted. Verified: a
  symlinked backup dir leaves the source file unredacted.
- `.bak` files contain the secret in **plaintext**, and general scanners will flag
  them. Use `--secure-delete` or `--secure-backup-dir` (outside the repo) for a
  clean tree. Credactor does not scan `.bak` files in a directory walk (except
  backups of `.env` files), so a clean re-scan does not mean that the backups are
  gone.
- **A `.bak` file is never rewritten.** `.env.bak` and `.env.production.bak` match
  the `.env.*` file type, so a scan and `--staged` report the secrets in them until
  you delete them or ignore `*.bak`. `--fix-all` leaves them byte for byte as they
  are, warns `not rewritten: it is a backup (.bak)`, counts each finding as failed
  and exits 1. Interactive review prints `-- Not rewritten: it is a backup` and does
  not ask. The same holds for any file whose name ends in `.bak` (in any case) that
  a report names or that you name on the command line. Delete such a file by hand.
- **A file with nothing to replace is left alone.** Every edit is planned in
  memory first, so when no value in a file can be replaced (typically a stale
  ingested report) the file is neither backed up nor rewritten, and keeps its
  inode, hard links and extended attributes. A backup holds exactly the bytes
  Credactor read and edited and is created with mode `0600` whatever the
  original's mode (no setuid bit is carried over). It is removed again if the
  file changed meanwhile and is not rewritten, on Linux and macOS also when the
  file's directory was moved or replaced during the run. It can stay when the run is
  interrupted with Ctrl-C, or when the directory became read-only during the run. If
  it could not be removed, a `[WARN]` names it (`… could not be removed`). Credactor
  removes only the backup it made itself, never another file that has taken its
  name. A new `--secure-backup-dir`
  is created `0700`, and an existing one that is open to other users gets a
  warning. Delete strays before committing.
- **No other process should edit the files during a write run.** Just before a
  file is rewritten it is checked against what was read. If its size,
  modification time or inode changed meanwhile (an editor saved it, another
  run touched it), it is left as it now is, with a warning, and its findings
  stay unresolved (exit 1). Re-run once nothing else is editing the tree. The
  same holds when a directory on the file's path was moved or replaced by a
  symlink: a rewrite only goes to a file that is still inside the scan target
  through real directories.

```bash
credactor --fix-all --secure-delete .                 # redact, wipe backups
credactor --fix-all --secure-backup-dir /tmp/cred-bak .
```

### Recovering an over-redaction

The `.bak` is your undo (verified):

```bash
diff src/config.py.bak src/config.py   # see exactly what changed
cp   src/config.py.bak src/config.py   # restore the original, keeping its mode
```

`cp` keeps the file's own mode. `mv` restores the content too, but with the
backup's mode, `0600`, so re-apply the original mode after it.

With `--secure-backup-dir DIR`, the backup lives in `DIR` rather than beside the
file, and its name carries a short hash of the original path
(`config.py.<hash>.bak`) so two files with the same basename in different
directories never overwrite each other's backup. Recover by matching on that
basename (use `diff` to confirm the right copy before restoring):

```bash
ls DIR/config.py.*.bak                          # find the backup(s) for that file
diff DIR/config.py.<hash>.bak src/config.py     # confirm it is the right copy
cp   DIR/config.py.<hash>.bak src/config.py     # restore the original
```

With `--no-backup` or `--secure-delete` there is no `.bak`; recover from git, if
the original was committed. Before the redaction is staged:
`git checkout -- <file>`. After it is staged: `git checkout HEAD -- <file>`.
After it is committed: `git show HEAD~1:<file>` prints the original (use the
commit before the redaction).

### `.bak` files and git

`.bak` backups and `*.credactor.tmp` temp files hold **plaintext** secrets,
and Credactor **never edits your repository's `.gitignore`**, so in your own
project a plain `git add .` **will stage them**. Add `*.bak` and
`*.credactor.tmp` to your `.gitignore` (Credactor's own repo does exactly
that at `.gitignore:39,42`), or use `--secure-delete` /
`--secure-backup-dir` (outside the repo) for a clean tree.

### What `--secure-delete` does

On a successful redaction the `.bak` is overwritten with `os.urandom()` bytes,
`fsync`'d, then unlinked (`_remove_own` in `redactor.py`). Verified: no `.bak`
remains afterwards. If the rewrite fails, the backup is wiped too and the file
keeps its content. On Linux and macOS this also works when the file's directory was
moved during the run. Where the backup cannot be found again, a `[WARN]` says that it
`may still hold secrets in plaintext`: look for it in the moved directory. If the
directory became read-only, the `.bak` is overwritten but stays, with a `[WARN]`. If
another file has the backup's name by then, that file is left alone. If the run is
interrupted with Ctrl-C between the backup and the rewrite, the plaintext `.bak`
stays, so check for one after an interrupted run. A single-pass overwrite is
**not** a forensic guarantee on copy-on-write / SSD / journaling filesystems.

### Other safety properties (verified)

- **Atomic writes:** both the backup and the rewrite go through a temp file then
  `os.replace`, so a crash leaves the original intact (`_write_atomic` and
  `_create_backup` in `redactor.py`). The temp file is removed after a write
  error, or named in a `[WARN]` if that fails. Ctrl-C or a kill during the backup step can leave a
  `tmp*.credactor.bak` that holds the plaintext, in the backup directory if one
  is set. A kill during the rewrite can leave a `tmp*.credactor.tmp` with the
  redacted text. Delete them.
- **Permissions preserved:** a `chmod 600` file stays `600` after redaction.
- **Multiple secrets per file:** replaced bottom-to-top so line numbers stay
  valid.
- **Masking:** output shows only the first 4 characters (`AKIA[REDACTED]`); the
  full secret never appears in text, JSON, or SARIF.
- **Symlink boundary:** a file symlink resolving outside the scan root is
  skipped.
- **Encoding:** UTF-8 (including BOM), Latin-1, and UTF-16 with an ASCII-dominant
  payload (with or without BOM, recognised by its NUL byte-parity signature) work
  without an extra. Other encodings (for example UTF-32, mixed-script UTF-16) need
  the optional `charset-normalizer` (`[encoding]`) extra
  (`pip install 'credactor[encoding]'` or `uv tool install 'credactor[encoding]'`;
  the Homebrew formula already includes it). Without it such a file is read as
  Latin-1 and its secrets can be missed, but Credactor prints a `[WARN]` whenever
  it cannot confirm a file's encoding and falls back to Latin-1, so the miss is
  not silent. With the `[encoding]` extra installed, a very small UTF-8 file with
  a non-ASCII character can be read in the wrong encoding. An ingested finding
  whose value holds that character is then not replaced: the run says the value is
  not found and exits 1. A file whose detected multibyte encoding fails to decode
  mid-stream (e.g. truncated UTF-16) is treated as unreadable: warned, counted for
  `--fail-on-error`, never a silent all-clear. Install the extra for reliable
  detection on a non-UTF-8 codebase.

---

## Output formats

### `--format text` (default)

Human-readable report; the credential is masked to its first 4 characters +
`[REDACTED]`. `--no-color` strips ANSI codes (auto-disabled when stdout is not a
terminal). Paths, source lines and types are printed safe for a terminal or a CI
log: escape sequences are removed; control, line-break and bidirectional
characters, and bytes that could not be decoded, show as `?` (a tab as a space);
and CI workflow command markers (`::` at the start of a line, `##[` and `##vso[`)
are broken with a `?`. The same applies to the values in warnings on stderr. JSON
and SARIF are not sanitized for terminals: they escape control characters, and
write the command markers with a JSON escape (`#\u0023[`), so the data is
unchanged. A text report line in the same file holding a URL password under 4
characters as a whole word (no `[A-Za-z0-9_]` on either side) is replaced by the
masked value alone, while longer bare URL passwords repeated on the same line are
also masked. Multi-line findings store only their own source line in `raw`, so
suppressed sibling lines are not printed. Verified output:

```text
======================================================================
  CREDENTIAL SCAN REPORT  --  2 finding(s) in 1 file(s)
======================================================================

  FILE: config.py
  ------------------------------------------------------------
  Line    1  [CRITICAL]  [pattern:Stripe live key]
           api_key = "sk_l[REDACTED]"
  Line    2  [HIGH]  [variable:password]
           password = "Tr0u[REDACTED]"
```

### `--format json`

Machine-readable. Verified top-level keys: `findings`, `count`; each finding:
`file`, `line`, `type`, `severity`, `value` (masked), `commit`. The full secret
never appears (verified: masked in JSON and SARIF).

A secret found in the run is also masked where it appears in a path, in every
format (the `Scanning:` line on stderr is printed before the scan and shows the
full path of the target, unmasked): the text report adds a note under the `FILE:`
line, and the SARIF message says the same. Paths and types are masked only with
values of at least 8 characters that are not a plain number or a plain word
(letters in one case, or capitalised), so a password that is also a word does not
change unrelated paths or rule ids. Such a path no longer points at the file (in
SARIF, the annotation link breaks); rename the file or directory as part of the
fix. File names are not scanned, so a secret that appears only in a name is
neither found nor masked.

```bash
credactor --ci -f json . > findings.json
```

### `--format sarif`

SARIF **2.1.0** for GitHub Code Scanning. Verified: valid document (`version`
`2.1.0`, `runs[].tool.driver.name = Credactor`, `runs[].results`), with
column-level regions (`startColumn`/`endColumn`). `multiline:*` findings, and
ingested findings whose value is not on the line as reported, have line numbers
only. Severity maps to SARIF `level` as critical/high → `error`, medium →
`warning`, low → `note`; rule ids sanitise `:` to `-` (`pattern-AWS access key`,
`external-gitleaks-<rule>`).

```bash
credactor --ci -f sarif . > results.sarif
```

> In non-CI, non-text runs Credactor reports and exits 1 (it does not enter
> interactive redaction with JSON/SARIF output). With an explicit `--fix-all`
> it redacts: stdout stays a single parseable JSON/SARIF document and the
> confirmation/summary text goes to stderr.

---

## Configuration

### `.credactor.toml`

Searched in the target directory and up to **5 parent directories**, stopping at
the project root. The **nearest** file found wins and is the only one loaded (no
merging with parent configs). A config discovered **outside** the project root is
refused unless passed explicitly with `--config`. The project root is the nearest
ancestor directory that holds `.git`. With no `.git` above the target, the target
itself is the root, or for a single-file target the directory that holds the
file. A `.credactor.toml` in that directory is loaded. One in a parent directory
is found, refused with an `[ERROR]` naming it, and the scan runs on defaults.
Under `--ci` an outside-root config is always refused, and when it was named
explicitly via `--config`, the refusal is **fatal, exit 2** (like a missing or
unparseable `--config`): a CI gate must never silently fall back to defaults
when the pipeline expected config-driven settings or
`[ingest]` sources. Verified keys:

| Key | Effect |
|-----|--------|
| `entropy_threshold` | Float 0.0 to 6.0 (default 3.5). Does **not** apply to deterministic provider prefixes. Verified: `entropy_threshold = 6.0` still finds a `ghp_…` token. |
| `min_value_length` | Int 1 to 200 (default 8). Like `entropy_threshold`, does **not** apply to deterministic provider prefixes or PEM blocks (their regexes pin their own length, so a `ghp_…` token is found even at 200); gates heuristic and assignment values only. Verified: a generic password assignment is suppressed at 200. |
| `skip_dirs` | List of directory names to skip (case-sensitive). A name matches at any depth. A path (`a/b`) or a trailing slash (`a/`) matches nothing, and there is no warning. |
| `skip_files` | List of exact file names to skip, in any directory (case-sensitive; no paths, no wildcards). Verified: `skip_files = ["app.py"]` → 0 findings. |
| `extra_extensions` | List of extra extensions to scan (lowercased; warn if a leading dot is missing). |
| `extra_safe_values` | List of values to never flag (case-insensitive). |
| `replacement` | Default custom replacement (an explicit `--replacement` wins). |
| `[ingest]` `from_gitleaks` / `from_trufflehog` / `from_betterleaks` | Report paths for ingestion. |

An unknown key, also inside `[ingest]`, is ignored **with a warning**. So is a
list key or an `[ingest]` path of the wrong type: `from_gitleaks = 3` prints a
`[WARN]`, no report is read, and the run goes on. A misspelled `entropy_treshold`
is therefore reported. The replacement mode (`sentinel`/`env`/`custom`/`mask`) and
`--keep-start`/`--keep-end` counts cannot be set in `.credactor.toml`.

### `--config PATH`

Use a specific config file (verified: `--config cfg.toml` with
`min_value_length = 200` suppresses a generic password assignment). An explicit
`--config` is honored even outside the project root (non-CI). A `--config` path
that cannot be honored (it does not exist, is not a file, is unreadable, or
contains invalid TOML) is a **fatal error, exit 2**; it is never silently ignored.
(A *discovered* `.credactor.toml` with a TOML syntax error is a different case: it
warns and the scan falls back to defaults. A file that is not UTF-8, such as one
saved as Latin-1 or UTF-16, counts as invalid TOML in both cases.)

Valid TOML with a bad value is not fatal. An `entropy_threshold` or
`min_value_length` that is not a number or is outside its range prints a `[WARN]`
and the default is used, for a discovered config and for `--config` alike,
including under `--ci`. A number in quotes, a `min_value_length` with a
fraction, `true` and `false` are converted and used when the result is in range, with
a `[WARN]` that shows how to write them (`min_value_length = false` is 0 and gives the
default, and so does a fraction in quotes): `min_value_length = "150"` acts as 150, and so does `150.7`. A whole
number with a point, such as `8.0`, gives no warning. An unsafe
`replacement` string is the exception: it exits 2. A `replacement` that is not a
string is ignored with a warning.

### `--scan-json`

`.json` files are **not scanned by default** (high false-positive rate from API
data). Verified: a secret in a `.json` is found **only** with `--scan-json`
(0 → 1).

### Scanned file types

During a directory walk only these extensions are read:

`.py` `.js` `.ts` `.jsx` `.tsx` `.sh` `.bash` `.env` `.env.*` `.cfg` `.ini`
`.toml` `.yaml` `.yml` `.rb` `.go` `.java` `.php` `.cs` `.kt` `.tf` `.hcl`
`.conf` `.config` `.properties` `.xml` `.pem` `.key` `.crt` `.txt`

plus SSH / private-key files matched by name (`id_rsa`, `id_dsa`, `id_ecdsa`,
`id_ed25519`) and a file named exactly `env` (no leading dot, no extension;
`env.local` is not scanned). `.json` is read only with `--scan-json` (in directory
walks and `--staged` alike). A file named **directly** on the command line is
scanned even if its extension is not in this list.

> **`.env.*` is a literal-filename rule, not an extension rule:** it matches
> dotfiles whose name starts with `.env.` or `.env-` (`.env.production`,
> `.env-local`). A file
> like `x.env.production` has the extension `.production` and is **not**
> scanned in a walk; name it directly or add the extension via
> `extra_extensions`.

### `--fail-on-error`

Exit **2** if any file could not be scanned (permissions, encoding, a non-regular
file such as an in-tree FIFO, if its name is of a scanned type), including a
directory that could not be traversed (warned and counted), and a `.gitignore` or
`.credactorignore` that is refused: a FIFO or other special file, unreadable, or a
symlink that leaves the scan root. A directory named `.credactorignore` in the
scan root counts too, and so does one named `.gitignore` in any folder that is
walked; the files inside such a directory are still scanned. The scan goes on
without that file's patterns. An ignore file over 1 MiB
is read up to 1 MiB, with a warning, and is not an error. Verified: a directory
whose only file is unreadable exits **0** without the flag (a warning only) and
**2** with it. Two scope notes: size- and type-based skips (the 50 MB per-file
cap, unscanned extensions, `.json` without `--scan-json`, `.gitignore`d files) are
warned or noted but are **not** errors and do not trip the flag; and when the flag
fires, the run exits **before** printing the findings report. With `--fix-all`
nothing is redacted in that case.

### `--verbose` / `-v`

Logs scan activity to stderr, including why findings were suppressed. Verified
sample: `[SKIP] …/app.py:2 suppressed by inline credactor:ignore`. Suppression
breadcrumbs name the kind: `inline`, `allowlist
(file-level|glob|file:line|value-literal)`, `safe value heuristic`, or
`hash context`. A whole-file allowlist match in a directory walk logs
`file-level`; the same entry matching on the per-line path logs `glob`.
Ingested findings filtered by the allowlist log the same
`suppressed by allowlist (<kind>)` breadcrumb (allowlist entries are the only
suppression layer that applies to them; see
[Suppression layers and ingested findings](#suppression-layers-and-ingested-findings)).
A `file:line` allowlist suppression of an inner line in a multi-line string
also logs one `[SKIP] <file>:<line> suppressed by allowlist (file:line)` line
per suppressed line.

---

## Suppression

### Inline

`credactor:ignore` in a `#`, `//`, `/* … */`, or `<!-- … -->` comment, **on the
same line** as the secret (per-line only: a directive on the line above does
not carry over). Other comment markers (`--`, `;`, `%`) are **not** recognised:

```python
test_key = "abc123"  # credactor:ignore
```

The directive must come first in its comment: `# credactor:ignore test only`
works, `# test only credactor:ignore` does not. After another marker, start a new
comment: `# noqa # credactor:ignore`. Case does not matter. The marker is matched
as text, so `"# credactor:ignore"` inside a string on the same line suppresses the
finding too.

### `.credactorignore`

In the scan root. A `.credactorignore` is loaded only for a **directory scan**
(its root is the scanned directory). A single-file target (`credactor app.py`)
does **not** apply one; point Credactor at the directory instead, or use inline
`# credactor:ignore` (which works on any target). A single-file run that finds a
`.credactorignore` beside the target **warns** rather than silently ignoring it.
Entry types (verified against a 2-secret file, baseline 2):

| Entry | Example | Effect |
|-------|---------|--------|
| Glob (whole file) | `app.py` or `tests/**` | suppresses matching files → 0 |
| `file:line` | `app.py:2` | suppresses one line → 1 (positional only; the value is not checked) |
| Value literal | `test_fixture_value` | suppresses that exact value anywhere |
| `value:<literal>` | `value:aB3/xY9+zQ==` | value literal containing `. / ? *` (base64/JWT/connection strings) that would otherwise be read as a path/glob |

> **Paths.** Entries do not work like `.gitignore` lines. A path is matched whole, from the
> scan root: `app.py` matches only the file in the root, use `*/app.py` for the
> ones below. A directory name suppresses nothing (`tests/`, and `tests` is read
> as a value): write `tests/*`. A leading `/` or `./` matches nothing.

> **No globstar.** Matching uses `fnmatch`, which has no `**` semantics: `**`
> behaves like `*`, and `*` already crosses `/`. Catch-all patterns warn at load
> time. `file:line` and value-literal suppressions also log a warning so they get
> reviewed.

---

## What is not flagged

Beyond explicit suppression, Credactor auto-skips a range of values and
locations. Verified: each of the following yields 0 findings:

- **Safe values:** placeholders (`your_api_key`, `changeme`, `placeholder`,
  `TODO`, `change_this`), the literal strings `test_password` / `mock_api_key` /
  `fake_secret`, the sentinel `REDACTED_BY_CREDACTOR`, and exact partial-mask
  shapes (`[A-Za-z0-9_-]{0,4}....[A-Za-z0-9_-]{0,4}` with at least one kept
  character). An exact partial-mask shape padded with leading or trailing
  spaces inside quotes (such as `" abcd....wxyz "`) is also exempt from
  re-scanning. These match by
  **value**: a real secret in a variable merely *named* `test_api_key` is still
  flagged, and a hand-typed literal like `password = "abcd....wxyz"` is also
  skipped as a mask shape.
- **Runtime references** (not hardcoded secrets): env lookups (`${VAR}`,
  `os.getenv("…")`, `process.env.X`), templates (`{{ vault_password }}`), dynamic
  lookups (`config.get()`, `keyring.get_password()`, Vault/SOPS `ENC[AES256_GCM…]`,
  Doppler, 1Password `op://`), property access (`self.config.password`), function
  calls/defs (`get_secret()`, `def get_password(password="default")`), and
  Terraform refs (`var.password`, `local.secret`, `module.db.password`, `data.*`).
  A shell command in backticks is not reported as an assignment value, while a
  secret inside the command or elsewhere on the line still is. In every file
  type except JavaScript, TypeScript and Go, where backticks quote a string,
  text with a space in it counts as a command. In `.sh` and `.bash` files one
  word counts as well, unless the line is a comment. A first word that mixes
  capitals, small letters and digits is never taken for a command.
- **Hashes, not secrets:** three cases. (1) A credential-named variable whose name
  ends in `_hash`, `_hashed`, `_digest`, `_checksum`, `_fingerprint`, or `_hmac`
  (e.g. `secret_hash`). This does not cover a quoted hex value when the name also
  holds a credential word: `secret_hash = "<hex>"`, `password_digest = "<hex>"`
  and `api_key_hmac = "<hex>"` still flag as `pattern:hex credential` (medium).
  Two further suffixes, `_encrypted` and `_cipher`, suppress only the
  *variable/entropy* detector: a quoted hex value on any such name
  (`data_cipher = "<hex>"`) still flags in the same way. (2) Hash *values*
  (`$2b$…` bcrypt, `$argon2id$…`). (3) A quoted hex / high-entropy **value** on a
  line whose key names a hash/digest/checksum/commit/integrity/revision field. The
  match is on the key's **ending** only: a key ending in a `_hash`-family suffix,
  or in `md5`, `sha<digits>`, `sha`, `commit`, `integrity`, `checksum`, `digest`,
  `rev`, `revision`, or `sri` (`md5 = "<hex>"`, `git_commit = "<sha>"`,
  `commit_sha = "<sha>"`, `revision = "<hex>"`, `integrity: "sha384-…"`, and,
  because only the ending is checked, `my_rev`, `precommit`, and `deploy_sha`
  too). A key merely *containing* a term elsewhere is untouched (`commit_id`,
  `rev_number`, `md5sum`, `sha256_value` still flag). Case 3 gates the **value**
  detector only: it does **not** override a credential keyword (`secret_md5 = "…"`
  still flags) or a deterministic provider pattern (`rev = "AKIA…"` still flags).
  **Trade-off (false negative):** a *genuine* bare-hex / high-entropy secret in
  such a field (an HMAC in `integrity = "<hex>"`, a token in a `*_rev` variable)
  is **not** caught by the entropy detectors, and that includes any variable
  simply *ending* in one of the terms (`*_rev`, `*_sha`, `precommit`). This is the
  deliberate cost of not corrupting commit SHAs / revision pins / SRI integrity
  hashes / lockfile checksums under `--fix-all`. `--dry-run` and allowlist if you
  keep raw secrets in such fields.
- **Non-credential shapes:** paths that start with `./`, `~/` or a drive letter
  (`C:/`), `http://`, `https://` and `ftp://` URLs without credentials, values under 8
  characters, and low-entropy values. Many other paths and URLs under a credential
  name are reported, such as `password = "/run/secrets/db_password"`,
  `"conf/app1.yaml"` or `"redis://host:6379/0"`.

**Skipped locations** apply only while **walking a directory**:

- Directories: `.git`, `__pycache__`, `node_modules`, `.venv`, `venv`, `.tox`,
  `dist`, `build` (plus IDE/cache dirs).
- Lock files: `package-lock.json`, `yarn.lock`, `poetry.lock`, `pnpm-lock.yaml`.
- Files matched by the repository's **`.gitignore`** (including nested ones
  met during the walk). Text output prints a `[N file(s) not scanned --
  covered by .gitignore]` block; **`-f json` / `-f sarif` emit no signal for
  these**: a gitignored `.env` full of secrets scans clean in machine
  formats, so audit with text output (or scan the file directly).
  Credactor's `.gitignore` matching is simpler than git's: a negation line
  (`!keep.py`) is ignored, so a file it brings back stays skipped, and a `*`
  in a pattern also matches across `/` (`docs/*.py` skips `docs/deep/a.py`,
  which git does not ignore). Both can leave a file git would commit
  unscanned.
- Files over the **50 MB per-file cap** (warned; the cap also applies to
  staged blobs). The skip does not trip `--fail-on-error`.

> Point Credactor **directly** at a skipped file or directory and it is scanned
> anyway (verified), by the same rule that lets a named single file bypass the
> extension list. The 50 MB cap still applies: a larger file is not scanned even
> when named.

---

## External scanner ingestion

Ingest another scanner's report and run its findings through Credactor's redaction
pipeline. Verified end-to-end (gitleaks/trufflehog → ingest → redact → clean
re-scan).

```bash
gitleaks dir . -f json -r gl.json
credactor --from-gitleaks gl.json --fix-all --yes .

trufflehog filesystem . --no-verification --json > th.json
credactor --from-trufflehog th.json --ci .

betterleaks dir . -f json -r bl.json   # Betterleaks 1.x
credactor --from-betterleaks bl.json --dry-run .
```

> **`--no-verification` keeps trufflehog offline.** It still detects secrets but
> skips the live API calls that would otherwise validate each one, so nothing is
> sent to a third party (verified across trufflehog 3.88.1 to 3.97.0: findings
> report `Verified: false` and zero verification time). Drop it only if you
> want trufflehog to confirm secrets online. `gitleaks dir` likewise scans the
> working tree without reading git history (use `gitleaks git` for history;
> below gitleaks 8.19 there is no `dir` subcommand; use
> `gitleaks detect --no-git -s . -f json`, whose report is identical on every
> field Credactor consumes).

> **`betterleaks dir`, not `betterleaks detect`.** Betterleaks' subcommands are
> `dir`, `git`, `github`, `gitlab`, `huggingface`, `s3` and `stdin`; there is
> no `detect` subcommand (that is Gitleaks' spelling, and most third-party
> write-ups still show it), `-f json` selects the format and `-r` writes the
> report. Two further rules: generate the report **without** Betterleaks'
> `--redact` flag (see [Stale reports](#stale-reports)), and note that
> `--validation` is opt-in and makes live provider API calls, so a plain
> `betterleaks dir` stays offline. Verified against Betterleaks 1.8.1 and 1.10.1.
> Betterleaks 2.x does not work here. Checked with 2.0.3: it has no `dir`
> subcommand and no `-f` flag, so the command above fails and writes no
> report. A report written with its own `betterleaks filesystem . -o FILE.json`
> is refused with exit 2, also when it holds no findings.

Verified behaviour and **requirements**:

- Ingested findings are **merged** with native findings and **deduplicated**.
  One exception: when the native scan reports a value but refuses to rewrite
  it (a line of a longer encoded block, or a commit id in a link), and a
  report names it, both findings are kept. The reported value is then
  replaced, the native finding is counted as failed, and the run exits 1.
  On a same-location/value/commit duplicate the surviving finding's `type`
  follows a fixed priority: **native (any `pattern:*`, `variable:*`,
  `xml-attr:*`, or `multiline:*` type) > `external:gitleaks:*` >
  `external:trufflehog:*` > `external:betterleaks:*`** (processing order, not
  flag order), and the **higher severity of the two is kept** (a TruffleHog
  `Verified: true` duplicate escalates a native medium to critical). The
  same holds for a report record that carries a commit id, as `git` scans
  write: when a finding without a commit id has the same file, line and value,
  that finding is kept and gets the higher severity. The
  priority therefore decides only which `type` string survives an exact
  collision, never which finding is kept or at what severity.
- An ingested finding under **`.git`** (a token in a remote URL in
  `.git/config`, say) is reported and counted, so `--ci` and `--fix-all` exit
  1, but it is **never rewritten**: fix it by hand and rotate the credential.
  This holds when the scan target is `.git` itself or a directory inside it.
  A report named in the config file's `[ingest]` table is named on stderr
  before a run that can write (not under `--ci`, `--dry-run`, `--staged` or
  `--scan-history`).
- A finding whose report gives **no valid line number** (the field is missing,
  or is not a whole number of at least 1) is reported at **line 0** and counted,
  so `--ci` and `--fix-all` exit 1, but it is **never rewritten**, since the
  line to change is unknown. In SARIF it names the file with no region.
- A reported secret that is not one plausible token is reported and counted but
  **never rewritten**, since it would match ordinary text on the line: one with
  fewer than **4** letters, digits or underscores, one with whitespace at either
  end or a line break in it, or one that reads as a credential name (such as
  `password`, `db_password` or `x-api-key`: 64 characters or fewer, no digit, and
  matched whole by the credential variable name pattern). The pattern does not
  hold every name: `my_password`, `user_password` and `vault_token` are not in it,
  so a report that gives one of them as the secret has it replaced. So
  `Secret_2024` is still rewritten. Any other one is replaced only where it stands
  as a whole token (no ASCII letter, digit or underscore on either side): a line
  that holds it only inside a longer word is left alone and counted as not fixed,
  and its value is not swept from other lines. A percent-encoded TruffleHog `Raw`
  value is matched in its encoded and its decoded form. A Gitleaks value is
  matched as written.
- Ingested findings carry the type strings **`external:gitleaks:<RuleID>`**,
  **`external:trufflehog:<DetectorName>`** and **`external:betterleaks:<RuleID>`**
  in every output format (in SARIF rule ids the `:` is sanitised to `-`); filter
  on these in `-f json` pipelines. A `RuleID` or `DetectorName` that is not a
  plain label (letters, digits, `.`, `_` or `-`, at most 64 characters) is
  reported as `unknown`, and the run warns with the count; the finding itself is
  kept. A secret value that appears in a type is masked there like anywhere else.
  Severity maps from a per-rule table for Gitleaks (with a `Tags` override: a tag
  that names a severity level, `critical`, `high`, `medium` or `low` in any case,
  sets the severity, and every other tag is ignored); for TruffleHog,
  `Verified: true` is always **critical**.
- **Betterleaks severity** comes from the same per-rule table and the same
  `Tags` override as Gitleaks, because Betterleaks inherits the Gitleaks rule
  ids. A report produced with Betterleaks' opt-in `--validation` pass carries
  a provider verdict, and a decisive one wins outright: `valid` is
  **critical**, `invalid` and `revoked` are **low**. `needs_validation`,
  `unknown`, `error` and the unset case fall through to the rule table, so an
  unvalidated finding never reads as a less serious one. A default
  `betterleaks dir` report carries no validation fields at all. A rule id absent from the
  table maps to **medium**, which is the common case rather than the exception:
  the shared table names 22 ids and Betterleaks 1.8.1 ships 417.
- The target **must be a directory**: a **file target exits 2** (verified).
- **Path bases differ, deliberately:** the *report path* (flag or `[ingest]`
  entry) resolves against the **current working directory**, never the target
  or the config file's directory; the *finding paths inside the report*
  resolve against the **target**. A missing relative report path names the
  CWD-resolved location in its error.
- **The target must equal the directory the scanner ran against** (the
  monorepo rule). Pointing Credactor at a subdirectory while the report was
  generated at the repo root makes root-relative findings silently miss
  (warn + skip, and the run can exit 0) or, worse, resolve to an
  equally-named nested file which is then redacted while the real secret
  survives. Run both tools from the same root.
- Ingestion **cannot be combined with `--scan-history`**: it **exits 2** (verified).
- `--staged` **can** be combined with ingestion: staged-file findings and
  ingested working-tree findings merge into one report under the usual
  forced-read-only rules (`--fix-all` is ignored with a warning). See
  [Flag combinations](#flag-combinations--precedence).
- Report paths can instead be set in `.credactor.toml` under `[ingest]`. A
  same-kind CLI `--from-*` flag takes **precedence over** an `[ingest]` entry
  (**CLI > config**, consistent with every other setting): when the flag is
  given, that `[ingest]` entry's path is not used. The config must still be
  *valid*, though: an **empty** path value (`from_gitleaks = ""`) is
  **fatal, exit 2**, even when a same-kind flag is passed (config
  parsing precedes the flag override), matching the empty-flag error; it
  must not silently disable a configured ingest gate. An `[ingest]` entry
  applies only when no same-kind flag is passed, so keep one source per kind.
- **One report per kind.** Repeating `--from-gitleaks`, `--from-trufflehog` or
  `--from-betterleaks` keeps only the **last** occurrence of that flag, and
  earlier ones are dropped by standard flag parsing. Merge multiple reports
  upstream before ingesting.
- The report is **untrusted input**, with two distinct contracts:
  - *The report file itself* is read from the path you supply, **not** confined to
    the target. A **missing or unreadable** report path is a **fatal error, exit
    2** (never silently ignored), for all three scanners; a report path that
    exists but is not a regular file (a directory, a FIFO) is likewise fatal. For
    **Gitleaks** (one JSON document) invalid JSON or a wrong top-level type is
    **also fatal, exit 2**. For **TruffleHog** (line-delimited NDJSON) each line
    is parsed independently and a malformed line is skipped (a mixed report still
    ingests its valid findings), but a **wholly-unparseable** report (content with
    no JSON object on any line: an HTML error page, a typo'd file, or a Gitleaks
    JSON array fed to `--from-trufflehog`) is likewise **fatal, exit 2**, never a
    silent zero-findings all-clear; the cross-feed errors hint at the mix-up,
    except that a TruffleHog report with only one line, fed to `--from-gitleaks`
    or `--from-betterleaks`, is refused without that hint (the Betterleaks message
    mentions SARIF instead). An **empty (0-byte) report** is a legitimate "no
    findings" **for TruffleHog only**; for **Gitleaks** an empty file is not valid
    JSON and is **fatal, exit 2** (a zero-findings Gitleaks run writes `[]`, which
    ingests as no findings; an empty file usually means the scanner step itself
    failed). **Caps:** a report **over 20,000,000 bytes is refused** (fatal, exit
    2; a report of exactly 20,000,000 bytes parses: the boundary is inclusive),
    and findings beyond **10,000** are truncated with a warning.
  - *Each finding inside the report* has its secret-location path **confined to
    the target**: a finding whose path resolves outside is rejected as possible
    traversal (warned and skipped). There is no summary for these, and a report
    whose findings all lie outside the target exits 0. A malformed individual
    finding entry is likewise skipped, and the run continues, with a run-level
    `[WARN] N … record(s) skipped as invalid` summary (all three scanners; for
    TruffleHog this covers parsed records with unusable fields; an unparseable
    NDJSON *line* follows the parse contract above), so an all-invalid report is
    never byte-indistinguishable from a clean run. The exit code does not change:
    with `--ci`, a report that holds only invalid records exits 0 when the native
    scan is clean, so check stderr for this warning. Only an unusable path or
    secret makes a record invalid (a secret holding a lone surrogate, which no
    scanner writes, counts as unusable). A label field of the wrong type is
    replaced instead and the finding is kept: a rule id becomes `unknown`, bad
    `Tags` entries and a non-string `ValidationStatus` are ignored, and a commit
    id that is not 7 to 64 hex characters, or that shares text with the secret, is
    dropped with a warning. If a record still cannot be read, it is read again
    from its path, line and secret alone and kept with the rule `unknown`, or
    counted invalid when that fails too, with a warning naming the record; it
    never crashes the run. A finding whose path resolves **to the report file
    itself** is skipped to avoid self-corruption, with only a `-v` INFO note.
    **Keep reports outside the target tree**: `.json` files are not scanned
    natively without `--scan-json`, so a report stored inside the target holds
    plaintext secrets the gate cannot see.
- **Only `filesystem` and `git` TruffleHog sources are ingested.** Records
  from any other source (`github`, `docker`, `s3`, …) are skipped, and a
  run-level `[WARN] N TruffleHog finding(s) skipped: unsupported source
  type(s) […]` is emitted so an all-unsupported report is never a silent
  all-clear.
- **A clean Betterleaks scan writes `null`, and ingests as no findings.** A
  zero-finding Betterleaks run writes a top-level JSON `null` where Gitleaks
  writes `[]`; Credactor reads that as an empty report, so a clean upstream
  scan exits 0. Any *other* non-array top level is **fatal, exit 2** (a SARIF
  document is a JSON object, and the error says so), and an empty (0-byte)
  report is not valid JSON, so it is fatal too, exactly as for Gitleaks. The
  20,000,000-byte and 10,000-finding caps apply unchanged; a Betterleaks
  record carries more on the wire than a Gitleaks record for the same secret,
  so the byte cap bites at fewer findings.
- **Betterleaks findings with no file path are unsupported sources, not
  invalid records.** The `stdin`, `github`, `gitlab`, `huggingface` and `s3`
  scan modes report secrets that have no local file, so there is nothing to
  redact. Those findings are skipped and counted as unsupported sources, with
  a run-level `[WARN] N Betterleaks finding(s) skipped: no file path, source
  type(s) […]`; they are never counted as a malformed report. The gate is the
  absence of a path, not the `resource` label: a `stdin` finding carries
  `resource: fs.content` with an empty path.
- **Multi-part rules: only the primary secret is ingested.** 26 of
  Betterleaks 1.8.1's 417 shipped rules declare components, so one finding can carry
  a second secret (an access key id plus its secret key, say) inside its
  `ComponentSets`. Credactor ingests the top-level `Secret`; the component
  secrets are **not** ingested and **not** redacted, and a run-level `[WARN] N
  Betterleaks finding(s) carry multi-part component secrets…` names the count.
  The native scan usually catches those component values on its own, since
  they sit on credential-named variables, but do not bank on it: check every
  warned finding against the scanner's own output.
- **Ingesting a report does not replace the native scan.** The two tools have
  different rules, and ingesting a report widens coverage.
- **A Betterleaks re-scan of a redacted tree is not clean.** Betterleaks'
  `generic-password` rule matches Credactor's own replacement token, so after a
  redaction pass a line like `password = "REDACTED_BY_CREDACTOR"` is reported
  again as `generic-password`. Credactor's own re-scan **is** clean, because the
  sentinel is one of its safe values, and Gitleaks does not flag it either, so
  this is specific to Betterleaks' broader password rule. Suppress it with a
  `betterleaks:allow` comment on the line, or with a `--replacement` value
  Betterleaks does not match. With 2.0.3, `REDACTED` is not reported, while
  `REMOVED`, `CHANGE_ME` and `EXAMPLE` are. Betterleaks 2.0.3 reads a
  `.betterleaksignore` file only when it is passed with `--ignore-file`, and
  the entry is the finding's fingerprint. Verified against Betterleaks
  1.8.1 and 1.10.1: the ingest, redact and native re-scan steps all pass; only the
  Betterleaks re-scan reports the sentinel.

### Stale reports

A report is a snapshot; ingest it against the same tree it was generated
from, and **regenerate it after redacting or after any tree change**:

- A finding whose value is no longer on its recorded line (a line was
  inserted, the secret rotated, or a prior run already redacted it) fails
  safely: warned, counted unresolved, **exit 1**, never a wrong-line
  replacement. Re-running with a consumed report therefore exits 1, not 0.
- A finding whose file was **deleted or renamed** since the scan is skipped at
  ingest with a missing-file warning and does not count as a finding, so such a
  run can **exit 0 while the secret still exists at the renamed path**. A
  run-level `[WARN] N ingested finding(s) reference files that no longer
  exist…` summarises the drops so the gate's green is auditable. After a
  `--fix-all` in which replacements failed in files containing ingested
  findings, a second run-level `[WARN] N finding(s) in file(s) with ingested
  findings could not be applied…` points at regenerating the report.
- Reports are OS-specific: ingest them on the OS/checkout that produced them
  (Windows backslash paths are literal filename characters on Linux and miss
  gracefully).
- Generate Betterleaks reports **without its `--redact` flag**. That flag
  rewrites `Secret` inside the report itself, and the two forms are handled
  differently. At its default the value becomes the literal `REDACTED`, and a
  report holding that is refused outright: the run is fatal (**exit 2**), the
  message names the flag rather than the tree, and no bytes are written. That
  refusal matters, because `REDACTED` is an ordinary substring that a line in an
  already-redacted tree can contain, so matching on it would rewrite the wrong
  bytes. At a percentage (`--redact=20`) the value becomes a truncated
  `<prefix>...`, which cannot match a line holding the full secret and so fails
  as an ordinary stale finding (warned, counted unresolved, **exit 1**), with
  nothing written. That second form is left alone on purpose: a trailing `...`
  is ordinary content, and a generic rule will capture an elided token in a
  README or a test fixture verbatim. Gitleaks' `--redact` is treated on the same
  terms.

### Suppression layers and ingested findings

Only **`.credactorignore`** entries (glob, `file:line`, value-literal,
`value:`) apply to ingested findings; suppressed ones are dropped before the
merge, with a `-v` breadcrumb naming the kind. Every other layer gates the
**native scan only**; an external scanner's verdict is otherwise trusted
verbatim:

| Layer | Applies to ingested findings? |
|---|---|
| `.credactorignore` (all entry kinds) | **yes** |
| Inline `# credactor:ignore` | no: the marked line is still reported and redacted |
| Built-in safe values (`changeme`, …) | no: a report naming a placeholder value drives a real redaction |
| `extra_safe_values` | no |
| `entropy_threshold` / `min_value_length` | no |
| `.gitignore` / skipped dirs (`node_modules`, …) | no: an explicit report beats walk-time exclusions; redaction then leaves `.bak` files inside those trees |

The table reads the same for all three sources: Gitleaks, TruffleHog and
Betterleaks findings are filtered by the layer, not by the scanner that
reported them.

### Symlinks and `SymlinkFile`

An ingested finding whose path is a symlink **dereferences and redacts the real
file** (containment is checked after resolution). The link itself is never
rewritten. The run warns once for each such path, naming the path the report gave
and the file it resolves to
(`Gitleaks finding path 'link.py' goes through a symlink; it is taken as its target 'real.py'.`),
so a rewrite of a file the report did not name is never silent. A symlinked
directory on the way counts the same. A link above the scan target (macOS's
`/tmp`, or a CI workspace reached through one, when the report gives absolute
paths) does not count. A symlink loop is skipped with a warning: as an invalid
record on Python 3.11 and 3.12, and as a missing file on 3.13 and later. A path
with a NUL byte is skipped as an invalid record. The native scan differs on two
points: it *scans* within-root symlinked files (only symlinks resolving outside
the root are skipped) but *refuses to redact* them, and when a native finding at
the symlink path wins deduplication over its ingested duplicate, that refusal
applies (warned, exit 1) instead of the dereferenced redaction. In Gitleaks
reports a non-empty `SymlinkFile` field takes precedence over `File`
unconditionally.

In Betterleaks reports the source path is read symlink-first across both field
generations: `Attributes['fs.symlink']`, then the deprecated `SymlinkFile`,
then `Attributes['path']`, then the deprecated `File`. Ordering by role rather
than by generation keeps the symlink-first precedence intact even for a report
that carries the new `path` field while exposing the symlink only through the
deprecated mirror, and a report from a future version that drops the deprecated
fields still ingests.

### Multi-line findings

Findings whose secret spans multiple lines (PEM private keys) are **reported but
never redacted**, for either origin. An *external* multi-line finding is refused
because its secret holds a line break (warned as not a single token, exit 1). A
*native* `pattern:private key block` finding is **refused outright** (warned,
counted unresolved, exit 1): its match value is only the `-----BEGIN` header line,
so a line-based replacement would rewrite the header, leave the entire key
material in the file, and make the next scan report it clean. Rotate the key and
remove the block manually; redaction never half-eats a key block.

The refusal does not depend on the finding's type. Any finding whose value
holds a `-----BEGIN` or `-----END` marker with `PRIVATE KEY` (in any case) is
refused, so an ingested finding whose secret is only a key's header line is
refused as well, whatever the report's rule is called. No replacement, and no
sweep for copies of a redacted value, changes a line that holds such a marker:
a finding on that line is counted failed, and a copy left on it is named in a
warning. The one exception is an ingested finding whose value holds the whole key,
BEGIN to END, on one line (a service-account JSON file keeps its key that way).
It is redacted, as long as no marker is left on the line afterwards. The native
scan alone never redacts such a key. When the native scan reads the same file, it
reports the key too. With the key gone from the line, `--fix-all` counts both
findings as replaced (`2 replaced | 0 failed`) and exits 0. Interactive review asks
once for the two and shows the ingested finding. The scan reports only the key on
such a line. If another secret stands beside it that the report does not name, the
key is replaced, but Credactor's own finding stays unresolved (`another secret stands
on this line beside the private key`) and the run exits 1. Run it again to replace
the other secret. If a marker is left, for example
of a second key on the line, nothing on it changes and both count as failed.

Betterleaks findings follow the external rule above. Betterleaks' `Match`
field can span lines for some rules, so the `raw` context line of an ingested
Betterleaks finding is read from the file on disk, falling back to `Match`
only when that read yields nothing and the match itself is single-line, and to
the bare `Secret` beyond that. Multi-part component secrets are a separate
case: they are never ingested, so they are never redacted either (see the
run-level warning above).

### Supported scanner versions

Tested ranges (report schemas verified identical on every consumed field):

| Scanner | Tested range | Fields consumed |
|---|---|---|
| Gitleaks | **8.18.4 to 8.27.2** | top-level array; `RuleID`, `File` (+`SymlinkFile` override), `StartLine`, `Secret`, `Match`, `Tags`, `Commit` |
| TruffleHog | **3.88.1 to 3.97.0** | per-line object; `Raw`, `DetectorName`, `Verified`, `SourceMetadata.Data.Filesystem.{file,line}`, `.Git.{file,line,commit}` |
| Betterleaks | **1.8.1 and 1.10.1** (two versions, not a range) | top-level array **or `null`**; `RuleID`, `Attributes` (`path`, `fs.symlink`, `git.sha`, `resource`), `StartLine`, `Secret`, `Match`, `Tags`, `ValidationStatus`, `ComponentSets` (counted, not ingested), plus the deprecated `File`/`SymlinkFile`/`Commit` mirrors |

Newer versions with additional JSON fields are ingested with the unknown
fields ignored. Note: TruffleHog **self-updates by default**, so pass
`--no-update` in CI or anywhere a version is pinned.

Betterleaks is stated as individual tested versions rather than a range
because it releases frequently: treat any other release as unverified until a
report from it has ingested cleanly. The test suite's fixtures follow the
1.8.1 record shape; 1.10.1 was checked by hand with a live `betterleaks dir`
report.

The ingestion test suite (`tests/test_ingest.py`) runs in CI on Linux and
Windows with Python 3.11 to 3.13. End-to-end runs against real scanner reports
were checked by hand on Linux with CPython 3.11 to 3.14, with the same outcomes
and exit codes on each version. On macOS the Betterleaks cycle (scan, ingest,
redact, native re-scan) was checked by hand with CPython 3.14 and Betterleaks
1.10.1, with the same outcomes and exit codes. Real Gitleaks and TruffleHog
reports have not been checked on macOS.

> Marginal value: Credactor redacts the **union** of (its native findings + the
> ingested ones). A secret only a *third* tool detects is not redacted, so pair
> ingestion with the broadest detector. Note also the overlap-tail class of
> limitation: any scanner that reports a *truncated or shorter substring* of the
> on-disk secret (e.g. a connection string cut at the port) leaves a live-looking
> tail after redaction, **silently**: the substring replacement itself
> succeeds, so nothing flags the leftover. Pair connection-string
> ingestion with native coverage (`--scan-json` where relevant).

---

## Exit codes

Verified across the scenarios above:

| Code | Meaning |
|------|---------|
| `0` | No findings, or all resolved/redacted |
| `1` | Unresolved findings detected (incl. `--dry-run`/`--ci`/`--staged`/`--scan-history` with findings) |
| `2` | Error: path not found; a relative target or `--secure-backup-dir` when the working directory was deleted; a target that is neither a regular file nor a directory (a FIFO/device); a system directory (such as `/`, `/etc`, `/usr`, `/var` or `/tmp`) or the home directory itself (folders inside it, `~/.ssh` included, are scanned); explicit `--config` missing/unreadable/invalid-TOML, or refused under `--ci` (outside project root); dangerous `--replacement`; `--ci --fix-all`; `--keep-start` or `--keep-end` without `--replace-with mask`; `--keep-start 0` with `--keep-end 0`; `--scan-history` + ingestion; ingestion with a file target; a missing/unreadable/unparseable/oversized ingestion report file or an empty `--from-*` flag or `[ingest]` config value; `--staged`/`--scan-history` outside a git repo, combined with each other, or with a file target; `--fail-on-error` with unreadable files, undescendable directories, a FIFO or other non-regular file in the tree whose name is of a scanned type (`f.py`, not `pipe`), or a `.gitignore` or `.credactorignore` that is refused (see [`--fail-on-error`](#--fail-on-error)); a failing `git diff --cached` or `git log` in a repository (not history in one with no commits yet); under `--staged`, a staged file that cannot be read; an unexpected internal error (the traceback is printed to stderr) |

Two adjacent notes: **Ctrl-C during a scan exits 130**; at an interactive
`Replace?` or `--fix-all` `Proceed?` prompt it is caught (the run reports and
exits by resolution, normally 1). **argparse usage errors** (unknown flag,
invalid choice, missing value) also exit **2** with usage text.

---

## Flag combinations & precedence

Verified rules:

| Combination | Result |
|-------------|--------|
| `--ci` (any) | forces `--dry-run`; no prompts |
| `--ci --fix-all` | **rejected, exit 2** (CI is read-only) |
| `--dry-run --fix-all` | dry-run wins; `--fix-all` is ignored (warned), nothing modified |
| `--staged` (any) | forces dry-run; `--fix-all` is ignored (warned), file not modified |
| `--staged --ci` | read-only gate over staged files |
| `--scan-history` (any) | forces dry-run; `--fix-all` is ignored (warned); history findings cannot be redacted in place |
| `--replacement` (CLI) vs `.credactor.toml` `replacement` | **CLI wins** (CLI > config > default) |
| `--from-gitleaks`/`--from-trufflehog` (CLI) vs `.credactor.toml` `[ingest]` | **CLI wins** (CLI > config); the same-kind `[ingest]` entry's path is not used (an *empty* config value is still fatal, exit 2) |
| `--from-betterleaks` (CLI) vs `.credactor.toml` `[ingest] from_betterleaks` | **CLI wins**, same rule as the row above (an *empty* config value is still fatal, exit 2) |
| `--replace-with custom` without `--replacement` | uses the config replacement; without one it writes `REDACTED_BY_CREDACTOR` and does not warn |
| `--scan-history` + `--from-gitleaks`/`--from-trufflehog` | **rejected, exit 2** |
| `--staged` + `--from-gitleaks`/`--from-trufflehog` | allowed: staged-native and ingested working-tree findings merge into one read-only report (`--fix-all` still ignored with a warning) |
| `--scan-history` + `--from-betterleaks` | **rejected, exit 2** |
| `--staged` + `--from-betterleaks` | allowed, on the same read-only terms as the `--from-gitleaks`/`--from-trufflehog` row above |
| `--from-gitleaks` + `--from-trufflehog` + `--from-betterleaks` | allowed: all three reports are ingested in that order and merged with the native findings in one deduplicated report |
| `--from-*` with a **file** target | **rejected, exit 2** (needs a directory) |
| `--secure-backup-dir` + `--secure-delete` | backup moved to DIR, then wiped |
| `--no-backup` + `--fix-all` | redacts with no recovery copy (a DANGER banner is shown; still a single confirmation, and `--yes` skips it) |
| `--no-backup` + `--secure-backup-dir`/`--secure-delete` | **`--no-backup` wins** (warned; the secure-backup flags have no effect) |
| `--staged` + `--scan-history` | **rejected, exit 2** |
| `--staged`/`--scan-history` with a **file** target | **rejected, exit 2** (needs a directory) |
| non-text `--format` in non-CI | reports and exits 1 on findings, 0 when clean (no interactive redaction) |
| non-text `--format` + `--fix-all` | `--fix-all` wins and redacts; stdout carries **only** the JSON/SARIF report, confirmation/summary text goes to stderr; exit 0 when all replaced |
| `--keep-start` or `--keep-end` without `--replace-with mask` | **rejected, exit 2** |
| `--replace-with mask --keep-start 0 --keep-end 0` | **rejected, exit 2** |
| `--replace-with mask` + `--replacement` | warns and ignores `--replacement`; non-maskable values get `REDACTED_BY_CREDACTOR` |
| `--replace-with mask` + `--ci`/`--dry-run`/`--staged`/`--scan-history` | read-only as usual; warns mask mode has no effect; no confirmation prompt |
| `--replace-with mask` + `--fix-all --yes` | still asks the mask confirmation at a terminal (`--yes` does not skip it) |
| `--replace-with mask` (writing) without a terminal | **aborted, exit 1**, no files changed |

---

## Limitations

(See the [Disclaimer](DISCLAIMER.md) and [Security model](security.md) for full
detail; these are the behaviours most likely to surprise.)

- **Recognised file types only.** Credactor scans a fixed extension allowlist
  (code/config types, plus `.txt` as of 2.5.0); secrets in unrecognised text
  types (`.md`, custom) are skipped unless added via `extra_extensions`.
  General-purpose scanners read every file. **Ingestion is the exception in
  both directions:** an ingested finding is redacted regardless of extension
  (`.md`, `Dockerfile`, extensionless: the report extends coverage past the
  allowlist), and an explicit report also beats `.gitignore` and skip-dir
  exclusions; redaction then leaves plaintext `.bak` files inside those
  trees (see Backup & safety).
- **Random text in multi-line strings.** Encoded files, checksum lists, commit
  ids, links and names that look random are reported but not rewritten, and the
  run exits 1. The same goes for a list of three or more bare keys, since it looks
  like an encoded file. Other bare keys are replaced when they are long enough: 60
  characters for letters and digits, 32 for hex (about 1 in 5 hex keys of 32
  characters and 1 in 25 of 40 are still missed). Shorter ones are not reported at
  all and the run exits 0, unless they are provider tokens or stand next to a
  credential name. A key that an ingested report names is replaced. A key stays
  when it also stands in a link, or when it has three digits or fewer. A hex key
  also stays when a tab, two spaces or ` *` and a word follow it, as in a checksum
  list. A key in a link on the line that opens the string is replaced.
- **False positives are rewritten under `--fix-all`.** Redaction acts on every
  other finding, so a non-secret that matches a pattern (a git commit SHA, an example
  key, a format-valid placeholder) is replaced with the sentinel, silently
  changing correct code. `--dry-run` and allowlist first.
- **No verification.** Unlike some scanners, Credactor does not confirm a finding
  is a *live* credential; a finding may be expired/rotated/fake, and a clean run
  is not proof the code is secret-free.
- **Redaction cleans the working tree only.** It does not revoke the
  credential and does not touch git history. If a secret was ever committed or
  shared, rotate it, and rewrite history (for example with `git filter-repo`)
  if it must be gone from there too.
- **`.bak` backups hold plaintext** (use `--secure-delete`/`--secure-backup-dir`).
- **An existing `.bak` is overwritten.** Each run writes `<name>.bak` anew, so a
  second run replaces the backup of the first, and `--secure-delete` removes a file
  of that name that you made yourself.
- **Partial masks leave edge characters in the file.** Up to 8 characters stay
  visible (and short-tier masks combined with the first 4 characters in scan
  reports reveal up to 5 of 8 characters). Alphanumeric passwords of 8 or more
  characters and space-free phrases are masked too, short tiers can collide,
  and any string shaped like `abcd....wxyz`, including space-padded mask
  shapes inside quotes, is treated as a safe mask.
- **Short values under a credential name.** At the default threshold, a value of 8
  to 11 characters is found only under a password name (`password`, `secret_key`
  and similar), and not always. Under `api_key`, `token` or `client_secret` random
  values are found from 12 characters on: about 1 in 3 at 12, 7 in 10 at 13 and 9
  in 10 at 15.
- **Not every credential name is known.** `password`, `DB_PASSWORD`,
  `REDIS_PASSWORD` and `SECRET_KEY` are, but `ADMIN_PASSWORD`, `PGPASSWORD`,
  `admin_password` and `user_password` are not. Neither is a name with a type
  (`token: str = "<secret>"`), nor the default of a lookup
  (`os.getenv("DB_PASSWORD", "<secret>")`, `process.env.X || "<secret>"`). Provider
  tokens and passwords in URLs are found under any name.
- **Unprefixed keys rely on variable names.** A UUID, unprefixed Base64 under 60
  characters (such as AWS secret access keys) and hex without quotes are found
  only through the variable name. Hex of 32 to 64 characters in quotes is found
  under any name. About 1 in 5 random hex keys of 32 characters (such as Datadog
  keys and Twilio auth tokens) is missed under names like `api_key` and
  `auth_token`, and nearly as many in quotes under other names, because the
  entropy is below the floor. Under `password` and `secret_key` all were found.
  Pair with another scanner via ingestion (Gitleaks, TruffleHog or Betterleaks)
  for broader coverage.
- **Hugging Face rule flags 34-letter identifiers.** A name that is exactly
  `hf_` or `api_org_` plus 34 letters is reported as a Hugging Face token.
  Suppress false positives with `credactor:ignore` or `.credactorignore`.
- **Twilio `SID:secret` pairs.** `SK<32 hex>:<secret>` matches any
  `[A-Za-z0-9_-]+` secret, whereas `AC<32 hex>:<secret>` matches as a pair only
  when the secret is 32 or more hex characters. Otherwise only the 34-character
  `AC` SID matches as `pattern:hex credential`, and only in quotes, and the secret
  stays. Without quotes nothing is reported.
- **Square `EAAA…` tokens need context.** The rule runs only when the line (or
  multi-line string) mentions Square or `Bearer` (any of `Bearer`, `bearer`,
  `BEARER`), because base64 of binary data often contains `EAAA`. An unquoted
  value under an unrelated name, such as `PAY_TOKEN=EAAA…` in a `.env` file or
  `pay_token: EAAA…` in YAML, is not reported at all, so a Square `EAAA…` token
  without `Square` or `Bearer` context may be missed unless the variable name or
  quoting triggers another rule.
- **URL passwords next to a provider token.** When a credentialed URL also holds a
  provider token, the password and the query values are reported on their own. A
  password that passes the usual checks (at least `min_value_length` characters,
  the entropy floor) is replaced alone. A shorter or plainer one is replaced
  together with the scheme and user name (`postgres://admin:admin1`), or on its
  own when the token is the URL's user name, and the `:` and `@` delimiters stay
  in place (userless `scheme://:password@host` URLs work the same way). Reports
  (text, JSON, SARIF and the interactive prompt) show no character of these
  values, since the first characters of a short password are most of it; a text
  report line in the same file holding a URL password shorter than 4 characters as
  a whole word (not inside a longer identifier like `db_password`) is shown as the
  masked value only, both for URL parts and for token-free connection strings.
  Only query keys ending in `_hash`, `_hashed`, `_digest`, `_checksum`,
  `_fingerprint`, `_hmac`, `_encrypted`, or `_cipher` are kept; keys such as
  `sha=` and `commit=` are replaced. `${VAR}` is always treated as a placeholder;
  `$NAME`, `{{name}}`, and `${{name}}` (without spaces inside the braces) count as
  placeholders only when the inner name fails the password checks, so
  `$DB_PASSWORD`, `{{DB_PASSWORD}}`, and `${{DB_PASSWORD}}` are still reported.
  Next to a provider token `$DB_PASSWORD` and `{{DB_PASSWORD}}` are left, and
  `${{DB_PASSWORD}}` is replaced (with spaces around `name`, `{{ name }}` never
  matches the connection-string regex because URL passwords exclude whitespace).
  Of the other template placeholders, `{pw}`, `{password}`, `{self.password}`,
  `%s`, `%(password)s`, `<password>` and `****` are left. Others, such as
  `{db_password}`, `{0}`, `<your-password>` and `%PASSWORD%`, are reported.
  Without a provider token in the URL `--fix-all` replaces the whole URL, also in
  an f-string. Next to one it replaces the placeholder, for some with the scheme
  and user name, and the host and path stay. Allowlist such lines first. A
  password starting with 1 to 5 digits and `/` followed immediately by `@`, or
  followed later by `?` or `#`, reads as a port and path (such as
  `host:443/@scope` or `host:8080/path?email=a@b`) and is not reported;
  `postgres://admin:2024/<alnum>@db.example.com/app` is reported. Under
  `--replace-with env` and `--replace-with mask`, URL password and query parts
  that are not provider tokens take `REDACTED_BY_CREDACTOR`. A provider token
  there is masked in mask mode. In env mode it becomes `REDACTED_BY_CREDACTOR` in
  the language file types and `${VAR}` in other files such as `.sh` and `.txt`.
- **URL user names with a slash.** A URL such as `amqp://team/app:<password>@host`
  or `smb://CORP/user:<password>@host` is not matched. With the slash written as
  `%2F`, as the URL standard asks, it is.
- **Secrets in the query of a URL.** Without `user:password@` in the URL, a secret
  in its query (`https://host/x?api_key=<secret>`,
  `jdbc:mysql://host/db?user=app&password=<password>`) is not found, unless it is a
  provider token. This holds for URLs in backticks too.
  It is found when the whole URL is the value of a credential name (`api_key =
  "jdbc:…"`) and is not an `http`, `https` or `ftp` URL.
- **Query values next to a provider token or a placeholder password.** Under a plain
  name such as `key=` or `sig=`, a value is replaced only when it looks random. Of
  random letters and digits, all values of up to 10 characters stay in the file,
  about 7 in 10 at 12, 1 in 3 at 13, 1 in 10 at 15 and up to 1 in 20 at 16. So do
  1 in 5 hex values of 32 characters, and all numbers. Under a credential name
  (`client_secret=`, `access_token=`) random values are replaced from 8 characters
  on. Next to a placeholder password, shorter ones stay, and so do many values of
  small letters or capitals only: nearly all of up to 12 characters, 2 in 3 at 14,
  just under half at 16 and 1 in 6 at 20, fewer under `password=`. Values of capitals
  only can stay next to a token too.
- **A token as the user name of a URL with a placeholder password**
  (`https://<token>:x@host`). It is found from 18 characters on when it has capitals,
  small letters and digits (1 or 2 in 100 stay), and as hex from 32 characters on.
  Tokens of letters only stay, and so do many of the shorter ones. With a variable or
  a template placeholder as the password (`https://<token>:${PW}@host`, `{pw}`,
  `<password>`) tokens of small letters and digits stay as well. With spaces inside the
  placeholder (`https://<token>:${{ secrets.PW }}@host`) only tokens with a provider
  prefix are found.
- **Secrets in the path of a URL with a placeholder password or a provider token**
  (`https://app:${PW}@host/hook/<secret>`,
  `https://app:<password>@host/hook/<secret>?token=<token>`), or a bare one after its
  `#`, are not found. They stay in the file and the run exits 0.
- **A password after a variable.** In `DB_PASSWORD="${ENV}-<password>"` it is not
  found. In front of a variable it is.
  The same holds for a JavaScript or TypeScript template under a credential name
  (`` const password = `${env}-<password>` ``): text after a variable is not found. Text
  in front of the variable is found when it mixes letters and digits, often when it mixes
  capitals and small letters, and not when it is small letters or capitals only. Mixed
  letters followed by `-` or `_` and the variable (`` const token = `<token>-${env}` ``)
  are found only under a password name, about 6 in 10.
- **A weak value in front of a tag, a `)` or a backtick.** It is judged without the text
  after it. A password of letters only, one that reads like code (`word.word`) or a
  short key in `<td>API_KEY:</td><td>...</td>` is missed as often as on a line of its
  own.
- **An unquoted value in angle brackets.** `Password: <value>` is taken for a
  placeholder or a tag, unless the value starts with a digit.
- **A sign in a URL secret that is not percent-encoded.** A `)`, `]`, `}`, `<`,
  `>`, `;` or backtick in the query can end the URL, and so can any of these or a
  `,` in the fragment. In the password they do not. Next to a provider token a
  bare fragment stays in the file even without such a sign. A named value in it
  (`#access_token=<secret>`) is replaced when the URL also has a user name and a
  password. The rest of the secret stays in the file, and the run still exits 0.
- **Text right after a URL without a path, or with a query.** In a row such as
  `https://user:<password>@host,name,2` the text up to the next space goes with the
  URL. An f-string field in the query of a URL goes with it as well.
- **An unquoted `&`, `|`, `<` or `>` in a shell password.** In `.sh` and `.bash` files
  these signs end an unquoted value, and the command behind them stays. A password
  can hold one by mistake (`PASSWORD=ab&Cd3xYz9k`), so text that does not read like a
  command is replaced with the value. When it does read like one
  (`PASSWORD=<part>&river`), it stays in the file, so put quotes around such a password.
  `&&` and `||` always end an unquoted value. In quotes, in a heredoc and in a comment
  one sign belongs to the value. `&&` and `||` end it there only in front of a word in
  small letters, a path, a `$` or a `NAME=`. When the part in front of the sign is a
  placeholder (`PASSWORD=Test&London`), nothing is reported and the run can exit 0,
  unless the part behind it is 8 or more characters that mix letters and digits.
  A short or plain password that stands twice on the line
  (`USER=admin PASSWORD=admin&&deploy_all`) is reported but not rewritten, and the run
  exits 1. Remove it by hand: quotes do not help here, since `PASSWORD="admin"` is not
  reported at all. A password with a digit, such as `postgres14`, is replaced on the
  whole line, also in `&&docker pull postgres14`.
- **Webhook URLs in other forms.** Slack and Discord webhook URLs are found with
  or without `https://`, but not with escaped slashes (`https:\/\/`, as some
  JSON writers do), percent-encoding, an upper-case host or a port.
- **Unquoted values end at `#`, `;`, `,`, `]`, `}` or a quote, and quoted values
  at the first matching quote.** The rest of a password that holds one of these,
  or an escaped quote, stays in the file. When the part in front is too short, the
  password is not reported at all. That is so for about half of the random
  16-character passwords with all kinds of punctuation in a `.env` file, and for
  about 1 in 7 when the only signs are `!@#$%^&*`. About 1 in 10 of the latter,
  and up to 1 in 5 with all signs, are cut and leave their end in the file, while
  the run exits 0. Put quotes around them. In a connection string in a call
  (`connect("host=h password=<password> dbname=x")`) a password with a `]` or `}`
  is cut at that sign: the part behind it stays in the file, and when the part in
  front is too short nothing is found. One with a `(` is missed most of the time.
  One with a `)` is found, but a `)` at its very end stays.
- **A password inside a quoted text that is assigned to a name**
  (`conn = "host=h password=<password> dbname=x"`, `cmd = "mysql --password=<password>"`,
  a dict or YAML value, a keyword argument, the default of `os.environ.get`). It is
  found, with stricter rules than a value of its own. Behind `password: ` with a space,
  as in a sentence, and in a quoted value with spaces in it
  (`"password='two words'"`), only text counts that has a word of 8 or more characters
  with letters and digits, or one that reads as random. Names joined by `_` or `-`, also with a
  digit at the end (`public_key_v2`, and so `letmein-now1`), paths made of words
  (`/run/secrets/db_password`) and text that reads as code or as a regular expression are
  left. So are references: `{name}`, `${NAME}`, `$(command)`, `@NewPassword` in an SQL
  statement, `%NAME%`,
  `((name))`, `__NAME__`, `arn:aws:...` and `@Microsoft.KeyVault(...)`. Random passwords of 16 letters and digits were all found, and of those with
  `!@#$%^&*` about 97 in 100. With all kinds of punctuation about 7 in 10 were found whole.
  One that reads as code, such as `word.word` or `word(word`, is missed, as it is in
  `password = "..."`. About 1 in 9 was cut, mostly at a `;`, and left its end in the
  file, and the run exits 0. The rest was not reported. When the same file holds the whole
  password in quotes of its own, under a credential name, it is replaced whole in both
  places.
  A password with a `${` or `$(` in it that is not closed is missed there too
  (`conn = "host=h password=aB3$(xK7 dbname=x"`), since it reads as a command that a
  quote cut in two. The same goes for a `{` in front of a letter when a `}` follows
  later on the line.
  When a variable or a command is part of the value (`password=db-$ENV-key`), only
  another part of it counts that is 8 or more characters with letters and digits, or
  reads as random.
- **Commands and names in a string that are taken for a password.**
  `PASSWORD="$(get-secret "db/main")"` in a shell file and
  `dsn = f"host=h password={db.password} dbname=x"` in Python are reported, and
  `--fix-all` replaces the part up to the inner quote or the `}`. The line is broken
  then. The same happens to `sed -i "s/DB_PASSWORD=.*/DB_PASSWORD=$PW/" .env`. In a
  text that is assigned to a name, `--fix-all` also replaces a URL without a password
  (`run: "DATABASE_URL=postgres://localhost:5432/test npm test"`), the path of a key
  file such as `--private-key=/root/.ssh/id_ed25519`, and the name of a secret with a
  number of its own (`orders-db-password-2:latest`). Look at the output of `--dry-run`
  first, and put `credactor:ignore` in a comment on such a line.
- **A password further inside a quoted argument.** In
  `send("user=bob&password=<password>")` and in
  `json.loads("{\"password\": \"<password>\"}")` the password is not found. The same holds
  behind `return` and in a list. It is found when the text is assigned to a name, but not
  with plain quotes inside the quotes, as in `OUT="$(cmd --password="<password>" x)"`.
- **The first argument of a call.** In `db = connect(password="<password>")` the
  password is not found. It is found as a later argument, and when the call is not
  assigned to a name.
- **Overlap-tail artifacts.** When any scanner (native or ingested) reports a
  shorter substring of a longer on-disk secret (overlapping rules, or a
  connection string truncated at the port), redacting the substring leaves a
  short live-looking tail on the line. The replacement itself succeeds, so
  **no warning flags the leftover**. Review redacted lines by hand (the
  credential itself is dead once rotated) and pair connection-string
  ingestion with native coverage (`--scan-json` for JSON).
- **No cross-file or semantic analysis**; obfuscated/runtime-assembled secrets
  are missed.
- **`--scan-history` covers the most recent 100 commits.** Secrets introduced and
  removed earlier are out of scope; on a deeper repository a `[WARN]` says so. For
  full-history audits use a dedicated history scanner (e.g. `gitleaks git`), then
  remediate with Credactor. Multi-line strings are scanned as a whole only when
  both the opening and closing quotes are inside the diff hunk (3 lines of
  context), so a bare value added in the middle of an existing long docstring is
  not seen (provider tokens and named credentials on added lines are still found).
  A `diff.context` setting below 3 narrows that further, and one above 3 widens
  it. Changes made while resolving a merge are not scanned, and the run does not
  say so. Files that git treats as binary (a NUL byte, UTF-16, or `-diff` or
  `binary` in `.gitattributes`) are not scanned either. A `[WARN]` names those
  whose type is in the scan list. Others, such as `.json`, `.sql` or `.ipynb`
  files, are left out without a notice, although the text of such files is scanned
  in history.
- **Pathological content scans slowly.** Lines that repeat the start of a pattern,
  such as long runs of backticks, `postgres://` or `password: `, scan much slower
  than ordinary text. Measured on one Mac: prose 8 MB/s, Python source 2 to 3
  MB/s, repeated `postgres://` or `password: ` about 1 MB/s, lines of 3,000
  backticks 0.4 MB/s. The time grows with the length of a line, not with its
  square: one line of 0.4 MB of backticks took 0.5 seconds, 0.8 MB took 1.1 and
  1.6 MB took 2.3. There is no progress output.
  Exclude such files with `skip_files` or `skip_dirs`, and bound CI gates with a
  job timeout.
- **Lines are matched up to 4096 characters.** A token that starts by column
  4,096, or a credential assignment whose opening quote stands before column
  4,096, is read past the cap to its end (quoted assignments up to 64 KiB past the
  opening quote; keyword-gated patterns such as long JWTs up to 16 KiB). Outside a
  multi-line block string, a secret starting at or after column 4,096 is still
  missed, with a `[WARN]` naming every affected file, staged blobs included. A
  history scan prints one `[WARN]` with the number of such lines and no file
  names. For XML attributes, a value starting before column 4,096 matches as
  `xml-attr:*` when it closes within the 1,024-character overlap (up to column
  5,120); past column 5,120 it is covered only by the quoted high-entropy rule
  (entropy >= 3.8), and an attribute value starting at or after column 4,096 is
  missed. Inside a triple-quoted or backtick template string, secrets past column
  4,096 are scanned by the block pass up to the 8,192-character per-block cap;
  blocks over 8,192 characters log a `[WARN]` naming the file and opening line.
  Past 8,192 characters bare keys are not found. Provider tokens and named
  credentials there are still found line by line, when they start before column
  4,096 of their line.
- **UTF-8 / Latin-1 / ASCII-payload UTF-16 by default.** Other encodings
  (UTF-32, mixed-script UTF-16, …) require the optional `charset-normalizer`
  (`[encoding]`) extra; without it such files are read as Latin-1 and their secrets
  can be missed (Credactor prints a `[WARN]` when it falls back to Latin-1).

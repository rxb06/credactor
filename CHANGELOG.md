# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
with one documented exception: dropping support for a near-end-of-life Python
version may happen in a **minor** release. Such a drop is always flagged
**BREAKING** in the release notes — if you must stay on an older Python, pin
below the release that dropped it (2.4.0 dropped Python 3.10, so:
`credactor<2.4`).

## [Unreleased]

## [2.8.0] - 2026-12-24

### Upgrade impact

`--ci` can start to fail on files that passed with 2.7.5, because more is found:

- More secrets are found inside multi-line strings, in backtick strings, in quoted
  text such as `conn = "host=h password=<password>"` and in URLs, and there are rules
  for many more vendors.
- More runs exit with an error. `--fix-all` exits 1 while a `.env.bak` with secrets is
  there, and for a plain password that stands twice on a shell line in front of `&&`.
  `--staged` exits 2 for a damaged UTF-16 file. `--fail-on-error` exits 2 for a directory
  named `.gitignore`.
- A `.credactor.toml` beside a single-file target is now loaded outside git.
- A secret inside a multi-line string is reported at its own line, not at the
  line that opens the string. `file:line` entries in `.credactorignore` may
  need the new line number.
- `--scan-history` applies `.credactorignore`, so it can report less than before.
- `--scan-history` and `--staged` fetch nothing. A partial clone with missing
  objects exits 2 instead of downloading them.
- Prompts go to stderr when stdout is redirected.
- Next to a provider token or a placeholder password, a URL is replaced in parts
  and the rest of it stays. That includes values under a plain name such as `key=`
  or `sig=` when they are short (all of up to 10 random letters and digits, 1 in 3
  at 13, 1 in 10 at 15) or are numbers. Next to a placeholder password it also
  includes values under a name such as `client_secret=` that have fewer than 8
  characters, and many that are small letters only (nearly all of up to 12
  characters, 2 in 3 at 14, 1 in 6 at 20). Under `password=`, `passwd=`, `secret_key=`
  and `private_key=` it is fewer: 2 in 3 at 8, half at 10, 1 in 8 at 12. 2.7.5 replaced only the token, or the whole
  URL when it did not know the token.
- These are no longer found. The manual lists the known limits.
  - A URL login with a slash in the user name: `http://CORP/user:<password>@proxy`,
    `amqp://team/app:<password>@host`. Written as `%2F` it still is.
  - A secret in the path of a URL with a placeholder password.
  - A URL with `?api_key=` in backticks under a credential name.
  - A password of fewer than 8 characters in a JDBC URL with an `@` in the user name.
  - Some tokens that are the user name of a URL with a placeholder password
    (`https://<token>:x@host`).
  - An unquoted value in angle brackets (`Password: <value>`), unless the value
    starts with a digit or with a sign such as `!`, `$`, `+`, `-`, `_` or `@`.
  - Some weak or short values in front of a tag, a `)` or a backtick, or in a
    JavaScript template with a variable.
- A secret in a URL can be cut at a sign such as `)` or `<` that is not
  percent-encoded. The rest of it stays in the file.
- Scans of Python code and JavaScript take about 20 percent less time than with
  2.7.5.

### Security

- **Git settings of the scanned repository.** `--staged` and `--scan-history`
  could run a program named in the `.git/config` of the repository they scan,
  for example as its file monitor or text converter. They now call git with
  fixed settings. Older versions are affected: do not use these two options on
  a repository from someone else. That includes a normal clone, because a folder
  inside it can be a git repository with its own settings.
- **Git on Windows.** Git is now started by its full path, which is looked up in the
  folders of `PATH` only.
- **Modules in the current directory.** `python -m credactor` started inside a
  repository could import a `json.py` from it. The current directory is now
  dropped before credactor imports anything. Python itself can still load a few
  modules from there first, so use the `credactor` command or
  `python -P -m credactor` in a repository you do not trust.
- **`PYTHONPATH` in the GitHub Action.** In a workflow that sets `PYTHONPATH` to a
  folder of the checkout, the scan could import Python files from there. The Action
  now runs credactor in Python's isolated mode (`python -I`), which ignores
  `PYTHONPATH`, and its install step no longer passes the variable on to builds that
  pip starts. Older versions of the Action are affected. Outside the Action, use
  `python -I -m credactor` when `PYTHONPATH` is set.
- **Release artifact audit.** `scripts/audit_wheel.py` now rejects a wheel entry that
  ZIP readers can see in different ways: a folder entry, an extra field, or a name
  with a NUL byte.

### Added

- **Partial mask replacement mode (`--replace-with mask`, #33).** Rewrites plain
  tokens as leading and trailing characters around the fixed filler `....`,
  capped by token length (up to 4 per side at 24+ characters, 2 at 12 to 23,
  and 1 at 8 to 11; values under 8 characters, hex/digit strings under 24
  characters, low-entropy values, and non-token strings such as connection
  strings or passwords with punctuation fall back to `REDACTED_BY_CREDACTOR`).
  Slack and Discord webhook URLs (both `https://` and scheme-less forms) and
  URL password or query parts also fall back to `REDACTED_BY_CREDACTOR`.
- **`--keep-start` and `--keep-end` flags.** Integer bounds from `0` to `4`
  (default `4`, CLI-only) to narrow the kept edge windows.
- **Mandatory terminal confirmation.** Every writing run in mask mode prints
  the tier limits and asks for confirmation at a terminal; `--yes` does not
  skip it and non-TTY runs abort with exit 1.
- **Re-scan exemption for exact mask shapes.** Masked values re-scan clean at
  any sensitivity without hiding real secrets behind near-miss shapes.
- **Vendor key rules.** Added deterministic rules (zero entropy floor,
  scanned inside comments) for OpenAI, Anthropic, Hugging Face, Groq,
  Atlassian, Docker Hub, DigitalOcean, Azure AD client secrets and storage
  keys, Vercel, Cloudflare, Databricks, HashiCorp Vault, Terraform Cloud, Slack
  and Discord webhooks, Telegram, SendGrid, Twilio, Stripe webhooks, Square,
  Shopify, Sentry, New Relic, Grafana, Postman, Notion, and Google OAuth client
  secrets. Webhook findings cover the whole URL, scheme included. A Twilio
  `SK…` key SID or `AC…` account SID written as `SID:secret` is matched with
  its secret (32 or more hex characters after `AC…`). Square `EAAA…` tokens are
  reported only when the line mentions Square or `Bearer`, since base64 of
  binary data often contains `EAAA`.
- **Expanded existing provider prefixes.** Added GitHub `ghr_`, Slack
  `xoxe-`, `xoxo-` and `xoxr-` (all three need a body starting with a digit)
  and `xapp-`, GitLab token family prefixes (`gldt-`, `glrt-`, `glft-`, `glsoat-`, `glffct-`, `glimt-`, `glagent-`, `gloas-`,
  `glcbt-`, `glptt-`), and AWS `ABIA`/`ACCA` (`ACCA` followed by only A, C, G
  and T is a DNA sequence and is skipped).
- **Vendor environment variable names.** Pattern findings for the new vendor
  rules emit vendor-specific names (such as `OPENAI_API_KEY`,
  `ANTHROPIC_API_KEY`, `HF_TOKEN`, `SENDGRID_API_KEY`, `SLACK_WEBHOOK_URL`)
  in `--replace-with env`, subject to the secret-overlap fallback.

### Changed

- **Keyword gate on value patterns.** Each line and multi-line block is checked
  for a few literal strings before the value regexes run. Lines without `=` or `:`
  skip the search for assignments.
- **Public data in multi-line strings.** Certificates, public keys, encoded files,
  checksum lists, commit ids, links and long names inside a multi-line string, and
  encoded files inside backticks, are reported but not rewritten by `--fix-all`,
  which counts them as failed and exits 1. So is a list of three or more bare keys,
  unless a report names them.

### Fixed

- **Passwords inside quoted text.** A password in a quoted text that is assigned to a
  name was not found, and the run exited 0: `conn = "host=h password=<password>"`,
  `cmd = "mysql --password=<password> db"`, `connectionString="Server=h;Password=..."`,
  the same as a dict or YAML value, as a keyword argument, or as the default of
  `os.environ.get`. Only the password is replaced.
- **Passwords in triple quotes.** `password = """<password>"""` was not found, on one
  line or with the value on a line of its own.
- **Password next to a provider token in a URL.** When a credentialed URL
  also held a provider token (`https://user:pass@host/?key=<token>`), only the
  token was reported and redacted, and `--fix-all` left the password in the
  file. The password and the query values (`client_secret=`, `signature=`
  and so on, except keys ending in `_hash`, `_digest`, `_checksum` and similar
  suffixes) are now findings of their own when they pass the usual checks
  (length, entropy, placeholders, `.credactorignore`). A shorter or plainer
  password is replaced with the scheme and user name in front of it, or on its
  own when the token is the URL's user name, and the `:` and `@` delimiters
  stay in place. Reports show no character of these values. Each is replaced
  where found (with `REDACTED_BY_CREDACTOR` under `--replace-with env` and
  `--replace-with mask`), not swept from the rest of the file unless it is
  also reported on its own, and the rest of the URL is kept. Placeholders such
  as `${VAR}`, `{pw}`, `%s`, `<password>` or `****` are left. `$NAME` and `{{name}}` are left only
  when the name does not look like a secret. A password that holds an `@` is
  taken up to the last `@` before the path.
- **URLs joined without a space.** In a list such as
  `amqp://u:pw@host1,amqp://u:pw@host2`, each URL is now a finding of its own,
  so one with a placeholder password does not hide the next.
- **Secrets in triple-quoted and template strings are reported at their own
  line.** A secret only the block scan finds (a bare value on a line inside
  the string, or one past the 4,096-character line limit) was reported at the
  line that opens the string, so `--fix-all` could not find it there and
  counted it as failed. Only the first such value in a string was reported,
  so others were missed. Each distinct value is now reported at the line that
  holds it and replaced. A value found only in hash fields (`sha256 =`,
  `checksum:`) is not reported. A `.credactorignore` entry for the opening
  line covers these values, but not a provider token on an inner line.
- **PyPI token false positives.** Tightened the PyPI rule to require the
  macaroon prefix (`pypi-AgEIcHlwaS5vcmc` or `pypi-AgENdGVzdC5weXBpLm9yZw`) so
  package names such as `pypi-simple-repository-browser` are no longer
  flagged or rewritten under `--fix-all`.
- **Prefixed token names.** Values under names such as `SLACK_BOT_TOKEN`,
  `GITHUB_OAUTH_TOKEN` or `GOOGLE_REFRESH_TOKEN` were not reported, neither
  unquoted in `.env` and YAML nor quoted in code. A constant that only holds a
  name, such as `X_ACCESS_TOKEN = "X-Access-Token-Header"`, can now be reported.
- **Provider tokens containing a placeholder word.** A real token was ignored
  when one of its segments was a word such as `todo` or `change`. It is now
  ignored only when the whole token body is placeholder words or a run of `x`.
- **Missed secrets in multi-line strings.** A secret inside the string was
  missed when the opening line had a finding of its own, or when a stray
  backtick in an earlier comment, string or regex came before a JavaScript or
  TypeScript template literal. A string longer than 8,192 characters now gives
  a `[WARN]`, since the rest of it is not scanned.
- **Secrets that cross column 4,096.** A token or quoted value that starts
  before the line limit is now read to its end. It used to be missed or only
  partly replaced.
- **URL passwords.** URLs with a password and no user name
  (`redis://:password@host`) are now reported. A port and path followed by an
  `@` (`host:8080/path?email=a@b.com`, `host:443/@scope`) no longer is.
- **Redacted URLs re-scan clean.** A URL whose password is already the
  sentinel or `${VAR}` is no longer reported for that password. The same holds for your own `--replacement` value when the
  re-scan gets the same `--replacement` or has it in `.credactor.toml`.
- **`--replace-with env` and code that takes a literal only.** Env mode wrote the
  lookup in places where the language allows no expression, so the file no longer
  parsed or compiled: next to another string literal, on the same line or on
  separate lines, a JavaScript object key or import path, a JSX attribute, a
  TypeScript type, a Python `case`, a Ruby `"key":`, a Go `const` or struct tag, a
  Java or Kotlin annotation (or a Java constant used in one), and a PHP `const` or property default. A quoted secret on
  a line of a multi-line string got the lookup as plain text. All of these now get
  `REDACTED_BY_CREDACTOR` inside the quotes, and so does a quoted secret in a comment.
  Assignments, call arguments, list and dict values and `+` still get the lookup.
- **Two secrets on one line under `--replace-with env`.** In Ruby and PHP with double
  quotes and in JavaScript with single quotes the second secret became the sentinel
  although it stood alone. Both now become a lookup.
- **`--replace-with env` in shell and `.env` files.** The placeholder was
  written inside single quotes, where the shell does not expand it. A
  single-quoted secret now becomes `"${VAR}"`, and one inside a longer
  single-quoted string becomes `REDACTED_BY_CREDACTOR`. This also holds inside
  `"$(...)"`, backticks and heredocs.
- **Backtick-quoted values.** Replacing a value in a JavaScript template
  literal or Go raw string removed the backticks and broke the code. They now
  stay. A value in backticks that holds a space or a `;` is now found.
- **`--scan-history` paths and lines.** Findings in a file with non-ASCII
  characters in its path were listed under another file, and line numbers were
  off after a `\ No newline at end of file` marker.
  `.credactorignore` file and `file:line` entries now apply to history, and
  multi-line strings are scanned when both quotes are inside the diff context.
- **Text report.** A finding in a multi-line string shows only its own line,
  not the lines around it. A URL password repeated elsewhere on the reported
  line is masked too.
- **Prompts with redirected output.** The interactive prompts, the `--fix-all`
  banner, the `--no-backup` warning and the `Aborted:` line go to stderr when
  stdout is redirected, so they no longer end up in the output file.
- **Shell commands in backticks.** A command such as
  ``PASSWORD=`get-secret` `` in a `.sh` or `.bash` file is no longer reported
  as a secret. A value in backticks in a shell comment still is.
- **Ingested findings inside a wider one.** When the wider finding is
  replaced, the one inside it counts as resolved instead of failed.
- **Text around a value stays.** `--fix-all` removed a closing backtick, tag, `)` or
  `;` after a URL with a path, the next field of a row, a second command after
  `&&`, `|` or `;` behind a URL in a shell file, and the closing `)`, backtick or tag
  after an unquoted value. The fields behind a URL in a row split by `;`
  (`a;<url>;b`) are still removed with it, except in a shell file.
  Code in a JavaScript template, in `name = name[:-1]` or between two strings was
  taken for a password. The text after a URL without a path or with a query can
  still go with it.
- **Commands joined to a value in shell files.** In a `.sh` or `.bash` file
  `--fix-all` removed the command in `PASSWORD=<value>&&cmd`, `||cmd`, `|cmd` and
  `&cmd`, the file name in `--password=<value>>out.sql`, and the command behind a
  single `&` after a URL. They now stay, and a secret in that command is found too.
  Quoted text keeps a single sign as part of the value, and other file types keep
  them all.
- **Two secrets next to each other.** A second password or token right behind a
  tag, a bracket, a backtick or a URL stayed in the file.
- **Passwords next to a token.** In `CLIENT_SECRET=<password>:<token>` the password
  stayed when it was short or had no digits. The next scan could also report what
  was left, or change it again.
- **Lookups with a default.** The secret in `process.env["NAME"] || "<secret>"` is
  now found. A URL made of `${NAME}` parts in `.env`, compose and properties files
  is no longer cut.
- **Whole tokens.** GitHub installation tokens that hold a JWT and GitLab tokens
  with a dot and a checksum were cut at the first dot, and the rest stayed in
  the file.
- **Passwords hidden by other text.** A word such as `todo`, many slashes or
  padding in the host, path or query of a URL no longer hides its password, and
  neither does a variable in front of it. A commented URL loses its password
  together with its token.
- **Fixing from a report.** A reported plain word such as `postgres` is replaced
  only as the value of a credential name, not in every line that holds it, and
  quotes in the file are kept.
- **Redacted values.** `Bearer REDACTED_BY_CREDACTOR`, `process.env["NAME"]` and
  similar results of `--fix-all` are no longer reported by the next run.
- **`--scan-history` reads every added line.** A line that looks like a diff
  header, or a form feed or similar separator in a line, no longer hides the
  secrets after it. `file:line` ignore entries still
  match by line number in every commit; a `[WARN]` now counts the lines of older
  commits they hid. Another `[WARN]` names the files that git treats as binary,
  since they are not scanned, if their type is in the scan list.
- **`--staged` and damaged UTF-16.** A staged UTF-16 file with an odd number of
  bytes was read as UTF-8. Its secrets were missed and the run exited 0, mostly
  without a warning. The file is now named in a `[WARN]` and the run exits 2, as
  for any staged file that cannot be read. The same holds for a line such as
  `TOKEN=<token>` in plain text appended to a UTF-16 file. The findings in the other files are listed first; they
  were dropped when a staged file could not be read.
- **False 100-commit warning.** `--scan-history` said that older commits were not
  scanned when the repository held more than 100 commits in all, although the
  scan passes over empty commits, merges and pure deletions. The `[WARN]` now
  appears only when a file-changing commit was left out.
- **A directory named `.gitignore`.** It was passed over without a word. It now
  gets a `[WARN]` and counts as a file that could not be scanned, so
  `--fail-on-error` exits 2, as for a directory named `.credactorignore`. The
  files inside it are still scanned.
- **Redirected output on Windows.** The text report stopped with an error when
  stdout could not hold a character. Such characters are now escaped.
- **Slow lines.** Some crafted lines of a few kilobytes took from seconds to
  minutes, and most now take well under a second. One line of many
  backticks or triple quotes took time that grew with the square of its length: 0.4 MB
  of backticks took 10 seconds and now takes half a second.
- **Severity of verified report records with a commit id.** A TruffleHog
  `Verified` or Betterleaks `valid` record from a `git` scan was merged into the
  finding at the same file, line and value without raising its severity. The
  finding now becomes critical, as it already did for a record without a commit
  id, and `--verbose` says so.
- **Config files that are not UTF-8.** A `.credactor.toml` with a Latin-1 comment
  or saved as UTF-16 ended the run with a traceback. It now counts as invalid
  TOML: a discovered one gives a `[WARN]` and the scan uses the defaults, and one
  named with `--config` gives an `[ERROR]` and exit 2. The same holds for a number
  of more than 4,300 digits and for thousands of nested brackets.
- **Config numbers written in another form.** `min_value_length = "150"`, `150.7`
  or `true` was converted without a word, and so was `entropy_threshold = "2.0"`.
  The value is still used as before, and a `[WARN]` now names the key and shows
  how to write it. `inf` or a number too large to convert gives a `[WARN]` and
  the default instead of a traceback.
- **Config beside a single-file target.** Outside a git repository,
  `credactor app.py` refused the `.credactor.toml` in the same directory, because
  the file itself was taken as the project root. It is now loaded, also with
  `--config` under `--ci`. A config in a parent directory is still refused.
- **Deleted working directory.** A run with a relative target in a directory that was
  removed ended with a traceback. It now prints one `[ERROR]` line. The exit code is
  still 2.
- **Backups are not rewritten.** `.env.bak` and `.env.production.bak` are scanned
  like any `.env.*` file, so the next `--fix-all` redacted the backup itself and
  moved the original to `.env.bak.bak`. The secrets in a file whose name ends in
  `.bak` are still reported, but the file is never changed: `--fix-all` warns,
  counts them as failed and exits 1, and interactive review does not ask.
- **Backups in a directory that was moved during the run.** When the directory of a
  file was moved, replaced by a symlink or made read-only between the backup and the
  rewrite, the plaintext `.bak` stayed there and `--verbose` said it was removed. With
  a symlink, a `.bak` of the same name in the link's target was deleted, even outside
  the scan target. Only the file that this run made is now overwritten or removed. On
  Linux and macOS it is also found in the moved directory. A `[WARN]` names a backup or
  temp file that could not be removed.
- **One-line private keys named by a report.** `--fix-all` removed a key that stands
  on one line, as in a service-account JSON file, but counted Credactor's own finding
  for the same line as failed and exited 1. It now counts as replaced when the whole
  key is gone. Interactive review asks once for both. If another secret stands on the
  same line, the finding stays unresolved and a message says to run again, since the
  scan reports only the key there.

## [2.7.5] - 2026-10-22

A hardening release for the GitHub Action, report output, the CI gate,
ingested reports, the write path and the release build. A security advisory
with details follows the release. Upgrading is recommended for everyone, and
especially for anyone running the GitHub Action or ingesting reports from
other scanners.

### Security

- **The artifact audit compares package metadata with `pyproject.toml`
  exactly.** The wheel's `METADATA` and the sdist's `PKG-INFO` are now parsed
  as headers, strictly as UTF-8, and must carry exactly one `Name` and one
  `Version` (equal to `__version__`, the wheel file name and the sdist
  directory), and exactly the dependencies and extras `pyproject.toml`
  declares, compared as normalised requirements. The egg-info `requires.txt`
  must list the same dependencies, and the sdist's `setup.cfg` passes only as
  the bytes setuptools generates.
- **Workflows keep their tokens to what each job needs.** Every checkout sets
  `persist-credentials: false`, and CI grants `contents: read` by default,
  with `security-events: write` on the self-scan job only.
- **`--replace-with env` no longer writes broken code for triple-quoted or
  prefixed strings.** A triple-quoted literal or a prefixed one such as `b"…"`
  or `f"…"` now gets the sentinel, as a value inside a larger string already
  did, and so does a literal followed by another one (implicit concatenation)
  or one held inside a larger string.
- **The copy sweep leaves suppressed lines alone.** The sweep that clears
  further copies of a redacted value now skips lines marked `credactor:ignore`
  and lines named by a `.credactorignore` `file:line` entry, in `--fix-all`,
  each interactive approval and the end-of-review sweep.
- **The copy sweep keeps hash, commit and revision pins.** The sweep that
  clears further copies of a redacted value now applies the scanner's rule for
  a bare hex or Base64 value keyed as a hash, commit or revision: it keeps
  such a copy and says how many it kept. A credential keyword in the key still
  wins, and a known-format token (a provider prefix, a JWT, a connection
  string) is cleared under any key, as the scanner reports it under any key.
- **Rewrites stay inside the scan root.** `--fix-all`, interactive approvals
  and the end-of-review sweep now check, just before the backup and again just
  before the rename, that the path still reaches a file inside the scan root
  through real directories. If not, the file is not written and its findings
  stay unresolved (exit 1).
- **Backups are private, and hold exactly what was edited.** A backup is now
  written from the bytes that were read, into a new file with mode `0600`, and
  a new secure backup directory is created `0700`; an existing one that is
  open to other users gets a warning.
- **A file changed during a write run is not overwritten.** Write modes
  assume no other process edits the files meanwhile. Just before a file is
  rewritten it is compared with what was read; if its size, modification time
  or inode changed, or it is gone, it is left as it is, with a warning, and
  its findings stay unresolved (exit 1). A backup already made for it is
  removed again (wiped under `--secure-delete`), since the file was not
  changed.
- **Ingestion never rewrites anything under `.git`.** An ingested finding
  under `.git` is now reported as before, counts as unresolved (so the run
  exits 1), and is not written, with a warning that says to fix it by hand and
  rotate the credential. The check ignores case, follows symlinks, and covers
  a scan target that is `.git` itself or lies inside it; the redactor applies
  it again to any path it is given. A report named in the config file's
  `[ingest]` table is named on stderr before a run that can write.
- **An ingested path through a symlink is named.** Such a finding is still
  taken as the file the link points to, and a rewrite still changes that file
  and not the link, but the run now warns with the path the report gave and
  the file it resolves to, so it never rewrites a file the report did not name
  without saying so. It warns once per path, and only for a link inside the
  scan target, not for one above it such as macOS's `/tmp`.
- **An ingested finding without a valid line number is not written.** A
  finding whose line is missing, not a positive JSON integer (a quoted number
  such as `"3"` does not count), or a boolean is now reported at line 0,
  counted as unresolved (exit 1) and not written, with a warning. The redactor
  also refuses line 0 itself.
- **A malformed report record cannot crash the run.** A report secret that is
  not valid Unicode text now makes the record invalid. As a backstop, a record
  whose fields raise a type error while being read is read again from its
  path, line and secret alone, and is kept with the rule `unknown`, or counted
  invalid if that fails too, with a warning naming the record. A report path
  that cannot be resolved (such as a symlink loop) skips the finding as
  invalid, and a number the JSON decoder refuses (over 4300 digits) skips a
  TruffleHog line like any other bad line, or names the report in the fatal
  error for Gitleaks and Betterleaks.
- **A private key's marker line is never rewritten, whatever the finding is
  called.** A finding whose value holds a BEGIN or END private key marker is
  now refused (warned, counted unresolved, exit 1), and no replacement or copy
  sweep changes a line that holds one. The one exception is a value that holds
  the whole key, BEGIN to END on one line, as a service-account JSON file
  keeps it: replacing it removes the key and both markers, so it is still
  redacted, as long as no marker is left on the line.
- **A reported secret is replaced only where it stands as a whole token.** An
  ingested secret that is not one plausible token is now reported and counted
  as unresolved (exit 1) but not written, with a warning to fix it by hand:
  one with fewer than 4 letters, digits or underscores, one with whitespace at
  either end or a line break in it, or one that reads as a credential name
  (such as `password` or `db_password`, with no digit). Any other one is
  replaced where it stands as a whole token (no ASCII letter, digit or
  underscore on either side, the word boundary the scanners use, so a token
  next to CJK text still counts). If it appears on the line only inside a
  longer word, the line is left alone, the finding is counted as not fixed,
  and the value is not swept from the rest of the file.
- **`--replace-with env` keeps the secret out of the variable name.** The env
  var name comes from the variable name, XML key or report rule id. A name
  that shares 8 letters and digits in a row with the secret, or holds the
  whole of a shorter one, now falls back to `CREDENTIAL`.
- **An unexpected error exits 2, not 1.** The traceback is now printed to
  stderr, sanitized like the rest of the output, and the run exits 2.
- **A git failure in `--staged` or `--scan-history` is an error, not a clean
  scan.** A failing `git diff --cached` or `git log` now exits 2, and so does
  a broken ref, or a HEAD with no commits while other branches have some. A
  repository with no commits on any branch still has nothing to scan for
  `--scan-history`, exit 0. History now also scans type changes. Under
  `--staged`, a staged file that cannot be read also exits 2, with or without
  `--fail-on-error`.
- **`--staged` reads exactly the staged files.** A type change (a symlink
  replaced by a file) is now scanned, every staged path is read as a plain
  path, and submodules, which have no content in the superproject, are
  skipped.
- **`.gitignore` and `.credactorignore` are read with the same guards as a
  scanned file.** Each is now read only if it is a regular file, through a
  symlink only if the target stays inside the scan root, and at most 1 MiB of
  it, cut at a line end, with a warning when it is larger. Lines are split at
  line ends only, as git does. One that is refused is reported with the files
  that could not be scanned, so `--fail-on-error` stops on it; the scan goes
  on without its patterns.
- **Lines after a suppressed private key header are scanned.** After a
  `-----BEGIN ... PRIVATE KEY-----` line that is ignored inline or
  allowlisted, only lines shaped like a key body are skipped, quoted or bare,
  so a test key fixture still yields no findings while any other line is
  scanned. A header with its END on the same line opens no block. An
  inline-ignored header is logged under `--verbose` like any other
  suppression.
- **The text report masks every known secret on a displayed line.** Every
  value found in the run is now masked wherever it appears in the report,
  including a second credential on the same line or a repeat of the same one,
  and a line is cut to length only after masking. A multi-line finding now
  keeps its whole block, so a value past the first 120 characters is masked
  before the cut too, and a known value cut off at the end of a long line (the
  scanner keeps 4,096 characters of a line) is masked as well.
- **Text output is safe to print into a terminal or a CI log.** Paths, source
  lines, types and the values in warnings now have terminal escape sequences
  removed, and control, line-break and bidirectional characters, and bytes
  that could not be decoded, shown as `?` (a tab as a space). CI workflow
  command markers in them are broken. JSON and SARIF, which escape control
  characters already, write those markers with a JSON escape (`#\u0023[`), so
  the data they decode to is unchanged.
- **A secret in a file or directory name is masked.** If a value found in the
  run also appears in a path, the path is shown masked in the text, JSON and
  SARIF reports, the list of files skipped by `.gitignore` and the interactive
  prompt. The text and SARIF reports add a note to rename the file or
  directory. A masked SARIF path no longer links to the file. Paths and types
  are masked only with values of at least 8 characters that are not a plain
  number or a plain word, so a password that is also a word does not mask
  unrelated paths or rule ids.
- **Report labels are checked and masked.** A `RuleID` or `DetectorName` in an
  ingested report becomes part of the finding type and, in SARIF, the rule id.
  A label that is not letters, digits, `.`, `_` or `-` (at most 64 characters)
  is now reported as `unknown`, with a warning that counts them; the finding
  is kept. Secret values are masked in the type in every output format and in
  the interactive prompt. A `RuleID` that is not a string is reported as
  `unknown` too. A report's commit id, which JSON prints as is, is kept only
  if it is 7 to 64 hex characters (SHA-1 or SHA-256) and shares no run of 6
  characters with the secret, in either case; otherwise the finding is
  ingested without it, with a warning.
- **The GitHub Action runs Python in isolation.** The install runs from the
  runner's temp directory, and every Python call in the action uses isolated
  mode (`python -I`), so only the installed pip and the standard library can
  be imported.
- **The GitHub Action writes its report only after the scan, and never to a
  symlink.** The scan writes to a fresh file in the runner's temp directory.
  The report is then copied to `output-file` (default name unchanged) only if
  that path is not a symlink, is a regular file or absent, and resolves inside
  the workspace or the runner temp directory; otherwise the step fails.
- **The GitHub Action keeps its inputs and outputs to single lines.** A line
  break in `format`, the working directory (as given or as resolved on disk),
  `path`, `output-file`, `config` or the `from-*` inputs fails the step before
  any output is written, `report-file` is checked the same way, and
  `exit-code` is the last output the step writes. Line breaks in `extra-args`
  become spaces, so a YAML block keeps working and every line is passed.
- **A crash is no longer reported as findings.** With `format: json` or
  `sarif`, an exit 1 that produced no valid report is treated as an error
  (exit 2).

### Fixed

- **The GitHub Action no longer errors out when it finds credentials.** The
  runner starts each step with `bash -e`, so the scan step stopped on
  Credactor's exit 1 before recording any output. A run with findings then
  failed as an error, `fail-on-findings: false` could not report without
  failing, and the SARIF upload never ran on the runs that had something to
  upload. The step now keeps the exit code and lets the gate decide.
- **The Action's `report-file` output is the physical path of the report, as a
  native path.** On Windows, Git Bash reported `/d/a/...` paths that the SARIF
  upload and other native tools cannot open.
- **Encrypted and PGP private keys are detected.** `-----BEGIN ENCRYPTED
  PRIVATE KEY-----` (PKCS#8) and `-----BEGIN PGP PRIVATE KEY BLOCK-----` are
  now reported as private key blocks, like the RSA, EC, DSA and OpenSSH forms.
  A directory scan reads them in the file types it scans (`.pem`, `.key`,
  `.txt`, source files and others); an `.asc` export is read only when
  `extra_extensions` in `.credactor.toml` lists it.
- **Terraform reference forms are matched only as references.** `data.`,
  `var.`, `local.`, `module.` and `random_password.` no longer count as a
  runtime lookup inside a longer name or a path, and JavaScript's
  `module.exports` is not taken for a Terraform reference.
- **A symlink loop no longer ends a scan on Python 3.11 and 3.12.** A looping
  link is handled as on Python 3.13 and later: in a directory scan, one with a
  scanned file name is counted as a file that could not be scanned, and
  `--staged` scans its index entry like any other staged file. `.gitignore`
  and `.credactorignore` entries still apply to it. Both used to stop the run
  with exit 2.

### Changed

- **A file that cannot be written back in its encoding fails on its own.** The
  new content is now encoded before any backup is made, and a file whose new
  content cannot be encoded in its own encoding is reported as not written
  while the run goes on.
- **A file with nothing to replace is no longer rewritten or backed up.**
  Every edit is now planned in memory first, and a file in which no value can
  be replaced (a stale report) is left alone, so it keeps its inode, hard
  links and extended attributes.
- **Every rewrite goes through one write path.** The end-of-review sweep in
  interactive mode now shares the path that `--fix-all` and each interactive
  approval use, advisory lock included, so every write-path check applies to
  all three at once.
- **An ingested finding with no valid line number is reported at line 0.**
  In SARIF such a result names the file with no region, since SARIF lines
  start at 1. Two copies of one finding, one with a valid line and one
  without, are no longer merged.
- **SARIF results for multi-line findings have no columns.** The columns were
  offsets into the escaped block, not positions on the source line.
- **The text report follows `sys.stdout` when it is redirected.**
  `print_report` and `print_gitignore_skipped` looked up `sys.stdout` once, at
  import, so `contextlib.redirect_stdout` (or pytest's `capsys`) did not capture
  them. They now look it up on each call.
- **The GitHub Action's `output-file` must stay inside the workspace or the
  runner temp directory.** A path elsewhere, previously accepted, now fails
  the step. To keep the report out of the checkout, write it under
  `${{ runner.temp }}`.
- **`--verbose` now says when the advisory file lock could not be taken.** The
  lock is still best effort, so the rewrite proceeds unlocked as before, but the
  run now logs the reason instead of continuing silently.

### Notes

- **Tests now pin the write-path guards.** Several guards could previously be
  removed or weakened with the whole suite still green: the advisory lock and
  how long it is held, atomic creation of `.bak` backups (beside the file and in
  `--secure-backup-dir`), the abort when a backup cannot be written, the
  interactive retry of a failed backup, mode restoration (special bits
  included) after a rewrite and after the interactive final sweep, atomic
  publication of every rewrite (including a failed rename or temp file), and
  masking and escape stripping in the interactive prompt. Each now has a test
  that fails when it is broken.
- **Behaviour snapshots.** A differential test runs the real CLI over a fixed
  corpus of small cases and compares every finding field in order, the exit code,
  the log messages and the bytes of every file afterwards against committed
  snapshots, so an unintended change to what Credactor reports or writes fails
  the suite. Snapshots hold hashes, never secret values.

## [2.7.4] - 2026-09-18

Released as 2.7.4. The `v2.7.3` tag was consumed by a release published before
its merge commit reached `main`, so the tag was cut from the previous release's
code and, under GitHub's immutable releases, that tag name cannot be reused. The
publish workflow's version check caught the mismatch and refused to upload, so
2.7.3 was never published to PyPI and no artifact was ever built under it. There
is no functional difference between the two numbers.

### Added

- **A GitHub Action**, published from `action.yml` at the repository root, so a
  workflow can run the gate without writing its own install and argument
  plumbing. It is a composite action that installs Credactor from PyPI and runs
  it, with inputs for the target, output format, ingestion reports, and the
  usual flags, and outputs for the exit code, the findings count and the report
  path. It always passes `--ci`, so it forces read-only and blocks `--fix-all`
  and can never rewrite the checkout. Optional SARIF upload to Code Scanning is
  built in. Errors fail the step regardless of `fail-on-findings`: only exit 1
  counts as a findings result, and anything else is reported as a fault rather
  than as a credential.

### Changed

- **Pre-commit hook support is out of beta.** Both paths were exercised against
  the published 2.7.2 tag before the label came off: the pre-commit framework
  hook (built from `rev: v2.7.2`, which installs Credactor into its own hook
  environment) and the standalone `hooks/pre-commit`. Verified in a real
  repository that a staged secret blocks the commit and a clean stage does not,
  that unstaging the secret unblocks it, that `pre-commit run --all-files` and
  `pre-commit autoupdate` behave, that a commit staging only binary files skips
  the hook per `types: [text]`, and that a secret in a `.txt` file is caught.
  The BETA labels are removed from the README and the CI guide, replaced by the
  one limitation that is permanent rather than provisional: the hook reads the
  staged index blob, so a secret already in history is not re-flagged and
  `--scan-history` is the tool for that.

### Fixed

- **Documentation: the SARIF recipe in `docs/examples.md` was wrong.** It passed
  `--fail-on-error` alongside `--format sarif`, which `docs/ci_integration.md`
  warns against in the same breath. Reproduced: with an unreadable directory
  present the run exits 2 before the report is written, leaving a zero-byte
  `results.sarif` that the upload step cannot parse. The flag is dropped from
  that recipe and the reason is stated inline. The GitLab JSON example keeps the
  flag, which is safe because nothing parses the artifact, but now notes that
  the artifact is empty on exactly the runs you would want it for.

## [2.7.2] - 2026-09-17

This is the first release published to PyPI since 2.6.0. Neither 2.7.0 nor
2.7.1 reached it. The `v2.7.0` tag was consumed by a release against the wrong
commit and cannot be reused, as the 2.7.1 entry records, and 2.7.1 was never
tagged at all. An upgrade from 2.6.0 therefore also picks up the Betterleaks
ingestion work recorded there: the `--from-betterleaks` flag, the matching
`[ingest] from_betterleaks` config key, severity driven by Betterleaks'
validation verdict, and separate accounting for findings from sources that have
no local file to rewrite. See the 2.7.1 entry for the full list.

### Fixed

- **A scanner-redacted report no longer corrupts source files.** Gitleaks and
  Betterleaks both take a `--redact` flag that rewrites `Secret` **inside the
  report**, and at its default 100% the value becomes the literal `REDACTED`.
  Credactor ingested that placeholder as the value to redact and applied it as a
  plain substring replacement plus the value-global stray sweep, so every line
  containing the word `REDACTED` was rewritten, Credactor's own
  `REDACTED_BY_CREDACTOR` sentinel included, and the run reported
  `1 replaced | 0 failed` and exited 0. Under `--no-backup` the originals were
  unrecoverable. Both parsers now refuse such a report outright: fatal exit 2,
  naming the flag, with no bytes written. The 2.7.1 notes and the docs claimed
  this case already failed safe; it did not. The percentage form
  (`--redact=20`, a `<prefix>...` truncation) is left alone on purpose: it
  cannot match a line holding the full secret, so it already failed safe as an
  ordinary stale finding, and a trailing `...` is ordinary content that a
  generic rule captures verbatim from an elided token in a README or a test
  fixture.
- **Betterleaks: a corrupt file path is counted as an invalid record again.**
  The guard tested truthiness before type, so a path field of `0`, `false`,
  `[]`, `{}` or `null` skipped the malformed-record branch and was charged to
  the unsupported-source counter instead, telling the operator a source type
  could not be ingested when the report was simply corrupt. The path fields are
  also selected one at a time rather than through an `or` chain, which skipped
  over such a value in any position but the last. An absent field and an empty
  string still mean "not set", so a genuinely pathless finding (stdin, S3) is
  still an unsupported source.
- **Betterleaks: symlink-first path precedence restored under schema drift.**
  The path chain read `Attributes` straight through, putting the new-format
  *real* path ahead of the deprecated *symlink* path. It is now ordered by role
  (`Attributes['fs.symlink']`, `SymlinkFile`, `Attributes['path']`, `File`), so
  a report that carries the new `path` field while exposing the symlink only
  through the deprecated mirror no longer dereferences to the real file, which
  the containment guard could then drop as a silent missed redaction.
- **TruffleHog: its unsupported-source summary counts only its own skips.** The
  summary read the shared stats counter absolutely rather than as a delta, which
  was correct only while TruffleHog was the sole parser incrementing it.
  `ingest_betterleaks` is a second one, so a library caller sharing a stats dict
  across both saw Betterleaks' count and source labels reported as TruffleHog's.
  The CLI's fixed dispatch order was unaffected.

## [2.7.1] - 2026-09-04

Released as 2.7.1. The `v2.7.0` tag was consumed by a release published against
the wrong commit and, under GitHub's immutable releases, that tag name cannot be
reused. Version 2.7.0 was never published to PyPI and no artifact was ever built
under it. There is no functional difference between the two numbers.

### Added

- **Betterleaks ingestion**: `--from-betterleaks FILE` and the matching
  `[ingest] from_betterleaks` config key ingest a
  [Betterleaks](https://github.com/betterleaks/betterleaks) JSON report and
  merge its findings with the native scan, alongside the existing Gitleaks and
  TruffleHog sources. Generate the report with
  `betterleaks dir . -f json -r report.json`. Betterleaks uses `dir`, `git`,
  `github`, `gitlab`, `huggingface`, `s3` and `stdin` subcommands, not
  Gitleaks' `detect`. Findings carry the type `external:betterleaks:<RuleID>`.
  Verified against Betterleaks v1.8.1.
- Betterleaks' `--validation` verdict drives severity when present: a
  provider-confirmed `valid` secret is **critical**, an `invalid` or `revoked`
  one is **low**. `needs_validation`, `unknown`, `error` and the unset case
  fall through to the rule table, so an unvalidated finding never reads as a
  less serious one. Validation is opt-in in Betterleaks (it makes live provider
  API calls), so a default report carries no validation fields and severity
  comes from the shared rule table as before.
- Findings from sources with no local file (`stdin`, and the `github`,
  `gitlab`, `huggingface` and `s3` scan modes) are counted and reported as
  **unsupported sources**, not as invalid records, with a default-visible
  run-level `[WARN]`. They cannot be redacted because there is no file to
  rewrite, which is a different thing from a malformed report, and conflating
  the two told users their report was broken when it was not.
- A Betterleaks finding carrying multi-part **component secrets** (26 of the
  417 rules shipped with 1.8.1 declare components) emits a run-level `[WARN]` naming
  the count. Only the primary secret of such a finding is ingested. The
  component halves are not redacted, and the warning exists so that half a
  credential is never redacted while the run reports success.
- Betterleaks is appended last in the existing dedup chain, giving
  Credactor > Gitleaks > TruffleHog > Betterleaks. The Gitleaks and TruffleHog
  order is unchanged. Ordering decides only which type string survives an exact
  collision; the higher severity of a merged pair still wins regardless.
- A **clean** Betterleaks scan reads as zero findings, not as a broken report.
  Betterleaks writes a top-level JSON `null` for a zero-finding report where
  Gitleaks writes `[]`; the parser accepts both. Rejecting `null` as a non-array
  would have failed every clean upstream scan with exit 2.

### Notes

- Gitleaks and TruffleHog ingestion are untouched: Betterleaks has its own
  parser and its own flag, and the existing paths keep their behaviour
  bit-for-bit.
- Generate Betterleaks reports **without** its `--redact` flag. That flag
  rewrites `Secret` in the report itself: at its default it replaces the value
  with the literal `REDACTED`, and at a percentage (`--redact=20`) it truncates.
  Either way Credactor cannot match the value on the line and reports a
  stale-report failure. Nothing wrong is written, but the message points at the
  tree when the cause is the flag.
- Betterleaks is not a superset of Credactor. Some of its rules gate on a
  **required** component, so a lone AWS access key ID with no secret key
  nearby is reported by Credactor and not by Betterleaks. Ingesting a report
  widens coverage; it does not replace the native scan.

## [2.6.0] - 2026-08-21

External-scanner ingestion (`--from-gitleaks`, `--from-trufflehog`, and the
`[ingest]` config table) is **out of beta**. The GA contract — finding type
strings, exit codes, the inclusive 20,000,000-byte / 10,000-finding caps,
dedup priority (native > gitleaks > trufflehog), severity mapping, supported
scanner versions (Gitleaks 8.18.4–8.27.2, TruffleHog 3.88.1–3.97.0), and the
suppression-layer table — is documented in the manual, backed by a five-part
black-box test campaign (~150 cases, zero data-loss-class defects).

### Changed (behaviour)

- A TruffleHog report whose records come from unsupported sources (`github`,
  `docker`, …) now emits a default-visible `[WARN] N finding(s) skipped:
  unsupported source type(s) […]` summary; previously the skips were
  INFO-only and an all-unsupported report was indistinguishable from a clean
  run (a silent false all-clear in CI). The type list labels a present but
  unusable `Filesystem`/`Git` entry as `(malformed entry)` rather than
  miscounting it as an unsupported source, and — since it repeats
  report-controlled strings — is bounded (20 entries of at most 60 chars,
  with an omission marker).
- Records skipped as **invalid** now emit a run-level summary for both
  scanners — Gitleaks entries with an empty/missing `Secret` or `File` (or a
  non-object entry), and TruffleHog records with an empty or binary
  (non-UTF-8) `Raw` secret or a missing file path, were previously INFO-only:
  an all-invalid report (schema drift, a stripping post-processor, binary
  secrets) was another silent false all-clear, invisibly discarding even
  `Verified: true` findings.
- An empty `from_gitleaks` / `from_trufflehog` value in the `[ingest]` config
  table is now **fatal (exit 2)**, matching the identical mistake spelled as
  a CLI flag; previously it silently disabled ingestion, so a configured CI
  gate degraded to native-only scanning with no diagnostic.
- Redaction now **refuses a private-key block** (warned, counted unresolved,
  exit 1) under `--fix-all` and interactive review alike. The finding's match
  value is only the `-----BEGIN` header line, so the previous line-based
  replacement rewrote the header, reported success, and left the entire key
  material in a file the next scan certified clean. Rotate the key and remove
  the block manually.
- `--staged` combined with `--scan-history` is now **rejected (exit 2)**;
  previously the staged pass silently won and the history scan never ran — a
  repo whose only secret lived in history gated green.
- `--staged` / `--scan-history` with a **file** target now exit 2 with a
  clear error; previously they crashed with an unhandled traceback and exit
  1, which a gate reads as "findings detected".
- `--fail-on-error` now counts directories that could not be traversed:
  `os.walk` errors are warned and trip the flag; previously a
  permission-denied subtree silently vanished from the scan and the gate
  passed. (Size- and type-based skips remain warnings, not errors.)
- `--staged` emits a run-level `[WARN]` when staged files **outside the
  target directory** were skipped; previously a subdirectory-scoped gate
  silently ignored staged changes elsewhere in the repo.
- An in-tree **FIFO no longer hangs the scan forever**: a named pipe with a
  scannable extension used to block the walker's `open()` indefinitely (a
  leftover `mkfifo` in a build tree turned a CI gate into an infinite hang).
  Non-regular files are now warned and counted as unscannable, tripping
  `--fail-on-error` like any unreadable file; a FIFO/device named directly
  as the target is a clear fatal (exit 2) instead of a silent clean exit 0.
- Packaging: the PyPI `Development Status` classifier moves from `4 - Beta`
  to **`5 - Production/Stable`**, ratified by a production-simulation
  campaign (surgical-redaction byte audits at 4,751- and 20,000-file scale,
  136 kill-signal crash-safety rounds, 75-run gate-determinism checks, 700
  randomized invariant-fuzz rounds, live scanner-fusion and pre-commit
  workflows — zero data-loss or corruption defects).
- An explicit `--config` pointing outside the project root is now a **fatal
  error (exit 2)** under `--ci`, matching a missing or unparseable
  `--config`; previously it was refused on stderr while the run continued
  with defaults and could exit 0.
- Runs that ingest a report now emit a run-level stale-report summary: one
  `[WARN]` when ingested findings were dropped because their files no longer
  exist (renamed/deleted since the scan), and one after a `--fix-all` in
  which replacements failed in files containing ingested findings (failures
  confined to purely-native files are not blamed on the report) — both point
  at regenerating the report.

### Added

- Ingestion suppressions now log a `-v` breadcrumb (`suppressed by allowlist
  (<kind>)`), matching the native scan's audit trail.
- Cross-feed hints on report-parse failures: NDJSON fed to `--from-gitleaks`
  suggests `--from-trufflehog`, and a JSON array fed to `--from-trufflehog`
  suggests `--from-gitleaks`.
- `--help` for the ingestion flags now states the directory-target
  requirement, the CWD-relative report path, and the regenerate-after-redact
  rule; the exit-code epilog covers ingestion fatals.

### Fixed

- Error-message accuracy: a directory or FIFO passed as a report path is now
  reported as “not a regular file” instead of “file not found”; a missing
  *relative* report path names the CWD-resolved location it was looked up at;
  the oversized-report error no longer calls the built-in 20 MB cap
  “configured” (and its grammar is fixed). For an ingested finding, the
  stale-value warning now names the likely causes (stale report, multi-line
  value, already redacted) instead of the misleading `(already replaced?)`.
  The same accuracy applies to a dangling symlink (“broken symlink”, for
  report and `--config` paths) and to a directory/FIFO passed as `--config`
  (“not a regular file”); the CWD-resolved hint degrades to the plain error
  when the working directory itself has been deleted (clean exit 2, not a
  traceback).
- The not-a-regular-file report check also runs in the library-level parsers
  (`ingest_gitleaks` / `ingest_trufflehog` raise `ValueError`), so a FIFO
  report path can no longer block a direct caller's `open()` forever — the
  same guard config parsing already had.
- The hash-field guard now also recognises `revision` and bare `…_sha` keys
  (`revision = "<hex>"`, `commit_sha = "<hex>"`), matching the documented
  claim that commit SHAs and revision fields are exempt from `--fix-all` —
  previously those spellings were silently rewritten. The credential-keyword
  veto is unchanged: `api_key_sha`-style names still flag.

### Documentation

- Manual: the External scanner ingestion section now records the full GA
  contract — dedup priority and type strings, cap numbers and their inclusive
  boundary, the monorepo target rule, path-resolution bases, stale-report
  semantics, the suppression-layer table for ingested findings,
  symlink/`SymlinkFile` semantics, the multi-line limitation, and the
  supported scanner/interpreter version statement — including the
  report-inside-the-target hazard (a finding pointing at the report file
  itself is skipped with only a `-v` note; keep reports outside the tree).
  BETA labels removed from the manual, README, CI guide, and `--help`.

## [2.5.0] - 2026-06-24

### Changed (behaviour)

- `.txt` files are now scanned by default (in directory walks and `--staged`), previously skipped unless added via `extra_extensions`. **Upgrade impact:** repos with credential-shaped example text in `.txt` notes will see new findings, which fail a `--ci`/`--staged` gate and become `--fix-all` targets; preview with `--dry-run` and suppress via `.credactorignore` or `extra_safe_values`. `.md` stays excluded by default.
- An explicit `--from-gitleaks`/`--from-trufflehog` now takes precedence over a same-kind `.credactor.toml` `[ingest]` entry (CLI > config); previously the config entry won and the flag was silently ignored. An empty `--from-*` value (for example an unset shell variable) is now a fatal error (exit 2) rather than a silent no-op.
- The ingest report size cap is lowered from 100 MB to 20 MB, keeping ample headroom over realistic reports while bounding `json.load` memory use.

### Added

- Windows CI: the test job now runs on Linux and Windows across Python 3.11-3.13, exercising the package's existing Windows code paths. Platform support is declared explicitly (`OS Independent` classifier and a README line).
- CI installs `charset-normalizer`, so the `encoding` extra's detection path is now exercised by the test suite.
- `scripts/` is now covered by ruff and mypy strict in CI and `make lint`.
- A `.github/dependabot.yml` (monthly: github-actions and pip) to keep the SHA/hash-pinned CI dependencies refreshed.
- A `.pre-commit-config.yaml` for this repo's developers (ruff, mypy strict, and the credactor self-scan).
- PyPI sidebar links: `[project.urls]` now declares Issues, Changelog, and Documentation alongside Repository.
- The build-artifact audit (`scripts/audit_wheel.py`) now verifies the **wheel and sdist** against the committed source: every `credactor/` file — and every tracked non-package file the sdist ships (`pyproject.toml`, `README`, `LICENSE`) — is content-hashed (sha256) against its `git HEAD` blob, and an added, missing, or altered package file, any untracked member in the wheel, any untracked `credactor/` member or stray `.py` in the sdist, a sdist member whose path escapes the archive root, or no artifact at all fails the gate. Byte-level comparison catches an in-place code edit that the previous file-name check would have missed, and verifying the sdist's tracked build config means a tampered `pyproject.toml` cannot ride along in a source distribution.
- Test coverage for three previously untested core paths: the interactive redaction flow, `--scan-json` end-to-end, and the non-UTF-8 (Latin-1) redaction round-trip.
- Unknown top-level keys in `.credactor.toml` now log a warning instead of being dropped silently (a typo such as `entropy_treshold` could otherwise scan at the wrong sensitivity unnoticed). The guard also covers the `[ingest]` table.
- A single-file target (`credactor app.py`) that finds a `.credactorignore` beside it now warns, since an allowlist file applies only to a directory scan.
- The PyPI publish workflow verifies the package version matches the release tag (PEP 440 normalised) before publishing.

### Fixed

- Redaction now refuses a symlinked target (warns and skips) rather than following the link and rewriting a file outside the one named. `--secure-backup-dir` backups are written directly inside the directory you pass (never beside the original, even momentarily), and each backup name is made unique per source path so two same-named files in different directories cannot clobber each other's backup.
- Interactive redaction now backs each file up once per review session (on the first approval), so the `.bak` / `--secure-backup-dir` copy holds the true original of every approved finding rather than a partially-redacted intermediate from a later approval to the same file. `--fix-all` was already correct.
- An empty or non-allowlisted `--replacement` is now rejected (exit 2) before any file is touched, instead of deleting the secret or injecting characters that could corrupt surrounding code.
- Quoted hex/Base64 values on a line keyed like a commit SHA, checksum, SRI integrity, digest, or revision field are no longer auto-rewritten under `--fix-all`; they are hash outputs, not credentials. A genuinely credential-named value is still flagged.
- The connection-string detector now matches in linear time on adversarial input, closing a ReDoS backtracking path.
- A deeply-nested JSON ingest report is now a fatal error (exit 2) for both the Gitleaks and TruffleHog paths, instead of an uncaught `RecursionError`.
- SARIF output now declares `columnKind: unicodeCodePoints`, so GitHub Code Scanning no longer mis-highlights lines containing astral-plane characters.
- A wholly-unparseable TruffleHog report (no JSON object on any line) is now a fatal error (exit 2), matching the Gitleaks path; a mixed report still ingests its valid findings, and an empty report is still a legitimate "no findings".
- An explicit `--config` that is missing, not a file, unreadable, or invalid TOML is now a fatal error (exit 2), instead of silently scanning at default sensitivity. A *discovered* `.credactor.toml` that fails to parse still warns and falls back to defaults.
- BOM-less UTF-16 files are now detected and scanned instead of being a silent miss (their NUL-interleaved ASCII payload previously read as UTF-8 and dissolved). A truncated or odd-length UTF-16 file that fails to decode follows the unreadable-file contract (warning, `--fail-on-error` exit 2, never a silent all-clear). **Upgrade impact:** real secrets in UTF-16 files will newly flag.
- `min_value_length` no longer gates deterministic critical patterns: provider tokens are found even at `min_value_length = 200`, matching the exemption `entropy_threshold` already had. **Upgrade impact:** placeholder provider keys silenced by a large `min_value_length` will flag again.
- Prefixed API-key variable names (`test_api_key`, `my_api_key`, `aws_api_key`, and similar) are now detected, as the manual already stated (safe values match by value, not name). Placeholder *values* remain auto-safe, and fixtures can be suppressed via `.credactorignore`/`extra_safe_values`/inline directives.
- A bare `token = "<value>"` assignment is now detected (high severity), matching the severity table; camelCase and underscore variants (`pageToken`, `csrf_token`, `max_tokens`) stay unmatched by design.
- Unquoted `password: ${DB_PASSWORD}` (the docker-compose/CI idiom) is no longer flagged. Only the complete `${NAME}` form is newly safe; `${VAR:-fallback}` and an unclosed `${` still flag.
- Interactive mode and the `--fix-all` confirmation now require a TTY on stdin, as the manual states. **Behaviour change:** `yes | credactor` / `echo y | credactor --fix-all` no longer work; use `--fix-all --yes`. On Git Bash/mintty, native Python sees a pipe, so use `winpty credactor ...` (or `--fix-all --yes`/`--dry-run`).
- `-f json`/`-f sarif` combined with `--fix-all` no longer corrupts the machine-readable stream: the confirmation banner, prompts, and summary now go to stderr for non-text formats (text output is unchanged).
- `--dry-run --fix-all` now warns that dry-run takes precedence and `--fix-all` is ignored, matching the signal the other read-only combinations already give.
- The post-redaction ".bak files contain plaintext" footer now reflects the backup mode, instead of printing unconditionally (it previously warned under `--no-backup` about files that never existed, and recommended `--secure-delete` when it was already in use).
- Lines longer than the 4096-character matching cap are now reported with a `[WARN]` instead of scanning clean with no signal — naming the file on the working-tree, single-file, and `--staged` paths, and a per-scan count on `--scan-history`.
- `--scan-history` now warns when the repository is deeper than its 100-commit window, so a truncated all-clear is no longer indistinguishable from a full clean scan. The window and exit code are unchanged.
- `.credactor.toml` discovery now reaches the documented five parent directories (an off-by-one previously stopped at four).
- Redaction now clears every unreported copy of a secret in a file it rewrites, not just the reported occurrence (for example a value a detector deduplicated). The sweep is value-global within each rewritten file, never opens other files, and never overrides a finding the user skipped; a `[WARN]` states how many extra copies were cleared.
- `--staged` now runs the same full scan as a working-tree scan (both share `scanner.scan_lines()`); a secret inside a triple-quoted or template-literal string previously passed the pre-commit gate undetected.
- Interactive review's Ctrl-C summary now says "replacement(s)" instead of "file(s)".
- `--scan-history` is now read-only (forces dry-run, like `--staged`); it previously flowed into redaction that failed on every finding. Passing `--fix-all` now warns and is ignored.
- `--staged` now honours `--scan-json`: a staged `.json` file is scanned with the flag and skipped without it, matching the directory walk. Lockfiles remain excluded either way.
- Git subprocess output is decoded as UTF-8 explicitly, so non-ASCII staged filenames are scanned on Windows instead of being mojibaked into the error list. History-scan decoding degrades stray bytes to U+FFFD rather than crashing.
- Staged blob content is universal-newline normalised before scanning, so CRLF blobs no longer leak literal `\r` into previews and lone-`\r` endings no longer skew multiline line numbers. The staged scan now splits lines with the same `readlines()` the working-tree path uses, so a secret value embedding a form-feed, NEL, or Unicode line separator is no longer split across two lines and slipped past the gate.
- `--staged` now excludes lockfiles and configured `skip_files` before extension classification, so `pnpm-lock.yaml` (a `.yaml` lockfile) and a `skip_files` entry are skipped on the staged path exactly as in a directory walk.
- The `--staged` pre-commit scan now enforces the same 50 MB file-size cap as the working-tree scan, and emits the same encoding warning on a NUL-bearing file whose encoding it cannot confirm, so the staged path is no longer a silently quieter false negative than the tree scan.
- README links now use absolute GitHub URLs; the relative links resolved against pypi.org (the README is the PyPI landing page) and returned 404s.
- The published sdist no longer ships a partial copy of the test suite (a new `MANIFEST.in` prunes `tests/`); the wheel was never affected.
- `build-system.requires` now demands `setuptools>=77`, the first version that understands the PEP 639 SPDX `license` string; the obsolete `wheel` requirement is dropped.
- `SECURITY.md`'s Supported Versions table now lists 2.5.x, the supported minor for this release.
- The pre-commit hook manifest declares `minimum_pre_commit_version: 3.2.0`, matching its `stages: [pre-commit]` spelling.

### Changed

- Scan-speed fixes in three hot paths (no behaviour change on normal input): the assignment regex's variable-name capture is bounded to 128 chars (closing quadratic backtracking on long word runs); `detect_encoding` resolves the optional charset libraries once at import and short-circuits pure-ASCII files to UTF-8; and `.gitignore` matching computes the relative path once per base directory instead of once per rule.
- `ingest_trufflehog`'s per-record parse was extracted into `_parse_trufflehog_record` (same validation and log messages), now unit-testable and a readable template for future detector parsers.
- Removed an unreachable "unsafe replacement" regex guard in the redactor; the `re.sub` sanitiser on `[A-Za-z0-9_]`-stripped env names is the actual defence.
- `_log.configure` no longer takes an unused `no_color` parameter (log output has no colour).
- `--replacement` combined with `--replace-with env` now warns that the fixed string is never consulted, instead of silently ignoring it.
- Combining `--no-backup` with `--secure-backup-dir`/`--secure-delete` now warns that no backup is created, so those flags have no effect.
- The 'clean scan' message now has a single owner (`cli._emit_report`); the drifted duplicate in `report.print_report` was removed.
- CI now runs on the `develop` branch (push and pull request), where day-to-day work happens; previously only `main` was checked.
- `make lint` now runs the type checker as well as ruff, matching CI; CONTRIBUTING was aligned and no longer claims the code is auto-formatted (it is linted, not formatted).
- The version is single-sourced from `credactor.__version__` (pyproject declares `dynamic = ["version"]`), so pip metadata and `credactor --version` cannot drift apart.
- CI and publish builds run `python -m build --no-isolation` with setuptools hash-pinned in `requirements-ci.txt`, extending supply-chain pinning to the build backend.
- The PyPI publish action (`pypa/gh-action-pypi-publish`) is now pinned to a commit SHA like every other action, rather than a mutable `@release/v1` branch ref.
- Docs: clarified that external-scanner ingestion currently supports Gitleaks and TruffleHog, with more detectors planned (correcting wording that implied any scanner).
- The CHANGELOG preamble states the project's one SemVer exception explicitly: dropping a near-end-of-life Python version may happen in a minor release (always flagged BREAKING), as in 2.4.0.

### Removed

- The scanning thread pool. Detection is regex-CPU-bound and serialised by the GIL, so the 8-worker pool measured only 1.0-1.3x while carrying the project's trickiest code (a lock, a futures map, an EMFILE retry). Scanning is now sequential, and file-descriptor exhaustion is impossible by construction.
- The interactive `.json` file picker. `--scan-json` is already the explicit opt-in, so the numbered prompt was a redundant second gate (~70 lines); all modes now scan every collected `.json` uniformly. Note: a non-TTY `--scan-json` run without `--ci`/`--dry-run` previously hit EOF at the picker and silently skipped JSON (exit 0); it now scans them and exits 1.
- Internal simplifications with no behaviour change (a test-only `.gitignore` duplicate, the `log_verbose` wrapper, scanner config aliases, an unused `_evaluate_candidate` parameter, several unreachable guards, and the opportunistic `chardet` encoding-detection tier, which was never a declared dependency).
- The legacy repo-root `credential_redactor.py` shim; it was never shipped and nothing referenced it. `credactor` and `python -m credactor` cover every documented invocation.

## [2.4.0] - 2026-06-07

### Added

- **External-scanner ingestion (BETA).** New `--from-gitleaks FILE` and
  `--from-trufflehog FILE` flags ingest findings from a Gitleaks JSON report or
  a TruffleHog NDJSON file and merge them into the redaction pipeline. Ingested
  findings are deduplicated against native findings; on a duplicate at the same
  location, value, and commit context the higher severity is kept (so a
  working-tree external `Verified` critical is not downgraded; findings differing
  only by commit are resolved working-tree-over-committed without a severity
  merge). Both flags require a **directory** target so report-relative paths
  resolve, and cannot be combined with `--scan-history`. The same paths can be
  set via an `[ingest]` table in `.credactor.toml` (`from_gitleaks` /
  `from_trufflehog`).
- `--yes` / `-y`: skips the `--fix-all` confirmation prompt for non-interactive
  / CI use. Without it, `--fix-all` aborts when stdin is not a TTY (pipe,
  `</dev/null`).
- `.credactorignore` gains an explicit `value:<literal>` prefix for suppressing
  secret values that contain glob metacharacters (`. / ? *`), which would
  otherwise be routed to path/glob matching. Overly broad globs (`*/*`,
  `**/*.*`, …) now warn at load time (note: `fnmatch` has no globstar, so `**`
  behaves as `*`).
- Detection recall: standalone key/cert files (`.pem` `.key` `.crt` and
  `id_rsa`/`id_dsa`/`id_ecdsa`/`id_ed25519`), `.config` (web.config/app.config)
  files, Go `:=` short-variable assignments, compact JWTs, and multiple distinct
  secrets on a single line are now detected.

### Changed

- Verbose diagnostics in the external-scanner ingest paths (`--from-gitleaks`,
  `--from-trufflehog`) and the deduplication pass now flow through the central
  logger instead of raw `print(..., file=sys.stderr)`. Informational ingest
  messages display with the `[INFO]` prefix (previously `[WARN]`), and per-line
  suppression breadcrumbs route through `logger.debug` (`[SKIP]`). Output stays
  on stderr and default (non-verbose) runs are unchanged.
- `--staged` is now strictly read-only: a staged scan never rewrites the working
  tree, so `--fix-all` is ignored (with a warning) and the run is forced to
  dry-run. It still reports findings and exits 1.
- Config trust boundary tightened (extends SEC-29): an implicitly-discovered
  `.credactor.toml` outside the project root is now refused in non-CI mode too,
  not just in CI — it is honoured only when `--config` points at it explicitly.
- Deterministic provider prefixes (AWS, GCP, Stripe-live, GitHub, GitLab, Slack,
  npm, PyPI) and PEM blocks are no longer entropy-gated, so a format-valid token
  is flagged regardless of randomness, and provider prefixes are also scanned
  inside comment lines. Heuristic detectors (hex, Base64, JWT, connection
  strings) stay entropy-gated; this is a deliberate recall-over-precision trade
  for unambiguous tokens.
- **BREAKING:** Minimum Python version raised to **3.11**. Python 3.10
  support is dropped. Users on 3.10 must pin to credactor `< 2.4` or
  upgrade Python. Rationale: 3.10 reaches end-of-life in October 2026,
  and `tomllib` (3.11+ stdlib) replaces the previous hand-rolled TOML
  fallback parser, preserving the project's zero-runtime-dependency
  policy.

### Security

- **Redaction leak fix:** when the same secret value appeared more than once on
  a line but scanned to a single finding, an extra copy could be left in
  plaintext while the run reported success. A post-replacement sweep now removes
  any surviving standalone copy of a redacted value (bounded by non-word
  characters, so an adjacent longer token is never corrupted).
- **Replacement-string hardening:** a custom `--replacement` (or config
  `replacement`) is validated against an allowlist (`[A-Za-z0-9_-]`), rejecting
  shell/markup/quote metacharacters, newlines, and control characters that could
  inject into rewritten files. An explicit CLI `--replacement` now correctly
  overrides a config value.
- **Backup hardening:** `--secure-backup-dir` is refused when the path resolves
  through a symlink (leaf or any ancestor), and fails closed when the directory
  is unwritable — it never falls back to an in-repo plaintext `.bak`.
- **Config-input hardening:** a malformed `.credactor.toml` (a non-list list
  key, a non-string list element, an out-of-range scalar) no longer crashes or
  corrupts state — invalid values warn and fall back to defaults.
- `--staged` / `--scan-history` run outside a git repository now exits 2 instead
  of a false-clean exit 0.
- **Encoding false-clean made visible:** when a file's encoding cannot be
  positively confirmed (no `charset-normalizer` / `chardet` extra and not valid
  UTF-8), Credactor falls back to Latin-1, which silently misreads multibyte
  encodings such as UTF-16 and can miss their secrets. It now emits a `[WARN]`
  naming the file and recommending the encoding extra, so a non-UTF-8 file is no
  longer passed as a silent clean.
- **Ingest hardening (SEC-40a/b/c):** a report file-size guard before parsing,
  hardening against non-string path/secret fields, path-traversal and
  self-reference guards, symlink resolution with within-target containment,
  `.credactorignore` suppression of ingested findings, and graceful skipping of
  a finding with a missing file or an invalid (NUL-byte) path (skips the one
  finding rather than aborting the batch).

### Fixed

- Detection recall: recognise bare `secret`, `api_secret`, and `auth_secret`
  variable names (word-boundary matched, so `secretary` is not flagged), and
  treat HashiCorp `vault:` references as safe lookups rather than hardcoded
  secrets.

### Removed

- `credactor.config._basic_toml_parse` — replaced by stdlib `tomllib`.
  This was a private helper; no public API impact.

## [2.3.3] - 2026-04-09

### Fixed

- **SEC-35:** SARIF output injection — HTML-escape finding type in all SARIF rule fields to prevent XSS via attacker-controlled XML attribute names.
- **SEC-36:** Terminal escape injection — sanitise file paths, finding types, and raw source lines in text report output.
- **SEC-37:** Bare `$` prefix detection bypass — validate POSIX env var name syntax after `$` to prevent credential suppression.
- **SEC-38:** Config type confusion DoS — guard `float()`/`int()` conversions against malformed `.credactor.toml` values.
- **SEC-39:** Config trust boundary (non-git) — fall back to scan root when no `.git` exists, preventing silent config loading from parent directories.

### Added

- TTP-based vulnerability chain analysis.
- 21 new security tests covering SEC-35 through SEC-39.

## [2.3.2] - 2026-03-28

### Fixed

- **SEC-33:** Path containment prefix collision — `_is_within_root()` now appends `os.sep` after `normpath()` to prevent `/tmp/repo` matching `/tmp/repo_evil`.
- **SEC-34:** Template safe-value bypass — unclosed `${AKIA...` was falsely marked safe because the `$`-prefix check was too broad. Now requires matching closing delimiters.
- **SEC-20:** Secure backup dir symlink — now returns an error and skips redaction instead of silently falling back to an in-repo backup.
- **SEC-30:** Code injection via crafted XML attribute keys in `--replace-with env` mode. Env var names now stripped to `[A-Za-z0-9_]`. JS/TS uses bracket notation.
- **SEC-09:** Atomic backup creation via `mkstemp()` + `os.replace()` eliminates TOCTOU race.
- **SEC-25/SEC-32:** Path traversal guards now reject `..` as a path component, not a substring.
- **SEC-15:** Windows file handle released before `os.replace()` to prevent "Access Denied" errors.

### Added

- Security test suite (`tests/test_security.py`) covering path containment, symlink boundaries, CI enforcement, and template safe-value logic.
- **SEC-31:** Warning when `.credactor.toml` or `.credactorignore` are staged alongside code changes.
- **SEC-13b:** Warning on extension-targeting wildcard patterns in `.credactorignore`.
- Windows compatibility: drive root protection, permission test skip, `fcntl` handle fix.
- 7 new security tests for env var sanitisation and language-specific replacements.

## [2.3.0] - 2026-03-27

### Added

- **SEC-26:** `--ci` now enforces read-only mode — blocks `--fix-all` and forces `--dry-run`.
- **SEC-27:** `--verbose` / `-v` flag with suppression audit trail (`[SKIP]` notices on stderr).
- **SEC-28:** One-time plaintext backup warning when `--secure-delete` is not used.
- **SEC-29:** `.credactor.toml` from outside project root is blocked in CI mode.
- `--version` flag.
- Clean `KeyboardInterrupt` handling (exit 130, no traceback).
- Home directory scan protection (prevents hang on `~`).

### Fixed

- **SEC-23:** File symlinks resolving outside scan root are now skipped.
- **SEC-24:** SARIF output HTML-escaped to prevent injection in downstream consumers.
- **SEC-25:** Git history paths with `..` traversal sequences are rejected.

## [2.2.1] - 2026-03-27

### Added

- Supply chain hardening: wheel integrity audit, SHA-pinned GitHub Actions, hash-pinned CI dependencies, OIDC trusted publishing, Sigstore attestations.
- 22 security hardening measures (SEC-01 through SEC-22).

### Fixed

- Ruff lint compliance across all source files.

## [2.2.0] - 2026-03-26

### Added

- Initial public release.
- Multi-phase detection engine: regex signatures, entropy analysis, context-aware variable inspection.
- 14 credential patterns (AWS, GCP, Stripe, GitHub, GitLab, Slack, npm, PyPI, PEM, JWT, connection strings, hex, base64).
- Interactive and batch redaction modes.
- Language-aware env var replacement (Python, JS/TS, Go, Java, Ruby, PHP, shell).
- SARIF 2.1.0 output for GitHub Code Scanning.
- `.credactor.toml` configuration and `.credactorignore` suppressions.
- Parallel file scanning via `ThreadPoolExecutor`.
- Git staged file and history scanning.
- Pre-commit hook support (beta).

---

**Yanked releases:** every release before 2.3.3 is yanked on PyPI
(2.0.0–2.3.2). The pre-2.2.0 uploads were unsupported early builds predating
the SEC-01…SEC-22 hardening and the wheel-audit publish gate; the rest are
superseded. Resolvers will only select **2.3.3** (the last release supporting
Python 3.10 — see the versioning note above) or **2.4.0+**; yanked versions
remain installable solely via exact `==` pins.

[2.8.0]: https://github.com/rxb06/credactor/compare/v2.7.5...v2.8.0
[2.7.5]: https://github.com/rxb06/credactor/compare/v2.7.4...v2.7.5
[2.7.4]: https://github.com/rxb06/credactor/compare/v2.7.2...v2.7.4
[2.7.2]: https://github.com/rxb06/credactor/compare/v2.6.0...v2.7.2
[2.6.0]: https://github.com/rxb06/credactor/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/rxb06/credactor/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/rxb06/credactor/compare/v2.3.3...v2.4.0
[2.3.3]: https://github.com/rxb06/credactor/compare/v2.3.2...v2.3.3
[2.3.2]: https://github.com/rxb06/credactor/compare/v2.3.0...v2.3.2
[2.3.0]: https://github.com/rxb06/credactor/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/rxb06/credactor/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/rxb06/credactor/releases/tag/v2.2.0

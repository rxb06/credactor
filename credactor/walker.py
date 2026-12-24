"""
Directory walking, git-staged scanning, and git-history scanning.
"""

from __future__ import annotations

import codecs
import functools
import io
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from ._log import logger
from .config import Config
from .gitignore import matches_gitignore, parse_gitignore_file
from .patterns import SKIP_DIRS, SKIP_FILES
from .scanner import (
    _MAX_FILE_SIZE,
    _MAX_LINE_LENGTH,
    _scan_multiline_strings,
    scan_file,
    scan_line,
    scan_lines,
    should_scan_file,
)
from .suppressions import AllowList
from .types import Finding
from .utils import ENCODING_SAMPLE, charset_guess, is_within_root, resolve_path, utf16_variant

# Subprocess timeouts (seconds). Staged/rev-parse use a short bound; the
# history `git log -p` walk needs a longer one — intentionally distinct.
_GIT_TIMEOUT_S = 30
_GIT_LOG_TIMEOUT_S = 120


class GitUnavailableError(RuntimeError):
    """Git itself is unavailable or the target is not a git repository, for a
    ``--staged`` / ``--scan-history`` scan (L4).

    The discriminator is ``git rev-parse --show-toplevel``: if that fails the
    directory isn't a usable repo, so the CLI turns this into a hard exit 2
    rather than a false-clean exit 0. A later ``git log`` / ``git diff`` failure
    *inside* a confirmed repo (e.g. a valid repo with zero commits) is NOT this
    error — it stays a non-fatal empty result.
    """


def _progress_callback_factory(total: int, no_color: bool) -> Callable[[int], None]:
    """Return a callback that prints a progress line to stderr."""

    def _progress(done: int) -> None:
        if sys.stderr.isatty() and not no_color:
            sys.stderr.write(f'\r  Scanning... {done}/{total} files')
            sys.stderr.flush()
            if done == total:
                sys.stderr.write('\r' + ' ' * 40 + '\r')
                sys.stderr.flush()

    return _progress


def walk_and_scan(
    root: str,
    *,
    config: Config,
    allowlist: AllowList | None = None,
) -> tuple[list[Finding], list[str], list[str], list[str]]:
    """Single-pass directory walk.

    Returns (findings, gitignore_skipped, json_files_available, errored_files).
    """
    root_path = Path(root).resolve()
    gi_patterns: list[tuple[str, Path]] = []

    scannable: list[str] = []
    json_files: list[str] = []
    gitignore_skipped: list[str] = []

    extra_skip_dirs = SKIP_DIRS | config.skip_dirs
    extra_skip_files = SKIP_FILES | config.skip_files

    # Forward-only scanning: os.walk descends into children only.
    # Additionally filter out symlinks that escape the scan root to
    # prevent traversal into parent or unrelated directories.
    # Append separator so '/tmp/repo' won't prefix-match '/tmp/repo_evil'.
    # Gitignore patterns are accumulated during the same walk pass —
    # os.walk is top-down by default, so a .gitignore at dir D is parsed
    # before any of D's subtree files are checked.
    root_str = str(root_path) + os.sep

    # os.walk swallows unreadable directories by default (no onerror), so a
    # chmod-000 subtree silently vanished from the scan — a false all-clear
    # that --fail-on-error is documented to prevent. Warn and count the
    # directory as errored so the gate degrades loudly instead.
    walk_errors: list[str] = []

    def _on_walk_error(exc: OSError) -> None:
        logger.warning('Cannot traverse %s: %s', exc.filename, exc)
        walk_errors.append(str(exc.filename))

    for dirpath, dirnames, filenames in os.walk(root_path, onerror=_on_walk_error):
        # A directory of that name is refused below, as one named .credactorignore
        # is. The walk still goes into it.
        has_gitignore = '.gitignore' in filenames or '.gitignore' in dirnames
        dirnames[:] = [
            d
            for d in dirnames
            if d not in extra_skip_dirs
            and is_within_root(str(Path(os.path.join(dirpath, d)).resolve()), root_str)
        ]
        if has_gitignore:
            gi_path = os.path.join(dirpath, '.gitignore')
            try:
                gi_patterns.extend(
                    parse_gitignore_file(gi_path, Path(dirpath).resolve(), root=root_path)
                )
            except OSError as exc:
                # SR-13: counted like an unreadable file, so --fail-on-error
                # gates on it; the walk goes on without these patterns.
                logger.warning('Cannot read %s: %s', gi_path, exc)
                walk_errors.append(gi_path)
        for filename in filenames:
            if filename in extra_skip_files:
                continue
            full_path = os.path.join(dirpath, filename)

            if os.path.islink(full_path):
                # T29f: resolve_path, so a symlink loop goes on to the scan,
                # which cannot open it and counts it as errored.
                try:
                    resolved_file = str(resolve_path(full_path))
                    if not is_within_root(resolved_file, root_str):
                        continue
                except OSError:
                    continue

            # Gitignore check
            if gi_patterns and matches_gitignore(full_path, gi_patterns):
                gitignore_skipped.append(full_path)
                continue

            # Allowlist file-level suppression
            if allowlist and allowlist.is_file_suppressed(full_path):
                logger.debug('%s suppressed by allowlist (file-level)', full_path)
                continue

            p = Path(filename)
            suffix = p.suffix.lower()

            if suffix == '.json':
                json_files.append(full_path)
                continue

            if should_scan_file(filename, config.extra_extensions):
                scannable.append(full_path)

    findings, errored = _scan_files(scannable, config, allowlist)

    return findings, gitignore_skipped, json_files, walk_errors + errored


def _scan_files(
    files: list[str],
    config: Config,
    allowlist: AllowList | None,
) -> tuple[list[Finding], list[str]]:
    """Scan files sequentially with a progress line.

    Deliberately NOT parallel: scanning is regex-CPU-bound and the GIL
    serialises it, so the former 8-worker thread pool measured only a
    1.0-1.3x speedup while carrying a lock, a futures map, and an EMFILE
    retry pass — concurrency-shaped complexity for a ~5% win. Sequential
    scanning also makes fd exhaustion impossible (one handle at a time).

    Returns (findings, errored_files).
    """
    all_findings: list[Finding] = []
    errored: list[str] = []
    progress = _progress_callback_factory(len(files), config.no_color)
    for i, fp in enumerate(files, 1):
        try:
            all_findings.extend(scan_file(fp, config=config, allowlist=allowlist))
        except Exception as exc:
            errored.append(fp)
            logger.warning('Error scanning %s: %s', fp, exc)
        progress(i)
    return all_findings, errored


# ---------------------------------------------------------------------------
# #6 — Git staged-only scanning
# ---------------------------------------------------------------------------
def _is_safe_relpath(p: str) -> bool:
    """True if *p* has no ``..`` path component. Uses a component check, not a
    substring, so a filename like ``secret..py`` is not falsely rejected."""
    return not any(part == '..' for part in Path(p).parts)


# The scanned repository's own .git/config, and the user's, must not run programs
# (file monitor, signature check, text conversion, a fetch of missing objects),
# change the format the parsers below read, or make git treat a small file as binary.
_GIT_SETTINGS = (
    'core.fsmonitor=false',
    'core.quotePath=false',
    'core.bigFileThreshold=512m',
    'log.showRoot=true',
    'log.showSignature=false',
    'diff.relative=false',
)


@functools.cache
def _git_program() -> str:
    """The git to start. Windows looks for a bare name in the current directory
    first, which is often the repository to scan, so there the folders of PATH are
    searched here and git is started by its full path."""
    if sys.platform != 'win32':
        return 'git'
    for folder in os.get_exec_path():
        program = os.path.join(folder, 'git.exe')
        if os.path.isabs(folder) and os.path.isfile(program):
            return program
    raise FileNotFoundError('git.exe is not in a folder of PATH')


def _git(*args: str) -> list[str]:
    """The command line for git with *args*."""
    settings = [part for setting in _GIT_SETTINGS for part in ('-c', setting)]
    return [_git_program(), *settings, *args]


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != 'GIT_DIFF_OPTS'}
    env.update(GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='none', GIT_NO_REPLACE_OBJECTS='1')
    return env


def _require_git_repo(root: str, *, want_toplevel: bool = False) -> str:
    """Probe that *root* is a usable git repo; raise GitUnavailableError if not.

    ``want_toplevel`` selects the rev-parse subcommand: ``--show-toplevel`` (needs
    a work tree — for --staged) vs ``--git-dir`` (also accepts bare/empty repos —
    the canonical --scan-history target, so it isn't falsely rejected). Returns
    rev-parse's stdout (the toplevel path when *want_toplevel*, else the git-dir,
    which the caller may ignore)."""
    sub = '--show-toplevel' if want_toplevel else '--git-dir'
    try:
        # encoding='utf-8': git emits UTF-8; bare text=True would decode with
        # the ANSI code page on Windows and mojibake non-ASCII paths.
        probe = subprocess.run(
            _git('rev-parse', sub),
            env=_git_env(),
            capture_output=True,
            text=True,
            encoding='utf-8',
            cwd=root,
            timeout=_GIT_TIMEOUT_S,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise GitUnavailableError(f'Cannot run git: {exc}') from exc
    if probe.returncode != 0:
        raise GitUnavailableError(
            f'not a git repository (git rev-parse failed): {probe.stderr.strip()}'
        )
    return probe.stdout.strip()


def _has_no_commits(root: str) -> bool:
    """Whether the repository holds no commits at all, on any ref. A broken
    ref makes git fail here, which raises: it must not pass for empty."""
    try:
        probe = subprocess.run(
            _git('rev-list', '-n1', '--all'),
            env=_git_env(),
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            cwd=root,
            timeout=_GIT_TIMEOUT_S,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise GitUnavailableError(f'Cannot run git: {exc}') from exc
    if probe.returncode != 0:
        raise GitUnavailableError(f'Cannot list commits: {probe.stderr.strip()}')
    return not probe.stdout.strip()


# A line such as TOKEN=... in plain text, as "echo >>" adds it to a UTF-16 file. Read as
# UTF-16 it becomes a few Chinese characters. Chinese text can hold the same bytes, but
# hardly a name, a sign and a line end in this order right behind another line.
_PLAIN_LINE_RE = re.compile(
    rb'(?<=[\x00\n])[\w."\'$ \t-]{2,100}+[=:][\t -~]{6,}+(?:\r?\n(?!\x00)|\Z)'
)
_UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)


def _utf16_error(raw: bytes, variant: str | None) -> str:
    """Why *raw* does not decode as the UTF-16 it looks like, or '' when it does
    or is something else. *variant* is ``utf16_variant(raw)``.

    An odd byte in the middle hides the signature in the whole of *raw*, but
    not in the half without that byte. In up to 24 bytes, too few for a secret in
    UTF-16, a stray NUL or two would pass for the signature of a half. The start
    alone is judged as well, since ``detect_encoding`` sees no more than that.
    charset_normalizer knows text with few ASCII characters, if it gets whole
    units; on short text with a stray NUL its answer is often wrong."""
    if variant is None and b'\x00' in raw:
        half = len(raw) // 4 * 2
        if len(raw) % 2 and (
            raw.startswith(_UTF16_BOMS)
            or (len(raw) > 24 and (utf16_variant(raw[:half]) or utf16_variant(raw[half:])))
        ):
            return 'odd number of bytes'
        start = raw[: min(ENCODING_SAMPLE, len(raw) // 2 * 2)]
        variant = utf16_variant(start)
        if variant is None and len(raw) > 100:
            guess = charset_guess(start)
            variant = guess if guess.startswith('utf_16') else None
    if variant:
        try:
            raw.decode(variant, errors='surrogateescape')
        except UnicodeDecodeError as exc:
            return exc.reason
    if (variant or raw.startswith(_UTF16_BOMS)) and _PLAIN_LINE_RE.search(raw):
        return 'a line in it is not UTF-16'
    return ''


def scan_staged_files(
    root: str,
    *,
    config: Config,
    allowlist: AllowList | None = None,
) -> tuple[list[Finding], list[str]]:
    """Scan only files staged in the git index (``git diff --cached``).

    Returns (findings, errored_files).
    """
    root_path = Path(root).resolve()
    # `git diff --cached` lists paths relative to the repo root, so resolve them
    # against the toplevel, not the scan root (which may be a subdirectory).
    # rev-parse is also the not-a-repo discriminator (L4): --staged needs a work
    # tree, hence want_toplevel.
    toplevel = Path(_require_git_repo(str(root_path), want_toplevel=True))
    try:
        # encoding='utf-8': -z emits raw UTF-8 path bytes; bare text=True would
        # decode them with the ANSI code page on Windows, mojibake any
        # non-ASCII staged filename, and the later `git show :<path>` would
        # fail — a staged secret in that file would land in errored_files
        # instead of being scanned.
        # --ignore-submodules=all: a gitlink is a commit id with no blob here,
        # so it cannot be shown or scanned. T (a type change, say a symlink
        # replaced by a file) is new content to scan like A and M.
        result = subprocess.run(
            _git(
                'diff',
                '--cached',
                '--name-only',
                '-z',
                '--diff-filter=ACMRT',
                '--ignore-submodules=all',
            ),
            env=_git_env(),
            capture_output=True,
            text=True,
            encoding='utf-8',
            cwd=str(root_path),
            timeout=_GIT_TIMEOUT_S,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        # SR-14: rev-parse proved this is a repository, so a failing diff (a
        # damaged index, say) is an error. An empty stage is exit 0 with no
        # output, not a failure, so it never gets here.
        raise GitUnavailableError(f'git diff --cached failed: {exc}') from exc
    if result.returncode != 0:
        raise GitUnavailableError(f'git diff --cached failed: {result.stderr.strip()}')
    # -z yields NUL-separated, unquoted paths: a unicode/special-char filename
    # would otherwise be octal-quoted and silently skipped (a staged-secret miss).
    raw_staged = [p for p in result.stdout.split('\0') if p]

    # Warn if suppression/config files are staged alongside code — a malicious
    # contributor could stage .credactor.toml or .credactorignore changes to
    # silently disable detection in the same PR.
    _CONFIG_BASENAMES = {'.credactor.toml', '.credactorignore'}
    staged_configs = [f for f in raw_staged if Path(f).name in _CONFIG_BASENAMES]
    if staged_configs:
        logger.warning(
            'Suppression/config files staged alongside code changes: %s. '
            'Review these for detection-bypass attempts.',
            ', '.join(staged_configs),
        )

    findings: list[Finding] = []
    errored: list[str] = []
    outside_target = 0
    extra_skip_files = SKIP_FILES | config.skip_files
    for line in raw_staged:
        # Reject paths with '..' components (traversal guard, consistent with the
        # git-history scanner).
        if not _is_safe_relpath(line):
            continue
        full_path = str(toplevel / line)
        # T29f: resolve_path, so a symlink loop is checked and its index blob
        # scanned like any other staged file.
        try:
            resolved = str(resolve_path(full_path))
        except OSError:
            continue
        if not is_within_root(resolved, str(root_path) + os.sep):
            outside_target += 1
            continue
        name_lower = Path(line).name.lower()
        # Lockfiles and user skip_files are excluded on every path, exactly as
        # the directory walk does (SKIP_FILES | config.skip_files at :80) —
        # checked BEFORE extension classification so a scanned-extension
        # lockfile (pnpm-lock.yaml has suffix .yaml) or a config.skip_files
        # entry can't slip through the .json branch or should_scan_file below.
        if name_lower in extra_skip_files:
            continue
        # .json gets the same opt-in the directory walk gives it: scanned only
        # under --scan-json, otherwise skipped WITH a signal (a staged
        # credentials.json silently passing the pre-commit gate is a false
        # all-clear). Classify via the suffix (matching the directory walk's
        # Path(...).suffix check) so a file literally named '.json' is treated
        # the same on both paths, not as JSON only here.
        if Path(line).suffix.lower() == '.json':
            if not config.scan_json:
                logger.warning(
                    'Staged .json file skipped — pass --scan-json to include it: %s',
                    line,
                )
                continue
        elif not should_scan_file(line, config.extra_extensions):
            continue
        # As in the directory walk: an ignored file is not read, so one that is
        # damaged on purpose (a test fixture) does not block the commit.
        if allowlist and allowlist.is_file_suppressed(full_path):
            continue

        # Scan the STAGED index blob, not the working-tree file: the two can
        # differ, and a pre-commit gate must see exactly what is being committed.
        try:
            # ':0:' names the stage explicitly, so a path such as '1:x.py'
            # is not read as stage 1 of x.py.
            blob = subprocess.run(
                _git('show', '--no-textconv', f':0:{line}'),
                env=_git_env(),
                capture_output=True,
                cwd=str(root_path),
                timeout=_GIT_TIMEOUT_S,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            logger.warning('Cannot read staged %s: %s', line, exc)
            errored.append(full_path)
            continue
        if blob.returncode != 0:
            logger.warning(
                'Cannot read staged %s: %s', line, blob.stderr.decode('utf-8', 'replace').strip()
            )
            errored.append(full_path)
            continue

        # Size guard, mirroring scan_file's working-tree ceiling: the staged
        # path buffers the whole index blob into memory, so without this the
        # 50 MB _MAX_FILE_SIZE cap is bypassed in the pre-commit path and a
        # huge staged file can OOM the hook. Skip-with-WARN (same signal shape
        # as scan_file) so the gate degrades loudly, not silently.
        raw = blob.stdout
        if len(raw) > _MAX_FILE_SIZE:
            logger.warning(
                'Skipping staged %s: file too large (%.1f MB > %.0f MB limit)',
                line,
                len(raw) / 1024 / 1024,
                _MAX_FILE_SIZE / 1024 / 1024,
            )
            continue

        # scan_lines runs the same full pass as scan_file (PEM blocks, per-line,
        # multi-line strings), so staged content gets identical coverage to a
        # working-tree scan. The line split MUST match the working-tree path
        # (utils.read_lines -> open().readlines()): io.StringIO(newline=None)
        # uses the SAME universal-newline machinery, translating \r\n/\r/\n to
        # \n and splitting on nothing else, so the staged line list is
        # byte-identical to the tree scan. str.splitlines() would additionally
        # break on \x0c/\x0b/\x85/U+2028/U+2029/\x1c-\x1e, splitting a secret
        # value that embeds one across two lines and slipping it past the gate.
        # readlines() keeps each \n terminator the multi-line pass needs for
        # line numbering.
        # UTF-16 parity: the working-tree path detects NUL-interleaved blobs
        # via detect_encoding; the staged blob must match or a UTF-16 secret
        # passes the pre-commit gate that the tree scan flags.
        variant = utf16_variant(raw)
        damaged = _utf16_error(raw, variant)
        if damaged:
            # Unreadable, as for the working-tree scan. The utf-8 reading below
            # still finds a secret on a plain line appended to such a file.
            logger.warning(
                'Cannot read staged %s: damaged UTF-16 (%s). Save it again, best as UTF-8.',
                line,
                damaged,
            )
            errored.append(full_path)
            variant = None
        elif variant is None and b'\x00' in raw:
            # NUL-bearing but NOT UTF-16 as far as it can be told (UTF-32,
            # stray NULs): the working-tree path's detect_encoding falls back to
            # latin-1 AND warns. utf-8/surrogateescape leaves the NULs
            # interleaved so patterns can't match, so emit the same WARN the
            # tree scan does — the pre-commit gate must signal the ambiguous
            # miss instead of a quiet pass.
            logger.warning(
                'could not confirm encoding of staged %s; secrets may be missed — '
                'if it is UTF-16 or another multibyte encoding the staged scan '
                'cannot read it reliably. For detection install the encoding '
                'extra: pip install "credactor[encoding]"',
                line,
            )
        content = raw.decode(variant or 'utf-8', errors='surrogateescape')
        lines = io.StringIO(content, newline=None).readlines()
        findings.extend(scan_lines(full_path, lines, config=config, allowlist=allowlist))

    if outside_target:
        # The staged set is repo-wide but the scan is scoped to the target:
        # without a signal, a staged secret elsewhere in the repo gates green
        # when run from a subdirectory (the monorepo silent-miss class).
        logger.warning(
            '%d staged file(s) outside the target directory were not scanned — '
            'run --staged from the repository root to gate every staged change.',
            outside_target,
        )

    return findings, errored


# ---------------------------------------------------------------------------
# #11 — Git history scanning
# ---------------------------------------------------------------------------
_C_ESCAPES: dict[str, int] = {
    '\\': ord('\\'),
    '"': ord('"'),
    'a': 0x07,
    'b': 0x08,
    'f': 0x0C,
    'n': 0x0A,
    'r': 0x0D,
    't': 0x09,
    'v': 0x0B,
}


def _unquote_git_path(text: str) -> str:
    """Decode C-style octal and backslash escapes in a quoted git diff path."""
    out = bytearray()
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '\\' and i + 1 < n:
            nxt = text[i + 1]
            if nxt in _C_ESCAPES:
                out.append(_C_ESCAPES[nxt])
                i += 2
                continue
            if '0' <= nxt <= '7':
                digits = ''
                for d in text[i + 1 : min(i + 4, n)]:
                    if '0' <= d <= '7':
                        digits += d
                    else:
                        break
                out.append(int(digits, 8) & 0xFF)
                i += 1 + len(digits)
                continue
        out.extend(ch.encode('utf-8'))
        i += 1
    return out.decode('utf-8', 'replace')


def _parse_diff_plus_path(line: str) -> str | None:
    """Extract the target path from a unified diff ``+++ `` header line."""
    if line == '+++ /dev/null':
        return ''
    if line.startswith('+++ b/'):
        rest = line[6:]
        return rest[:-1] if rest.endswith('\t') else rest
    if line.startswith('+++ "b/'):
        body = line[4:]
        if body.endswith('\t'):
            body = body[:-1]
        if len(body) >= 4 and body.endswith('"'):
            return _unquote_git_path(body[3:-1])
    return None


def _group_hunk_runs(hunk_lines: dict[int, str]) -> list[tuple[int, list[str]]]:
    """Group sorted line numbers in *hunk_lines* into contiguous runs."""
    runs: list[tuple[int, list[str]]] = []
    start_ln = 0
    prev_ln = -1
    run_lines: list[str] = []
    for ln in sorted(hunk_lines):
        if ln != prev_ln + 1:
            if run_lines:
                runs.append((start_ln, run_lines))
            start_ln = ln
            run_lines = []
        run_lines.append(hunk_lines[ln])
        prev_ln = ln
    if run_lines:
        runs.append((start_ln, run_lines))
    return runs


def _flush_history_blocks(
    current_commit: str,
    current_file: str,
    hunk_lines: dict[int, str],
    added_linenos: set[int],
    file_findings: list[Finding],
    config: Config,
    allowlist: AllowList | None,
    logged_allowlist_lines: set[int] | None = None,
) -> list[Finding]:
    """Scan contiguous hunk runs with multiline delimiters for block-only secrets."""
    if not current_file or not hunk_lines or not added_linenos:
        return []
    target = f'{current_file} (commit {current_commit})'
    block_findings: list[Finding] = []
    for start_ln, run_lines in _group_hunk_runs(hunk_lines):
        if not any('"""' in ln or "'''" in ln or '`' in ln for ln in run_lines):
            continue
        end_ln = start_ln + len(run_lines) - 1
        run_findings = [f for f in file_findings if start_ln <= f['line'] <= end_ln]
        before = len(run_findings)
        _scan_multiline_strings(
            target,
            run_lines,
            run_findings,
            config,
            allowlist,
            line_offset=start_ln - 1,
            logged_allowlist_lines=logged_allowlist_lines,
            only_lines=added_linenos,
        )
        for f in run_findings[before:]:
            if f['line'] in added_linenos:
                f['commit'] = current_commit
                block_findings.append(f)
    return block_findings


# @@ -start,count +start,count @@ with a count of 1 left out
_HUNK_RE = re.compile(r'@@ -\d+(?:,(?P<old>\d+))? \+(?P<start>\d+)(?:,(?P<new>\d+))? @@')


# Printed in place of a diff when git, or an attribute, calls a file binary.
_BINARY_RE = re.compile(r'Binary files .* and "?b/(?P<path>.+?)"? differ\Z')


def _show_prefix(root: str) -> str:
    """Where *root* stands in its repository ('svc/'), or '' at the top and in a
    bare repository."""
    try:
        out = subprocess.run(
            _git('rev-parse', '--show-prefix'),
            env=_git_env(),
            capture_output=True,
            cwd=root,
            timeout=_GIT_TIMEOUT_S,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise GitUnavailableError(f'git rev-parse failed: {exc}') from exc
    if out.returncode != 0:
        return ''
    return out.stdout.decode('utf-8', 'replace').removesuffix('\n')


def _shown_commits(log: bytes) -> int:
    """How many commits *log* holds. Diff lines never start with 'commit '."""
    return log.startswith(b'commit ') + log.count(b'\ncommit ')


def _has_older_commits(root: str, max_commits: int) -> bool:
    """Whether ``scan_git_history`` would show more than *max_commits* commits.

    git log counts only the commits it shows against its limit, so not the empty
    ones, merges and pure deletions. The same filter with ``--raw`` compares trees
    and reads no file; without rename detection a rename still counts, as an added
    file. If git fails, the full window makes older commits likely, so say yes."""
    try:
        probe = subprocess.run(
            _git(
                'log',
                f'-{max_commits + 1}',
                '--raw',
                '--no-renames',
                '--no-ext-diff',
                '--diff-filter=ACMRT',
                '--no-color',
                '--format=commit %H',
            ),
            env=_git_env(),
            capture_output=True,
            cwd=root,
            timeout=_GIT_LOG_TIMEOUT_S,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        logger.debug('history depth probe failed: %s', exc)
        return True
    return probe.returncode != 0 or _shown_commits(probe.stdout) > max_commits


def scan_git_history(
    root: str,
    *,
    config: Config,
    allowlist: AllowList | None = None,
    max_commits: int = 100,
) -> list[Finding]:
    """Scan ``git log -p`` output for credentials in committed history."""
    root_path = Path(root).resolve()
    # L4: probe with --git-dir (not --show-toplevel) so a bare/empty repo — a
    # canonical --scan-history target — isn't falsely rejected. A valid repo with
    # zero commits makes `git log` exit non-zero below, but rev-parse passes, so
    # that stays a non-fatal empty result. See _require_git_repo.
    _require_git_repo(str(root_path))
    try:
        # Bytes: text mode would turn a lone CR in a file into a line end. Each
        # line is decoded below, a stray non-UTF-8 byte to U+FFFD.
        result = subprocess.run(
            _git(
                'log',
                f'-{max_commits}',
                '-p',
                '--no-textconv',
                '--no-ext-diff',
                '--submodule=short',
                '--src-prefix=a/',
                '--dst-prefix=b/',
                '--diff-filter=ACMRT',
                '--no-color',
                '--format=commit %H',
            ),
            env=_git_env(),
            capture_output=True,
            cwd=str(root_path),
            timeout=_GIT_LOG_TIMEOUT_S,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise GitUnavailableError(f'git log failed: {exc}') from exc
    if result.returncode != 0:
        # SR-14: a repository with no commits yet makes git log fail too, and
        # has nothing to scan. Any other failure is an error, not a clean scan:
        # a broken ref, or a HEAD with no commits while other refs have some.
        error = result.stderr.decode('utf-8', 'replace').strip()
        if _has_no_commits(str(root_path)):
            logger.info('No commits to scan yet: %s', error)
            return []
        if 'promisor' in error:
            # Objects a partial clone left out are not fetched: see _git_env.
            error += ' (this is a partial clone: scan a full clone instead)'
        raise GitUnavailableError(f'git log failed: {error}')

    if _shown_commits(result.stdout) >= max_commits and _has_older_commits(
        str(root_path), max_commits
    ):
        # Without this, an all-clear looks the same as for a clean repository
        # that was scanned to its first commit.
        logger.warning(
            'history scan covered only the most recent %d commits — older '
            'commits were NOT scanned. To audit full history use a '
            'dedicated history scanner (see manual: Limitations).',
            max_commits,
        )

    if allowlist is not None:
        allowlist.history_prefix = _show_prefix(str(root_path))
    findings: list[Finding] = []
    old_left = new_left = 0  # lines of the current hunk still to come
    current_commit = ''
    current_file = ''
    diff_lineno = 0
    long_added = 0
    hunk_lines: dict[int, str] = {}
    added_linenos: set[int] = set()
    file_findings: list[Finding] = []
    logged_allowlist_lines: set[int] = set()

    by_position = 0
    not_shown: set[str] = set()

    def _flush() -> None:
        nonlocal by_position
        by_position += len(logged_allowlist_lines)
        findings.extend(
            _flush_history_blocks(
                current_commit,
                current_file,
                hunk_lines,
                added_linenos,
                file_findings,
                config,
                allowlist,
                logged_allowlist_lines=logged_allowlist_lines,
            )
        )
        hunk_lines.clear()
        added_linenos.clear()
        file_findings.clear()
        logged_allowlist_lines.clear()

    for raw_line in result.stdout.split(b'\n'):  # nothing else ends a line of a diff
        line = raw_line.decode('utf-8', 'replace').removesuffix('\r')
        if old_left <= 0 and new_left <= 0:
            # Only outside a hunk is a line a header. Inside one it is content,
            # whatever it looks like.
            if line.startswith('commit '):
                _flush()
                current_commit = line.split(' ', 1)[1][:12]
                current_file = ''
            elif line.startswith('diff --git '):
                _flush()
                current_file = ''
            elif (parsed := _parse_diff_plus_path(line)) is not None:
                _flush()
                current_file = parsed if parsed and _is_safe_relpath(parsed) else ''
            elif hunk := _HUNK_RE.match(line):
                old_left = int(hunk['old'] or 1)
                new_left = int(hunk['new'] or 1)
                diff_lineno = int(hunk['start']) - 1
            elif (binary := _BINARY_RE.match(line)) and should_scan_file(
                binary['path'], config.extra_extensions
            ):
                not_shown.add(binary['path'])
            continue
        if line.startswith('\\'):
            continue
        old_left -= not line.startswith('+')
        new_left -= not line.startswith('-')
        if line.startswith('+'):
            diff_lineno += 1
            added_line = line[1:]  # strip the leading '+'
            hunk_lines[diff_lineno] = added_line + '\n'
            added_linenos.add(diff_lineno)
            if len(added_line) > _MAX_LINE_LENGTH:
                long_added += 1
            line_findings = scan_line(
                diff_lineno,
                added_line,
                f'{current_file} (commit {current_commit})',
                config=config,
                allowlist=allowlist,
                logged_allowlist_lines=logged_allowlist_lines,
            )
            for f in line_findings:
                f['commit'] = current_commit
            file_findings.extend(line_findings)
            findings.extend(line_findings)
        elif not line.startswith('-'):
            diff_lineno += 1
            hunk_lines[diff_lineno] = line.removeprefix(' ') + '\n'

    _flush()

    if by_position:
        logger.warning(
            '.credactorignore file:line entries hid a finding on %d line(s) of older commits, '
            'where the line may have held other content',
            by_position,
        )
    if not_shown:
        names = ', '.join(sorted(not_shown)[:10]) + (', ...' if len(not_shown) > 10 else '')
        logger.warning(
            'history scan: %d file(s) were NOT scanned, git treats them as binary (they hold a '
            'NUL byte, or .gitattributes sets -diff or binary for them): %s',
            len(not_shown),
            names,
        )
    if long_added:
        # Same silent-FN class as scan_lines' per-file notice: scan_line
        # truncates before matching, so content past the cap was not scanned.
        logger.warning(
            'history scan: %d added line(s) exceeded %d chars — content past '
            'that limit was not scanned by per-line matching',
            long_added,
            _MAX_LINE_LENGTH,
        )

    return findings

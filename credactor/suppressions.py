"""
Suppression mechanisms: inline comments and .credactorignore file.

Addresses: #3 (inline suppression), #4 (allowlist file)
"""

import fnmatch
import os
import re
from pathlib import Path

from ._log import logger
from .patterns import SCAN_EXTENSIONS, SUPPRESS_RE
from .utils import ignore_file_lines, read_aux_file, resolve_path

_HISTORY_COMMIT_RE = re.compile(r' \(commit [0-9a-f]{7,40}\)$')


def has_inline_suppression(line: str) -> bool:
    """Return True if the line contains a ``credactor:ignore`` comment."""
    return bool(SUPPRESS_RE.search(line))


class AllowList:
    """Loads and matches entries from a ``.credactorignore`` file.

    Supported entry formats::

        # comment
        path/to/file.py          # ignore entire file (glob)
        path/to/file.py:42       # ignore specific file + line number
        **/test_*.py             # glob pattern
        secret_value_literal     # ignore a specific value anywhere
    """

    def __init__(self, root: str) -> None:
        self._file_globs: list[str] = []
        self._file_line: dict[str, set[int]] = {}
        self._value_literals: set[str] = set()
        self._root = Path(root).resolve()
        self._rel_cache: dict[str, str | None] = {}
        # The scan root's place in its repository: history paths start at the
        # top of it, entries at the scan root. Set by scan_git_history.
        self.history_prefix = ''
        # Ignore files that could not be read safely; the CLI reports them
        # with the files the scan could not read (SR-13).
        self.errored: list[str] = []
        self._load()

    def _load(self) -> None:
        ignore_path = self._root / '.credactorignore'
        try:
            text = read_aux_file(str(ignore_path), self._root)
        except OSError as exc:
            logger.warning('Cannot read %s: %s', ignore_path, exc)
            self.errored.append(str(ignore_path))
            return
        if text is None:
            return
        for raw_line in ignore_file_lines(text):
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            # M12: an explicit `value:<literal>` entry suppresses a value
            # containing . / ? * (base64, JWTs, connection strings) that
            # the char-based routing below would otherwise send to
            # glob/path matching, leaving it un-allowlistable.
            if line.startswith('value:'):
                literal = line[len('value:') :]
                if literal:
                    self._value_literals.add(literal)
                continue
            # file:line entry
            if ':' in line:
                parts = line.rsplit(':', 1)
                if parts[1].isdigit():
                    path_str = parts[0]
                    lineno = int(parts[1])
                    self._file_line.setdefault(path_str, set()).add(lineno)
                    continue
            # glob-like or plain path
            if any(c in line for c in ('*', '?', '/', os.sep, '.')):
                # L6b: fnmatch has no globstar, so ** behaves like * and
                # patterns like */* and **/*.* match very broadly yet
                # evaded the narrow list. Flag a catch-all: an explicit
                # broad pattern, OR one with no literal filename segment
                # left after stripping glob metachars and separators.
                if line in ('*', '**', '**/*', '*.*', '*/*', '**/*.*') or not re.sub(
                    r'[*?/\\.]', '', line
                ):
                    logger.warning(
                        '.credactorignore contains overly broad pattern "%s"; '
                        'this can suppress most or all files.',
                        line,
                    )
                elif any(
                    (line.endswith(ext) and line.lstrip('*').lstrip('/').startswith('*'))
                    or line == f'*{ext}'
                    for ext in SCAN_EXTENSIONS
                ):
                    logger.warning(
                        '.credactorignore pattern "%s" may suppress many scannable files.',
                        line,
                    )
                self._file_globs.append(line)
            else:
                # treat as a value literal to suppress
                self._value_literals.add(line)
        if self._value_literals:
            # Unlike file globs (warned only when overly broad), value
            # literals had no signal at all: a contributor can hide their
            # own secret everywhere with one line. Surface that they exist.
            logger.warning(
                '.credactorignore defines %d value-literal suppression(s); '
                'these hide any matching value everywhere with no per-finding '
                'signal; review them for detection-bypass.',
                len(self._value_literals),
            )
        if self._file_line:
            # M13: file:line entries are positional only (the value is never
            # checked), so a new secret that drifts onto a suppressed line
            # after edits is silently hidden. No format change; surface the
            # drift risk so entries get re-verified.
            logger.warning(
                '.credactorignore has %d positional file:line suppression(s); '
                'they match by line number only and will not catch a new '
                'secret that moves onto a suppressed line; re-check them '
                'after large edits.',
                sum(len(v) for v in self._file_line.values()),
            )

    def _rel(self, filepath: str) -> str | None:
        """*filepath* as an entry names it, or None for a history path outside
        the scan root, which no entry can name."""
        # resolve() does per-component lstat syscalls and is called once per
        # candidate on a constant filepath across a whole file — memoize it.
        if filepath in self._rel_cache:
            return self._rel_cache[filepath]
        rel: str | None
        if _HISTORY_COMMIT_RE.search(filepath):
            stripped = _HISTORY_COMMIT_RE.sub('', filepath)
            rel = Path(stripped).as_posix() if stripped else ''
            if not rel.startswith(self.history_prefix):
                rel = None
            else:
                rel = rel.removeprefix(self.history_prefix)
            self._rel_cache[filepath] = rel
            return rel
        try:
            # T29f: resolve_path, so a symlink loop does not raise
            rel = resolve_path(filepath).relative_to(self._root).as_posix()
        except ValueError:
            rel = filepath
        self._rel_cache[filepath] = rel
        return rel

    def is_file_suppressed(self, filepath: str) -> bool:
        """Return True if the entire file is suppressed by a glob pattern."""
        rel = self._rel(filepath)
        return rel is not None and any(fnmatch.fnmatch(rel, g) for g in self._file_globs)

    def is_line_suppressed(self, filepath: str, lineno: int) -> bool:
        """Return True if a specific file:line is suppressed."""
        rel = self._rel(filepath)
        return rel is not None and lineno in self._file_line.get(rel, set())

    def suppressed_lines(self, filepath: str) -> frozenset[int]:
        """The line numbers of *filepath* named by file:line entries."""
        return frozenset(self._file_line.get(self._rel(filepath) or '', ()))

    def is_value_suppressed(self, value: str) -> bool:
        """Return True if the value literal is in the allowlist."""
        return value in self._value_literals

    def suppression_reason(self, filepath: str, lineno: int, value: str) -> str | None:
        """Return which suppression matched — ``'glob'`` / ``'file:line'`` /
        ``'value-literal'`` — or ``None`` (L11).

        Same precedence as ``is_suppressed`` (glob, then file:line, then value)
        so the boolean result is identical; callers use the kind to make the
        ``--verbose`` audit trail say *why* a finding was suppressed.

        Delegates to the three ``is_*`` predicates so the boolean result and the
        reported reason can never drift (the shared ``_rel`` cache keeps the three
        lookups cheap).
        """
        if self.is_file_suppressed(filepath):
            return 'glob'
        if self.is_line_suppressed(filepath, lineno):
            return 'file:line'
        if self.is_value_suppressed(value):
            return 'value-literal'
        return None

    def is_suppressed(self, filepath: str, lineno: int, value: str) -> bool:
        """Combined check for any suppression."""
        return self.suppression_reason(filepath, lineno, value) is not None

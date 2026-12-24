"""
Utility functions: entropy calculation and file encoding detection.

Addresses: #16 (encoding detection), #28 (optimized entropy)
"""

from __future__ import annotations

import bisect
import io
import math
import os
import re
import stat
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from ._log import logger

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from .types import Finding

# Optional encoding-detection libraries, resolved ONCE at import. The previous
# per-call `import` inside detect_encoding re-ran the failed lookup twice for
# every scanned file when neither library is installed (the default).
try:
    import charset_normalizer
except ImportError:
    charset_normalizer = None  # type: ignore[assignment]


def entropy(s: str) -> float:
    """Shannon entropy in bits per character (optimized with Counter)."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in Counter(s).values())


# How much of a file its encoding is judged by.
ENCODING_SAMPLE = 8192


def utf16_variant(raw: bytes) -> str | None:
    """Return ``'utf-16-le'``/``'utf-16-be'`` when *raw* carries the UTF-16
    byte-order signature — NULs confined to one byte parity — else ``None``.

    Genuine text never contains NUL, yet NUL-interleaved ASCII (BOM-less
    UTF-16 with an ASCII-dominant payload) is *valid UTF-8*, so any UTF-8
    probe must run this check first or the secrets dissolve into NUL-riddled
    text no pattern can match. Shared by ``detect_encoding`` and the staged
    blob decode so working-tree and ``--staged`` scans cannot drift.
    """
    if b'\x00' not in raw:
        return None
    nul_even = raw[::2].count(0)
    nul_odd = raw[1::2].count(0)
    if nul_even == 0 and nul_odd > len(raw) // 4:
        return 'utf-16-le'
    if nul_odd == 0 and nul_even > len(raw) // 4:
        return 'utf-16-be'
    return None


def charset_guess(raw: bytes) -> str:
    """What the optional charset_normalizer takes *raw* for, or '' without it."""
    if charset_normalizer is None:
        return ''
    result = charset_normalizer.from_bytes(raw).best()
    return str(result.encoding) if result and result.encoding else ''


def detect_encoding(filepath: str) -> str:
    """Detect the encoding of a file, falling back to utf-8.

    Uses charset_normalizer when the optional ``[encoding]`` extra is installed,
    then the UTF-16 signature check, then falls back to utf-8 / latin-1.
    """
    raw = b''
    try:
        with open(filepath, 'rb') as fh:
            raw = fh.read(ENCODING_SAMPLE)
    except OSError:
        return 'utf-8'

    if not raw:
        return 'utf-8'

    # Fast path: a pure-ASCII sample is always valid UTF-8, so skip the
    # statistical detectors entirely (they dominate per-file cost and may
    # answer 'ascii', which would then fail on non-ASCII bytes later in a
    # file whose first 8 KB happens to be plain ASCII). The NUL check is
    # load-bearing: bytes.isascii() is True for \x00, and BOM-less UTF-16
    # with an ASCII payload is exactly NUL-interleaved ASCII — without it,
    # such a file would short-circuit to utf-8 and its secrets would decode
    # to NUL-riddled text no pattern can match, silently. Genuine ASCII text
    # never contains NUL.
    if raw.isascii() and b'\x00' not in raw:
        return 'utf-8'

    # Genuine UTF-8/ASCII never contains NUL, but charset_normalizer can
    # mis-report a truncated or odd-length UTF-16 file as utf-8 on its
    # NUL-interleaved bytes. Trusting that verdict short-circuits the UTF-16
    # signature / latin-1 checks below and silently dissolves the secret into
    # mojibake no pattern can match (MV-1). So a utf-8/ascii verdict on
    # NUL-bearing bytes is distrusted here and left to those checks. (Valid
    # UTF-16 answers utf-16-*, UTF-32 answers utf-32 — both still trusted.)
    nul = b'\x00' in raw

    # Try charset_normalizer (lighter, no C deps)
    enc = charset_guess(raw)
    if enc and not (nul and enc.replace('_', '-').lower() in ('utf-8', 'ascii')):
        return enc

    variant = utf16_variant(raw)
    if variant:
        return variant
    if b'\x00' not in raw:
        # Heuristic: try to decode as utf-8 — but only for NUL-free bytes.
        # NUL-bearing content that isn't UTF-16 (UTF-32, stray NULs) must
        # fall through to the loud latin-1 fallback, never claim utf-8.
        try:
            raw.decode('utf-8')
            return 'utf-8'
        except UnicodeDecodeError:
            pass

    # Last resort: latin-1 never fails to decode, but for a multibyte encoding
    # (e.g. UTF-16) it silently misreads the bytes, so secrets can be missed and
    # a clean scan is not proof of safety. We could not positively confirm the
    # encoding here, so warn — installing the optional encoding extra
    # (pip install "credactor[encoding]") enables real detection and avoids this.
    logger.warning(
        'could not confirm encoding of %s; reading as latin-1 — if it is UTF-16 '
        'or another multibyte encoding, secrets may be missed. For reliable '
        'detection install the encoding extra: pip install "credactor[encoding]"',
        filepath,
    )
    return 'latin-1'


def resolve_path(path: str | Path) -> Path:
    """``Path(path).resolve()`` that ends at a symlink loop as Python 3.13 does.

    T29f: Python 3.11 and 3.12 raise RuntimeError for a loop, where 3.13
    returns the path with the looping part left as it is. Resolve the parent
    and keep the last part, so a loop gets the same path on every version.
    OSError still propagates.
    """
    p = Path(path)
    try:
        return p.resolve()
    except RuntimeError:
        if p.parent == p:
            raise
        return resolve_path(p.parent) / p.name


def is_within_root(path_str: str, root_str: str) -> bool:
    """Cross-platform path containment check.

    On Windows, git returns forward-slash paths but Path.resolve() returns
    backslash paths.  Normalise both sides so the startswith() boundary
    check works regardless of separator style.

    Appends os.sep AFTER normpath to prevent prefix collision
    (e.g. /tmp/repo must not match /tmp/repo_evil).

    os.path.normcase() is added for Windows defense-in-depth — it
    lowercases paths on Windows (NTFS case-insensitive) so that a path
    differing only in case from the root is not incorrectly treated as
    outside it.  normcase() is a no-op on Linux (case-sensitive) and
    macOS (Path.resolve() at all call sites already returns canonical case
    via the OS, so paths entering here are already case-consistent).
    """
    norm_path = os.path.normcase(os.path.normpath(path_str))
    norm_root = os.path.normcase(os.path.normpath(root_str))
    if norm_path == norm_root:
        return True
    # A filesystem root ('/', 'C:\\') already ends in a separator.
    prefix = norm_root if norm_root.endswith(os.sep) else norm_root + os.sep
    return norm_path.startswith(prefix)


# SR-13: .gitignore and .credactorignore are read before any per-file guard,
# so they get the same checks as a scanned file and a size cap. A cut is made
# at a line end, so it only drops whole patterns and more is scanned, never
# less.
_AUX_MAX_BYTES = 1024 * 1024


def read_aux_file(path: str, root: str | Path, max_bytes: int = _AUX_MAX_BYTES) -> str | None:
    """Return the text of an ignore file the walk relies on, or None if there
    is none (a dangling symlink counts as none).

    Raises OSError if *path* is a symlink that resolves outside *root*, or is
    not a regular file: a FIFO would block ``open()`` forever, and a device
    such as /dev/zero would read without end. Reads at most *max_bytes*, cut
    back to the last line end, and warns when the file is larger. Split the
    text with ``ignore_file_lines``.
    """
    try:
        if stat.S_ISLNK(os.lstat(path).st_mode) and not is_within_root(
            os.path.realpath(path), str(Path(root).resolve())
        ):
            raise OSError(f'symlink points outside the scan root: {path}')
        st = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):  # the parent may be a file
        return None
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f'not a regular file (FIFO or special file): {path}')
    with open(path, 'rb') as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        logger.warning(
            '%s is larger than %d KiB; reading only the first %d KiB.',
            path,
            max_bytes // 1024,
            max_bytes // 1024,
        )
        # A partial last line could be a broader pattern ('*.log' cut to '*').
        data = data[: data.rfind(b'\n', 0, max_bytes) + 1]
    return data.decode('utf-8', errors='replace')


def ignore_file_lines(text: str) -> list[str]:
    """Split an ignore file as git does, at line ends only (\\n, \\r\\n, \\r).
    ``str.splitlines`` also splits at form feeds, U+2028 and other separators,
    which would turn the rest of a comment line into a live pattern."""
    return io.StringIO(text, newline=None).readlines()


def in_git_dir(path: str, root: str) -> bool:
    """Whether *path*, taken relative to *root*, has a component that names
    .git, ignoring case and the trailing dots and spaces Windows drops
    (SR-16: repository metadata and hooks are never rewritten)."""
    try:
        rel = Path(os.path.relpath(path, root))
    except ValueError:  # another drive on Windows
        rel = Path(path)
    return any(part.casefold().rstrip('. ') == '.git' for part in rel.parts)


def mask_secret(value: str, *, visible: int = 4) -> str:
    """Mask a secret value, showing only the first `visible` characters."""
    if len(value) <= visible:
        return '[REDACTED]'
    return value[:visible] + '[REDACTED]'


_CONN_PW_RE = re.compile(r'://[^:@/\s]*:(?P<password>[^@\s]+(?:@[^@/?#\s"\'`]{0,256}(?=@))*)@')


# How many of a hidden value's last characters are indexed one length at a time.
_TAIL_LEN = 32


class _HiddenParts:
    """Finds values that are a piece of a hidden value, or begin with its last
    characters (two or more, since one can match by chance)."""

    def __init__(self, parts: set[str]) -> None:
        self._text = '\0'.join(parts)
        self._tails = {p[-n:] for p in parts for n in range(2, min(len(p), _TAIL_LEN + 1))}

    def cover(self, value: str) -> bool:
        """Whether showing the start of *value* would show part of one."""
        if value in self._text:
            return True
        if len(value) > _TAIL_LEN and value[: _TAIL_LEN + 1] in self._text:
            return True
        return any(value[:n] in self._tails for n in range(2, min(len(value), _TAIL_LEN + 1)))


def _same_file_key(path: object, seen: dict[object, str]) -> str:
    """One key for every spelling of a file: a link to it, or another case of
    its name on a file system that ignores case."""
    if path not in seen:
        seen[path] = os.path.realpath(str(path)).casefold()
    return seen[path]


def hidden_values(findings: Iterable[Mapping[str, Any]]) -> frozenset[str]:
    """The values reports show no character of: parts cut out of a URL
    (``no_sweep``) or merged from one (``hidden``). Their first characters can
    be most of a short password. An external report can name a later piece of
    such a part, as written or percent-decoded, so its value is hidden too. The
    whole file is compared, since a report can give an old line or none."""
    out: set[str] = set()
    by_file: dict[str, set[str]] = {}
    seen: dict[object, str] = {}
    external: list[Mapping[str, Any]] = []
    for f in findings:
        val = f['full_value']
        if not val:
            continue
        if f.get('no_sweep') or f.get('hidden'):
            new = {val}
            pw = f.get('url_password')
            if isinstance(pw, str) and pw:
                new.add(pw)
            out |= new
            parts = by_file.setdefault(_same_file_key(f.get('file'), seen), set())
            parts |= new | {unquote(v) for v in new if '%' in v}
        elif str(f.get('type', '')).startswith('external:'):
            external.append(f)
    if by_file:
        index = {key: _HiddenParts(parts) for key, parts in by_file.items()}
        for f in external:
            known = index.get(_same_file_key(f.get('file'), seen))
            if known is not None and known.cover(f['full_value']):
                out.add(f['full_value'])
    return frozenset(out)


def conn_string_passwords(findings: Iterable[Mapping[str, Any]]) -> frozenset[str]:
    """Bare passwords extracted from token-free connection-string findings."""
    out: set[str] = set()
    for f in findings:
        if (
            f.get('type') not in ('pattern:connection string', 'multiline:connection string')
            or f.get('no_sweep')
            or f.get('hidden')
        ):
            continue
        val = f.get('full_value')
        if not isinstance(val, str) or not val:
            continue
        m = _CONN_PW_RE.search(val)
        if m is not None:
            pw = m.group('password')
            if pw:
                out.add(pw)
    return frozenset(out)


def mask_value(value: str, hidden: _Hidden | Iterable[str] = ()) -> str:
    """``mask_secret(value)``, or no character of it when a hidden value
    begins among the characters ``mask_secret`` would show."""
    if isinstance(hidden, _Hidden):
        return _mask_span(value, hidden)
    if not hidden:
        return mask_secret(value)
    return _mask_span(value, _Hidden(hidden))


class _Hidden:
    """Hidden values, indexed so a span is checked in time that does not
    grow with how many there are."""

    def __init__(self, values: Iterable[str]) -> None:
        every = set(values)
        self._sorted = sorted(every)
        self._short = {v for v in every if len(v) < KNOWN_MIN_LEN}
        self._long = KnownSecrets(v for v in every if len(v) >= KNOWN_MIN_LEN)

    def starts_near(self, text: str) -> bool:
        """Whether a hidden value, or the start of one (text that was cut),
        begins among the characters ``mask_secret`` shows of *text*."""
        for off in range(min(4, len(text))):
            rest = text[off:]
            # A hidden value that starts with rest (rest was cut).
            k = bisect.bisect_left(self._sorted, rest)
            if k < len(self._sorted) and self._sorted[k].startswith(rest):
                return True
            # A hidden value that rest starts with.
            if any(rest[:n] in self._short for n in range(1, KNOWN_MIN_LEN)):
                return True
            if self._long._match_at(text, off):
                return True
        return False


def _mask_span(text: str, hidden: _Hidden | None) -> str:
    """``mask_secret(text)`` for a span of known values, or no character of
    it when a hidden value begins among the characters it would show."""
    if hidden is not None and hidden.starts_near(text):
        return '[REDACTED]'
    return mask_secret(text)


# Shorter known values are not masked inside other text: they would match
# ordinary words, and mask_secret shows nothing of them anyway.
KNOWN_MIN_LEN = 4


# Known-prefix links _match_at follows before it searches again.
_LINK_STEPS = 8


def _common_prefix_len(a: str, b: str) -> int:
    """Length of the common prefix of *a* and *b*, by binary search over
    slice comparisons rather than a character loop."""
    lo, hi = 0, min(len(a), len(b))
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if a[:mid] == b[:mid]:
            lo = mid
        else:
            hi = mid - 1
    return lo


class KnownSecrets:
    """Every known secret value, indexed once so it can be masked in any
    number of texts (SR-05).

    A regex alternation of the values costs O(len(text) x len(values)) per
    text. Here the values are grouped by their first ``KNOWN_MIN_LEN``
    characters and kept sorted, each with a link to its longest known
    prefix, so finding the longest value at a position is a dict lookup and
    a few binary searches.
    """

    def __init__(self, values: Iterable[str], hidden: Iterable[str] = ()) -> None:
        # Values masked with no character shown (see ``hidden_values``).
        hide = tuple(hidden)
        self._hidden = _Hidden(hide) if hide else None
        by_prefix: dict[str, set[str]] = {}
        for v in values:
            if len(v) >= KNOWN_MIN_LEN:
                by_prefix.setdefault(v[:KNOWN_MIN_LEN], set()).add(v)
        self._index = {prefix: sorted(vs) for prefix, vs in by_prefix.items()}
        self._longest = {prefix: max(map(len, vs)) for prefix, vs in by_prefix.items()}
        # The longest known value that is a proper prefix of each value. In
        # sorted order every such prefix comes before the value, so a stack
        # holding the current chain of prefixes finds it.
        self._parent: dict[str, str | None] = {}
        for ordered in self._index.values():
            chain: list[str] = []
            for v in ordered:
                while chain and not v.startswith(chain[-1]):
                    chain.pop()
                self._parent[v] = chain[-1] if chain else None
                chain.append(v)

    def _match_at(self, text: str, i: int) -> int:
        """Length of the longest known value that starts at ``text[i]``, or 0."""
        prefix = text[i : i + KNOWN_MIN_LEN]
        values = self._index.get(prefix)
        if values is None:
            return 0
        s = text[i : i + self._longest[prefix]]
        while True:
            # The largest value <= s is the longest one s starts with, if s
            # starts with it. If not, the answer is the longest known prefix
            # of that value no longer than their common prefix: its parent,
            # if short enough, or else the answer for the common prefix.
            k = bisect.bisect_right(values, s)
            if k == 0:
                return 0
            v = values[k - 1]
            if s.startswith(v):
                return len(v)
            common = _common_prefix_len(s, v)
            # Walk a few links first (pairs of values one character apart
            # would cost a search each), then search again for the common
            # prefix (a long chain of prefixes would cost a link each).
            link = self._parent[v]
            for _ in range(_LINK_STEPS):
                if link is None:
                    return 0
                if len(link) <= common:
                    return len(link)
                link = self._parent[link]
            s = s[:common]

    def redact(self, text: str, *, limit: int | None = None, mask_tail: bool = False) -> str:
        """Return *text* with every occurrence of every known value masked.

        Matches are leftmost-longest, and a value that starts inside a match
        and ends past it extends the match, so no value's tail is left
        showing; the masked span shows only its first characters. A mask is
        never masked again. With *limit*, the result is the first *limit*
        characters of the fully masked text, and only as much of *text* is
        read as those need; truncating after masking means a value cut at the
        edge never shows in part. With *mask_tail*, text that ends with the
        start of a known value (``KNOWN_MIN_LEN`` characters or more) has that
        tail masked too, for text that was cut before it got here.
        """
        out: list[str] = []
        size = 0
        i = 0
        n = len(text)
        while i < n and (limit is None or size < limit):
            end = self._span_end(text, i)
            if not end and mask_tail and self._starts_a_value(text, i):
                end = n
            if not end:
                out.append(text[i])
                size += 1
                i += 1
                continue
            masked = _mask_span(text[i:end], self._hidden)
            out.append(masked)
            size += len(masked)
            i = end
        result = ''.join(out)
        return result if limit is None else result[:limit]

    def _starts_a_value(self, text: str, i: int) -> bool:
        """Whether ``text[i:]`` (at least KNOWN_MIN_LEN characters) is a proper
        start of a known value."""
        prefix = text[i : i + KNOWN_MIN_LEN]
        values = self._index.get(prefix)
        if values is None or len(text) - i >= self._longest[prefix]:
            return False
        rest = text[i:]
        k = bisect.bisect_left(values, rest)
        return k < len(values) and values[k].startswith(rest)

    def tail_start(self, text: str) -> int | None:
        """Where the longest tail of *text* that is a proper start of a known
        value (``KNOWN_MIN_LEN`` characters or more) begins, or None."""
        n = len(text)
        longest = max(self._longest.values(), default=0)
        for p in range(max(0, n - longest + 1), n - KNOWN_MIN_LEN + 1):
            if self._starts_a_value(text, p):
                return p
        return None

    def spans(self, text: str) -> list[tuple[int, int]]:
        """The ``(start, end)`` spans ``redact`` would mask in *text*, in order."""
        found: list[tuple[int, int]] = []
        i = 0
        n = len(text)
        while i < n:
            end = self._span_end(text, i)
            if end:
                found.append((i, end))
                i = end
            else:
                i += 1
        return found

    def _span_end(self, text: str, i: int) -> int:
        """End of the masked span that starts at ``text[i]``, or 0: the longest
        known value there, extended over any value that starts inside it and
        ends past it."""
        length = self._match_at(text, i)
        if not length:
            return 0
        end = i + length
        p = i + 1
        while p < end:
            end = max(end, p + self._match_at(text, p))
            p += 1
        return end


# SR-06. Escape sequences are removed whole: CSI, and OSC ended by BEL or ST.
# A lone or unknown ESC is left to the table below.
_ESCAPE_SEQ_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)')
# Every C0 control (LF and CR included), DEL, every C1 control (NEL and the
# one-byte CSI included), the Unicode line and paragraph separators, and the
# bidirectional embedding, override and isolate controls, which can make a
# name display in a different order than its bytes. Lone surrogates too:
# undecodable bytes arrive as them (surrogateescape, os.fsdecode), and a
# stream that writes them back out would emit those raw bytes, while a
# strict one would raise. TAB becomes a space: it cannot break a line, and
# source lines are often indented with it.
_DISPLAY_TABLE = str.maketrans(
    dict.fromkeys(
        [
            *range(0x09),
            *range(0x0A, 0x20),
            0x7F,
            *range(0x80, 0xA0),
            0x2028,
            0x2029,
            *range(0x202A, 0x202F),
            *range(0x2066, 0x206A),
            *range(0xD800, 0xE000),
        ],
        '?',
    )
    | {0x09: ' '}
)
# CI workflow command markers. The GitHub runner reads '::' at the start of a
# line after trimming leading whitespace, and '##[' anywhere in a line; Azure
# Pipelines reads '##vso[' anywhere.
_CI_MARKER_RE = re.compile(r'##(?=\[|vso\[)', re.IGNORECASE)
_LINE_COMMAND_RE = re.compile(r'^([^\S\r\n]*):(?=:)', re.MULTILINE)


def display_chars(s: str) -> str:
    """Remove terminal escape sequences from *s*, replace every control,
    line-break, bidi and lone surrogate character with '?', and TAB with a
    space.

    Apart from whole escape sequences, each character maps on its own, so a
    secret and a line that holds it stay consistent: mask the output of this
    (``KnownSecrets``), then pass the result through ``defuse_ci_commands``.
    """
    return _ESCAPE_SEQ_RE.sub('', s).translate(_DISPLAY_TABLE)


def defuse_ci_commands(s: str) -> str:
    """Break CI workflow command markers in *s*, so that no line of it can be
    read as a command: '##[' and '##vso[' anywhere, and '::' at the start of a
    line after whitespace."""
    s = _CI_MARKER_RE.sub('#?', s)
    return _LINE_COMMAND_RE.sub(r'\1?', s)


def defuse_json_ci_commands(text: str) -> str:
    """Write the '##' of every '##[' and '##vso[' in JSON *text* as
    ``#\\u0023``, so no line of it can be read as a CI command while the data
    it decodes to is unchanged. Only for JSON text: a '#' can only occur
    inside a string there, and a line cannot start with '::'."""
    return _CI_MARKER_RE.sub(lambda _: '#\\u0023', text)


def sanitize_for_display(s: str) -> str:
    """Make an untrusted string safe to print to a terminal or a CI log (SR-06):
    ``display_chars`` then ``defuse_ci_commands``."""
    return defuse_ci_commands(display_chars(s))


# A known value masks a path or a type only if it looks like a secret rather
# than a word or a number: a found password such as 'production' must not
# mask an unrelated directory (breaking its SARIF link) or change a rule id
# between runs.
_NAME_VALUE_MIN = 8


def _distinctive(value: str) -> bool:
    """At least ``_NAME_VALUE_MIN`` characters, and neither a plain number
    nor a plain word (letters only, in one case or capitalised)."""
    if len(value) < _NAME_VALUE_MIN or value.isdigit():
        return False
    return not (value.isalpha() and (value.islower() or value.isupper() or value.istitle()))


def name_secrets(values: Iterable[str], hidden: Iterable[str] = ()) -> KnownSecrets:
    """The known values that may mask a path or a type (see ``OutputMasker``)."""
    hide = frozenset(hidden)
    return KnownSecrets((v for v in set(values) | hide if _distinctive(v)), hide)


# An escape sequence left unfinished at the very end of a text, as a cut can
# leave one.
_PARTIAL_ESC_TAIL_RE = re.compile(r'\x1b(?:\[[0-?]*[ -/]*|\][^\x07\x1b]*)?\Z')


def _joined(text: str) -> tuple[str, list[int], list[int]]:
    """``display_chars(text)``, with a map back to *text*: the k-th run of
    *text* kept between escape sequences starts at ``raw_starts[k]`` in
    *text* and at ``joined_starts[k]`` in the result."""
    parts: list[str] = []
    raw_starts: list[int] = []
    joined_starts: list[int] = []
    pos = size = 0
    for m in _ESCAPE_SEQ_RE.finditer(text):
        if m.start() > pos:
            raw_starts.append(pos)
            joined_starts.append(size)
            parts.append(text[pos : m.start()])
            size += m.start() - pos
        pos = m.end()
    if pos < len(text):
        raw_starts.append(pos)
        joined_starts.append(size)
        parts.append(text[pos:])
    return ''.join(parts).translate(_DISPLAY_TABLE), raw_starts, joined_starts


def _merged(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort *spans* and merge the ones that overlap (touching ones stay apart,
    as in ``KnownSecrets.redact``)."""
    out: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if out and start < out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


class _Displayed:
    """Masks one set of known values in text for display."""

    def __init__(
        self, values: set[str], *, hidden: frozenset[str] = frozenset(), mask_tail: bool = False
    ) -> None:
        self._tail = mask_tail
        shown_hidden = [display_chars(v) for v in hidden]
        self._hidden_shown = _Hidden(shown_hidden) if shown_hidden else None
        self._raw = KnownSecrets(values, hidden)
        self._shown = KnownSecrets((display_chars(v) for v in values), shown_hidden)
        self._done: dict[tuple[str, int | None], str] = {}

    def show(self, text: str, limit: int | None) -> str:
        key = (text, limit)
        if key not in self._done:
            self._done[key] = defuse_ci_commands(self._mask(text, limit))
        return self._done[key]

    def _mask(self, text: str, limit: int | None) -> str:
        if self._tail:
            text = _PARTIAL_ESC_TAIL_RE.sub('', text)
        if '\x1b' not in text:
            # Every sequence display_chars removes starts with ESC. Without
            # one it maps each character on its own, so the displayed forms
            # of the values find every occurrence.
            shown = text.translate(_DISPLAY_TABLE)
            return self._shown.redact(shown, limit=limit, mask_tail=self._tail)
        # Mask each span where a value stands in the raw text (an escape
        # sequence next to it cannot take a character from it) and each span
        # where a value's displayed form shows once escapes are removed (one
        # may have split it), merged; render everything else for display.
        joined, raw_starts, joined_starts = _joined(text)

        def to_raw(j: int) -> int:
            k = bisect.bisect_right(joined_starts, j) - 1
            return raw_starts[k] + j - joined_starts[k]

        spans = self._raw.spans(text)
        spans += [(to_raw(a), to_raw(b - 1) + 1) for a, b in self._shown.spans(joined)]
        if self._tail:
            start = self._shown.tail_start(joined)
            if start is not None:
                spans.append((to_raw(start), len(text)))
        out: list[str] = []
        size = 0
        pos = 0
        for start, end in _merged(spans):
            if limit is not None and size >= limit:
                break
            before = display_chars(text[pos:start])
            masked = _mask_span(display_chars(text[start:end]), self._hidden_shown)
            out += [before, masked]
            size += len(before) + len(masked)
            pos = end
        else:
            out.append(display_chars(text[pos:]))
        result = ''.join(out)
        return result if limit is None else result[:limit]


class OutputMasker:
    """Masks a run's known secret values wherever a report shows text
    (SR-05, PA-04, SR-07).

    Source lines are masked with every known value; paths and types only
    with distinctive ones. For display, the known values are found in the
    raw text first, and an escape sequence that overlaps one is kept rather
    than removed, so removal cannot take a character from a value. The text
    is then made displayable and masked once, with each value in both of
    the forms it can show in, which also catches a value that an escape
    sequence split and its removal joined. CI command markers are broken
    last. Results are kept per text, since many findings share one line.
    """

    def __init__(self, values: Iterable[str], hidden: Iterable[str] = ()) -> None:
        # Values shown with no character (see ``hidden_values``).
        hide = frozenset(hidden)
        every = set(values) | hide
        # A source line may have been cut before it got here (the scanner
        # keeps 4,096 characters), so a value cut off at its end is masked.
        self._lines = _Displayed(every, hidden=hide, mask_tail=True)
        self._names = _Displayed({v for v in every if _distinctive(v)}, hidden=hide)

    def show_line(self, text: str, *, limit: int | None = None) -> str:
        """*text* (a source line) masked and made safe to display."""
        return self._lines.show(text, limit)

    def show_name(self, text: str) -> str:
        """*text* (a path or a type) masked and made safe to display."""
        return self._names.show(text, None)


def preview(val: str, n: int = 60) -> str:
    """*val* cut to *n* characters, with an ellipsis when longer. Truncated,
    NOT masked: for most secrets the result is the whole secret, so never
    display or log it; use ``mask_secret``. Shared by the native scanner and
    external ingest so every ``value_preview`` is formatted identically, with
    one truncation length."""
    return val[:n] + ('...' if len(val) > n else '')


def relativize(path: str, root_path: Path) -> str:
    """Return *path* made relative to *root_path* as a str, or the original path
    string if it lies outside the root. Callers pass an already-resolved
    *root_path* so ``resolve()`` is not paid per finding."""
    try:
        return str(Path(path).relative_to(root_path))
    except ValueError:
        return path


def group_by_file(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group *findings* by their ``file`` key, preserving input order within each
    file. Callers that need sorted output sort the returned dict themselves."""
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f['file'], []).append(f)
    return by_file


def read_lines(filepath: str, *, errors: str = 'surrogateescape') -> list[str]:
    """Read *filepath* with its detected encoding and return its lines.

    The *errors* mode is explicit: ``surrogateescape`` for files that may be
    rewritten (scanner), ``replace`` for read-only display (ingest). ``OSError``
    is left to propagate so callers keep their own error handling."""
    encoding = detect_encoding(filepath)
    with open(filepath, encoding=encoding, errors=errors) as fh:
        return fh.readlines()

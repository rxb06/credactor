"""
Core scanning logic: line-level and file-level credential detection.

Addresses: #3 (inline suppression in scan), #10 (multi-line awareness),
           #12 (severity), #13 (fixed ASSIGNMENT_RE), #15 (.env.* files),
           #18 (PEM key blocks)
"""

from __future__ import annotations

import bisect
import itertools
import re
import stat
import string
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import NamedTuple

from ._log import logger
from .config import DEFAULT_REPLACEMENT, ENTROPY_DEFAULT, MIN_LEN_DEFAULT, Config
from .masking import is_partial_mask, is_scanned_partial_mask, mask_spans
from .patterns import (
    _CONN_START_RE,
    _CONN_STRING_RE,
    _CONN_USERINFO_RE,
    _HEURISTIC_VALUE_LABELS,
    _KEY_WINDOW,
    _KEYWORD_GATE,
    _PEM_KEY_RE,
    _PORT_AND_QUERY_RE,
    _UNGATED_PATTERNS,
    _URL_PARAM_RE,
    ASSIGNMENT_RE,
    CRED_VAR_PATTERNS,
    DYNAMIC_LOOKUP_RE,
    KEY_FILENAMES,
    SAFE_VALUES,
    SCAN_EXTENSIONS,
    VALUE_PATTERNS,
    ValuePattern,
    _hash_keyed,
    _is_hash_context_at,
    _known_format,
    xml_attr_finditer,
)
from .quoted import field_end, iter_quoted_texts, iter_text_values
from .shell import _read_shell, _shell_line_states
from .suppressions import AllowList, has_inline_suppression
from .types import SEVERITY_RANK, Finding
from .utils import entropy, preview, read_lines

# Human-chosen password/secret variables hold memorable, lower-entropy values
# that are still real credentials, so they get a lower entropy floor (H7).
PASSWORD_ENTROPY_FLOOR = 3.0
_PASSWORD_VAR_KEYWORDS = ('password', 'passwd', 'passphrase', 'private_key', 'secret_key')

# Max lines to skip inside a PEM block before force-resetting
# (increased from 100 to 500 to accommodate large RSA/EC keys without
# false-resetting mid-block)
_MAX_PEM_BLOCK_LINES = 500
_PEM_END_RE = re.compile(
    r'-----END\s+(?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----'
)
# One line of a key body, bare as in a .pem file or quoted in code: optional
# concatenation or opening punctuation, a quote, up to 76 base64 characters,
# an escaped newline, a quote, and trailing '+', ',', ')', ';' or '\'.
_PEM_BODY_LINE_RE = re.compile(
    r"""^\s*+(?:[+(]\s*+)?["'`]?[A-Za-z0-9+/=]{1,76}(?:\\n)?["'`]?\s*+(?:[+,);\\]++\s*+)?$"""
)

# Max file size to scan (bytes) — skip silently above this
_MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB

# Function call heuristic: identifier(...) complete call
_FUNC_CALL_RE = re.compile(
    r'^[a-zA-Z_][\w.]*\(.*\)$',
    re.DOTALL,
)

# Truncated function call: unquoted capture stopped mid-call, e.g. "func(arg,"
_FUNC_CALL_TRUNC_RE = re.compile(
    r'^[a-zA-Z_][\w.]*\([^)]*,?$',
)

# Dotted property access: self.config.password, context.config.apiKey
# Two or more dot-separated identifiers = runtime reference, not a literal.
# Each segment must start with a letter/underscore and be <=40 chars to
# avoid matching JWT tokens (Base64-encoded dot-separated segments).
_DOTTED_ACCESS_RE = re.compile(
    r'^[a-zA-Z_]\w{0,39}(?:\.[a-zA-Z_]\w{0,39}){1,}(?:\[.*\])?$',
)

# Placeholder words commonly found in example/template config values
_PLACEHOLDER_WORDS = {
    'change',
    'replace',
    'your',
    'here',
    'insert',
    'update',
    'fill',
    'set',
    'put',
    'add',
    'todo',
    'fixme',
    'example',
    'sample',
    'default',
    'enter',
}

# Strong single-word indicators that never appear in real credentials
_STRONG_PLACEHOLDER_WORDS = frozenset(
    {
        'changeme',
        'placeholder',
        'replace',
        'fixme',
        'todo',
        'change',
        'insert',
    }
)

_VENDOR_PLACEHOLDER_MARKERS: frozenset[str] = (
    frozenset(_PLACEHOLDER_WORDS)
    | _STRONG_PLACEHOLDER_WORDS
    | {'dummy', 'fake', 'mock', 'redacted'}
)
_VENDOR_PLACEHOLDER_SEGMENTS: frozenset[str] = _VENDOR_PLACEHOLDER_MARKERS | {
    'api',
    'key',
    'token',
    'secret',
    'password',
    'pass',
    'pwd',
    'me',
    'with',
    'this',
    'my',
    'test',
    'value',
    'id',
    'pat',
    'auth',
    'client',
    'app',
    'org',
    'bot',
    'live',
    'dev',
    'prod',
}

_ANTHROPIC_PREFIX_RE = re.compile(r'^sk-ant-(?:api03|admin01)-')
_VENDOR_COMPOUND_PREFIX_RE = re.compile(
    r'^(?:'
    r'dckr_(?:pat|oat)_'
    r'|xox[bpsaeor]-'
    r'|pypi-AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw)'
    r'|sntrys_eyJ'
    r'|[sr]k_live_'
    r')'
)
_VENDOR_INFIX_SEPS = ('.atlasv1.', 'AccountKey=', ':AA')
_VENDOR_BODY_SPLIT_RE = re.compile(r'[_\-./=]+')

# Hash/encrypted value prefixes — these store derived values, not raw secrets
_HASH_PREFIX_RE = re.compile(
    r'^\$(?:2[aby]\$|argon2[id]{0,2}\$|scrypt\$|pbkdf2)',
)

# Variable name suffixes indicating stored hashes, not raw credentials
_HASH_VAR_SUFFIXES = (
    '_hash',
    '_hashed',
    '_digest',
    '_checksum',
    '_fingerprint',
    '_hmac',
    '_encrypted',
    '_cipher',
)

# Cap line length to prevent regex backtracking on adversarial input
# (e.g. minified JS, base64 blobs).  Real credentials never span 4 KiB.
_MAX_LINE_LENGTH = 4096
# Extra overlap read past _MAX_LINE_LENGTH so a token that starts before the
# cap finishes intact instead of matching a truncated prefix.
_MAX_LINE_OVERLAP = 1024
_MAX_STRADDLE_QUOTED_LEN = 65536
_KEYWORD_RETRY_WINDOW = 4096
_KEYWORD_RETRY_ENDPOS = 16384
_UNQUOTED_VAL_TAIL_RE = re.compile(r'[^\s#;,\]}"\']+')
_ASSIGN_LHS_RE = re.compile(r'["\']?(?P<var>[\w.\-]{1,128})["\']?\s*(?::=|[:=])\s*\Z')

# Cap multiline block size to prevent ReDoS on huge triple-quoted strings.
_MAX_BLOCK_SIZE = 8192
_BLOCK_CUT_RE = re.compile(r'[\s"\'`<>;,]')

_C_COMMENT_EXTS = frozenset(
    {'.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.kt', '.cs', '.php', '.tf', '.hcl'}
)
_HASH_COMMENT_EXTS = frozenset(
    {
        '.py',
        '.sh',
        '.bash',
        '.rb',
        '.yaml',
        '.yml',
        '.toml',
        '.ini',
        '.cfg',
        '.conf',
        '.config',
        '.env',
        '.properties',
        '.tf',
        '.hcl',
        '.php',
    }
)
_BACKTICK_ESCAPE_EXTS = frozenset({'.js', '.ts', '.jsx', '.tsx'})
_JS_REGEX_PREFIX_CHARS = frozenset('=([{},;:!&|?~+-*%^<>')
_JS_REGEX_KEYWORDS = frozenset(
    {
        'return',
        'case',
        'throw',
        'typeof',
        'void',
        'delete',
        'in',
        'instanceof',
        'new',
        'yield',
        'await',
        'else',
        'do',
        'of',
    }
)


# The two entropy-based value detectors share the same extra guards (path/slash +
# quote-prefix, then hash-context suppression). Named once so the guard block and
# its membership test cannot drift apart.

# POSIX env var name — used by the bare $VAR safe-value check.
_ENV_VAR_NAME_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')

_SHELL_EXTS = frozenset({'.sh', '.bash'})
# Languages where backticks quote a string.
_BACKTICK_STRING_EXTS = _BACKTICK_ESCAPE_EXTS | {'.go'}
_COMMIT_SUFFIX_RE = re.compile(r' \(commit [0-9a-f]{7,40}\)\Z')


def _is_shell_file(filepath: str) -> bool:
    """Return True when *filepath* has a shell script extension."""
    clean = _COMMIT_SUFFIX_RE.sub('', filepath)
    return Path(clean).suffix.lower() in _SHELL_EXTS


def _looks_generated(word: str) -> bool:
    """Whether *word* mixes capitals, small letters and digits, as a password
    does and a variable or command name seldom does."""
    return (
        any(c.isupper() for c in word)
        and any(c.islower() for c in word)
        and any(c.isdigit() for c in word)
    )


def _is_backtick_command(value: str, line: str, filepath: str) -> bool:
    """Whether *value*, found in backticks on *line*, is a shell command and not
    a secret. Shell also runs inside YAML, .env and other files, where text with
    a space in it is read as a command. One word counts as a command only in a
    shell script and outside a comment."""
    ext = Path(_COMMIT_SUFFIX_RE.sub('', filepath)).suffix.lower()
    words = value.split()
    if ext in _BACKTICK_STRING_EXTS or not words:
        return False
    if not words[0].startswith(('/', './', '~', '$')) and _looks_generated(words[0]):
        return False
    return len(words) > 1 or (_is_shell_file(filepath) and not line.lstrip().startswith('#'))


def _strip_vendor_prefix(val: str, keywords: tuple[str, ...]) -> str:
    """Return the body of a vendor token with its fixed prefix removed."""
    m = _ANTHROPIC_PREFIX_RE.match(val)
    if m is not None:
        body = val[m.end() :]
        return body[:-2] if body.endswith('AA') else body
    m = _VENDOR_COMPOUND_PREFIX_RE.match(val)
    if m is not None:
        return val[m.end() :]
    for sep in _VENDOR_INFIX_SEPS:
        if (not keywords or sep in keywords) and sep in val:
            return val.split(sep, 1)[1]
    matched = [kw for kw in keywords if kw and val.startswith(kw)]
    if matched:
        prefix = max(matched, key=len)
        return val[len(prefix) :]
    return val


def _is_whole_body_placeholder(val: str, keywords: tuple[str, ...]) -> bool:
    """Return True if the entire body of a vendor token is a placeholder."""
    body = _strip_vendor_prefix(val, keywords).lower()
    if not body:
        return False
    stripped = _VENDOR_BODY_SPLIT_RE.sub('', body)
    if stripped and set(stripped) == {'x'}:
        return True
    segs = [seg for seg in _VENDOR_BODY_SPLIT_RE.split(body) if seg]
    if not segs or not any(seg in _VENDOR_PLACEHOLDER_MARKERS for seg in segs):
        return False
    return all(seg in _VENDOR_PLACEHOLDER_SEGMENTS or set(seg) == {'x'} for seg in segs)


def _is_placeholder_value(
    raw: str,
    cleaned: str,
    *,
    is_vendor_pattern: bool,
    vendor_keywords: tuple[str, ...],
) -> bool:
    """Return True if a value matches the placeholder heuristic."""
    if is_vendor_pattern:
        return _is_whole_body_placeholder(raw, vendor_keywords)
    tokens = set(cleaned.replace('_', ' ').replace('-', ' ').split())
    matches = tokens & _PLACEHOLDER_WORDS
    return len(matches) >= 2 or bool(matches & _STRONG_PLACEHOLDER_WORDS)


def _is_safe_value(
    val: str,
    extra_safe: set[str] | None = None,
    *,
    skip_dotted_access: bool = False,
    skip_url_and_path: bool = False,
    safe_values: set[str] | None = None,
    is_vendor_pattern: bool = False,
    vendor_keywords: tuple[str, ...] = (),
) -> bool:
    """Return True if the value is clearly NOT a real hardcoded credential.

    ``skip_dotted_access`` (L1): when True, the dotted-property-access heuristic
    is bypassed. A compact JWT whose three segments are each <=40 chars matches
    ``_DOTTED_ACCESS_RE`` and would be wrongly treated as runtime access; the
    caller sets this only for values already matched by the deterministic JWT
    regex, so ordinary dotted access (``self.config.password``) is unaffected.

    ``skip_url_and_path``: when True, the credential-free URL and slash-density
    checks are bypassed. The caller sets it only for values matched by a
    deterministic vendor rule (a fixed prefix), such as a webhook URL, which
    those checks would otherwise take for an ordinary link or path.

    ``safe_values`` is the pre-merged ``SAFE_VALUES | extra_safe`` set; the hot
    path passes it so the union isn't rebuilt per candidate (#34). When omitted
    the union is computed from ``extra_safe`` (preserves the simple call API).

    ``is_vendor_pattern``: when True, placeholder matching requires the whole
    token body (after stripping ``vendor_keywords`` or compound vendor prefixes)
    to be placeholder segments or all ``x``, so random bodies containing a
    coincidental placeholder word are still reported.
    """
    raw = val.strip()
    cleaned = raw.lower().strip('"\'')

    safe = (
        safe_values
        if safe_values is not None
        else (SAFE_VALUES | extra_safe if extra_safe else SAFE_VALUES)
    )
    if cleaned in safe:
        return True

    # D8: a partial mask written by --replace-with mask, bare or quoted, is
    # safe, so a masked file re-scans clean at any sensitivity.
    if is_scanned_partial_mask(raw):
        return True

    # Environment variable / template references.
    # Require matching closing delimiters for brace syntax to prevent
    # false negatives on values like "${AKIA..." (unclosed brace).
    # Bare $VAR and $VAR_NAME (no braces) are safe — they're env var names.
    if cleaned.startswith('${{') and '}}' in cleaned:
        return True
    if cleaned.startswith('${') and '}' in cleaned:
        return True
    if cleaned.startswith('$') and not cleaned.startswith('${'):
        # Bare $VAR — validate that the text after $ begins with a
        # plausible POSIX env var name ([A-Za-z_][A-Za-z0-9_]*).  Uses
        # re.match (prefix) rather than fullmatch so that dynamic references
        # with suffixes ($HOME/.aws/credentials, $TOKEN:prefix, $VAR-suffix)
        # remain safe while pure non-identifier strings ($+foo, $/path,
        # $123abc) are correctly rejected.
        env_name = cleaned[1:]
        if env_name and _ENV_VAR_NAME_RE.match(env_name):
            return True
    if cleaned.startswith('{%') and '%}' in cleaned:
        return True
    if cleaned.startswith('{{') and '}}' in cleaned:
        return True

    # Node lookup with brackets. Env mode writes this form.
    if cleaned.startswith('process.env['):
        return True

    # 1Password CLI secret reference: op://vault/item/field
    if cleaned.startswith('op://'):
        return True

    # HashiCorp Vault secret reference: vault:secret/path or vault://...
    if cleaned.startswith('vault:'):
        return True

    # Function call: full value looks like identifier(...)
    # e.g. get_secret(), Variable.get("key"), os.getenv("X")
    # Also catch truncated calls like "generate_password(length," where
    # the unquoted capture stopped at a space mid-argument list.
    if _FUNC_CALL_RE.match(raw) or _FUNC_CALL_TRUNC_RE.match(raw):
        return True

    # Dotted property access: self.config.password, context.config.apiKey
    # Runtime references, not hardcoded values
    if not skip_dotted_access and _DOTTED_ACCESS_RE.match(raw):
        return True

    # File paths: ./, ~/, Windows drive letter
    # NOTE: bare / prefix is NOT safe (could hide creds); require ./ or ~/
    if cleaned.startswith(('./', '~/')) or (len(cleaned) >= 3 and cleaned[1:3] in (':\\', ':/')):
        return True

    if not skip_url_and_path:
        # URLs without embedded credentials
        if '://' in cleaned and '@' not in cleaned and cleaned.startswith(('http', 'ftp')):
            return True

        # Path-like strings: require high slash density (>20%) AND at least
        # 3 slashes to reduce false negatives
        slash_count = raw.count('/')
        if slash_count >= 3 and (slash_count / max(len(raw), 1)) > 0.20:
            return True

    # Placeholder heuristic: values containing placeholder words
    # e.g. "change_this_password", "replace_your_key_here"
    if _is_placeholder_value(
        raw,
        cleaned,
        is_vendor_pattern=is_vendor_pattern,
        vendor_keywords=vendor_keywords,
    ):
        return True

    # Hashed/encrypted values: bcrypt, argon2, scrypt prefixes
    return bool(_HASH_PREFIX_RE.match(cleaned))


def _is_password_family(var_name: str) -> bool:
    """True for variables whose name marks a human-chosen password/secret, where
    a memorable (lower-entropy) value is still a real credential (H7)."""
    low = var_name.lower()
    return any(kw in low for kw in _PASSWORD_VAR_KEYWORDS)


def _severity_for_variable(var_name: str) -> str:
    """Assign severity based on the variable name pattern."""
    low = var_name.lower()
    if _is_password_family(var_name):
        return 'high'
    if any(kw in low for kw in ('token', 'api_key', 'apikey', 'access_key')):
        return 'high'
    if any(kw in low for kw in ('client_id', 'tenant_id', 'app_id')):
        return 'low'
    return 'medium'


def _make_finding(
    filepath: str,
    lineno: int,
    *,
    type: str,
    severity: str,
    value: str,
    raw: str,
) -> Finding:
    """Build the shared 7-key Finding dict (preview computed once via utils)."""
    return {
        'file': filepath,
        'line': lineno,
        'type': type,
        'severity': severity,
        'full_value': value,
        'value_preview': preview(value),
        'raw': raw,
    }


def _log_allowlist_suppression(
    filepath: str,
    lineno: int,
    reason: str,
    logged_allowlist_lines: set[int] | None,
) -> None:
    """Log an allowlist skip, emitting ``file:line`` at most once per line."""
    if reason == 'file:line' and logged_allowlist_lines is not None:
        if lineno in logged_allowlist_lines:
            return
        logged_allowlist_lines.add(lineno)
    logger.debug('%s:%d suppressed by allowlist (%s)', filepath, lineno, reason)


_HOST_END_RE = re.compile(r'[/?#]')


def _judged_text(label: str, val: str) -> str:
    """The part of a match that the safe-value and entropy checks look at: a
    connection string only up to 256 characters after its login, so a word or
    padding far down its query does not hide the password."""
    login = _CONN_USERINFO_RE.search(val) if label == 'connection string' else None
    return val if login is None else val[: login.end() + 256]


def _evaluate_candidate(
    val: str,
    *,
    min_len: int,
    floor: float,
    filepath: str,
    lineno: int,
    allowlist: AllowList | None,
    logged_allowlist_lines: set[int] | None = None,
    skip_dotted_access: bool = False,
    skip_url_and_path: bool = False,
    allow_short: bool = False,
    safe_values: set[str] | None = None,
    is_vendor_pattern: bool = False,
    vendor_keywords: tuple[str, ...] = (),
    judged: str | None = None,
) -> str | None:
    """Run the shared four-step acceptance gate and return *val* if it should be
    reported, else ``None``.

    Order (identical across all scan passes): safe-value heuristic -> minimum
    length -> entropy floor -> allowlist. The ``floor > 0`` short-circuit is
    load-bearing: VALUE_PATTERNS provider keys pass ``floor=0.0`` and must NOT
    acquire an entropy gate. ``allow_short`` skips the length check
    (deterministic patterns with ``min_entropy == 0.0``, whose regexes pin
    their own length). ``safe_values`` is the pre-merged safe set (#34).
    ``judged`` is the part of *val* the first and third step look at, when that
    is not all of it.
    """
    judged = val if judged is None else judged
    if _is_safe_value(
        judged,
        safe_values=safe_values,
        skip_dotted_access=skip_dotted_access,
        skip_url_and_path=skip_url_and_path,
        is_vendor_pattern=is_vendor_pattern,
        vendor_keywords=vendor_keywords,
    ):
        logger.debug('%s:%d suppressed by safe value heuristic', filepath, lineno)
        return None
    if len(val) < min_len and not allow_short:
        return None
    if floor > 0 and entropy(judged) < floor:
        return None
    reason = allowlist.suppression_reason(filepath, lineno, val) if allowlist else None
    if reason:
        _log_allowlist_suppression(filepath, lineno, reason, logged_allowlist_lines)
        return None
    return val


def _has_own_password(
    url: str,
    floor: float,
    accept: Callable[..., bool],
    filepath: str,
    lineno: int,
    allowlist: AllowList | None,
) -> bool:
    """Whether a connection string that failed the checks as a whole holds a
    password that passes them alone. A word, a slash or padding in its host, path
    or query says nothing about the password."""
    login = _CONN_USERINFO_RE.search(url)
    if login is None or (allowlist and allowlist.suppression_reason(filepath, lineno, url)):
        return False
    host_end = _HOST_END_RE.search(url, login.end())
    head = url[: host_end.start()] if host_end else url
    return entropy(head) >= floor and accept(login.group('password'), 'password', in_url=True)


def _finding_raw(full_line: str, end: int, *, capped: bool) -> str:
    """Return the stored raw line text for a finding ending at *end*."""
    if not capped:
        return full_line.rstrip()
    limit = _MAX_LINE_LENGTH if end <= _MAX_LINE_LENGTH else end
    return full_line[:limit].rstrip()


def _evaluate_value_pattern_match(
    vp: ValuePattern,
    val: str,
    m_start: int,
    m_end: int,
    *,
    scan_text: str,
    full_line: str,
    capped: bool,
    deterministic: bool,
    filepath: str,
    lineno: int,
    min_len: int,
    config: Config | None,
    allowlist: AllowList | None,
    safe_set: set[str],
    accept_part: Callable[..., bool],
    logged_allowlist_lines: set[int] | None = None,
    raw: str | None = None,
) -> list[tuple[int, int, Finding]]:
    """Validate one VALUE_PATTERNS match and return zero or more candidate spans."""
    # High-entropy / hex credential value detectors: apply path/slash
    # and quote-prefix guards, then suppress when keyed as a hash.
    if vp.label in _HEURISTIC_VALUE_LABELS:
        if val.count('/') > 2:
            return []
        if m_start == 0 or scan_text[m_start - 1] not in ('"', "'"):
            return []
        if _is_hash_context_at(scan_text, m_start - 1):
            logger.debug('%s:%d suppressed by hash context', filepath, lineno)
            return []

    if raw is None:
        raw = _finding_raw(full_line, m_end, capped=capped)

    if vp.label == 'connection string':
        urls = _split_joined_urls(val, scan_text[max(0, m_start - _BEFORE_URL) : m_start], filepath)
        if len(urls) > 1:
            return [
                cand
                for offset, url in urls
                for cand in _evaluate_value_pattern_match(
                    vp,
                    url,
                    m_start + offset,
                    m_start + offset + len(url),
                    scan_text=scan_text,
                    full_line=full_line,
                    capped=capped,
                    deterministic=deterministic,
                    filepath=filepath,
                    lineno=lineno,
                    min_len=min_len,
                    config=config,
                    allowlist=allowlist,
                    safe_set=safe_set,
                    accept_part=accept_part,
                    logged_allowlist_lines=logged_allowlist_lines,
                    raw=raw,
                )
            ]
        val = urls[0][1]
        m_end = m_start + len(val)
        is_ph, qparts = _placeholder_conn_query_parts(
            val,
            m_start,
            raw,
            vp_label=vp.label,
            vp_severity=vp.severity,
            filepath=filepath,
            lineno=lineno,
            config=config,
            allowlist=allowlist,
            accept=accept_part,
            logged_allowlist_lines=logged_allowlist_lines,
        )
        if is_ph:
            return qparts

    accepted = _evaluate_candidate(
        val,
        min_len=min_len,
        floor=vp.min_entropy,
        filepath=filepath,
        lineno=lineno,
        allowlist=allowlist,
        logged_allowlist_lines=logged_allowlist_lines,
        skip_dotted_access=(deterministic or vp.label == 'JWT token'),
        skip_url_and_path=deterministic,
        allow_short=deterministic,
        safe_values=safe_set,
        is_vendor_pattern=deterministic,
        vendor_keywords=vp.keywords,
        judged=_judged_text(vp.label, val),
    )
    if accepted is None and not (
        vp.label == 'connection string'
        and _has_own_password(val, vp.min_entropy, accept_part, filepath, lineno, allowlist)
    ):
        return []

    return [
        (
            m_start,
            m_end,
            _make_finding(
                filepath,
                lineno,
                type=f'pattern:{vp.label}',
                severity=vp.severity,
                value=val,
                raw=raw,
            ),
        )
    ]


def _scan_value_patterns(
    scan_text: str,
    *,
    full_line: str,
    capped: bool,
    is_comment: bool,
    filepath: str,
    lineno: int,
    min_len: int,
    config: Config | None,
    allowlist: AllowList | None,
    safe_set: set[str],
    accept_part: Callable[..., bool],
    logged_allowlist_lines: set[int] | None = None,
) -> list[tuple[int, int, Finding]]:
    """Run pass 1 (VALUE_PATTERNS) on *scan_text* and return candidate spans.

    A URL on a comment line is only looked at when it holds a provider token found
    before it: replacing the token alone would leave and print the password."""
    candidates: list[tuple[int, int, Finding]] = []
    gate_hit = _KEYWORD_GATE.search(scan_text) is not None
    rows = VALUE_PATTERNS if gate_hit else _UNGATED_PATTERNS
    scan_len = len(scan_text)
    full_len = len(full_line)
    retry_start = max(0, _MAX_LINE_LENGTH - _KEYWORD_RETRY_WINDOW)
    for vp in rows:
        # On comment lines, scan only deterministic rules (min_entropy == 0.0)
        # so a commented-out live key or webhook URL is still caught while
        # prose or example comments do not false-flag.
        deterministic = vp.min_entropy == 0.0
        url_of_token = is_comment and vp.label == 'connection string'
        if is_comment and not deterministic and not (url_of_token and candidates):
            continue
        if vp.keywords and not any(kw in scan_text for kw in vp.keywords):
            continue
        if vp.context and not any(c in scan_text for c in vp.context):
            continue
        matched_starts: set[int] = set()
        for match in vp.pattern.finditer(scan_text):
            m_start = match.start()
            if m_start >= _MAX_LINE_LENGTH:
                continue
            val = match.group(0)
            m_end = match.end()
            if capped and m_end == scan_len < full_len:
                ext_m = vp.pattern.match(full_line, m_start)
                if ext_m is None:
                    continue
                val = ext_m.group(0)
                m_end = ext_m.end()
            if url_of_token and not any(s < m_end and m_start < e for s, e, _ in candidates):
                continue
            matched_starts.add(m_start)
            candidates.extend(
                _evaluate_value_pattern_match(
                    vp,
                    val,
                    m_start,
                    m_end,
                    scan_text=scan_text,
                    full_line=full_line,
                    capped=capped,
                    deterministic=deterministic,
                    filepath=filepath,
                    lineno=lineno,
                    min_len=min_len,
                    config=config,
                    allowlist=allowlist,
                    safe_set=safe_set,
                    accept_part=accept_part,
                    logged_allowlist_lines=logged_allowlist_lines,
                )
            )
        if capped and full_len > scan_len and vp.keywords:
            for kw in vp.keywords:
                search_pos = retry_start
                while True:
                    pos = scan_text.find(kw, search_pos, _MAX_LINE_LENGTH)
                    if pos == -1:
                        break
                    search_pos = pos + 1
                    if pos in matched_starts:
                        continue
                    ext_m = vp.pattern.match(
                        full_line, pos, min(full_len, pos + _KEYWORD_RETRY_ENDPOS)
                    )
                    if ext_m is None:
                        continue
                    if url_of_token and not any(
                        s < ext_m.end() and pos < e for s, e, _ in candidates
                    ):
                        continue
                    matched_starts.add(pos)
                    candidates.extend(
                        _evaluate_value_pattern_match(
                            vp,
                            ext_m.group(0),
                            pos,
                            ext_m.end(),
                            scan_text=scan_text,
                            full_line=full_line,
                            capped=capped,
                            deterministic=deterministic,
                            filepath=filepath,
                            lineno=lineno,
                            min_len=min_len,
                            config=config,
                            allowlist=allowlist,
                            safe_set=safe_set,
                            accept_part=accept_part,
                            logged_allowlist_lines=logged_allowlist_lines,
                        )
                    )
    return candidates


def _scan_xml_attrs(
    scan_text: str,
    *,
    full_line: str,
    capped: bool,
    filepath: str,
    lineno: int,
    min_len: int,
    ent_threshold: float,
    config: Config | None,
    allowlist: AllowList | None,
    safe_set: set[str],
    accept_part: Callable[..., bool],
    logged_allowlist_lines: set[int] | None = None,
) -> list[tuple[int, int, Finding]]:
    """Run pass 2 (XML attributes) on *scan_text* and return candidate spans."""
    candidates: list[tuple[int, int, Finding]] = []
    for xml_key, xml_val, xml_span in xml_attr_finditer(scan_text):
        val_start, val_end = xml_span
        if val_start >= _MAX_LINE_LENGTH:
            continue
        if not CRED_VAR_PATTERNS.search(xml_key):
            continue
        # Gate on the stripped value (matches the prior length/entropy checks);
        # the Finding still stores the full xml_val for redaction matching.
        xml_stripped = xml_val.strip()
        if (
            _evaluate_candidate(
                xml_stripped,
                min_len=min_len,
                floor=ent_threshold,
                filepath=filepath,
                lineno=lineno,
                allowlist=allowlist,
                logged_allowlist_lines=logged_allowlist_lines,
                safe_values=safe_set,
            )
            is None
        ):
            continue
        if _rest_is_plain(xml_stripped, xml_key, config, accept_part):
            continue
        xml_start = val_start + (len(xml_val) - len(xml_val.lstrip()))
        raw = _finding_raw(full_line, val_end, capped=capped)
        if _is_redacted_conn_url(
            xml_stripped,
            xml_start,
            raw,
            filepath=filepath,
            lineno=lineno,
            config=config,
            allowlist=allowlist,
            accept=accept_part,
            logged_allowlist_lines=logged_allowlist_lines,
        ):
            continue
        candidates.append(
            (
                val_start,
                val_end,
                _make_finding(
                    filepath,
                    lineno,
                    type=f'xml-attr:{xml_key}',
                    severity=_severity_for_variable(xml_key),
                    value=xml_val,
                    raw=raw,
                ),
            )
        )
    return candidates


def _is_random_text(word: str) -> bool:
    """Whether *word* has no digit but reads as random: capitals and small letters
    that are not made of words or names. Letters alone need more length than letters
    with other signs."""
    if len(word) < (16 if word.isalpha() else 10) or word.islower() or word.isupper():
        return False
    words = sum(len(w) for w in re.findall(r'[A-Za-z][a-z]{2,}', word))
    # iOSAppStoreConnectAPIKeyID has 18 letters of 26 in words.
    share = 0.65 if word.isalpha() else 0.5
    return words < len(word) * share and entropy(word) >= PASSWORD_ENTROPY_FLOOR


def _is_template_code(val: str, filepath: str, min_len: int, var: str) -> bool:
    """Whether a JS template literal is code around inserted ``${...}`` parts. It
    holds a secret only when a piece of its fixed text passes the entropy floor and
    has a digit in it or reads as random."""
    if '${' not in val or _clean_ext(filepath) not in _BACKTICK_ESCAPE_EXTS:
        return False
    # Up to the last '}': looking for one after every '${' would take time with the
    # square of the length.
    end = val.rfind('}') + 1
    fixed = re.sub(r'\$\{[^}]*\}', ' ', val[:end]) + val[end:]
    pieces = re.split(r'[^A-Za-z0-9!@#$%^&*+=_-]+', fixed)
    random = [w for w in pieces if w.isalpha() and _is_random_text(w)]
    if _is_password_family(var) and '://' not in fixed and not fixed.lstrip().startswith('/'):
        words = fixed.split()  # a password can hold any sign
        pieces += words
        random += [w for w in words if _is_random_text(w)]
    return not random and not any(
        len(w) >= min_len and any(c.isdigit() for c in w) and entropy(w) >= PASSWORD_ENTROPY_FLOOR
        for w in pieces
    )


# A value and a token with a colon between them, and nothing else.
_PAIR_RE = re.compile(r'[^;,|&\s:="\']+:[^;,|&\s:="\']+')
# Account names that stand next to a token: 'acme-bot', 'x-access-token'.
_ACCOUNT_NAME_RE = re.compile(r'[a-z]{1,16}[-_.][a-z]{1,16}')
_ACCOUNT_NAMES = frozenset(
    {'oauth2', 'x-access-token', 'x-oauth-basic', 'x-token-auth', 'gitlab-ci-token'}
)
_HOST_NAME_RE = re.compile(r'(?:[\w-]+\.)+[a-z]{2,}')


def _is_account_name(text: str) -> bool:
    return text in _ACCOUNT_NAMES or _ACCOUNT_NAME_RE.fullmatch(text) is not None


def _is_secret_piece(piece: str, key: str, accept: Callable[..., bool], pair: bool = False) -> bool:
    """Whether *piece*, a part of a credential value next to a token or a mark, is a
    secret of its own. Text like that is seldom long enough for the usual checks, so
    letters with digits count from 6 characters, digits from 8, and in
    ``<password>:<token>`` (*pair*) any text from 5, unless it is an account name.
    The redactor replaces and a later scan reports by this one rule."""
    if accept(piece, key):
        return True
    digit = any(c.isdigit() for c in piece)
    if len(piece) >= 6 and digit and any(c.isalpha() for c in piece):
        if piece in _ACCOUNT_NAMES or _HOST_NAME_RE.fullmatch(piece):
            return False
        # Like the password of a URL: a dot in it does not make it code.
        return accept(piece, key, weak=True, in_url=True)
    if pair and len(piece) >= 5:
        return not _is_account_name(piece) and accept(piece, key, weak=True)
    # GenieKey is a scheme in front of a token, kQrbXwLe under password is not.
    mixed = _is_password_family(key) and any(c.isupper() for c in piece[1:])
    return len(piece) >= 8 and (digit or mixed) and accept(piece, key, weak=True)


# Scheme words in front of a token, and a variable as env mode writes it.
_AUTH_SCHEMES = frozenset({'apikey', 'basic', 'bearer', 'token'})
_ENV_MARK_RE = re.compile(r'\$\{[A-Z_][A-Z0-9_]*(?:\}|\Z)')
_REST_PIECE_RE = re.compile(r'[^\s;,|&:=@/?"\']+')


def _without_custom_mark(text: str, mark: str) -> str:
    """*text* without the configured replacement. That can be a word which passwords
    hold as well (changeme2024, Falcon_secret_41), so it does not count where a
    letter or digit touches it, or where digits belong to the same piece of text."""

    def cut(piece: re.Match[str]) -> str:
        rest = piece.group().replace(mark, ' ')
        own = any(c.isdigit() for c in rest) and sum(c.isalnum() for c in rest) >= 4
        if own or re.search(r'[^\W_] | [^\W_]', rest):
            return piece.group()
        return rest

    return _REST_PIECE_RE.sub(cut, text)


def _rest_is_plain(
    value: str, key: str, config: Config | None, accept: Callable[..., bool]
) -> bool:
    """Whether *value* holds a sentinel, the configured replacement or a mask, or is
    text such as ``Bearer ${NAME}``, and none of the text around it is a secret of its own."""
    rest = value
    for start, end in reversed(mask_spans(value)):
        rest = rest[:start] + ' ' + rest[end:]
    rest = rest.replace(DEFAULT_REPLACEMENT, ' ')
    if config is not None and config.custom_replacement:
        rest = _without_custom_mark(rest, config.custom_replacement)
    marked = rest != value
    rest = _ENV_MARK_RE.sub(' ', rest)
    if not marked:
        # Text next to a variable alone is a secret unless it is known to be none.
        word = rest.strip(' :')
        return rest != value and (
            word.lower() in _AUTH_SCHEMES
            or (not _is_password_family(key) and _is_account_name(word))
        )
    pair = _PAIR_RE.fullmatch(value) is not None
    return not any(_is_secret_piece(p, key, accept, pair) for p in _REST_PIECE_RE.findall(rest))


_BETWEEN_STRINGS_RE = re.compile(r'\s*[+,].*[+,]\s*')
# ${NAME:?text}, ${NAME:-} and ${NAME:-$OTHER}. An unquoted value ends before the '}'.
# "token=${NAME}" is what env mode leaves of a token.
_VARIABLE_WITHOUT_SECRET_RE = re.compile(
    r'\$\{\w+(?::?[-=](?:\$\w+|\$\{\w+\}?)?|:?\?[^}]*)\}?'
    r'|(?i:apikey|basic|bearer|token)=\$\{\w+\}'
)


def _evaluate_assignment_candidate(
    var: str,
    val: str,
    val_start: int,
    val_end: int,
    *,
    full_line: str,
    capped: bool,
    filepath: str,
    lineno: int,
    min_len: int,
    ent_threshold: float,
    config: Config | None,
    allowlist: AllowList | None,
    safe_set: set[str],
    accept_part: Callable[..., bool],
    logged_allowlist_lines: set[int] | None = None,
) -> tuple[int, int, Finding] | None:
    """Validate one assignment candidate and return its finding span or None."""
    if not CRED_VAR_PATTERNS.search(var):
        return None
    # Skip hash/digest/checksum storage: these are derived values
    low_var = var.lower()
    if any(low_var.endswith(s) for s in _HASH_VAR_SUFFIXES):
        return None
    opening = full_line[val_start - 1 : val_start]
    # "token=" + f(x) + "&v=2" and log("token=", x, "done"): the text between two
    # strings is code, when the quote in front of it closes a string.
    if opening in ('"', "'", '`') and (
        re.match(r'\s+\+\s', val)
        or (
            _BETWEEN_STRINGS_RE.fullmatch(val)
            and full_line.count(opening, 0, val_start - 1) % 2 == 1
        )
    ):
        return None
    if opening == '`' and _is_template_code(val, filepath, min_len, var):
        return None
    val_stripped = val.strip()
    if _VARIABLE_WITHOUT_SECRET_RE.fullmatch(val_stripped):
        return None
    closing = full_line[val_end : val_end + 1]
    if closing in ('"', "'") and closing != opening and _ends_in_open_call(val_stripped):
        return None  # f"password={quote(cfg['db'])}", cut at the quote inside it
    # H7: a password-family variable gets a lower entropy floor so memorable
    # weak passwords (e.g. "Summer2024!") are not silently dropped.
    floor = (
        min(ent_threshold, PASSWORD_ENTROPY_FLOOR) if _is_password_family(var) else ent_threshold
    )
    if (
        _evaluate_candidate(
            val_stripped,
            min_len=min_len,
            floor=floor,
            filepath=filepath,
            lineno=lineno,
            allowlist=allowlist,
            logged_allowlist_lines=logged_allowlist_lines,
            safe_values=safe_set,
        )
        is None
    ):
        return None
    if _rest_is_plain(val_stripped, var, config, accept_part):
        return None
    val_stripped_start = val_start + (len(val) - len(val.lstrip()))
    raw = _finding_raw(full_line, val_end, capped=capped)
    if _is_redacted_conn_url(
        val_stripped,
        val_stripped_start,
        raw,
        filepath=filepath,
        lineno=lineno,
        config=config,
        allowlist=allowlist,
        accept=accept_part,
        logged_allowlist_lines=logged_allowlist_lines,
    ):
        return None

    return (
        val_start,
        val_end,
        _make_finding(
            filepath,
            lineno,
            type=f'variable:{var}',
            severity=_severity_for_variable(var),
            value=val_stripped,
            raw=raw,
        ),
    )


class _Assignment(NamedTuple):
    """An assigned value in [start:end] of the line, and code or markup after it, which
    the pattern took as well, in [end:stop]. *end* is *start* where no value is."""

    var: str
    quote: str
    start: int
    end: int
    stop: int


def _iter_assignments(
    scan_text: str,
    full_line: str,
    filepath: str,
    lineno: int,
    pos: int,
    stop: int,
    shell_state: list[str] | None = None,
) -> Iterator[_Assignment]:
    """Yield the assignments to credential names between *pos* and *stop*. A backtick
    string under a plain name, and a shell command in backticks, is not a value
    itself, but the text in it can assign one: the search goes on inside it, up to its
    closing backtick, and then after it. It also goes on in the text after an unquoted
    value."""
    end = stop
    while True:
        match = ASSIGNMENT_RE.search(scan_text, pos, end)
        if match is None:
            if end == stop:
                return
            pos, end = end, stop
            continue
        var, quote = match.group('var'), match.group('q') or ''
        secret_name = CRED_VAR_PATTERNS.search(var) is not None
        if quote:
            if quote == '`':
                command = _is_backtick_command(match.group('val_q'), scan_text, filepath)
                if command:
                    logger.debug(
                        '%s:%d shell command substitution is not a value', filepath, lineno
                    )
                if command or not secret_name:
                    pos, end = match.span('val_q')
                    continue
            pos = match.end()
            if secret_name:
                start, val_end = match.span('val_q')
                yield _Assignment(var, quote, start, val_end, val_end)
        elif secret_name:
            found = _unquoted_value(match, scan_text, full_line, filepath, shell_state)
            yield found
            pos = max(found.end, match.start('val_u') + 1)
        else:
            # url: https://host/x</li><li>password: ...
            login = _is_shell_file(filepath) and _LOGIN_RE.match(match.group('val_u'))
            more = (_AFTER_LOGIN_RE if login else _MARKUP_RE).search(
                scan_text, match.start('val_u') + 1, match.end()
            )
            pos = more.start() if more else match.end()


_MARKUP_RE = re.compile(r'[<>`)|]|&&')
# curl https://bob:<password>@host/p&TOKEN=...
_LOGIN_RE = re.compile(r'(?:[A-Za-z][\w+.-]{0,31}:)?//[^/?#]*@')
_AFTER_LOGIN_RE = re.compile(_MARKUP_RE.pattern + r'|&(?=[A-Za-z_][\w.-]{0,127}=)')
_LEADING_TAGS_RE = re.compile(r'(?:</?[A-Za-z][^<>]{0,256}>)+')
_AFTER_TAGS_RE = re.compile(r"""[^\s#;,\]}"'`<][^\s#;,\]}"'<]*""")
_NEXT_NAME_RE = re.compile(r"""["']?(?P<name>[\w.-]{1,128})["']?\s*[:=]""")
_AFTER_BRACE_RE = re.compile(r"""\}[^\s#;,\]}"']*""")
_NEXT_PARAMETER_RE = re.compile(r'[&|](?P<name>[\w.-]{1,128})=')
# A dash only after a dot (${env.DB-PASSWORD}): ${NAME-text} has a default value.
_OPEN_VARIABLE_RE = re.compile(r'\$\{[A-Za-z_]\w{0,128}(?:\.[\w-]{1,128}){0,8}')
# ${user.password, ${encode(x) and ${keys[0]: code that a template inserts.
_INSERTED_CODE_RE = re.compile(r'\$\{\s*!?[A-Za-z_$][\w$]*(?:\?\.|[.(\[])[^}:]*')
# In JavaScript all of it is code (${user!.password, ${(cfg as Any).pw), but a string can
# hold a shell variable with a default value, ${NAME:-text.
_JS_INSERTED_CODE_RE = re.compile(r'\$\{(?!\w+(?:-|:[-=?+]))[^}]*')
# process.env['X'] || 'secret': the value is the text after the lookup.
_ENV_FALLBACK_RE = re.compile(
    r'\({0,4}process\.env\[[^\]\n]{1,130}\][^|?;,\n]{0,40}(?:\|\||\?\?|\?[^:\n]{0,130}:)\s{0,8}'
    r'(?P<q>["\'`])(?P<val>(?:(?!(?P=q)).)+)(?P=q)'
)
_CODE_EXTS = frozenset(
    {'.py', '.js', '.jsx', '.ts', '.tsx', '.go', '.java', '.kt', '.rb', '.php', '.cs', '.swift'}
)


def _unquoted_value(
    match: re.Match[str],
    scan_text: str,
    full_line: str,
    filepath: str,
    shell_state: list[str] | None = None,
) -> _Assignment:
    """The value of an unquoted assignment. The pattern takes everything up to a
    space, a quote or a closing sign, so what stands in front of the value (tags) and
    behind it (see ``_code_after`` and ``_shell_word_end``) is told apart here."""
    var = match.group('var')
    start, stop = match.span('val_u')
    if fallback := _ENV_FALLBACK_RE.match(scan_text, start):
        start, stop = fallback.span('val')
        return _Assignment(var, fallback.group('q'), start, stop, stop)
    if tags := _LEADING_TAGS_RE.match(scan_text, start):
        # Password:</label><input ...> has no value. A table can hold it in the next
        # cell, unless that one starts with a name of its own.
        start = tags.end()
        rest = _AFTER_TAGS_RE.match(scan_text, start)
        name = _NEXT_NAME_RE.match(scan_text, start)
        if rest is None or (name and CRED_VAR_PATTERNS.search(name.group('name'))):
            return _Assignment(var, '', start, start, start)
        stop = rest.end()
    # postgres://app:${DB_PASSWORD}@db and ${db.password} go on after the '}'.
    while (at := scan_text.rfind('${', start, stop)) >= 0:
        rest = _AFTER_BRACE_RE.match(scan_text, stop)
        if rest is None or not _OPEN_VARIABLE_RE.fullmatch(scan_text, at, stop):
            break
        # password=${user.password}&client_secret=... goes on with a value of its own.
        others = _NEXT_PARAMETER_RE.finditer(scan_text, stop, rest.end())
        other = next((m for m in others if CRED_VAR_PATTERNS.search(m.group('name'))), None)
        stop = other.start() if other else rest.end()
        if other:
            break
    if (
        stop == len(scan_text) < len(full_line)
        and full_line[stop - 1] != '}'
        and (tail := _UNQUOTED_VAL_TAIL_RE.match(full_line, stop))
    ):
        # The value runs past the part of a long line that is searched.
        stop = tail.end()
    val = full_line[start:stop]
    ext = _clean_ext(filepath)
    commented = re.search(r'#|//', scan_text[:start]) is not None
    in_js = ext in _BACKTICK_ESCAPE_EXTS
    inserted = (
        (in_js or scan_text.count('`', 0, start) % 2 == 1)
        and (_JS_INSERTED_CODE_RE if in_js else _INSERTED_CODE_RE).fullmatch(val) is not None
        and '}' in full_line[stop : stop + 1024]
    )
    # name = name[:-1]
    indexed = (
        (ext in _CODE_EXTS and not commented)
        and val.count('[') > val.count(']')
        and full_line[stop : stop + 1] == ']'
    )
    if inserted or indexed:
        return _Assignment(var, '', start, start, stop)
    end = start + (_code_after(val, scan_text, start, ext, commented=commented) or len(val))
    if end == stop and scan_text[stop : stop + 1] == '`':
        stop += 1  # the search stopped in front of the closing backtick
    if ext in _SHELL_EXTS:
        word_end = start + _shell_word_end(val, scan_text, start, shell_state)
        if word_end < end:
            end, stop = word_end, min(stop, word_end + _MAX_SIGNS_LEN)
    return _Assignment(var, '', start, end, stop)


# Tags that end the text in front of them, and what may follow the ')' of a call.
_END_TAG_RE = re.compile(
    r'</[A-Za-z][\w:.-]*>|<(?:br|hr|li|p|td|th|tr|div|span)(?:/?>|\Z)', re.IGNORECASE
)
_AFTER_CALL_RE = re.compile(r'\)*(?:(?:\.[A-Za-z_]|\$?\(|\[|:|&&|\|\|).*)?\Z')
_CLOSING_BACKTICK_RE = re.compile(r'`[)\];,}.]*\Z')


def _code_after(val: str, scan_text: str, start: int, ext: str, *, commented: bool) -> int:
    """Where the code after an unquoted value begins in *val*, or 0 if it holds none:
    the backtick that closes the string around it, a tag, or the ')' of a '(' opened
    before it, as in $(cmd --password=x). In source code the string or the '(' can
    be opened on another line."""
    ends = []
    if (tick := val.find('`')) >= 0 and (
        scan_text[start - 1] == '`'
        or scan_text.count('`', 0, start) % 2
        or (val.startswith('``', tick) and scan_text.count('``', 0, start) % 2)
        or (ext in _BACKTICK_STRING_EXTS and _CLOSING_BACKTICK_RE.match(val, tick))
    ):
        ends.append(tick)
    if tag := _END_TAG_RE.search(val):
        ends.append(tag.start())
    if ')' in val and (
        scan_text.count('(', 0, start) > scan_text.count(')', 0, start)
        or (not commented and (ext in _CODE_EXTS or ext in _SHELL_EXTS))
    ):
        depth = 0
        for i, ch in enumerate(val):
            depth += (ch == '(') - (ch == ')')
            if depth < 0:
                if _AFTER_CALL_RE.match(val, i + 1):
                    ends.append(i)
                break
    return min(ends, default=0)


# Text that a shell reads as one piece, or a sign that ends a word.
_SHELL_PIECE_RE = re.compile(
    r'\\.|\$\{[^}]*\}?|\$\([^)]*\)?|`[^`]*`?|(?P<sign>&&|\|\||>&|[&|<>])', re.DOTALL
)
_SHELL_NAME_RE = re.compile(r'[A-Za-z_][\w.-]*=')
_SHELL_WORD_RE = re.compile(r'[^&|<>]*')
_MAX_SIGNS_LEN = 512
_DIGIT_COMMANDS = ('7z', '7za', '7zr', '2to3')
# bash -c "...", eval "..." and ssh host "...": the text in the quotes is run.
_COMMAND_STRING_RE = re.compile(
    r'(?:\b(?:(?:ba|da|k|z)?sh|su)\s(?:[^"\'|;&]*\s)?-[a-z]*c|\beval'
    r'|\bssh\s(?:[^|;&"\']|"[^"]*"|\'[^\']*\')*)\s*'
    r'(?P<q>["\'])(?P<inside>(?:(?!(?P=q)).)*)\Z'
)


def _in_command_string(before: str) -> bool:
    """Whether the quote that is open at the end of *before* holds a command."""
    opened = _COMMAND_STRING_RE.search(before[-_BEFORE_URL:])
    return opened is not None and not _in_shell_quotes(opened.group('inside'))


def _is_command_text(sign: str, text: str, in_query: bool) -> bool:
    """Whether *text*, up to the next sign, reads as code behind the *sign* & | < or >
    of a shell line. A password that was written without quotes can hold a sign too:
    text that no command starts with (Cd3xYz9k, 9mq!z, roll2024) is taken for more of
    it. With *in_query*, name=value is the next parameter of a URL."""
    text = text.rstrip(')`')
    if not text or text.startswith(('/', './', '~/')) or text in _DIGIT_COMMANDS:
        return True
    if _SHELL_NAME_RE.match(text):
        return not (in_query and sign == '&')
    if (sign != '>' and text[0].isdigit()) or (sign == '&' and text[-2:].isdigit()):
        return False
    if _looks_generated(text) or re.search(r'[!%^*@?]', text):
        return False
    # runMe is made of words, rCxOjG is not.
    words = sum(len(w) for w in re.findall(r'[A-Za-z][a-z]{2,}', text))
    return text in (text.lower(), text.upper()) or words * 2 > len(text)


_PLAIN_COMMAND_RE = re.compile(r'[a-z][a-z0-9_.:+-]*|\$.*', re.DOTALL)


def _is_plain_command(text: str) -> bool:
    """Whether *text* behind a sign reads as a command and not as more of a password:
    small letters, a path, a variable or NAME=."""
    text = text.rstrip(')`')
    return (
        not text
        or text.startswith(('/', './', '~/'))
        or text in _DIGIT_COMMANDS
        or _SHELL_NAME_RE.match(text) is not None
        or _PLAIN_COMMAND_RE.fullmatch(text) is not None
    )


def _shell_word_end(val: str, scan_text: str, start: int, state: list[str] | None) -> int:
    """Where the & | < or > that ends the unquoted value *val* at *start* of a shell
    line stands in it, or its length. *state* is what is open where the line starts,
    see ``_shell_line_states``, or None when that is not known. Two signs (&& and ||)
    always end it, one when only code follows. In quoted text and in a comment, which
    no shell reads, one sign does not count, and two do in front of a plain command."""
    pieces = (m for m in _SHELL_PIECE_RE.finditer(val) if m.group('sign'))
    if (first := next(pieces, None)) is None:
        return len(val)
    # The bound keeps a long line with many assignments cheap.
    near = first.start() + _MAX_SIGNS_LEN
    signs = [first, *itertools.takewhile(lambda m: m.start() < near, pieces)]
    open_ = list(state or [])
    if open_ != ['raw']:
        _read_shell(scan_text, open_, start, mark_comment=True)
    quoted = open_[-1:] in (['"'], ["'"], ["$'"], ['text'], ['raw'], ['#'])
    if quoted and open_[-1] != '#':
        quoted = not _in_command_string(scan_text[:start])
    word = re.split(r'[\s"\']', scan_text[max(0, start - _BEFORE_URL) : start])[-1]
    query = 0 if '?' in word else val.find('?') + 1 or len(val)
    cut = len(val)
    after = min(cut, near)
    code = True  # whether all text from the next sign to the next && or || is code
    for m in reversed(signs):
        sign, text = m.group('sign'), val[m.end() : after]
        double = sign in ('&&', '||')
        code = code and _is_command_text(sign[0], text, m.start() >= query)
        if quoted and double:
            code = code and _is_plain_command(text)
        if (code and double and text) if quoted else (code or double):
            # A password can start with one sign.
            cut = m.start() if m.start() or double else cut
        code = code or double
        after = m.start()
    return cut


_WORD_TWICE_REASON = 'the value is short or plain, and the line holds the same text elsewhere'


def _is_alone(value: str, line: str, start: int) -> bool:
    """Whether replacing *value* at *start*, and its copies on *line* with it, leaves
    other words alone. A word such as make can be a command as well."""
    copies = re.finditer(rf'(?<!\w){re.escape(value)}(?!\w)', line)
    first = next(copies, None)
    if first is None or first.start() != line.find(value):
        return False
    if len(value) >= 6 and any(map(str.isdigit, value)) and any(map(str.isalpha, value)):
        return True
    return first.start() == start and next(copies, None) is None


def _random_end(line: str, at: int) -> int:
    """The length of the & or | at *at* of a shell line with the word behind it, when
    that word reads as random and not as a command, or 0."""
    m = _SHELL_BEHIND_RE.match(line, at)
    if m is None or _is_plain_command(m['word']) or not _is_mixed_or_random(m['word']):
        return 0
    return m.end() - at


_SHELL_BEHIND_RE = re.compile(r'[&|]{1,2}(?P<word>[^\s&|<>;"\'()\x60/=]+)(?![/=])')


def _scan_assignments(
    scan_text: str,
    *,
    full_line: str,
    capped: bool,
    filepath: str,
    lineno: int,
    min_len: int,
    ent_threshold: float,
    config: Config | None,
    allowlist: AllowList | None,
    safe_set: set[str],
    accept_part: Callable[..., bool],
    logged_allowlist_lines: set[int] | None = None,
    shell_state: list[str] | None = None,
) -> list[tuple[int, int, Finding]]:
    """Run pass 3 (variable assignments) on *scan_text* and return candidate spans."""
    candidates: list[tuple[int, int, Finding]] = []
    emitted_spans: set[tuple[int, int]] = set()
    scan_len = len(scan_text)
    full_len = len(full_line)

    def judge(var: str, start: int, end: int) -> tuple[int, int, Finding] | None:
        return _evaluate_assignment_candidate(
            var,
            full_line[start:end],
            start,
            end,
            full_line=full_line,
            capped=capped,
            filepath=filepath,
            lineno=lineno,
            min_len=min_len,
            ent_threshold=ent_threshold,
            config=config,
            allowlist=allowlist,
            safe_set=safe_set,
            accept_part=accept_part,
            logged_allowlist_lines=logged_allowlist_lines,
        )

    # A credential-named backtick string that gives no finding is searched too.
    ranges = [(0, scan_len)]
    for found in (
        a
        for r in ranges
        for a in _iter_assignments(scan_text, full_line, filepath, lineno, *r, shell_state)
    ):
        var, quote, start, end, stop = found
        if start >= _MAX_LINE_LENGTH or start == end:
            continue
        if end < stop and _FUNC_CALL_RE.match(full_line[start:stop]):
            continue  # f(password=Reader().read)
        cand = judge(var, start, end)
        if cand is None and end < stop:
            # The value alone is too short or below the entropy floor. It is taken all
            # the same when it would have passed with the text after it.
            value = full_line[start:end].strip()
            shell = _is_shell_file(filepath) and full_line[end] in '&|<>'
            weak = shell or end - start < min_len or any(c.isdigit() for c in value)
            if (
                weak
                and accept_part(value, var, weak=True, dotted=shell)
                and not _rest_is_plain(value, var, config, accept_part)
            ):
                cand = judge(var, start, stop)
            elif shell and value[:1] != '$' and (rest := _random_end(full_line, end)):
                # Example&&Rt2kLp9vWz: the first part alone is a placeholder.
                end = stop = end + rest
                cand = judge(var, start, end)
            alone = full_line.find(value) == start
            if end < stop and cand is not None and shell:
                alone = _is_alone(value, full_line, start)
            if end < stop and cand is not None and (alone or shell):
                finding = cand[2]
                finding['full_value'] = value
                finding['value_preview'] = preview(value)
                finding['no_sweep'] = True
                if not alone:
                    # PASSWORD=make&&make all: every copy on the line would go.
                    finding['refuse_reason'] = _WORD_TWICE_REASON
                cand = (start, end, finding)
        if cand is not None:
            emitted_spans.add(cand[:2])
            candidates.append(cand)
        elif quote == '`':
            ranges.append((start, end))

    if capped and full_len > scan_len:
        for q in ('"', "'"):
            q_pos = scan_text.rfind(q)
            if not (0 <= q_pos < _MAX_LINE_LENGTH) or q_pos + 1 >= _MAX_LINE_LENGTH:
                continue
            lhs_m = _ASSIGN_LHS_RE.search(scan_text[max(0, q_pos - 200) : q_pos])
            if lhs_m is None:
                continue
            close_pos = full_line.find(
                q, q_pos + 1, min(full_len, q_pos + 1 + _MAX_STRADDLE_QUOTED_LEN)
            )
            if close_pos <= q_pos + 1:
                continue
            span = (q_pos + 1, close_pos)
            if span in emitted_spans:
                continue
            cand = _evaluate_assignment_candidate(
                lhs_m.group('var'),
                full_line[q_pos + 1 : close_pos],
                q_pos + 1,
                close_pos,
                full_line=full_line,
                capped=capped,
                filepath=filepath,
                lineno=lineno,
                min_len=min_len,
                ent_threshold=ent_threshold,
                config=config,
                allowlist=allowlist,
                safe_set=safe_set,
                accept_part=accept_part,
                logged_allowlist_lines=logged_allowlist_lines,
            )
            if cand is not None:
                emitted_spans.add(span)
                candidates.append(cand)
    return candidates


# What a template inserts in a text: %(name)s, <name>. See field_end for {name} and $(cmd).
_TEXT_FIELD_RE = re.compile(
    r'%\(\w+\)[a-z]|%[sdr]|<[^<>\s]*>'
    r'|\\(?:x1[bB]|033|e|u001[bB])\[[\d;]*m'  # a colour in a terminal
)
_REGEX_SIGN_RE = re.compile(r'\\[wdsSWDbB]|\(\?|\[\^|\[\w-\w|[.\])][*+]')
# [A-Za-z0-9_-]{20,} and (?=: no password holds these, and their letters read as random.
_REGEX_CLASS_RE = re.compile(
    r'\[\^?(?=[^\]]{0,64}(?:\w-\w|\\[wds]))(?:\\.|[\w.-])+\](?:[+*?]|\{\d+,?\d*\})'
)
_REGEX_GROUP_RE = re.compile(r'\(\?(?:[=!:]|P?<)')


# Names joined by signs (tls_password, DB_PASSWORD:latest, /run/secrets/db_password) and
# code that starts with a name (basic[1], parser.read(x), &oauth2.Token{).
_NAMES_RE = re.compile(
    r'(?:(?:file://)?(?:\.{0,2}|~)/)?'
    r'(?:[a-z]+|[A-Z]+|[A-Z][a-z]+)(?:[_:./-](?:[a-z]+|[A-Z]+|[A-Z][a-z]+))+\)?'
)
_CODE_IN_TEXT_RE = re.compile(r'(?:[&*]|\[\])?(?P<name>[A-Za-z_][\w.]*)(?:::\w+[\w.]*)?[\[({]')


# A name that something else replaces by the secret: an SQL parameter, a variable of
# Windows or of a CI service, a path in a store of secrets.
_REFERENCE_RE = re.compile(
    r'(?P<parameter>@[A-Za-z_]\w*)|%[A-Z][A-Z0-9_]*%|\(\([\w.:/-]+\)\)|__\w+__|\$env:\w+'
    r'|(?:@Microsoft\.KeyVault\(|arn:[\w-]+:|(?:op|vault|ssm|keyvault|secretref):'
    r'|projects/[^/]+/secrets/).*',
    re.DOTALL,
)


_SQL_RE = re.compile(r'\b(?:select|update|insert|set|where|values|exec|and)\b', re.IGNORECASE)


def _is_reference(val: str, before: str) -> bool:
    """Whether *val* only names a secret. *before* is the text in front of it: an SQL
    parameter needs a word of SQL there and no quote, since @dmin1234 is a password."""
    m = _REFERENCE_RE.fullmatch(val)
    if m is None or not m['parameter']:
        return m is not None
    return (
        before[-1:] not in ('"', "'")
        and _SQL_RE.search(before) is not None
        and not (_looks_generated(val) or _is_random_text(val) or val[-2:].isdigit())
    )


def _without_fields(val: str) -> str:
    """*val* without what a template or a command inserts in it. A field that does not
    end takes the rest: the quote in it ended the text."""
    rest = []
    pos = 0
    while (m := _FIELD_RE.search(val, pos)) is not None:
        rest.append(val[pos : m.start()])
        end = field_end(val, m.start(), len(val))
        if end < 0 and _ends_in_open_call(val[m.start() :]):
            return ''.join(rest)
        if end < 0 and (simple := _SIMPLE_FIELD_RE.match(val, m.start())):
            end = simple.end()
        if end < 0:
            end = m.end()
            rest.append(m.group())
        pos = end
    rest.append(val[pos:])
    return _TEXT_FIELD_RE.sub('', ''.join(rest))


_FIELD_RE = re.compile(r'[$#]?\{|\$\(')
_SIMPLE_FIELD_RE = re.compile(r'[$#]?\{[^{}]*\}|\$\([^()]*\)')
# {os.getenv( and {quote(cfg[: names and brackets only, up to the quote behind them.
_OPEN_CALL_RE = re.compile(r'(?:[$#]?\{|\$\()\s*(?P<names>(?:[A-Za-z_][\w.:]*[(\[]\s*){1,8})')


def _ends_in_open_call(val: str) -> bool:
    """Whether *val* is the start of a field, cut at the quote in a call or lookup."""
    m = _OPEN_CALL_RE.fullmatch(val)
    return m is not None and not any(map(_looks_generated, re.split(r'[.:(\[\s]+', m['names'])))


def _is_text_secret(val: str, loose: bool, before: str) -> bool:
    """Whether *val*, which follows *before* inside a quoted text, can be a
    secret and is not a word of a sentence, code, a field of a template or part of a
    regular expression. Behind a sign with spaces around it (*loose*), as in "enter
    your password: then press OK", and with a space in it, only text that reads as
    random counts."""
    if (
        _PRINTF_OR_MASK_RE.fullmatch(val)
        or _NAMED_PLACEHOLDER_RE.fullmatch(val)
        or _BARE_NAME_RE.fullmatch(val)
        or _NAMES_RE.fullmatch(val)
        or _REGEX_GROUP_RE.search(val)
        or _is_reference(val, before)
    ):
        return False

    if (code := _CODE_IN_TEXT_RE.match(val)) and not all(
        _looks_generated(word) for word in code['name'].split('.')
    ):
        return False
    rest = _without_fields(_REGEX_CLASS_RE.sub('', val))
    if _REGEX_SIGN_RE.search(val) or rest != val or loose or ' ' in val:
        return any(_is_mixed_or_random(word) for word in rest.split())
    return True


def _is_mixed_or_random(word: str) -> bool:
    mixed = any(c.isdigit() for c in word) and any(c.isalpha() for c in word)
    return (mixed and len(word) >= 8) or _is_random_text(word)


# A line end written as \n, or a further name=value, behind a value in a text.
_TEXT_AFTER_VALUE_RE = re.compile(r'\\[nrt]|[|&]{1,2}[\w.-]{1,64}=')
# Each credential name holds one of these. Looking for them first is quick.
_NAME_PARTS = ('pass', 'pwd', 'secret', 'token', 'key', 'id', 'ur', 'conn')


def _scan_quoted_texts(
    *,
    full_line: str,
    capped: bool,
    filepath: str,
    lineno: int,
    every: bool,
    known: list[tuple[int, int, Finding]],
    judge: Callable[[str, int, int], tuple[int, int, Finding] | None],
) -> list[tuple[int, int, Finding]]:
    """Run pass 4 (credentials inside quoted text) and return candidate spans. The
    assignment pass, whose findings are *known*, reads the text of an argument but steps
    over one that is assigned to a name. *every* is set when that pass did not run."""
    candidates: list[tuple[int, int, Finding]] = []
    lowered = full_line[:_MAX_LINE_LENGTH].lower()
    if not any(part in lowered for part in _NAME_PARTS):
        return candidates
    line = full_line[: _MAX_LINE_LENGTH + _KEYWORD_RETRY_ENDPOS] if capped else full_line
    for text in iter_quoted_texts(line, _MAX_LINE_LENGTH, every=every):
        if any(s <= text.start and text.end <= e for s, e, _ in known):
            continue
        if len(text.quote) == 3 and text.name_end >= 0 and not every:
            # password = """x""": the assignment pass knows one quote only.
            name = _ASSIGN_LHS_RE.search(line[max(0, text.name_end - 200) : text.name_end])
            inside = line[text.start : text.end]
            rest = _without_fields(inside)
            if rest != inside and not _is_mixed_or_random(rest.strip()):
                continue  # f"""{settings.password}"""
            if name and len(inside.split()) == 1:
                cand = judge(name.group('var'), text.start, text.end)
                if cand is not None:
                    candidates.append(cand)
                    continue
        for value in iter_text_values(line, text, _MAX_LINE_LENGTH):
            if value.end == len(line) < len(full_line):
                continue  # it goes on past the part of a long line that is read
            if candidates and value.start < candidates[-1][1]:
                continue
            found = line[value.start : value.end]
            before = line[max(text.start, value.start - _BEFORE_URL) : value.start]
            if not _is_text_secret(found, value.loose, before):
                continue
            if line[value.start - 1] == '`' and _is_backtick_command(found, line, filepath):
                continue
            cand = judge(value.var, value.start, value.end)
            if cand is not None:
                candidates.append(cand)
    return candidates


def scan_line(
    lineno: int,
    line: str,
    filepath: str,
    *,
    config: Config | None = None,
    allowlist: AllowList | None = None,
    logged_allowlist_lines: set[int] | None = None,
    shell_state: list[str] | None = None,
) -> list[Finding]:
    """Analyse a single line and return a list of credential findings. *shell_state*
    is what is open where a line of a shell script starts (see ``_shell_line_states``)."""
    findings: list[Finding] = []
    stripped = line.strip()

    if not stripped:
        return findings

    # #3 — inline suppression
    if has_inline_suppression(line):
        logger.debug('%s:%d suppressed by inline credactor:ignore', filepath, lineno)
        return findings

    full_line = line
    capped = len(full_line) > _MAX_LINE_LENGTH
    if capped:
        base_line = full_line[:_MAX_LINE_LENGTH]
        stripped = base_line.strip()
        scan_text = full_line[: _MAX_LINE_LENGTH + _MAX_LINE_OVERLAP]
    else:
        base_line = full_line
        scan_text = full_line

    ent_threshold = config.entropy_threshold if config else ENTROPY_DEFAULT
    min_len = config.min_value_length if config else MIN_LEN_DEFAULT
    extra_safe = config.extra_safe_values if config else None
    # Merge the safe-value set once per line instead of per candidate (#34).
    safe_set = SAFE_VALUES | extra_safe if extra_safe else SAFE_VALUES
    accept_part = _make_accept_part(
        ent_threshold=ent_threshold,
        min_len=min_len,
        filepath=filepath,
        lineno=lineno,
        allowlist=allowlist,
        safe_set=safe_set,
        logged_allowlist_lines=logged_allowlist_lines,
    )

    is_comment = stripped.startswith(('#', '//'))

    # Candidates carry a transient (start, end) char span alongside each Finding
    # for cross-pass span dedup (L2). The span lives in a parallel tuple so the
    # Finding TypedDict stays clean.
    candidates = _scan_value_patterns(
        scan_text,
        full_line=full_line,
        capped=capped,
        is_comment=is_comment,
        filepath=filepath,
        lineno=lineno,
        min_len=min_len,
        config=config,
        allowlist=allowlist,
        safe_set=safe_set,
        accept_part=accept_part,
        logged_allowlist_lines=logged_allowlist_lines,
    )

    # --- 2. XML attribute check (#21) ---
    if not is_comment:
        candidates.extend(
            _scan_xml_attrs(
                scan_text,
                full_line=full_line,
                capped=capped,
                filepath=filepath,
                lineno=lineno,
                min_len=min_len,
                ent_threshold=ent_threshold,
                config=config,
                allowlist=allowlist,
                safe_set=safe_set,
                accept_part=accept_part,
                logged_allowlist_lines=logged_allowlist_lines,
            )
        )

    # --- 3. Assignment check ---
    # L2: pass 3 is skipped (not early-returned) under these conditions so passes
    # 1/2 candidates still reach the dedup.
    has_sign = '=' in scan_text or ':' in scan_text  # an assignment has one of them
    dynamic_lookup = DYNAMIC_LOOKUP_RE.search(base_line) if has_sign else None
    run_assignment = has_sign and not (
        (is_comment and any(kw in stripped for kw in ('def ', 'async def ', 'class ')))
        or stripped.startswith(('def ', 'async def ', 'class '))
        or dynamic_lookup
    )
    # SEC-27: a runtime/dynamic lookup suppresses the assignment pass — surface it
    # on the --verbose audit trail. (Restores visibility of the suppression; it does
    # not change detection — a hardcoded default inside the lookup is still skipped.)
    if dynamic_lookup and not run_assignment:
        logger.debug('%s:%d assignment scan skipped — runtime/dynamic lookup', filepath, lineno)

    if run_assignment:
        candidates.extend(
            _scan_assignments(
                scan_text,
                full_line=full_line,
                capped=capped,
                filepath=filepath,
                lineno=lineno,
                min_len=min_len,
                ent_threshold=ent_threshold,
                config=config,
                allowlist=allowlist,
                safe_set=safe_set,
                accept_part=accept_part,
                logged_allowlist_lines=logged_allowlist_lines,
                shell_state=shell_state,
            )
        )

    # --- 4. Credentials inside quoted text ---
    if has_sign and ('"' in scan_text or "'" in scan_text):
        texts = _scan_quoted_texts(
            full_line=full_line,
            capped=capped,
            filepath=filepath,
            lineno=lineno,
            every=not run_assignment,
            known=candidates,
            judge=lambda var, start, end: _evaluate_assignment_candidate(
                var,
                full_line[start:end],
                start,
                end,
                full_line=full_line,
                capped=capped,
                filepath=filepath,
                lineno=lineno,
                min_len=min_len,
                ent_threshold=ent_threshold,
                config=config,
                allowlist=allowlist,
                safe_set=safe_set,
                accept_part=accept_part,
                logged_allowlist_lines=logged_allowlist_lines,
            ),
        )
        # The assignment pass can have cut the same value at a sign in it, or have taken
        # the text after it as well. A token or a URL at that place is kept as it is.
        ends = {start: end for start, end, _finding in texts}
        candidates = [
            (start, end, f)
            for start, end, f in candidates
            if start not in ends
            or not f['type'].startswith('variable:')
            or (end >= ends[start] and not _TEXT_AFTER_VALUE_RE.match(full_line, ends[start], end))
        ] + texts

    return _dedup_findings(candidates, accept_part)


_VALUE_PIECE_RE = re.compile(r'[^;,|&\s:="\']+')
_PARAM_NAME_RE = re.compile(r'&([\w.-]{1,64})=\Z')
_VALUE_GAP_RE = re.compile(r'[^;,|&\s:="\'].*[^;,|&\s:="\']')
_CLOSING_TAG_RE = re.compile(r'</[A-Za-z]')


def _value_rest_parts(
    start: int,
    end: int,
    finding: Finding,
    kept_spans: list[tuple[int, int]],
    accept: Callable[..., bool],
) -> list[tuple[int, int, Finding]]:
    """The secrets of a credential value next to a token kept inside it
    (a password, a colon and the token), as narrower findings, see
    ``_is_secret_piece``. The parts of a URL are not looked at here."""
    kind, _, key = finding['type'].partition(':')
    if kind not in ('variable', 'xml-attr') or '://' in finding['full_value']:
        return []
    # A very long value is taken gap by gap: looking for each of its pieces on the
    # line would take time with the square of its length.
    pieces = _VALUE_PIECE_RE if end - start <= _MAX_LINE_LENGTH else _VALUE_GAP_RE
    parts: list[tuple[int, int, Finding]] = []
    text = finding['full_value']
    pair = _PAIR_RE.fullmatch(text) is not None
    if tag := _CLOSING_TAG_RE.search(text):
        end = start + tag.start()  # markup that an unquoted value ran into
    for gs, ge in _subtract_spans(start, end, kept_spans):
        for m in pieces.finditer(text, gs - start, ge - start):
            piece, ps = m.group(), start + m.start()
            # In <token>&email=a@b the piece belongs to a key of its own.
            own = _PARAM_NAME_RE.search(text, max(0, m.start() - 66), m.start())
            if own and not CRED_VAR_PATTERNS.search(own.group(1)):
                continue
            if _PARAM_NAME_RE.fullmatch(text, max(0, m.start() - 1), m.end() + 1):
                continue  # the name of such a key
            if not _is_secret_piece(piece, key, accept, pair) or finding['raw'].find(piece) != ps:
                continue
            part = finding.copy()
            part['full_value'] = piece
            part['value_preview'] = preview(piece)
            part['no_sweep'] = True
            parts.append((ps, ps + len(piece), part))
    return parts


def _dedup_findings(
    candidates: list[tuple[int, int, Finding]],
    accept_part: Callable[..., bool] | None = None,
) -> list[Finding]:
    """Collapse findings whose character spans overlap on the same line, keeping
    the highest-priority one (L2).

    A single secret matched by several patterns/passes (e.g. a 64-char hex hits
    both the hex and base64 patterns; an ``api_key = "AKIA..."`` hits both the
    AWS pattern and the assignment pass) is reported once, while genuinely
    distinct secrets on one line are all kept. Priority: higher severity first,
    then discovery order (VALUE_PATTERNS severity order, then XML, then
    assignment), so the most specific label wins ties.

    A connection string that overlaps a kept finding (a provider token in its
    query string, path or username) is not dropped whole: its password and its
    credential-named query values are kept as findings of their own, see
    ``_connection_secret_parts``. A later candidate that strictly contains
    only such parts (an assignment of the whole URL) takes them back, which is
    what the line gave before the parts existed. What an assignment or an XML
    attribute holds next to a kept token is kept too, see ``_value_rest_parts``.
    """
    if len(candidates) <= 1:
        return [f for _s, _e, f in candidates]
    order = sorted(
        range(len(candidates)),
        key=lambda i: (-SEVERITY_RANK.get(candidates[i][2]['severity'], 0), i),
    )
    # (start, end, candidate index, the part finding or None for the whole),
    # sorted by start. The spans never overlap, so those that meet a candidate
    # are next to each other.
    kept: list[tuple[int, int, int, Finding | None]] = []
    for i in order:
        s, e, f = candidates[i]
        lo = bisect.bisect_right(kept, s, key=lambda k: k[1])
        hi = bisect.bisect_left(kept, e, key=lambda k: k[0])
        hits = kept[lo:hi]
        if all(k[3] is not None and s <= k[0] and k[1] <= e for k in hits):
            kept[lo:hi] = [(s, e, i, None)]
        elif accept_part is not None:
            spans = [(k[0], k[1]) for k in kept]
            parts = _connection_secret_parts(s, f, spans, accept_part)
            for ps, pe, part in parts or _value_rest_parts(s, e, f, spans, accept_part):
                bisect.insort(kept, (ps, pe, i, part), key=lambda k: k[0])
    # Emit in discovery order for stable output.
    kept.sort(key=lambda k: (k[2], k[0]))
    return [candidates[k[2]][2] if k[3] is None else k[3] for k in kept]


# Text that stands in for a password in code or docs and is not one: a printf
# field (%s, %-10s), a run of one mask character (****, xxxx), or a name in a
# format field or brackets ({pw}, {}, %(pw)s, <password>, [password]).
# Replacing it would change the code. A bracketed name counts only when the
# name itself would not pass as a password, so {Tr0ub4dor&3} is still taken.
_PRINTF_OR_MASK_RE = re.compile(r'%[-#0 +]?\d{0,3}(?:\.\d{1,3})?[sdifrxX]|([*xX#._-])\1*')
_NAMED_PLACEHOLDER_RE = re.compile(
    r'\{(?P<a>[A-Za-z_][\w.]{0,63})?\}|%\((?P<b>[A-Za-z_]\w{0,63})\)[sdifr]'
    r'|<(?P<c>[A-Za-z_][\w .-]{0,63})>|\[(?P<d>[A-Za-z_][\w .-]{0,63})\]'
)


# The login of a further host in a list (host1,user2:password2@host2).
_NEXT_LOGIN_RE = re.compile(r'[,;|][^:@/?#\s,;|]{1,256}:(?P<password>[^@/?#\s,;|]{1,256})@')

_ENV_BRACE_PLACEHOLDER_RE = re.compile(r'\$\{[A-Za-z_][A-Za-z0-9_]*\}')
_TEMPLATE_URL_PLACEHOLDER_RE = re.compile(
    r'\$(?P<env>[A-Za-z_][A-Za-z0-9_]*)|\$?\{\{(?P<tpl>[^}]+)\}\}'
)


# A variable or template reference at the start of a URL password: closed braces,
# or a plain $NAME or $name.
_URL_VARIABLE_RE = re.compile(
    r'(?:\$\{[A-Za-z_][\w.]*(?::?-|:?\?[^{}]*)?\}|\{\{[^{}]*\}\}|\{%[^{}]*%\}'
    r'|\$(?:[A-Z_][A-Z0-9_]*|[a-z_]+))\Z'
)


def _is_env_url_placeholder(
    value: str,
    accept: Callable[..., bool],
    key: str = 'password',
) -> bool:
    """Whether *value* is an env or template placeholder in a URL."""
    if _ENV_BRACE_PLACEHOLDER_RE.fullmatch(value) is not None:
        return True
    m = _TEMPLATE_URL_PLACEHOLDER_RE.fullmatch(value)
    if m is None:
        return False
    env = m.group('env') or ''
    if _looks_generated(env) or (
        '_' not in env and any(c.isdigit() for c in env) and any(c.islower() for c in env)
    ):
        return False
    inner = (m.group('env') or m.group('tpl') or '').strip()
    return not accept(inner, key)


_ANGLE_NAME_RE = re.compile(r'<[A-Za-z_][\w.-]{0,63}>')
_OPENER = {')': '(', ']': '[', '}': '{'}
_CLOSER = {'(': ')', '[': ']', '{': '}', '<': '>', '`': '`'}

# A '>' inside a query value: another parameter of the same URL follows.
_MORE_QUERY_RE = re.compile(r""">[^\s"'`<]{0,256}?&[A-Za-z_][\w.-]{0,64}=""")
# Closing signs that end a URL whatever is in front of it: the last ones of the text,
# or those before a separator, a closing tag, a method call or a Markdown target.
_TAIL_END_RE = re.compile(
    r'[]})>`]{1,8}(?:[,;.:!?*_|\\]{0,8}\Z|[,;]|</|\.[A-Za-z_]\w{0,64}\(|\]\()'
)
_TAG_START_RE = re.compile(r'</[A-Za-z]|<!--|<[A-Za-z][\w:.-]{0,63}/?>|<[a-z]{0,10}\Z')
# A further property of a JDBC URL, which has them in the form ;name=value.
_URL_PROPERTY_RE = re.compile(r';[A-Za-z][\w. -]{0,64}=')
_SHELL_QUOTED_RE = re.compile(r'''\\.|'[^']*'|"(?:[^"\\]|\\.)*"''')
# The next URL of a list.
_NEXT_URL_RE = re.compile(r'[,;|](?=[A-Za-z][A-Za-z0-9+.-]{1,20}://)')
# How much text in front of a URL is looked at for an open bracket.
_BEFORE_URL = 512


def _open_before(before: str) -> str:
    """The bracket, '<' or backtick that is open at the end of *before*, the text in
    front of a URL on its line. It is '"' when the URL is all of a quoted text, '='
    when it is all of an unquoted value, '|' in the cell of a table, ' ' after a word,
    where the URL can be the argument of a command, and '' for any other place."""
    if before.endswith(('"', "'")):
        return '"'
    opened: list[str] = []
    for ch in before[max(before.rfind('"'), before.rfind("'")) + 1 :]:
        if ch == '`' and '`' in opened:
            del opened[opened.index('`') :]
        elif ch in _CLOSER:
            opened.append(ch)
        elif opened and ch == _CLOSER[opened[-1]]:
            opened.pop()
    if opened:
        return opened[-1]
    last = before.rstrip(' ')[-1:]
    if last and last in '=:|':
        return '=' if last == ':' else last
    return ' ' if before.endswith(' ') else ''


def _in_shell_quotes(before: str) -> bool:
    """Whether a quote is open at the end of *before*, a part of a shell line."""
    rest = _SHELL_QUOTED_RE.sub('', before)
    return '"' in rest or "'" in rest


def _trim_conn_tail(url: str, before: str = '', filepath: str = '') -> str:
    """*url* without the code or markup after it. The pattern runs to the next space
    or quote, so the match can hold a closing backtick, tag or bracket. The
    user:password part is never cut. In the host and path every such sign ends the
    URL. In a query, or in a password that has an '@' in it, the sign can be part of
    the secret. There it counts when it closes what stands open in front of the URL
    (*before*), and at the end of the text."""
    m = _CONN_USERINFO_RE.search(url)
    if m is None:
        return url
    opener = _open_before(before[-_BEFORE_URL:])
    closer = _CLOSER.get(opener, opener)
    # Between quotes ; | < and > can be part of a secret, but not in "$(...)".
    command = opener != '"' and _is_shell_file(filepath)
    quoted = command and opener not in ('(', '`') and _in_shell_quotes(before)
    command = command and not quoted
    runs = command or (quoted and _in_command_string(before))
    i, end = m.end(), len(url)
    query = url.find('?', i)
    # jdbc:...?password=p@ss and ;password=p@ss: the rest of the password follows.
    in_password = ';' in m.group('password') or _PORT_AND_QUERY_RE.match(m.group('password'))
    value_from = i - 1 if in_password else query if query >= 0 else end
    last_at = -1 if '://' in url[i:] else url.rfind('@')
    path = url.find('/', i)
    last_sign = max(url.rfind(c) for c in '@?=')
    opened: list[str] = []
    while i < end:
        ch = url[i]
        if ch == '<' and url[i - 1] in '@/:=,' and (name := _ANGLE_NAME_RE.match(url, i)):
            i = name.end()
            continue
        in_value = value_from < i or i < last_at
        stop = False
        if ch in _OPENER and opened and opened[-1] == _OPENER[ch]:
            opened.pop()
        elif ch in ')]}`':
            stop = not in_value or ch == closer or _TAIL_END_RE.match(url, i) is not None
        elif ch == '<':
            stop = not in_value or command or _TAG_START_RE.match(url, i) is not None
        elif ch == '>':
            # The end of a tag, or a redirect: curl https://...>out.txt
            argument = before.endswith(' ') and opener not in ('"', '=', '`')
            stop = not in_value or command or opener == '<' or argument
            stop = stop and not (in_value and _MORE_QUERY_RE.match(url, i))
        elif ch in ',;|&':
            pipe = ch == '|' or url.startswith('&&', i)
            if command and (pipe or ch == ';'):
                # In a heredoc no quote shows it: jdbc:sqlserver://host:1433;user=a@b;password=...
                stop = not (in_password and _URL_PROPERTY_RE.match(url, i))
            elif (
                runs
                and ch == '&'
                and (word := _SHELL_WORD_RE.match(url, i + 1)) is not None
                and _is_command_text(ch, word.group(), in_query=0 <= query < i)
            ):
                stop = True
            elif in_value:
                stop = ch == closer or (i > last_sign and _NEXT_URL_RE.match(url, i) is not None)
            else:
                # Text or a plain URL comes next, unless what follows can still belong
                # to this URL (the hosts of a list) or hold a secret.
                stop = 0 <= path < i and i > last_sign and (pipe or ch == ',')
                # bash -c "curl https://...;ls"
                stop = stop or (
                    quoted and ch == ';' and i > last_sign and not _URL_PROPERTY_RE.match(url, i)
                )
        if stop:
            break
        if ch in '([{':
            opened.append(ch)
        i += 1
    return url[: m.end()] + url[m.end() : i].rstrip(',;\\')


def _split_joined_urls(val: str, before: str = '', filepath: str = '') -> list[tuple[int, str]]:
    """See ``_joined_urls``. Each URL ends where the URL itself does, for which the
    text in front of it on the line counts."""
    return [
        (at, _trim_conn_tail(url, before + val[max(0, at - _BEFORE_URL) : at], filepath))
        for at, url in _joined_urls(val)
    ]


def _joined_urls(val: str) -> list[tuple[int, str]]:
    """The URLs with credentials in one connection string match, each with its
    offset. The match runs to the next space or quote, so it can hold a list
    of them joined by a comma or another separator."""
    if val.count('://') < 2:
        return [(0, val)]
    starts = [0]
    m = _CONN_USERINFO_RE.search(val)
    while m is not None and (nxt := _CONN_START_RE.search(val, m.end())) is not None:
        start = nxt.start()
        # The n of a written-out newline is not part of the scheme.
        if val[start - 1] == '\\' and val[start] in 'nrt':
            start += 1
        starts.append(start)
        m = _CONN_USERINFO_RE.search(val, start)
    ends = [*starts[1:], len(val)]
    urls = [(s, val[s:e]) for s, e in zip(starts, ends, strict=True)]
    return [(s, _strip_join(url)) for s, url in urls[:-1]] + urls[-1:]


_URL_JOINS = (',', ';', '|', '\\', ')(', '<br>', '<br/>', '<br />')


def _strip_join(url: str) -> str:
    """*url* without the separator before the next one."""
    if url.endswith(('\\n', '\\r', '\\t')):
        url = url[:-1]
    # From the end: a regex search for the run starts anew at every comma.
    end = len(url)
    while join := next((j for j in _URL_JOINS if url.endswith(j, 0, end)), ''):
        end -= len(join)
    return url[:end]


def _is_safe_url_password(password: str, safe_set: set[str]) -> bool:
    """Whether a URL password is a known placeholder or a variable. The other
    safe-value checks (a call, a dotted name, a path) are for code: inside a
    URL such text is the password itself."""
    cleaned = password.lower()
    return (
        cleaned in safe_set
        or is_scanned_partial_mask(password)
        or _URL_VARIABLE_RE.match(password) is not None
        or _is_placeholder_value(password, cleaned, is_vendor_pattern=False, vendor_keywords=())
    )


def _make_accept_part(
    *,
    ent_threshold: float,
    min_len: int,
    filepath: str,
    lineno: int,
    allowlist: AllowList | None,
    safe_set: set[str],
    logged_allowlist_lines: set[int] | None = None,
) -> Callable[..., bool]:
    """Build the part-acceptance predicate shared by URL checks and dedup."""

    def accept_part(
        value: str, key: str, weak: bool = False, in_url: bool = False, dotted: bool = False
    ) -> bool:
        """Whether a value cut out of a connection string passes the same
        checks an assignment of it to *key* would (length, entropy floor,
        safe values and placeholders, allowlist). With *weak*, the length and
        entropy checks are left out. With *in_url*, the value is the URL's
        password, see ``_is_safe_url_password``. With *dotted*, names joined by
        dots are not taken for code."""
        floor = (
            min(ent_threshold, PASSWORD_ENTROPY_FLOOR)
            if _is_password_family(key)
            else ent_threshold
        )
        if in_url:
            if _is_safe_url_password(value, safe_set):
                return False
            if not weak and (len(value) < min_len or entropy(value) < floor):
                return False
            reason = allowlist.suppression_reason(filepath, lineno, value) if allowlist else None
            if reason:
                _log_allowlist_suppression(filepath, lineno, reason, logged_allowlist_lines)
            return not reason
        return (
            _evaluate_candidate(
                value,
                min_len=min_len,
                floor=0.0 if weak else floor,
                filepath=filepath,
                lineno=lineno,
                allowlist=allowlist,
                logged_allowlist_lines=logged_allowlist_lines,
                skip_dotted_access=dotted,
                allow_short=weak,
                safe_values=safe_set,
            )
            is not None
        )

    return accept_part


def _is_password_placeholder(password: str, accept: Callable[..., bool]) -> bool:
    """Whether a URL password is a placeholder in code or docs, not a secret."""
    if _PRINTF_OR_MASK_RE.fullmatch(password):
        return True
    m = _NAMED_PLACEHOLDER_RE.fullmatch(password)
    if m is None:
        return False
    name = m.group('a') or m.group('b') or m.group('c') or m.group('d') or ''
    return not accept(name, 'password')


def _is_url_password_placeholder(
    password: str,
    *,
    config: Config | None,
    accept: Callable[..., bool],
    allowlist: AllowList | None,
    filepath: str,
    lineno: int,
    logged_allowlist_lines: set[int] | None = None,
) -> bool:
    """Whether a URL password is a placeholder, redacted marker, or allowlisted."""
    if password == DEFAULT_REPLACEMENT:
        return True
    if (
        config is not None
        and bool(config.custom_replacement)
        and password == config.custom_replacement
    ):
        return True
    if is_partial_mask(password):
        return True
    if _is_env_url_placeholder(password, accept, 'password'):
        return True
    if _is_password_placeholder(password, accept):
        return True
    if allowlist is not None:
        reason = allowlist.suppression_reason(filepath, lineno, password)
        if reason:
            _log_allowlist_suppression(filepath, lineno, reason, logged_allowlist_lines)
            return True
    return False


# :token, TOKEN or YOUR_KEY in the place of a value.
_BARE_NAME_RE = re.compile(r':\w+|[A-Z][A-Z_]*')


_BRACKET_VALUE_RE = re.compile(r'[^${}<%()\[\]>]*[()\[\]>][^${}<%]*')


def _is_strong_query_secret(value: str, key: str, accept: Callable[..., bool]) -> bool:
    """Whether a query value passes the usual checks. A bracket makes a value look
    like a call there, but in a URL it is text, unless a template inserts it."""
    return accept(value, key) or (
        _BRACKET_VALUE_RE.fullmatch(value) is not None
        and CRED_VAR_PATTERNS.search(key) is not None
        and accept(value, key, in_url=True)
    )


def _is_weak_query_secret(
    value: str, key: str, accept: Callable[..., bool], *, alone: bool = False
) -> bool:
    """Whether a query value that fails the length or entropy check is a secret
    because its key names one (client_secret, but not client_id). A value that
    ends with a dollar sign was cut off at the brace of a variable. When it is
    *alone*, with no other secret in the URL, an ordinary word does not count."""
    if alone and (len(value) < 8 or (value[1:].islower() and not any(map(str.isdigit, value)))):
        return False
    return (
        len(value) >= 4
        and not value.endswith('$')
        and not _PRINTF_OR_MASK_RE.fullmatch(value)
        and not _NAMED_PLACEHOLDER_RE.fullmatch(value)
        and not _BARE_NAME_RE.fullmatch(value)
        and CRED_VAR_PATTERNS.search(key) is not None
        and _severity_for_variable(key) != 'low'
        and accept(value, key, weak=True)
    )


def _query_value(param: re.Match[str]) -> str:
    """The value of a _URL_PARAM_RE match, without the punctuation that ends a
    sentence or list item and without the next URL of a list."""
    return _NEXT_URL_RE.split(param.group('value'), maxsplit=1)[0].rstrip('.,!?:')


def _url_secret_query_parts(
    url: str,
    start: int,
    finding: Finding,
    accept: Callable[..., bool],
    config: Config | None,
) -> list[tuple[int, int, Finding]]:
    """Return unredacted secret query parameter findings from *url*."""
    raw = finding['raw']
    parts: list[tuple[int, int, Finding]] = []
    done: set[str] = set()
    for q in _URL_PARAM_RE.finditer(url):
        key = q.group('key')
        if any(key.lower().endswith(sfx) for sfx in _HASH_VAR_SUFFIXES):
            continue
        value = _query_value(q)
        if not value or value == DEFAULT_REPLACEMENT:
            continue
        if config is not None and config.custom_replacement and value == config.custom_replacement:
            continue
        if is_partial_mask(value) or _is_env_url_placeholder(value, accept, key):
            continue
        if _rest_is_plain(value, key, config, accept):
            continue
        strong = _is_strong_query_secret(value, key, accept)
        if (
            not strong
            and _TEMPLATE_URL_PLACEHOLDER_RE.fullmatch(value) is None
            and not _is_weak_query_secret(value, key, accept, alone=True)
        ):
            continue
        s = start + q.start('value')
        if not strong:
            # On its own a weak value (an ordinary word) could be replaced in
            # other text, so it goes with its key.
            s, value = start + q.start('key'), f'{key}={value}'
        if value in done:
            continue  # the sweep of the line clears this copy
        done.add(value)
        if not strong and raw.find(value) != s:
            # Not the first copy on the line, and that is where the redactor
            # replaces: take the whole URL.
            s, value = start, url
        part = finding.copy()
        part['full_value'] = value
        part['value_preview'] = preview(value)
        if raw.find(value) == s:
            part['no_sweep'] = True
        else:
            # Left to the sweep, which clears every copy. Reports show no
            # character of it.
            part['hidden'] = True
        parts.append((s, s + len(value), part))
        if value is url:
            return parts[-1:]
    return parts


def _is_token_user_name(user: str, filler: bool, accept: Callable[..., bool]) -> bool:
    """Whether the user name of a URL with a placeholder password is a token, as in
    https://<token>:x@host. With a named placeholder or a variable as the password
    (*filler* is false), only a long hex or random text counts."""
    if re.fullmatch(r'[0-9a-fA-F]{32,}', user):
        return accept(user, 'password')
    if _looks_generated(user):
        # postgresReplicaUser1 is made of words.
        words = sum(len(w) for w in re.findall(r'[a-z]{3,}', user))
        if words >= len(user) * 0.65:
            return False
        if len(user) >= 18 and user.isalnum():
            return accept(user, 'token')
    if not filler or not any(c.isdigit() for c in user):
        return False
    # A run of 12 is not words joined by - or _.
    return re.search(r'[A-Za-z0-9]{12}', user) is not None and accept(user, 'token')


def _placeholder_conn_query_parts(
    val: str,
    start: int,
    raw: str,
    *,
    vp_label: str,
    vp_severity: str,
    filepath: str,
    lineno: int,
    config: Config | None,
    allowlist: AllowList | None,
    accept: Callable[..., bool],
    logged_allowlist_lines: set[int] | None = None,
) -> tuple[bool, list[tuple[int, int, Finding]]]:
    """If *val* is a connection string with a placeholder password, return
    ``(True, query_parts)``; otherwise ``(False, [])``."""
    um = _CONN_USERINFO_RE.search(val)
    password = um.group('password') if um is not None else ''
    # Text after a comma is the next host of a list, not more of the password.
    first, _at, rest = password.partition('@')
    if any(c in rest for c in ',;|'):
        password = first
    if um is None:
        return False, []
    logins = _NEXT_LOGIN_RE.finditer(val, um.start('password'))
    if not all(
        _is_url_password_placeholder(
            pw,
            config=config,
            accept=accept,
            allowlist=allowlist,
            filepath=filepath,
            lineno=lineno,
            logged_allowlist_lines=logged_allowlist_lines,
        )
        for pw in (password, *(login.group('password') for login in logins))
    ):
        return False, []
    # https://<token>:x@host: the user name is the secret and the password filler.
    user = um.group('userinfo')[: -len(um.group('password')) - 1]
    if _is_token_user_name(user, _PRINTF_OR_MASK_RE.fullmatch(password) is not None, accept):
        return False, []
    conn_finding = _make_finding(
        filepath,
        lineno,
        type=f'pattern:{vp_label}',
        severity=vp_severity,
        value=val,
        raw=raw,
    )
    return True, _url_secret_query_parts(val, start, conn_finding, accept, config)


def _is_redacted_conn_url(
    url: str,
    start: int,
    raw: str,
    *,
    filepath: str,
    lineno: int,
    config: Config | None,
    allowlist: AllowList | None,
    accept: Callable[..., bool],
    logged_allowlist_lines: set[int] | None = None,
) -> bool:
    """Whether *url* is a connection string whose password is a placeholder and
    whose query parameters hold no unredacted secrets."""
    if _CONN_STRING_RE.fullmatch(url) is None:
        return False
    urls = _split_joined_urls(url)
    if len(urls) > 1:
        return all(
            _is_redacted_conn_url(
                one,
                start + offset,
                raw,
                filepath=filepath,
                lineno=lineno,
                config=config,
                allowlist=allowlist,
                accept=accept,
                logged_allowlist_lines=logged_allowlist_lines,
            )
            for offset, one in urls
        )
    is_ph, qparts = _placeholder_conn_query_parts(
        url,
        start,
        raw,
        vp_label='connection string',
        vp_severity='high',
        filepath=filepath,
        lineno=lineno,
        config=config,
        allowlist=allowlist,
        accept=accept,
        logged_allowlist_lines=logged_allowlist_lines,
    )
    return is_ph and not qparts


def _connection_secret_parts(
    start: int,
    finding: Finding,
    kept_spans: list[tuple[int, int]],
    accept: Callable[..., bool],
) -> list[tuple[int, int, Finding]]:
    """The password and query values of a connection-string finding that
    starts at *start*, as narrower findings.

    Each part must pass *accept* (the checks an assignment of it would get), and
    is used only when it overlaps no kept span and its first occurrence on the
    line is its own position: the redactor replaces a native value at its first
    occurrence, so a password that also appears earlier on the line
    (``admin:admin@``) is taken as the whole ``user:password`` instead. A
    password too short or too plain for those checks, but not a placeholder,
    is taken with the scheme and user name in front of it, or with the ':' and
    '@' around it when a kept span (a token used as the user name) starts
    before it. Parts are marked ``no_sweep``: they replace only where found,
    and reports show no character of them.
    """
    url = finding['full_value']
    if finding['type'] != 'pattern:connection string':
        # An assignment or attribute that holds a whole URL (on a comment line).
        if _CONN_STRING_RE.fullmatch(url) is None:
            return []
        finding = finding.copy()
        finding['type'] = 'pattern:connection string'
    raw = finding['raw']
    taken = list(kept_spans)
    parts: list[tuple[int, int, Finding]] = []

    def take(
        value: str, offset: int, *, url_password: str | None = None, cover: int | None = None
    ) -> bool:
        s = start + offset
        # Only the first *cover* characters are replaced, so only they are taken.
        e = s + (len(value) if cover is None else cover)
        if any(s < ke and ks < e for ks, ke in taken) or raw.find(value) != s:
            return False
        part = finding.copy()
        part['full_value'] = value
        part['value_preview'] = preview(value)
        part['no_sweep'] = True
        if url_password is not None:
            part['url_password'] = url_password
        parts.append((s, e, part))
        taken.append((s, e))
        return True

    m = _CONN_USERINFO_RE.search(url)
    if m is not None and not _PORT_AND_QUERY_RE.match(m.group('password')):
        password = m.group('password')
        if not _is_password_placeholder(password, accept):
            strong = accept(password, 'password', in_url=True)
            ps, pe = m.start('password'), m.end('password')
            userless = m.group('userinfo').startswith(':')
            delimited = url[ps - 1 : pe + 1]
            alone = strong and (
                take(password, ps, url_password=password)
                or (
                    take(delimited, ps - 1, url_password=password)
                    if userless
                    else take(m.group('userinfo'), m.start('userinfo'), url_password=password)
                )
            )
            # A short or low-entropy password (or one whose text appears
            # earlier on the line) is still the URL's credential. For userless
            # URLs, prefer the ':password@' slice so ':' and '@' stay intact
            # when replaced. Otherwise it goes with the scheme and user name.
            # If that text also appears earlier on the line (the same
            # credentials in two URLs), the URL up to the first kept finding in
            # it is used, which holds the host and is unique. If a kept finding
            # starts before the password (a token used as the user name), the
            # password is taken with the ':' and '@' around it, or from the ':'
            # to the next kept finding. Reports mask a part in full, so no
            # character of it is shown.
            if (
                not alone
                and (strong or accept(password, 'password', weak=True, in_url=True))
                and not (userless and take(delimited, ps - 1, url_password=password))
                and not take(url[:pe], 0, url_password=password)
            ):
                cut = min(
                    (ks - start for ks, _ke in kept_spans if start <= ks < start + len(url)),
                    default=len(url),
                )
                if pe < cut < len(url):
                    # Leave the character before the token. The replacement would
                    # touch the token without it, and the copy sweep looks for
                    # whole words.
                    cut -= 1
                if not (cut >= pe and take(url[:cut], 0, url_password=password)):
                    # The delimited forms first: on its own, a short password
                    # would be swept from every word on the line that equals it.
                    after = min(
                        (
                            ks - start
                            for ks, _ke in kept_spans
                            if start + pe <= ks < start + len(url)
                        ),
                        default=len(url),
                    )
                    _ = (
                        take(delimited, ps - 1, url_password=password)
                        or take(
                            url[ps - 1 : after],
                            ps - 1,
                            url_password=password,
                            cover=len(delimited),
                        )
                        or take(password, ps, url_password=password)
                    )
    for q in _URL_PARAM_RE.finditer(url):
        key = q.group('key')
        # Any key: the whole URL would otherwise have been redacted, so a
        # value that passes the checks (a signature, a private_token) goes too.
        if any(key.lower().endswith(sfx) for sfx in _HASH_VAR_SUFFIXES):
            continue
        value = _query_value(q)
        if (
            value
            and (
                _is_strong_query_secret(value, key, accept)
                or _is_weak_query_secret(value, key, accept)
            )
            and not take(value, q.start('value'))
        ):
            # The same text stands earlier on the line: take it with its key.
            take(url[q.start('key') : q.start('value') + len(value)], q.start('key'))
    return parts


def scan_file(
    filepath: str,
    *,
    config: Config | None = None,
    allowlist: AllowList | None = None,
) -> list[Finding]:
    """Scan a single file for credential findings."""
    # File size + regular-file guard. The stat also pre-empts the open()
    # below for non-regular files: a FIFO blocks open() forever with no
    # error (unlike a socket, which raises) — a leftover mkfifo in a build
    # tree must not hang a CI gate. Raise instead of returning [] so the
    # caller records the path in errored_files, keeping --fail-on-error
    # parity with unreadable files.
    try:
        st = Path(filepath).stat()
    except OSError:
        st = None  # proceed; open() will fail with a better message
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f'not a regular file (FIFO or special file): {filepath}')
        if st.st_size > _MAX_FILE_SIZE:
            logger.warning(
                'Skipping %s: file too large (%.1f MB > %.0f MB limit)',
                filepath,
                st.st_size / 1024 / 1024,
                _MAX_FILE_SIZE / 1024 / 1024,
            )
            return []

    # read_lines may raise OSError; let it propagate so the caller
    # (walker._scan_files / the cli single-file and --scan-json branches)
    # records this in errored_files AND logs it once; otherwise --fail-on-error
    # silently passes over files it could not read. scan_file is a library
    # re-raiser: the caller owns the warning.
    lines = read_lines(filepath)

    return scan_lines(filepath, lines, config=config, allowlist=allowlist)


def scan_lines(
    filepath: str,
    lines: list[str],
    *,
    config: Config | None = None,
    allowlist: AllowList | None = None,
) -> list[Finding]:
    """Run the full scan \u2014 PEM-block detection, per-line passes, and the
    multi-line string pass \u2014 over *lines* (with terminators, as from
    ``readlines()``/``splitlines(keepends=True)``).

    Shared by ``scan_file`` (lines read from disk) and the staged scanner
    (lines decoded from the git index blob) so the two paths cannot drift:
    previously the staged path ran a bare per-line loop and missed PEM bodies
    and secrets inside triple-quoted / template-literal strings.

    May strip a BOM from ``lines[0]`` in place; both callers pass a fresh list.
    """
    findings: list[Finding] = []

    # Strip BOM from first line if present
    if lines and lines[0].startswith('\ufeff'):
        lines[0] = lines[0][1:]

    # scan_line truncates each line to _MAX_LINE_LENGTH before matching (the
    # cost of matching is superlinear in line length), so a secret past that
    # column is missed \u2014 say so once per file instead of scanning clean
    # silently. Mirrors the truncation condition at scan_line exactly.
    truncated = sum(1 for ln in lines if len(ln) > _MAX_LINE_LENGTH)
    if truncated:
        logger.warning(
            '%s: %d line(s) longer than %d chars \u2014 content past that limit '
            'was not scanned by per-line matching',
            filepath,
            truncated,
            _MAX_LINE_LENGTH,
        )

    # PEM private key block detection (multi-line)
    in_pem_block = False
    # SR-08: after a suppressed header, only lines shaped like a key body are
    # skipped, so a secret on any other line before END is still found.
    body_only = False
    pem_block_lines = 0
    pem_skipped: set[int] = set()
    logged_allowlist_lines: set[int] = set()
    # In a heredoc or a string over several lines, & and | can be part of a value.
    shell_states = _shell_line_states(lines) if _is_shell_file(filepath) else []
    for lineno, line in enumerate(lines, start=1):
        header = _PEM_KEY_RE.search(line)
        if header:
            # A header with its END on the same line (a one-line fixture)
            # opens no block, so the lines after it are scanned.
            opens = _PEM_END_RE.search(line, header.end()) is None
            if has_inline_suppression(line):
                logger.debug('%s:%d suppressed by inline credactor:ignore', filepath, lineno)
                in_pem_block, body_only, pem_block_lines = opens, True, 0
                continue
            # L11: the PEM-block suppression was previously absent from the
            # --verbose audit trail — log which allowlist rule fired.
            reason = (
                allowlist.suppression_reason(filepath, lineno, line.strip()) if allowlist else None
            )
            if reason:
                _log_allowlist_suppression(filepath, lineno, reason, logged_allowlist_lines)
                in_pem_block, body_only, pem_block_lines = opens, True, 0
                continue
            in_pem_block, body_only, pem_block_lines = opens, False, 0
            findings.append(
                _make_finding(
                    filepath,
                    lineno,
                    type='pattern:private key block',
                    severity='critical',
                    value=line.strip(),
                    raw=line.rstrip(),
                )
            )
        elif in_pem_block and '-----END' in line and 'PRIVATE KEY' in line:
            in_pem_block = False
            pem_block_lines = 0
        elif in_pem_block:
            pem_block_lines += 1
            if pem_block_lines > _MAX_PEM_BLOCK_LINES:
                in_pem_block = False
                pem_block_lines = 0
                logger.warning(
                    '%s:%d: unclosed PEM block (>%d lines) — resuming scan',
                    filepath,
                    lineno,
                    _MAX_PEM_BLOCK_LINES,
                )
                findings.extend(
                    scan_line(
                        lineno,
                        line,
                        filepath,
                        config=config,
                        allowlist=allowlist,
                        logged_allowlist_lines=logged_allowlist_lines,
                    )
                )
            elif body_only and not _PEM_BODY_LINE_RE.match(line):
                findings.extend(
                    scan_line(
                        lineno,
                        line,
                        filepath,
                        config=config,
                        allowlist=allowlist,
                        logged_allowlist_lines=logged_allowlist_lines,
                    )
                )
            else:
                pem_skipped.add(lineno)
                continue  # skip lines inside PEM block
        else:
            findings.extend(
                scan_line(
                    lineno,
                    line,
                    filepath,
                    config=config,
                    allowlist=allowlist,
                    logged_allowlist_lines=logged_allowlist_lines,
                    shell_state=shell_states[lineno - 1] if shell_states else None,
                )
            )

    # basic multi-line detection: triple-quoted strings in Python
    _scan_multiline_strings(
        filepath,
        lines,
        findings,
        config,
        allowlist,
        skip_lines=pem_skipped,
        logged_allowlist_lines=logged_allowlist_lines,
    )
    _complete_cut_values(findings, lines)
    return findings


def _complete_cut_values(findings: list[Finding], lines: list[str]) -> None:
    """Give a value that was cut at a sign its end back when the file holds the whole
    value elsewhere: a connection string next to a constant with the same password."""
    found = [
        (f, lines[f['line'] - 1])
        for f in findings
        if f['type'].startswith('variable:') and f['line'] <= len(lines)
    ]
    whole = {
        f['full_value']
        for f, line in found
        if _CUT_AT_RE.search(f['full_value'])
        and any(f'{q}{f["full_value"]}{q}' in line for q in ('"', "'"))
    }
    lengths = sorted({len(value) for value in whole}, reverse=True)[:_MAX_LENGTHS]
    for f, line in found if whole else ():
        value = f['full_value']
        at = line.find(value)
        if at < 0 or not _CUT_AT_RE.match(line, at + len(value)):
            continue
        for length in lengths:
            if length <= len(value):
                break
            longer = line[at : at + length]
            if longer in whole and line.count(longer) == line.count(value):
                f['full_value'] = longer
                f['value_preview'] = preview(longer)
                break


_CUT_AT_RE = re.compile(r'[;&|<>,]')
_MAX_LENGTHS = 64  # more different lengths than one file has passwords


def _sweep_leaves_a_copy(value: str, block: str, opening_line: str) -> bool:
    """Whether the redactor's stray-copy sweep would leave a copy of *value* in
    *block*: one on the block's opening line (the sweep skips a line whose own
    finding failed, and does not run at all when nothing was replaced), or one
    keyed like a hash field (SR-21), which the sweep keeps."""
    if value in opening_line:
        return True
    for text in block.split('\n'):
        pos = text.find(value)
        while pos >= 0:
            if _hash_keyed(text, pos) and not _known_format(value, text):
                return True
            pos = text.find(value, pos + 1)
    return False


def _subtract_spans(start: int, end: int, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return uncovered sub-intervals of ``[start, end)`` after removing *spans*."""
    overlapping = sorted((vs, ve) for vs, ve in spans if vs < end and start < ve)
    residuals: list[tuple[int, int]] = []
    cur = start
    for vs, ve in overlapping:
        if vs > cur:
            residuals.append((cur, vs))
        if ve > cur:
            cur = ve
    if cur < end:
        residuals.append((cur, end))
    return residuals


class _Prefix(NamedTuple):
    """The text between the start of a line and a block that opens on it. A copy of
    it for every block takes quadratic time when many blocks open on one line."""

    text: str
    start: int
    end: int

    def near(self) -> str:
        """Its last part, longer than ``_hash_keyed`` looks back."""
        return self.text[max(self.start, self.end - 2 * _KEY_WINDOW) : self.end]

    def whole(self) -> str:
        return self.text[self.start : self.end]


def _block_value_copies(
    block: str,
    block_lineno: int,
    prefix: _Prefix,
    val: str,
    skip_spans: list[tuple[int, int]] | None = None,
) -> list[tuple[int, bool, str]]:
    """``(line, hash_keyed, line_text)`` for each copy of *val* in *block*, in
    order. *prefix* is the opening line's text before the block. The line text
    is the line's part inside the block, and empty for the opening line. A
    value that spans lines gives one copy, at the opening line."""
    if '\n' in val:
        return [(block_lineno, False, '')]
    copies: list[tuple[int, bool, str]] = []
    pos = block.find(val)
    while pos >= 0:
        if skip_spans and any(vs < pos + len(val) and pos < ve for vs, ve in skip_spans):
            pos = block.find(val, pos + 1)
            continue
        nl = block.rfind('\n', 0, pos)
        end = block.find('\n', pos)
        text = block[nl + 1 : len(block) if end < 0 else end]
        near = prefix.near() if nl < 0 else ''
        lineno = block_lineno + block.count('\n', 0, pos)
        hashed = _hash_keyed(near + text, len(near) + pos - nl - 1) and not _known_format(
            val, prefix.whole() + text if nl < 0 else text
        )
        # The opening line is not kept: it can be long, with many values on it.
        copies.append((lineno, hashed, '' if nl < 0 else text))
        pos = block.find(val, pos + len(val))
    return copies


def _overlaps_line_finding(
    val: str,
    label: str,
    line_text: str,
    existing_vals: list[str],
) -> bool:
    """Return True if *val* overlaps an already-reported finding on the same
    untruncated line (e.g. a hex/base64 fragment inside a vendor token, or a
    connection string already decomposed by the per-line pass). A separate copy
    of *val* on the line, outside those findings, is not an overlap."""
    if len(line_text) > _MAX_LINE_LENGTH or not existing_vals:
        return False
    if any(val in ev for ev in existing_vals):
        rest = line_text
        for ev in sorted(existing_vals, key=len, reverse=True):
            if val in ev:
                rest = rest.replace(ev, ' ')
        return val not in rest
    return label == 'connection string' and any(ev in val for ev in existing_vals)


def _comment_url_parts(
    url: str,
    line_text: str,
    known: list[str],
    filepath: str,
    lineno: int,
    accept: Callable[..., bool],
) -> list[Finding]:
    """The password and query secrets of a *url* that overlaps the *known*
    findings of a comment line. The line pass splits such a URL itself, but it
    does not look for connection strings on comment lines."""
    at = line_text.find(url)
    if at < 0 or not line_text.lstrip().startswith(('#', '//')):
        return []
    whole = _make_finding(
        filepath,
        lineno,
        type='pattern:connection string',
        severity='high',
        value=url,
        raw=line_text.rstrip(),
    )
    spans = [(s, s + len(v)) for v in known if (s := line_text.find(v)) >= 0]
    return [part for _s, _e, part in _connection_secret_parts(at, whole, spans, accept)]


def _multiline_placeholder_conn_parts(
    val: str,
    match_start: int,
    *,
    block: str,
    block_lineno: int,
    prefix: _Prefix,
    vp_label: str,
    vp_severity: str,
    filepath: str,
    config: Config | None,
    allowlist: AllowList | None,
    ent_threshold: float,
    min_len: int,
    safe_set: set[str],
    done: set[str],
    found: list[tuple[str, int, str, str, str, list[tuple[int, bool, str]]]],
) -> bool:
    """If *val* is a multiline connection string with a placeholder password,
    emit any unredacted query secrets into *found* and return True."""
    match_lineno = block_lineno + block.count('\n', 0, match_start)
    accept = _make_accept_part(
        ent_threshold=ent_threshold,
        min_len=min_len,
        filepath=filepath,
        lineno=match_lineno,
        allowlist=allowlist,
        safe_set=safe_set,
    )
    is_ph, qparts = _placeholder_conn_query_parts(
        val,
        match_start,
        block,
        vp_label=vp_label,
        vp_severity=vp_severity,
        filepath=filepath,
        lineno=match_lineno,
        config=config,
        allowlist=allowlist,
        accept=accept,
    )
    if not is_ph:
        return False
    for _ps, _pe, part in qparts:
        qval = part['full_value']
        if qval in done:
            continue
        done.add(qval)
        copies = _block_value_copies(block, block_lineno, prefix, qval)
        found.append((block, block_lineno, vp_label, vp_severity, qval, copies))
    return True


def _emit_residual_heuristic_matches(
    vp: ValuePattern,
    block: str,
    m_start: int,
    m_end: int,
    vendor_spans: list[tuple[int, int]],
    *,
    block_lineno: int,
    prefix: _Prefix,
    filepath: str,
    allowlist: AllowList | None,
    min_len: int,
    safe_set: set[str],
    done: set[str],
    found: list[tuple[str, int, str, str, str, list[tuple[int, bool, str]]]],
) -> None:
    """Re-scan uncovered sub-intervals of a heuristic match overlapping vendor spans."""
    for rs, re_end in _subtract_spans(m_start, m_end, vendor_spans):
        for sub in vp.pattern.finditer(block[rs:re_end]):
            sub_val = sub.group(0)
            if sub_val in done:
                continue
            if (
                _evaluate_candidate(
                    sub_val,
                    min_len=min_len,
                    floor=vp.min_entropy,
                    filepath=filepath,
                    lineno=block_lineno,
                    allowlist=allowlist,
                    skip_dotted_access=False,
                    skip_url_and_path=False,
                    allow_short=False,
                    safe_values=safe_set,
                    is_vendor_pattern=False,
                    vendor_keywords=vp.keywords,
                )
                is None
            ):
                continue
            done.add(sub_val)
            copies = _block_value_copies(
                block, block_lineno, prefix, sub_val, skip_spans=vendor_spans
            )
            found.append((block, block_lineno, vp.label, vp.severity, sub_val, copies))


_NAME_AND_VALUE_RE = re.compile(r'(?P<name>-{0,2}[A-Za-z_][\w-]{0,127}=)(?P<value>[^=].*)')


def _iter_block_values(vp: ValuePattern, block: str, filepath: str) -> Iterator[tuple[int, str]]:
    """Yield the start and text of each match, joined URLs one by one."""
    for match in vp.pattern.finditer(block):
        val = match.group(0)
        if vp.label == 'connection string':
            at = match.start()
            before = block[max(0, at - _BEFORE_URL) : at].rpartition('\n')[2]
            for offset, url in _split_joined_urls(val, before, filepath):
                yield match.start() + offset, url
        elif (
            vp.label == 'high-entropy string'
            and (m := _NAME_AND_VALUE_RE.fullmatch(val)) is not None
            and len(m['value']) >= len(m['name'])
        ):
            # SECRET_KEY=<value>. In <value>=prod the first part is the secret.
            yield match.start() + m.start('value'), m['value']
        else:
            yield match.start(), val


def _scan_block_patterns(
    block: str,
    *,
    block_lineno: int,
    prefix: _Prefix,
    filepath: str,
    config: Config | None,
    allowlist: AllowList | None,
    ent_threshold: float,
    min_len: int,
    safe_set: set[str],
    found: list[tuple[str, int, str, str, str, list[tuple[int, bool, str]]]],
) -> None:
    """Run VALUE_PATTERNS on one multiline block and append matches to *found*."""
    # Each distinct value is handled once per block, whichever rule matches it
    # first. Accepted deterministic vendor spans are recorded so later heuristic
    # rules do not emit a duplicate finding for a fragment overlapping the token.
    done: set[str] = set()
    det_accepted: set[str] = set()
    vendor_spans: list[tuple[int, int]] = []
    accept_part = _make_accept_part(
        ent_threshold=ent_threshold,
        min_len=min_len,
        filepath=filepath,
        lineno=block_lineno,
        allowlist=allowlist,
        safe_set=safe_set,
    )
    gate_hit = _KEYWORD_GATE.search(block) is not None
    rows = VALUE_PATTERNS if gate_hit else _UNGATED_PATTERNS
    for vp in rows:
        if vp.keywords and not any(kw in block for kw in vp.keywords):
            continue
        if vp.context and not any(c in block for c in vp.context):
            continue
        deterministic = vp.min_entropy == 0.0
        heuristic = vp.label in _HEURISTIC_VALUE_LABELS
        for m_start, val in _iter_block_values(vp, block, filepath):
            m_end = m_start + len(val)
            if deterministic and val in det_accepted:
                vendor_spans.append((m_start, m_end))
            if val in done:
                continue
            if heuristic and any(m_start < ve and vs < m_end for vs, ve in vendor_spans):
                _emit_residual_heuristic_matches(
                    vp,
                    block,
                    m_start,
                    m_end,
                    vendor_spans,
                    block_lineno=block_lineno,
                    prefix=prefix,
                    filepath=filepath,
                    allowlist=allowlist,
                    min_len=min_len,
                    safe_set=safe_set,
                    done=done,
                    found=found,
                )
                continue
            if vp.label == 'connection string' and _multiline_placeholder_conn_parts(
                val,
                m_start,
                block=block,
                block_lineno=block_lineno,
                prefix=prefix,
                vp_label=vp.label,
                vp_severity=vp.severity,
                filepath=filepath,
                config=config,
                allowlist=allowlist,
                ent_threshold=ent_threshold,
                min_len=min_len,
                safe_set=safe_set,
                done=done,
                found=found,
            ):
                continue
            if (
                _evaluate_candidate(
                    val,
                    min_len=min_len,
                    floor=vp.min_entropy,
                    filepath=filepath,
                    lineno=block_lineno,
                    allowlist=allowlist,
                    skip_dotted_access=(deterministic or vp.label == 'JWT token'),
                    skip_url_and_path=deterministic,
                    allow_short=deterministic,
                    safe_values=safe_set,
                    is_vendor_pattern=deterministic,
                    vendor_keywords=vp.keywords,
                    judged=_judged_text(vp.label, val),
                )
                is None
            ) and not (
                vp.label == 'connection string'
                and _has_own_password(
                    val, vp.min_entropy, accept_part, filepath, block_lineno, allowlist
                )
            ):
                continue
            done.add(val)
            if deterministic:
                det_accepted.add(val)
                vendor_spans.append((m_start, m_end))
            copies = _block_value_copies(
                block,
                block_lineno,
                prefix,
                val,
                skip_spans=vendor_spans if heuristic else None,
            )
            found.append((block, block_lineno, vp.label, vp.severity, val, copies))


def _clean_ext(filepath: str) -> str:
    """Return the normalized lowercase file extension for *filepath*."""
    clean = _COMMIT_SUFFIX_RE.sub('', filepath)
    p = Path(clean)
    name = p.name.lower()
    if name == '.env' or name.startswith(('.env.', '.env-')):
        return '.env'
    return p.suffix.lower()


def _skip_single_line_quote(text: str, start: int) -> tuple[int | None, int]:
    """Return ``(end_idx, -1)`` after a quote at *start*, or ``(None, line_end)``."""
    quote = text[start]
    n = len(text)
    j = start + 1
    while j < n:
        ch = text[j]
        if ch == '\n':
            return None, j
        if ch == '\\':
            if j + 1 >= n or text[j + 1] == '\n':
                return None, j + 1 if j + 1 < n else n
            j += 2
            continue
        if ch == quote:
            return j + 1, -1
        j += 1
    return None, n


def _can_start_js_regex(text: str, start: int) -> bool:
    """Return True when a ``/`` at *start* can begin a JS regex literal."""
    k = start - 1
    while k >= 0 and text[k] in (' ', '\t'):
        k -= 1
    if k < 0 or text[k] == '\n':
        return True
    if text[k] in _JS_REGEX_PREFIX_CHARS:
        return True
    if text[k].isalnum() or text[k] in ('_', '$'):
        end_word = k + 1
        while k >= 0 and (text[k].isalnum() or text[k] in ('_', '$')):
            k -= 1
        if k >= 0 and text[k] == '.':
            return False
        return text[k + 1 : end_word] in _JS_REGEX_KEYWORDS
    return False


def _skip_js_regex(
    text: str, start: int, open_class: tuple[int, int]
) -> tuple[int | None, int, tuple[int, int]]:
    """Return ``(end_idx, line_end, open_class)`` for a JS regex at *start*.
    *end_idx* is None when it does not close; *line_end* is then set when no
    ``/`` closes it. *open_class* is the ``(start, line_end)`` of the last
    ``[`` with no ``]`` after it on its line. A regex that reaches that span
    cannot close, so the scan stops there and stays linear."""
    n = len(text)
    if start + 1 >= n or text[start + 1] in ('/', '*', '\n'):
        return None, -1, open_class
    if not _can_start_js_regex(text, start):
        return None, -1, open_class
    j = start + 1
    class_at = -1
    while j < n:
        ch = text[j]
        if ch == '\n':
            break
        if ch == '\\':
            if j + 1 >= n or text[j + 1] == '\n':
                j = min(j + 1, n)
                break
            j += 2
            continue
        if ch == '[' and class_at < 0:
            if open_class[0] <= j < open_class[1]:
                return None, -1, open_class
            class_at = j
        elif ch == ']':
            class_at = -1
        elif ch == '/' and class_at < 0:
            return j + 1, -1, open_class
        j += 1
    if class_at >= 0:
        return None, -1, (class_at, j)
    return None, j, open_class


def _skip_triple_quote(text: str, start: int, delim: str) -> int:
    """Return the index after a Python triple-quoted block starting at *start*."""
    n = len(text)
    j = start + 3
    while j < n:
        if text[j] == '\\':
            j += 2
            continue
        if text.startswith(delim, j):
            return j + 3
        j += 1
    return n


def _find_backtick_close(text: str, open_idx: int, *, honor_escapes: bool) -> int:
    """Return the index of the closing backtick for *open_idx*, or -1."""
    if not honor_escapes:
        return text.find('`', open_idx + 1)
    n = len(text)
    j = open_idx + 1
    while j < n:
        ch = text[j]
        if ch == '\\':
            j += 2
            continue
        if ch == '`':
            return j
        j += 1
    return -1


def _skip_line_end(text: str, start: int) -> int:
    """Return the index after the next newline from *start*, or len(text)."""
    nl = text.find('\n', start)
    return len(text) if nl < 0 else nl + 1


def _find_backtick_blocks(full_text: str, filepath: str) -> list[tuple[int, int]]:
    """Return (open_idx, close_idx) spans for backtick blocks in *full_text*."""
    if '`' not in full_text:
        return []
    ext = _clean_ext(filepath)
    c_comments = ext in _C_COMMENT_EXTS
    hash_comments = ext in _HASH_COMMENT_EXTS
    honor_escapes = ext in _BACKTICK_ESCAPE_EXTS
    is_py = ext == '.py'

    spans: list[tuple[int, int]] = []
    aware_ticks: list[int] = []
    unclosed_until: dict[str, int] = {'"': -1, "'": -1, '/': -1}
    open_class = (-1, -1)
    n = len(full_text)
    i = _skip_line_end(full_text, 2) if full_text.startswith('#!') else 0
    while i < n:
        ch = full_text[i]
        if c_comments and ch == '/' and i + 1 < n:
            nxt = full_text[i + 1]
            if nxt == '/':
                i = _skip_line_end(full_text, i + 2)
                continue
            if nxt == '*':
                end = full_text.find('*/', i + 2)
                i = n if end < 0 else end + 2
                continue
        if honor_escapes and ch == '/':
            if i < unclosed_until['/']:
                i += 1
                continue
            nxt_idx, line_end, open_class = _skip_js_regex(full_text, i, open_class)
            if nxt_idx is not None:
                i = nxt_idx
                continue
            if line_end >= 0:
                unclosed_until['/'] = line_end
            i += 1
            continue
        if hash_comments and ch == '#':
            i = _skip_line_end(full_text, i + 1)
            continue
        if is_py and ch in ('"', "'") and full_text[i : i + 3] in ('"""', "'''"):
            i = _skip_triple_quote(full_text, i, full_text[i : i + 3])
            continue
        if ch in ('"', "'"):
            if i < unclosed_until[ch]:
                i += 1
                continue
            nxt_idx, line_end = _skip_single_line_quote(full_text, i)
            if nxt_idx is None:
                unclosed_until[ch] = line_end
                i += 1
            else:
                i = nxt_idx
            continue
        if ch == '`':
            aware_ticks.append(i)
            close_idx = _find_backtick_close(full_text, i, honor_escapes=honor_escapes)
            if close_idx < 0:
                break
            aware_ticks.append(close_idx)
            spans.append((i, close_idx))
            i = close_idx + 1
            continue
        i += 1
    if len(aware_ticks) % 2 == 1:
        spans.extend(
            (aware_ticks[k], aware_ticks[k + 1]) for k in range(1, len(aware_ticks) - 1, 2)
        )
    return spans


def _find_delim_blocks(full_text: str, open_delim: str, close_delim: str) -> list[tuple[int, int]]:
    """Return (open_idx, close_idx) spans for *open_delim* .. *close_delim*."""
    spans: list[tuple[int, int]] = []
    start = 0
    open_len = len(open_delim)
    close_len = len(close_delim)
    while True:
        idx = full_text.find(open_delim, start)
        if idx < 0:
            break
        end_idx = full_text.find(close_delim, idx + open_len)
        if end_idx < 0:
            break
        spans.append((idx, end_idx))
        start = end_idx + close_len
    return spans


_ENCODED_REASON = 'the value is one line of a longer encoded block'
_PUBLIC_REASON = 'the value is part of a public key or certificate'
_PUBLIC_HEADER_RE = re.compile(r'-----BEGIN (?![A-Z0-9 ]*PRIVATE)[A-Z0-9 ]+-----\s*\Z')
_ENCODED_CERT = 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS'  # "-----BEGIN CERTIFICATE" as Base64
_SSH_PUBLIC_RE = re.compile(r'(?:\bssh-(?:rsa|dss|ed25519)|\becdsa-sha2-\w+|@openssh\.com)\s+\Z')
_ENCODED_LINE_RE = re.compile(r'\s*[A-Za-z0-9+/=_-]{40,}\s*')
_ENCODED_FIRST_RE = re.compile(r'.*["\'`]\s*[A-Za-z0-9+/=_-]{40,}\s*')
_ENCODED_LAST_RE = re.compile(r'\s*[A-Za-z0-9+/=_-]{40,}["\'`].*\s*')


def _encoded_run(lines: list[str], idx: int) -> range:
    """The indexes of the adjacent lines at *idx* that hold encoded text only (a
    certificate, a public key or an image wrapped as Base64), with the line that
    opens the string and the one that closes it."""

    def fits(i: int, pattern: re.Pattern[str]) -> bool:
        # A wrapped line is short. The bound keeps one long line cheap.
        return 0 <= i < len(lines) and len(lines[i]) < 512 and bool(pattern.fullmatch(lines[i]))

    if not fits(idx, _ENCODED_LINE_RE):
        idx += 1 if fits(idx, _ENCODED_FIRST_RE) else -1
    before = after = idx
    while fits(before, _ENCODED_LINE_RE):
        before -= 1
    while fits(after, _ENCODED_LINE_RE):
        after += 1
    if before == after:
        return range(0)
    return range(
        before + (not fits(before, _ENCODED_FIRST_RE)), after + fits(after, _ENCODED_LAST_RE)
    )


_HEX_VALUE_RE = re.compile(r'[0-9a-fA-F]{32,128}')
_HASH_OF_FILE_RE = re.compile(r'\s*[0-9a-fA-F]{32,128}(?: [ *]|\t)(?!#|//)\S')
_HASH_ROW_RE = re.compile(r'\s*[0-9a-fA-F]{32,128}(?P<text>[ \t]+(?!#|//)\S.*)?\s*')
_COMMIT_BEFORE_RE = re.compile(r'\b(?:commit|revision|rev|tree|parent|blob)s?[ \t:=/]+\Z', re.I)
_LINK_BEFORE_RE = re.compile(r'://[^\s"\'`<>]*\Z')


def _is_hash_row(lines: list[str], idx: int) -> bool:
    """Whether the line at *idx* belongs to a list of checksums or commits, or to a
    hex dump: a hash with a file name behind it, two adjacent lines that open with
    a hash and go on with text, or three that hold nothing but a hash."""

    def row(i: int) -> re.Match[str] | None:
        return _HASH_ROW_RE.fullmatch(lines[i][:512]) if 0 <= i < len(lines) else None

    here = row(idx)
    if here is None:
        return False
    if _HASH_OF_FILE_RE.match(lines[idx]):
        return True
    near = [row(i) is not None for i in range(idx - 2, idx + 3)]
    if here['text']:
        return near[1] or near[3]
    return any(all(near[i : i + 3]) for i in range(3))


_DOTTED_CHARS = string.ascii_letters + string.digits + '_.-'


def _is_name_in_code(val: str, text: str) -> bool:
    """Whether *val* on the line *text* is an identifier: a member or a key. A
    random value next to a dot (<id>.<secret>, a part of a JWT) is not: it holds
    more digits than a name does, or its dotted text starts like a JWT."""
    left, sign, right = val.partition('=')
    if sign and left == right and left.isidentifier():
        return True  # f(name=name)
    at = text.find(val) if val.isidentifier() else -1
    if at < 0 or sum(c.isdigit() for c in val) > 3:
        return False
    before = text[max(0, at - _MAX_LINE_LENGTH) : at]
    if (before[len(before.rstrip(_DOTTED_CHARS)) :] + val).startswith('eyJ'):
        return False
    return before.endswith('.') or re.compile(r'\s*[:(.]').match(text, at + len(val)) is not None


def _no_rewrite_reason(
    val: str, at: int, copies: set[int], lines: list[str], in_runs: set[int], opening: bool = False
) -> str | None:
    """Why the random value *val* on line index *at* must not be rewritten, '' when it
    may be, or None when the encoded block it belongs to is reported already. Only its
    look makes it a finding, so public data (a certificate, an image, a checksum), a
    link and a name in code pass for a secret here, and replacing them breaks the
    file. *copies* are the indexes of all lines that hold *val*, *in_runs* those of
    the blocks reported so far. On the line that opens the string (*opening*), a
    link holds a key as often as not (`https://host/v3/<key>`)."""
    if at in in_runs:
        return None
    pos = lines[at].find(val)
    if val.startswith(_ENCODED_CERT) or _SSH_PUBLIC_RE.search(lines[at], max(0, pos - 64), pos):
        return _PUBLIC_REASON
    run = _encoded_run(lines, at)
    if at in run:
        # A public key can be one or two lines long.
        public = run.start > 0 and _PUBLIC_HEADER_RE.search(lines[run.start - 1][-128:])
        if public or len(run) >= 3:
            in_runs.update(run)
            return _PUBLIC_REASON if public else _ENCODED_REASON
    if len(val) >= 512 or lines[at].endswith(';base64,', 0, pos):
        return 'the value is an encoded file'
    if any(_is_name_in_code(val, lines[i]) for i in copies):
        return 'the value is a name in code'
    if sum(c.isdigit() for c in val) <= 3:
        return 'the value reads as text, a path or a name'
    is_hex = _HEX_VALUE_RE.fullmatch(val) is not None
    for i in copies:
        start = lines[i].find(val)
        before = lines[i][max(0, start - 512) : max(0, start)]
        commit = is_hex and _COMMIT_BEFORE_RE.search(before[-32:]) is not None
        if _LINK_BEFORE_RE.search(before) and (commit or not opening):
            return 'the value is part of a link'
        if is_hex and (commit or _is_hash_row(lines, i)):
            return 'the value is in a list of checksums or names a commit'
    return ''


def _refuse_encoded_lines(findings: list[Finding], block_lines: set[int]) -> None:
    """Refuse the rewrite of what the line pass found on the opening line of a
    reported encoded block: the rest of the block stays, so it would break."""
    for f in findings:
        if f['line'] in block_lines and f['type'] == 'pattern:high-entropy string':
            f['refuse_reason'] = _ENCODED_REASON


# The quotes are looked for first, then the name in front of them: a search that starts at
# each word is slow in a file of encoded data.
_NAMED_BLOCK_RE = re.compile(
    r'(?P<q>"""|\'\'\')'
    r'(?=(?P<text>\\?\s{0,256}(?P<val>[^\s"\'`]{1,4096})\\?\s{0,256})(?P=q))'
)
_BLOCK_NAME_RE = re.compile(r'(?P<var>[\w.\-]{1,128})["\']?\s*(?::=|[:=])\s*[A-Za-z]{0,2}\Z')


def _scan_named_blocks(
    filepath: str,
    lines: list[str],
    full_text: str,
    findings: list[Finding],
    config: Config | None,
    allowlist: AllowList | None,
    line_offset: int,
    only_lines: set[int] | None,
) -> None:
    """Find a value that stands alone on its line in triple quotes under a credential
    name. The line passes see the name and the value on different lines."""
    if '"""' not in full_text and "'''" not in full_text:
        return
    taken = {f['line'] for f in findings}
    pos, lineno = 0, 1
    for m in _NAMED_BLOCK_RE.finditer(full_text):
        if '\n' not in m['text']:
            continue
        name = _BLOCK_NAME_RE.search(full_text, max(0, m.start() - 200), m.start())
        if name is None or CRED_VAR_PATTERNS.search(name['var']) is None:
            continue
        lineno += full_text.count('\n', pos, m.start('val'))
        pos = m.start('val')
        text = lines[lineno - 1].rstrip()
        number = lineno + line_offset
        if (
            (only_lines is not None and number not in only_lines)
            or has_inline_suppression(text)
            or DYNAMIC_LOOKUP_RE.search(text)
            or number in taken
        ):
            continue
        # Judged as the same value in plain quotes is.
        line = f'{name["var"]} = "{m["val"]}"'
        for f in scan_line(number, line, filepath, config=config, allowlist=allowlist):
            f['raw'] = text
            findings.append(f)
            taken.add(number)


def _scan_multiline_strings(
    filepath: str,
    lines: list[str],
    existing_findings: list[Finding],
    config: Config | None,
    allowlist: AllowList | None,
    line_offset: int = 0,
    skip_lines: set[int] | None = None,
    logged_allowlist_lines: set[int] | None = None,
    only_lines: set[int] | None = None,
) -> None:
    """Detect credentials inside triple-quoted strings and JS template literals.
    This is a best-effort heuristic: it concatenates the contents of multi-line
    string blocks and runs the value-pattern scan on the combined text. With
    *only_lines* (the lines a commit adds), a value counts on those lines alone.
    """
    full_text = ''.join(lines)
    _scan_named_blocks(
        filepath, lines, full_text, existing_findings, config, allowlist, line_offset, only_lines
    )

    # A value already reported (by the line scan, for a token on a normal line
    # inside the block, or by another rule here) is not reported again at the
    # block's opening line, where the redactor would not find it and would
    # count it as failed. That holds only when the sweep clears the block's
    # copy; otherwise the block finding is kept, as before.
    # A part cut out of a URL is replaced on its own line only, so it does not
    # cover a copy in a block elsewhere.
    covered = {
        f['full_value'] for f in existing_findings if f['full_value'] and not f.get('no_sweep')
    }
    taken: dict[str, set[int]] = {}
    line_existing: dict[int, list[str]] = {}
    for f in existing_findings:
        taken.setdefault(f['full_value'], set()).add(f['line'])
        if f['full_value']:
            line_existing.setdefault(f['line'], []).append(f['full_value'])
    ent_threshold = config.entropy_threshold if config else ENTROPY_DEFAULT
    min_len = config.min_value_length if config else MIN_LEN_DEFAULT
    extra_safe = config.extra_safe_values if config else None
    safe_set = SAFE_VALUES | extra_safe if extra_safe else SAFE_VALUES

    # Find triple-quote blocks (Python) and template literal blocks (JS/TS)
    delimiters = [('"""', '"""'), ("'''", "'''"), ('`', '`')]

    # Values found in blocks, in scan order, with the copies of each:
    # (block, opening line, rule label, severity, value, copies). Findings are
    # made after every block is read, so whether a copy in a hash field counts
    # does not depend on the order of the blocks.
    found: list[tuple[str, int, str, str, str, list[tuple[int, bool, str]]]] = []

    for open_delim, close_delim in delimiters:
        if open_delim == '`':
            aware_spans = _find_backtick_blocks(full_text, filepath)
            naive_spans = _find_delim_blocks(full_text, '`', '`')
            spans = sorted(set(aware_spans) | set(naive_spans))
        else:
            spans = _find_delim_blocks(full_text, open_delim, close_delim)
        warned_openings: set[int] = set()
        cur_pos = 0
        cur_lineno = 1 + line_offset
        line_start = 0
        for idx, end_idx in spans:
            cur_lineno += full_text.count('\n', cur_pos, idx)
            line_start = max(line_start, full_text.rfind('\n', cur_pos, idx) + 1)
            cur_pos = idx
            block_lineno = cur_lineno
            block = full_text[idx + len(open_delim) : end_idx]
            if len(block) > _MAX_BLOCK_SIZE:
                if idx not in warned_openings:
                    warned_openings.add(idx)
                    logger.warning(
                        '%s:%d: multiline string longer than %d chars; '
                        'content past that limit was not scanned',
                        filepath,
                        block_lineno,
                        _MAX_BLOCK_SIZE,
                    )
                # Do not cut a value in two: go on to the next separator, a bounded way.
                cut = _BLOCK_CUT_RE.search(block, _MAX_BLOCK_SIZE, _MAX_BLOCK_SIZE + 4096)
                block = block[: cut.start() if cut else _MAX_BLOCK_SIZE]

            prefix = _Prefix(full_text, line_start, idx + len(open_delim))
            _scan_block_patterns(
                block,
                block_lineno=block_lineno,
                prefix=prefix,
                filepath=filepath,
                config=config,
                allowlist=allowlist,
                ent_threshold=ent_threshold,
                min_len=min_len,
                safe_set=safe_set,
                found=found,
            )

    # A value is a secret when some copy of it is outside a hash field, in any
    # block, or when the line scan reported it.
    secrets = covered | {v for *_rest, v, copies in found if not all(h for _ln, h, _t in copies)}
    # Blocks with a copy outside a hash field go first, so a value is reported
    # at such a copy, and a hash field copy elsewhere is reported on its own.
    found.sort(key=lambda c: all(h for _ln, h, _t in c[5]))
    logged_lines = logged_allowlist_lines if logged_allowlist_lines is not None else set()
    in_runs: set[int] = set()  # lines of the encoded blocks reported so far
    raws: dict[int, str] = {}  # one copy of a line for all findings on it
    for block, block_lineno, label, severity, val, copies in found:
        if val not in secrets:
            continue  # only in hash fields (SR-21)
        if val in covered and not _sweep_leaves_a_copy(
            val, block, lines[block_lineno - 1 - line_offset]
        ):
            continue  # reported already, and the sweep clears this copy
        # The value is reported at the line of its first copy, so the redactor
        # finds it there (one past the per-line cap is seen only here); the
        # sweep clears the other copies. A copy in a hash field is kept by the
        # sweep, so it is reported at its own line too. A line that already
        # has a finding of the value, that a file:line entry names, or that
        # carries an inline ignore marker is skipped.
        first = True
        for lineno, hashed, text in copies:
            # Lines after an ignored key header can be the key's own body, but only
            # in a string that holds the header, and only for the generic rules.
            if (
                skip_lines
                and lineno in skip_lines
                and label in _HEURISTIC_VALUE_LABELS
                and '-----BEGIN' in block
            ):
                continue
            if lineno in taken.setdefault(val, set()):
                continue
            if only_lines is not None and lineno not in only_lines:
                continue
            line_text = lines[lineno - 1 - line_offset]
            known = line_existing.setdefault(lineno, [])
            if _overlaps_line_finding(val, label, line_text, known):
                if label == 'connection string':
                    accept = _make_accept_part(
                        ent_threshold=ent_threshold,
                        min_len=min_len,
                        filepath=filepath,
                        lineno=lineno,
                        allowlist=allowlist,
                        safe_set=safe_set,
                    )
                    parts = _comment_url_parts(val, line_text, known, filepath, lineno, accept)
                    existing_findings += parts
                    known += [p['full_value'] for p in parts]
                continue
            if lineno != block_lineno:
                if allowlist and allowlist.is_line_suppressed(filepath, lineno):
                    _log_allowlist_suppression(filepath, lineno, 'file:line', logged_lines)
                    continue
                if has_inline_suppression(text):
                    continue
            if not (first or hashed):
                continue
            first = False
            refuse: str | None = ''
            if label in _HEURISTIC_VALUE_LABELS:
                at_lines = {ln - 1 - line_offset for ln, _h, _t in copies}
                refuse = _no_rewrite_reason(
                    val,
                    lineno - 1 - line_offset,
                    at_lines,
                    lines,
                    in_runs,
                    opening=lineno == block_lineno,
                )
            if refuse is None:
                continue
            covered.add(val)
            taken[val].add(lineno)
            if lineno not in raws:
                raws[lineno] = lines[lineno - 1 - line_offset].rstrip()
            raw = val.replace('\n', '\\n') if '\n' in val else raws[lineno]
            existing_findings.append(
                _make_finding(
                    filepath,
                    lineno,
                    type=f'multiline:{label}',
                    severity=severity,
                    value=val,
                    raw=raw,
                )
            )
            if refuse:
                existing_findings[-1]['refuse_reason'] = refuse
    _refuse_encoded_lines(existing_findings, {i + 1 + line_offset for i in in_runs})


def should_scan_file(
    filename: str,
    extra_extensions: set[str] | None = None,
) -> bool:
    """Return True if the filename's extension (or name) is in the scan list."""
    p = Path(filename)
    suffix = p.suffix.lower() or p.name.lower()

    extensions = SCAN_EXTENSIONS | extra_extensions if extra_extensions else SCAN_EXTENSIONS
    if suffix in extensions:
        return True

    # M1: extensionless private-key files (id_rsa, id_ed25519, ...)
    if p.name.lower() in KEY_FILENAMES:
        return True

    # .env.* variants: .env.local, .env.staging, .env.production
    name_lower = p.name.lower()
    if name_lower == '.env' or name_lower == 'env':
        return True
    return name_lower.startswith(('.env.', '.env-'))

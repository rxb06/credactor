"""
Finding ``name=value`` pairs inside quoted text.

The assignment pass takes ``password = "x"`` and steps over any other quoted value, so
the password in ``dsn = "host=h password=x"`` needs a look inside the text. This module
only says where such values are. Whether one is a secret is decided in ``scanner``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from .patterns import CRED_VAR_PATTERNS


class QuotedText(NamedTuple):
    """The text between two quotes, in [start:end] of the line. *name_end* is where the
    name it is assigned to ends, or -1 when it is not assigned to one."""

    start: int
    end: int
    quote: str
    name_end: int


class TextValue(NamedTuple):
    """The value of a credential name in a quoted text, in [start:end] of the line.
    *loose* says that spaces stand around the sign between them, as in a sentence."""

    var: str
    start: int
    end: int
    loose: bool


_QUOTE_RE = re.compile(r'"""|\'\'\'|["\']')
_CLOSED_BY = {
    '"': re.compile(r'(?:[^"\\]|\\.)*+(?=")', re.DOTALL),
    "'": re.compile(r"(?:[^'\\]|\\.)*+(?=')", re.DOTALL),
    '"""': re.compile(r'(?:[^"\\]|\\.|"(?!""))*+(?=""")', re.DOTALL),
    "'''": re.compile(r"(?:[^'\\]|\\.|'(?!''))*+(?=''')", re.DOTALL),
}
_APOSTROPHE_RE = re.compile(r"\w'\w")
# An escaped sign, and a quote that is a text of its own: '"' and "'".
_NO_QUOTE_RE = re.compile(r"""\\.|'"'|"'\"""")
# The sign between a name and its text, which can have a prefix: r"x", @"x", $"x".
_ASSIGNED_RE = re.compile(r'(?:=>|[:=])(?=\s*[A-Za-z$@]{0,2}\Z)')
# What stands in front of a text that is an argument, an element or a default value.
_BEFORE_TEXT_RE = re.compile(r'(?:[,(\[{=:|?+>]|\b(?:or|else|return))\s*[A-Za-z$@]{0,2}\Z')
# How far back the sign in front of a text is looked for.
_SIGN_WINDOW = 256


def _closes(line: str, at: int, quote: str) -> bool:
    """Whether the quote at *at* closes a text, by the quotes in front of it."""
    before = _NO_QUOTE_RE.sub('', line[:at])
    if quote == "'":
        before = _APOSTROPHE_RE.sub('', before)
    return before.count(quote) % 2 == 1


def iter_quoted_texts(line: str, limit: int, *, every: bool) -> Iterator[QuotedText]:
    """Yield the quoted texts on *line* that open before *limit* and are assigned to a
    name. With *every*, those in the place of an argument, an element or a default
    value too. A text with no closing quote is left out."""
    pos = 0
    unclosed: set[str] = set()
    while (m := _QUOTE_RE.search(line, pos)) is not None and m.start() < limit:
        at, quote = m.span()[0], m.group()
        pos = at + 1
        before = line[max(0, at - _SIGN_WINDOW) : at]
        sign = _ASSIGNED_RE.search(before)
        if quote in unclosed or not (sign or (every and _BEFORE_TEXT_RE.search(before))):
            continue
        if _closes(line, at, quote[0]):
            continue
        text = _CLOSED_BY[quote].match(line, m.end())
        if text is None:
            unclosed.add(quote)
            continue
        pos = text.end() + len(quote)
        name_end = at - len(before) + sign.end() if sign else -1
        yield QuotedText(m.end(), text.end(), quote, name_end)


_NAME_RE = re.compile(
    r'(?<![\w.-])(?P<var>[\w.-]{1,128})(?:\\?["\']|&(?:quot|apos|#3[49]);)?'
    r'(?P<sign>\s*(?::=|=>|[:=])\s*)(?!=)'
)
_VALUE_QUOTE_RE = re.compile(r'\\?["\'`]|&(?:quot|apos|#3[49]);')
# The part of a URL that ends at a space or a semicolon. Its query is not read here.
_URL_RE = re.compile(r'[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s;"\']*')
# A sign that can end a value. All other text belongs to it.
_SIGN_RE = re.compile(r'[\s;,|&"\'`)\]}<\\]|[$#]?\{|\$\(')
# After a , | or & in a value: the end, a space, a name of its own, or a command.
_NEXT_PART_RE = re.compile(
    r"""[,|&]*(?:\s|\Z|["'({\[]|[\w.-]{1,64}\\?["']?\s*[=:]|(?:[a-z_]{3,}|\.{0,2}/[\w./-]+)(?=\s|\Z))"""
)
_ENTITY_RE = re.compile(r'&(?:#\w{1,7}|amp|lt|gt|quot|apos|nbsp);')
_NEXT_PARAMETER_RE = re.compile(r'&amp;[\w.-]{1,64}=')
_TAG_RE = re.compile(r'</[A-Za-z]|<(?:br|hr|li|p|td|th|tr|div|span)\b', re.IGNORECASE)
_OPENERS = {')': '(', ']': '[', '}': '{'}
_CLOSERS = {opener: closer for closer, opener in _OPENERS.items()}
# Signs written as JSON and Go write them: \u0026 is an &, the others end a value.
_ESCAPED_AND_RE = re.compile(r'\\(?:u00|x)26')
_ESCAPED_END_RE = re.compile(r'\\(?:[nrt"\']|(?:u00|x)(?:[01][0-9A-Fa-f]|2[027]|3[BCEbce]))')
_ESCAPE_BEFORE_NAME_RE = re.compile(r'(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[nrt])(?=\w)')
# What a template or a command inserts: {name}, ${name}, #{name} and $(cmd).
# A { alone is not enough, since a password can hold one: a name comes first, and then
# the end, a call, a format or an operator.
_FIELD_START_RE = re.compile(
    r'(?P<command>\$\()|[$#]?\{\s*+[\w.@$-]*(?:(?P<call>[(\[])|(?=\s*\})|(?=\{)|![rsa]\b'
    r'|:?[-?=+:|](?=[^\s"\'}]{0,512}\})|\s+(?:\||(?:or|and|if)\s))'
)
_MAX_FIELD_LEN = 512
FIELD_RE = re.compile(r'[$#]?\{|\$\(')
# The most fields of one value that are looked at.
MAX_FIELDS = 64
_BRACKETS = {'{': re.compile(r'[{}]'), '(': re.compile(r'[()]'), '[': re.compile(r'[\[\]]')}
# A { that can open a field: a name, a bracket or a space follows, or $ or # stands in
# front of it.
_OPEN_FIELD_RE = re.compile(r'[$#]\{|\$\(|\{(?=[A-Za-z_$(\[\s])')
_CALL_START_RE = re.compile(r'[\w.$:>-]*[(\[]')


def field_end(line: str, at: int, hi: int) -> int:
    """Where the field that a template or a command inserts at *at* ends, with the
    brackets inside it, or -1 when none starts there or it does not end before *hi*."""
    m = _FIELD_START_RE.match(line, at, hi)
    if m is None:
        return -1
    stop = min(hi, at + _MAX_FIELD_LEN)
    if m['command']:
        return _bracket_end(line, m.end() - 1, stop)
    if m['call'] and _bracket_end(line, m.end() - 1, stop) < 0:
        return -1
    return _bracket_end(line, line.index('{', at), stop)


def _bracket_end(line: str, at: int, stop: int) -> int:
    """Where the bracket at *at* is closed, or -1 when that is not before *stop*."""
    opener = line[at]
    if line.find(_CLOSERS[opener], at, stop) < 0:
        return -1
    depth = 0
    for m in _BRACKETS[opener].finditer(line, at, stop):
        depth += 1 if m.group() == opener else -1
        if not depth:
            return m.end()
    return -1


def ends_in_field(line: str, start: int, end: int) -> bool:
    """Whether a field starts in the value [start:end] of *line* and is not closed in it.
    A quote or a space in the field ended the value, and the rest of it is code. A
    password with such a bracket is not told from that, and is left as well, but a { alone
    has to be closed on the line or start a call."""
    if line.count('`', start, end) % 2 and line.find('`', end) >= 0:
        return True
    pos = start
    for _ in range(MAX_FIELDS):
        m = _OPEN_FIELD_RE.search(line, pos, end)
        if m is None:
            return False
        pos = _bracket_end(line, m.end() - 1, end)
        if pos < 0:
            return (
                m.group() != '{'
                or line.find('}', end) >= 0
                or _CALL_START_RE.match(line, m.end()) is not None
            )
    return True


def _value_end(
    line: str, lo: int, start: int, hi: int, fields: dict[int, int], stop: int | None = None
) -> int:
    """Where the unquoted value at *start* ends, in the text [lo:hi] of *line*. It ends
    at a space and at a semicolon. A comma, a quote or a bracket ends it when the text
    goes on with something else, or when it closes what was opened before the value.
    *fields* keeps the ends of the fields, which other values of the text read again.
    With *stop*, nothing behind it is read."""
    stop = hi if stop is None else stop
    pos = start
    outer: dict[str, bool] = {}  # whether a bracket is open in front of the value
    inner: dict[str, tuple[int, int]] = {}  # how many are open in it, up to where
    while (m := _SIGN_RE.search(line, pos, stop)) is not None:
        at, ch = m.start(), m.group()
        if ch[-1] in '{(':
            if at not in fields:
                fields[at] = max(field_end(line, at, hi), at + 1)
            pos = fields[at]
            continue
        pos = at + 1
        if ch.isspace() or ch == ';':
            return at
        if ch in ',|&':
            if _NEXT_PARAMETER_RE.match(line, at, hi):
                return at
            if ch == '&' and (entity := _ENTITY_RE.match(line, at, hi)):
                pos = entity.end()
            elif line.startswith(('&&', '||'), at) or _NEXT_PART_RE.match(line, at + 1, hi):
                return at
            while ch == ',' and line.startswith(',', pos, hi):
                pos += 1  # the text behind the last of them is the same
        elif ch == '\\':
            if escaped := _ESCAPED_AND_RE.match(line, at, hi):
                if _NEXT_PART_RE.match(line, escaped.end(), hi):
                    return at
                pos = escaped.end()
                continue
            if _ESCAPED_END_RE.match(line, at, hi):
                return at
            pos += 1
        elif ch == '<':
            if _TAG_RE.match(line, at, hi):
                return at
        elif ch in _OPENERS:
            opener = _OPENERS[ch]
            if ch not in outer:
                outer[ch] = line.count(opener, lo, start) > line.count(ch, lo, start)
            seen, is_open = inner.get(ch, (start, 0))
            is_open += line.count(opener, seen, at) - line.count(ch, seen, at)
            inner[ch] = (at, is_open)
            if is_open <= 0 and outer[ch]:
                return at
        elif line.count(ch, lo, start) % 2 == 1:
            return at
    return stop


# What follows the name in ${NAME:-default}, and in ${NAME:+text} and ${NAME:?message},
# whose text is no value of NAME.
_DEFAULT_RE = re.compile(r':[-=]')
_NO_DEFAULT_RE = re.compile(r':?[+?]')


def iter_text_values(line: str, text: QuotedText, limit: int) -> Iterator[TextValue]:
    """Yield the values of credential names in *text*, from names before *limit*."""
    lo, hi = text.start, text.end
    urls = [m.span() for m in _URL_RE.finditer(line, lo, hi)]
    fields: dict[int, int] = {}
    pos = lo
    while (m := _NAME_RE.search(line, pos, hi)) is not None and m.start() < limit:
        start = m.end()
        pos = max(start, m.end('var') + 1)
        while urls and urls[0][1] <= m.start():
            urls.pop(0)
        if urls and urls[0][0] <= m.start():
            pos = m.end('var')
            continue
        var = m.group('var').lstrip('-.')
        if line[m.start() - 1 : m.start()] == '\\':
            var = _ESCAPE_BEFORE_NAME_RE.sub('', var, count=1)
        if CRED_VAR_PATTERNS.search(var) is None:
            continue
        in_variable = line.startswith('${', m.start() - 2)
        if in_variable and _NO_DEFAULT_RE.match(line, m.end('var')):
            continue
        is_default = in_variable and _DEFAULT_RE.match(line, m.end('var')) is not None
        if is_default:
            start = m.end('var') + 2
        loose = m.group('sign') != m.group('sign').strip()
        quote = _VALUE_QUOTE_RE.match(line, start, hi)
        if quote is not None:
            # {"password": "x"} in single quotes, or with each quote written as \" or &quot;.
            loose = False
            start = quote.end()
            end = line.find(quote.group(), start, hi)
            if end < 0:
                end = _value_end(line, lo, start, hi, fields)
        else:
            # Defaults can be nested, and each of them is read: one with a further ${ in it
            # is not longer than a field.
            near = min(hi, start + _MAX_FIELD_LEN)
            nested = is_default and line.find('${', start, near) >= 0
            end = _value_end(line, lo, start, hi, fields, near if nested else hi)
        if is_default and line[end : end + 1] != '}':
            continue  # a { in the default hides where it ends
        if end > start:
            yield TextValue(var, start, end, loose)
            pos = start

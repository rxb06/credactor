"""
Which string literals of a source file can be replaced by an expression.

Env mode writes a lookup such as ``os.environ["X"]`` in place of a quoted secret.
That works only where the language takes an expression. This module reads the whole
file and names the literals that stand in such a place. Python is read by its own
parser. The other languages, and Python that does not parse here, are read token by
token, and a literal counts only when the text around it is known to be fine.
"""

from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Collection
from itertools import accumulate
from pathlib import Path

_LANGUAGES = {
    '.py': 'py',
    '.js': 'js',
    '.jsx': 'js',
    '.ts': 'js',
    '.tsx': 'js',
    '.rb': 'rb',
    '.go': 'go',
    '.java': 'java',
    '.kt': 'kt',
    '.php': 'php',
}
_MAX_CHARS = 2_000_000  # reading a longer file takes seconds, so nothing is named in it

Spans = dict[int, list[tuple[int, int]]]


def expression_spots(lines: list[str], filepath: str, values: Collection[str]) -> Spans:
    """The literals on *lines* that hold exactly one of *values* and that an expression
    may replace: their start and end on the line, quotes included, by line index."""
    ext = Path(filepath).suffix.lower()
    lang = _LANGUAGES.get(ext)
    if lang is None or sum(map(len, lines)) > _MAX_CHARS:
        return {}
    text = ''.join(lines)
    found = _python_spots(text, lines) if lang == 'py' else None
    if found is None:
        starts = [0, *accumulate(map(len, lines))]
        reader = _Reader(text, lang, jsx=ext != '.ts', typed=ext in ('.ts', '.tsx'))
        found = _by_line(reader.read(), starts)
    spots: Spans = {}
    for idx, start, end in found:
        literal = lines[idx][start:end]
        # A word right before the quote is a string prefix (b"...") or would run
        # into the expression (return"...").
        glued = start > 0 and (lines[idx][start - 1].isalnum() or lines[idx][start - 1] == '_')
        if literal[:1] in ('"', "'") and literal[1:-1] in values and not glued:
            spots.setdefault(idx, []).append((start, end))
    return {idx: sorted(spans) for idx, spans in spots.items()}


def _by_line(spans: list[tuple[int, int]], starts: list[int]) -> list[tuple[int, int, int]]:
    """*spans* of the text, in order, as line index, start and end on that line."""
    found = []
    idx = 0
    for start, end in sorted(spans):
        while starts[idx + 1] <= start:
            idx += 1
        if end <= starts[idx + 1]:
            found.append((idx, start - starts[idx], end - starts[idx]))
    return found


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------
def _python_spots(text: str, lines: list[str]) -> list[tuple[int, int, int]] | None:
    """The string constants an expression may replace, or None when *text* does
    not parse. Each is one node, so its text is one quoted string only when no
    other literal is joined to it."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            tree = ast.parse(text)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None
    found = []
    todo: list[ast.AST] = [tree]
    while todo:
        node = todo.pop()
        if not isinstance(node, ast.Constant):
            todo += _expression_children(node)
        elif isinstance(node.value, str) and node.lineno == node.end_lineno:
            line = lines[node.lineno - 1]
            start, end = node.col_offset, node.end_col_offset or 0
            if not line.isascii():
                # The parser counts bytes.
                raw = line.encode('utf-8')
                start, end = (len(raw[:n].decode('utf-8', 'ignore')) for n in (start, end))
            found.append((node.lineno - 1, start, end))
    return found


def _expression_children(node: ast.AST) -> list[ast.AST]:
    """The children of *node* without those where a string must stay a literal or
    means something else: text of an f-string, a match pattern, a type annotation,
    Literal["..."] and a string that is a statement (a docstring)."""
    if type(node).__name__ in ('JoinedStr', 'TemplateStr'):
        return []
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
        return []
    skip: list[ast.AST | None] = []
    if isinstance(node, ast.match_case):
        skip = [node.pattern]
    elif isinstance(node, ast.AnnAssign | ast.arg):
        skip = [node.annotation]
    elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        skip = [node.returns]
    elif isinstance(node, ast.Subscript):
        of = node.value
        if 'Literal' in (getattr(of, 'id', ''), getattr(of, 'attr', '')):
            skip = [node.slice]
    return [child for child in ast.iter_child_nodes(node) if child not in skip]


# ---------------------------------------------------------------------------
# The other languages
# ---------------------------------------------------------------------------
_C_COMMENT = r'//[^\r\n]*|/\*.*?(?:\*/|\Z)'
_COMMENT = {
    'js': _C_COMMENT,
    'go': _C_COMMENT,
    'java': _C_COMMENT,
    'kt': _C_COMMENT,
    'php': r'(?://|\#(?!\[))(?:(?!\?>)[^\r\n])*|/\*.*?(?:\*/|\Z)',
    'rb': r'\#[^\r\n]*|^=begin\b.*?(?:^=end\b[^\r\n]*|\Z)|^__END__[ \t]*(?=[\r\n]|\Z).*',
    'py': r'\#[^\r\n]*',
}
_OPERATORS = (
    r'<<<|===|!==|\*\*=|\?\?=|\|\|=|&&=|\.\.\.|<=>|=>|->|:=|==|!=|<=|>=|=~|\+\+|--|\+=|-=|\.=|'
    r'\?\?|\|\||&&|\?\.|\?:|::|<-|<<|.'
)
_WORD = {'rb': r'[@$]{0,2}\w+(?:[?!](?!=))?|\$[^\w\s]', 'py': r'\w+'}
# Quotes whose string can span lines.
_MULTILINE_QUOTES = {'js': '`', 'go': '`', 'rb': '"\'`', 'php': '"\'`'}


def _token_re(lang: str) -> re.Pattern[str]:
    quote = r'["\'`]' if lang in _MULTILINE_QUOTES else r'["\']'
    word = _WORD.get(lang, r'[$\w]+')
    return re.compile(
        rf'(?P<newline>\r\n|\r|\n)|(?P<space>[^\S\r\n]+|\\(?:\r\n|\r|\n)|{_COMMENT[lang]})'
        rf'|(?P<quote>"""|\'\'\'|{quote})|(?P<word>{word})'
        rf'|(?P<op>{_OPERATORS})',
        re.DOTALL | re.MULTILINE,
    )


_TOKEN_RE = {lang: _token_re(lang) for lang in _COMMENT}
# What starts code inside a string, by language and quote.
_INSERT = {
    ('js', '`'): r'\$\{',
    ('kt', '"'): r'\$\{',
    ('kt', '"""'): r'\$\{',
    ('rb', '"'): r'\#\{',
    ('rb', '`'): r'\#\{',
    ('php', '"'): r'\{(?=\$)',
}
_CLOSER = {'(': ')', '[': ']', '{': '}'}
_PERCENT_RE = re.compile(r'%[qQwWiIrsx]?([^\w\s])')
_RUBY_HEREDOC_RE = re.compile(
    r'<<(?:[~-]?(["\'`])([^\r\n]+?)\1|[~-](\w+)|([A-Z_][A-Z0-9_]*)\b|([A-Za-z_]\w*))'
)
_PHP_HEREDOC_RE = re.compile(r'<<<[ \t]*(["\']?)(\w+)\1[ \t]*(?=[\r\n])')
_REGEX_RE = re.compile(r'/(?![/*])(?:[^\\/\[\r\n]|\\.|\[(?:[^\]\\\r\n]|\\.)*\])+/\w*')
_RUBY_REGEX_RE = re.compile(r'/(?:[^\\/]|\\.)*/\w*', re.DOTALL)
_LINE_END_RE = re.compile(r'[\r\n]')
_JSX_TAG_RE = re.compile(r'<(?:>|[A-Za-z_$][\w$.:-]*(?!\s*,|\s+extends\b)(?=[\s/>{]))')
_PHP_TAG_RE = re.compile(r'<\?(?!xml)(?:php\b|=)?')


def _set(words: str) -> frozenset[str]:
    return frozenset(words.split())


# Words after which a value stands. Any other word before a literal means that the
# literal is something else, such as the tag of a Go struct field.
_VALUE_WORDS = _set(
    'and await do echo elif else elsif if in not of or print return then to unless until '
    'when while yield'
)
# Words that do not end an expression, so the next line still belongs to them.
_OPEN_WORDS = _VALUE_WORDS | _set(
    'as case const default export extends from import new require throw type typeof'
)
# The other words are common names in these languages.
_OPEN_WORDS_OF = {
    'go': _set('case const import type var'),
    'kt': _set('as do else if in is throw when while'),
}
_VALUE_OPS = _set(
    '( [ { , ; = := += .= ||= &&= ??= => -> == === != !== + ! ? ?? ?: || && : . << <-'
)
_TYPE_OPS = _set('| & . < > [ ] { } ( ) ? :')
_TYPE_ARGUMENT_OPS = _TYPE_OPS | _set(', = => ?: ... -')
_OBJECT_WORDS = _set('return default yield await in of typeof')
_MODIFIERS = _set('public private protected var static readonly')
_MAX_UNWIND = 50  # how far back a bracket is looked for


class _Frame:
    """An open bracket, tag or piece of code in a string, and the statement read in it.
    In a *fixed* frame every string has to stay a literal."""

    def __init__(self, closer: str, kind: str, fixed: bool) -> None:
        self.closer = closer
        self.kind = kind  # 'block', 'object', 'list', 'tag', 'text' or 'insert'
        self.fixed = fixed
        self.string: tuple[int, str] | None = None  # the string that goes on after it
        self.new_statement()

    def new_statement(self) -> None:
        self.words: list[str] = []  # up to the first '='
        self.assigned = False
        self.ternaries = 0
        self.in_type = False
        self.returns = False  # the type is what a function returns
        self.angles = 0  # open '<' of type arguments, in TypeScript
        self.annotation = False


class _Reader:
    def __init__(self, text: str, lang: str, *, jsx: bool, typed: bool) -> None:
        self.text = text
        self.lang = lang
        self.jsx = jsx and lang == 'js'
        self.typed = typed
        self.frames = [_Frame('', 'block', False)]
        self.prev = ''  # the last token: an operator, 'word', 'string' or '' at a start
        self.prev_word = ''
        self.type_colon = False
        self.new_line = False
        self.heredocs: list[str] = []
        self.line_texts: frozenset[str] | None = None
        self.no_regex_before = 0
        self.waiting: tuple[int, int, str] | None = None  # a literal whose next token is unread
        self.allowed = False  # whether the last string stands where an expression may
        self.found: list[tuple[int, int, str]] = []
        self.fixed_names: set[str] = set()
        self.uses: dict[str, set[str]] = {}  # the names in the value of each Java name
        self.lost = False

    def read(self) -> list[tuple[int, int]]:
        """The spans of the literals that can go, none when the text was not read right."""
        pos = 0
        if self.lang == 'php' and ('<?' in self.text or self.text.lstrip()[:1] == '<'):
            pos = self._php_code(0)
        token_re = _TOKEN_RE[self.lang]
        while pos < len(self.text) and not self.lost:
            if self.frames[-1].kind == 'text':
                pos = self._jsx_text(pos)
                continue
            m = token_re.match(self.text, pos)
            if m is None:
                pos += 1
            elif m.lastgroup == 'space':
                pos = m.end()
            elif m.lastgroup == 'newline':
                self.new_line = True
                pos = self._skip_heredocs(m.end())
            elif m.lastgroup == 'quote':
                pos = self._string(pos, m.group())
            elif m.lastgroup == 'word':
                self._word(m.group())
                pos = m.end()
            else:
                pos = self._special(pos) or self._operator(m.group(), m.end())
        self._next_token('')
        if self.lost or any(f.string or f.kind == 'text' for f in self.frames):
            return []
        # A constant that a constant is made of has to stay one too.
        todo = list(self.fixed_names)
        while todo:
            more = self.uses.pop(todo.pop(), set()) - self.fixed_names
            self.fixed_names |= more
            todo += more
        return [(s, e) for s, e, name in self.found if name not in self.fixed_names]

    def _name_assigned(self) -> str:
        """The name that the value being read goes to, also from inside brackets."""
        for frame in self.frames[:-_MAX_UNWIND:-1]:
            if frame.assigned and frame.words:
                return frame.words[-1]
            if frame.kind == 'block':
                break
        return ''

    # -- strings -----------------------------------------------------------
    def _string(self, pos: int, quote: str) -> int:
        """Read the string that *quote* opens at *pos*."""
        if quote == "'''" and self.lang != 'py':
            quote = "'"
        if quote == '"""' and self.lang not in ('py', 'java', 'kt'):
            quote = '"'
        tag = self.frames[-1].kind == 'tag'
        if len(quote) == 1 and not tag and quote not in _MULTILINE_QUOTES.get(self.lang, ''):
            line_end = re.compile(rf'(?:[^{quote}\\\r\n]|\\(?:\r\n|.))*{quote}?', re.DOTALL)
            m = line_end.match(self.text, pos + 1)
            end = m.end() if m else pos + 1
            insert = _INSERT.get((self.lang, quote))
            if insert is None or not re.search(insert, self.text[pos:end]):
                self._string_token(pos, end)
                return end
        self._string_token(pos, pos)
        return self._rest_of_string(pos, pos + len(quote), quote)

    def _rest_of_string(self, start: int, pos: int, quote: str) -> int:
        """Go on with the string opened at *start*, from *pos* to its end or to the
        code inserted in it."""
        insert = _INSERT.get((self.lang, quote), r'(?!)')
        raw = self.frames[-1].kind == 'tag' or (self.lang, quote) in (('go', '`'), ('kt', '"""'))
        escape = r'(?!)' if raw else r'\\.'
        m = re.compile(rf'{escape}|(?P<end>{quote})|(?P<code>{insert})', re.DOTALL)
        for sign in m.finditer(self.text, pos):
            if sign['code']:
                frame = _Frame('}', 'insert', True)
                frame.string = (start, quote)
                self.frames.append(frame)
                self.prev = ''
                return sign.end()
            if sign['end']:
                if pos == start + len(quote):  # one piece, with no code in it
                    self._offer(start, sign.end())
                self.prev = 'string'
                return sign.end()
        self.lost = True
        return len(self.text)

    def _string_token(self, start: int, end: int) -> None:
        """Take in a string. Whether it can go is settled by the token after it."""
        if self.new_line and self.prev != 'string':
            self._maybe_new_statement('string')
        allowed = self._value_may_stand(start)
        self._next_token('string')
        self.allowed = allowed
        self.prev = 'string'
        self.new_line = False
        if end > start:
            self._offer(start, end)

    def _offer(self, start: int, end: int) -> None:
        if self.allowed:
            self.waiting = (start, end, self._name_assigned())

    def _value_may_stand(self, start: int) -> bool:
        """Whether an expression may stand where the literal at *start* does, by what
        comes before it."""
        frame = self.frames[-1]
        before = self.text[start - 1 : start]
        if self._is_fixed(frame):
            return False
        if self.prev == '':
            return True
        if self.prev == 'word':
            if self.lang == 'rb':
                return self.prev_word != 'in'
            return self.prev_word in _VALUE_WORDS or (
                self.lang == 'js' and self.prev_word in ('default', 'throw')
            )
        if self.prev in (')', '}'):
            return self.lang != 'go'
        if self.prev == ':' and self.lang == 'js':
            return not self.type_colon
        if self.lang == 'rb' and before in (':', '?'):
            # :"x" is a symbol and ?E a character.
            return (
                before == ':' and re.match(r'[\w"\']', self.text[start - 2 : start - 1]) is not None
            )
        return self.prev in _VALUE_OPS

    def _is_fixed(self, frame: _Frame) -> bool:
        """Whether the statement that is being read takes literals only."""
        words = frame.words
        if frame.fixed or frame.in_type or frame.angles:
            return True
        if not words:
            return False
        first = words[0]
        if first == 'case' and not (frame.assigned and len(words) == 1):
            return self.lang != 'rb'
        if self.lang == 'js':
            if frame.kind not in ('block', 'insert'):
                return False
            return first == 'import' or (first == 'type' and len(words) > 1 and frame.assigned)
        if self.lang == 'go':
            return first in ('const', 'import')
        if self.lang == 'kt':
            return 'const' in words or 'annotation' in words
        if self.lang == 'rb':
            return 'in' in words and first != 'for'
        if self.lang == 'php':
            declared = not _MODIFIERS.isdisjoint(words) and 'function' not in words
            return 'const' in words or (frame.assigned and declared)
        return False

    # -- the other tokens --------------------------------------------------
    def _next_token(self, token: str) -> None:
        """Settle the literal that waits for the token after it."""
        if self.waiting is None:
            return
        start, end, name = self.waiting
        self.waiting = None
        if token == 'string':
            return
        if token == ':' and self.lang in ('js', 'rb') and not self.frames[-1].ternaries:
            return  # the key of an object
        if self.lang == 'js' and token in ('(', '=', '|', '&', 'as', '?:', '!'):
            return  # a method, a field, a type
        self.found.append((start, end, name))

    def _operand_before(self) -> bool:
        if self.prev == 'word':
            return self.prev_word not in _OPEN_WORDS_OF.get(self.lang, _OPEN_WORDS)
        return self.prev in ('string', ')', ']', '}', '++', '--', '<>')

    def _maybe_new_statement(self, token: str) -> None:
        """Start a new statement when the line break before *token* ends the last one."""
        if (
            self.lang not in ('java', 'php')
            and self.frames[-1].kind in ('block', 'insert')
            and (
                token in ('word', 'string', '@')
                or (token == '{' and self.prev == '}')
                # import x from "x", and code that starts with a bracket below it.
                or (self.frames[-1].words[:1] == ['import'] and self.prev == 'string')
            )
            and (self._operand_before() or (self.prev == 'word' and self.prev_word == 'return'))
        ):
            self.frames[-1].new_statement()
            self.prev = ''

    def _word(self, word: str) -> None:
        if self.new_line:
            self._maybe_new_statement('word')
            self.new_line = False
        self._next_token(word)
        frame = self.frames[-1]
        if self.prev not in ('@', '.', ':', '<'):
            frame.annotation = False
        if not frame.assigned and len(frame.words) < 12:
            if frame.words in (['export'], ['declare'], ['default']):
                frame.words.clear()
            frame.words.append(word)
        if self.lang == 'js' and word in ('as', 'satisfies') and self._operand_before():
            frame.in_type = True
        if self.lang == 'java':
            if name := self._name_assigned():
                self.uses.setdefault(name, set()).add(word)
            if self._is_fixed(frame):
                self.fixed_names.add(word)
        elif self.lang == 'rb' and word == 'then':
            frame.new_statement()
        # A keyword after a dot is a name.
        self.prev_word = '' if self.prev in ('.', '?.') else word
        self.prev = 'word'

    def _special(self, pos: int) -> int | None:
        """Read a regex, heredoc, tag or other token that needs a look ahead, and
        return where it ends, or None when there is none at *pos*."""
        text = self.text
        ch = text[pos]
        value_before = self._operand_before() and not (ch == '/' and self.new_line)
        named = value_before and self.prev == 'word'
        if self.lang == 'rb' and named and text[pos - 1 : pos].isspace():
            # A method called without brackets: puts /x/
            value_before = text[pos + 1 : pos + 2].isspace() or text[pos + 1 : pos + 2] == '='
        if ch == '/' and self.lang in ('js', 'rb') and not value_before:
            if self.frames[-1].kind == 'tag' or pos < self.no_regex_before:
                return None
            if self.lang == 'rb' and self.prev == ':' and text[pos - 1] == ':':
                return None  # the symbol :/
            # Ruby's can span lines. After a word it may also be a division.
            spans_lines = self.lang == 'rb' and not self._operand_before()
            if m := (_RUBY_REGEX_RE if spans_lines else _REGEX_RE).match(text, pos):
                self._string_token(pos, pos)
                return m.end()
            # A division. The rest of the line is not tried again at each '/'.
            line_end = _LINE_END_RE.search(text, pos)
            self.no_regex_before = line_end.start() if line_end else len(text)
        elif ch == '%' and self.lang == 'rb' and not value_before:
            return self._percent_literal(pos)
        elif ch == '?' and self.lang == 'rb' and not value_before:
            if re.match(r'\?[^\w\s]', text[pos : pos + 2]):
                self._string_token(pos, pos)
                return pos + 2
        elif ch == '<':
            return self._angle(pos)
        elif self.lang == 'php' and text.startswith('?>', pos):
            self._operator(';', pos)
            return self._php_code(pos + 2)
        elif self.lang == 'php' and text.startswith('#[', pos):
            self._next_token('[')
            self.frames.append(_Frame(']', 'list', True))
            self.prev = '['
            return pos + 2
        return None

    def _angle(self, pos: int) -> int | None:
        """Read a heredoc or a JSX tag."""
        text = self.text
        if self.lang == 'php' and (m := _PHP_HEREDOC_RE.match(text, pos)):
            close = re.compile(rf'^[ \t]*{m[2]}\b', re.MULTILINE).search(text, m.end())
            self._string_token(pos, pos)
            self.lost = close is None
            return close.end() if close else len(text)
        if self.lang == 'rb' and (m := _RUBY_HEREDOC_RE.match(text, pos)):
            if m[4] and self._operand_before() and text[pos - 1 : pos] != ' ':
                return None
            glued = self._operand_before() and not text[pos - 1 : pos].isspace()
            if m[5] and (glued or m[5] not in self._line_texts()):
                return None  # list <<item
            if m[2] and m.group()[2] not in '~-' and m[2] not in self._line_texts():
                return None  # list <<"text"
            self._string_token(pos, pos)
            self.heredocs.append(m[2] or m[3] or m[4] or m[5])
            return m.end()
        if self.jsx and not self._operand_before() and (m := _JSX_TAG_RE.match(text, pos)):
            return self._open_tag(m)
        return None

    def _line_texts(self) -> frozenset[str]:
        """The text of each line. One of them is the end of a heredoc."""
        if self.line_texts is None:
            self.line_texts = frozenset(map(str.strip, re.split(r'[\r\n]+', self.text)))
        return self.line_texts

    def _open_tag(self, m: re.Match[str]) -> int:
        self._next_token('<')
        if m.group() == '<>':
            self.frames.append(_Frame('', 'text', True))
        else:
            self.frames.append(_Frame('>', 'tag', True))
        self.prev, self.prev_word, self.new_line = 'word', '', False
        return m.end()

    def _jsx_text(self, pos: int) -> int:
        """Skip the text between two tags up to the next tag, brace or the closing tag."""
        m = re.compile(r'[<{]').search(self.text, pos)
        if m is None:
            self.lost = True
            return len(self.text)
        pos = m.start()
        if m.group() == '{':
            self.frames.append(_Frame('}', 'object', False))
            self.prev = '{'
            return pos + 1
        if close := re.compile(r'</[^<>{}]*>').match(self.text, pos):
            self.frames.pop()
            self.prev = ')'
            return close.end()
        if tag := _JSX_TAG_RE.match(self.text, pos):
            return self._open_tag(tag)
        return pos + 1

    def _skip_heredocs(self, pos: int) -> int:
        for word in self.heredocs:
            close = re.compile(rf'^[ \t]*{re.escape(word)}[ \t]*(?=[\r\n]|\Z)', re.MULTILINE)
            m = close.search(self.text, pos)
            if m is None:
                self.lost = True
                return len(self.text)
            pos = m.end()
        self.heredocs.clear()
        return pos

    def _percent_literal(self, pos: int) -> int | None:
        m = _PERCENT_RE.match(self.text, pos)
        if m is None or m[1] == '=':
            return None
        opener = m[1]
        closer = {**_CLOSER, '<': '>'}.get(opener, opener)
        self._string_token(pos, pos)
        depth = 1
        signs = re.compile(rf'\\.|{re.escape(opener)}|{re.escape(closer)}', re.DOTALL)
        for sign in signs.finditer(self.text, m.end()):
            if sign.group() == closer:
                depth -= 1
                if not depth:
                    return sign.end()
            elif sign.group() == opener:
                depth += 1
        self.lost = True
        return len(self.text)

    def _php_code(self, pos: int) -> int:
        """Where the PHP code after the HTML at *pos* starts."""
        m = _PHP_TAG_RE.search(self.text, pos)
        return m.end() if m else len(self.text)

    def _operator(self, op: str, end: int) -> int:
        """Take in an operator or bracket and return where to read on."""
        if self.new_line:
            self._maybe_new_statement(op)
            self.new_line = False
        self._next_token(op)
        frame = self.frames[-1]
        if op in _CLOSER:
            self._open(op, frame)
        elif op in (')', ']', '}', '>'):
            return self._close(op, end)
        elif op == ',':
            frame.ternaries = 0
            frame.in_type = False
            if self.lang == 'java':
                frame.assigned = False  # String a = "b", c = "d"
        elif op == ';':
            frame.new_statement()
        elif op == '?':
            frame.ternaries += 1
        elif op in (':', '?:', '->', '=>'):
            self._colon(op, frame)
        elif op == '=':
            if self.lang == 'java' and self.prev == 'word' and frame.fixed:
                self.fixed_names.discard(self.prev_word)  # the name of an argument
            frame.assigned = True
            frame.in_type = False
        elif op == '::' and frame.words[-1:] == ['static']:
            frame.words.pop()
        elif op == '@':
            frame.annotation = self.lang in ('java', 'kt')
        elif op == '<' and self.typed:
            # Type arguments stand right behind a name, a comparison has a space.
            # Without a name before it, it opens a type assertion or a tag.
            glued = not self.text[end - 2 : end - 1].isspace()
            if frame.angles or frame.in_type or glued or not self._operand_before():
                frame.angles += 1
        elif op not in _TYPE_OPS:
            frame.in_type = False
        if frame.angles and op not in _TYPE_ARGUMENT_OPS:
            frame.angles = 0
        self.prev = op
        return end

    def _colon(self, op: str, frame: _Frame) -> None:
        """Take in a ':' or an arrow, which can end a case label or start a type."""
        self.type_colon = False
        if op == ':' and frame.ternaries:
            frame.ternaries -= 1
        elif frame.words[:1] in (['case'], ['default']) and not frame.assigned and op != '?:':
            frame.new_statement()
        elif self.lang == 'js' and (
            op == '?:' or (op == ':' and (frame.kind != 'object' or self.prev == ')'))
        ):
            self.type_colon = frame.in_type = True
            frame.returns = self.prev == ')'
        elif op == '->' or (op == '=>' and (frame.returns or not self.typed)):
            # The body of a function. In let f: () => T the type goes on.
            frame.in_type = frame.returns = False

    def _open(self, op: str, frame: _Frame) -> None:
        fixed = self._is_fixed(frame) or frame.annotation
        kind = 'list'
        word = self.prev_word if self.prev == 'word' else ''
        if op == '(':
            if self.lang == 'js' and word in ('require', 'import'):
                fixed = True
            if self.lang == 'php' and (
                (self.prev in ('word', '&') and self.prev_word in ('function', 'fn'))
                or frame.words[-2:-1] == ['function']
            ):
                fixed = True  # default values of parameters
            if self.lang == 'go' and word == 'len' and frame.closer == ']':
                fixed = True  # the length of an array type
        elif op == '[':
            fixed = fixed or (self.lang == 'py' and word == 'Literal')
        else:
            kind = 'block'
            fixed = frame.fixed
            if self.lang == 'rb':
                fixed = self._is_fixed(frame)
            elif self.lang == 'java' and word == 'default':
                fixed = True  # the default of an annotation element
            if self.lang == 'js':
                kind, fixed = self._js_brace(frame, word)
        frame.annotation = False
        self.frames.append(_Frame(_CLOSER[op], kind, fixed))

    def _js_brace(self, frame: _Frame, word: str) -> tuple[str, bool]:
        """The kind of a '{' in JavaScript and whether it takes literals only."""
        if frame.kind == 'tag':
            return 'object', False
        if frame.in_type and self.prev not in (':', '?:', '|', '&', '<', ',', '=>', 'word'):
            frame.in_type = False
        elif frame.in_type and self.prev == 'word':
            frame.in_type = word == 'as'
        if self._is_fixed(frame):
            return 'block', True
        if not frame.assigned and not {'interface', 'enum'}.isdisjoint(frame.words[:3]):
            return 'block', True
        if word in _OBJECT_WORDS or (self.prev == '{' and frame.kind == 'object'):
            return 'object', False
        if self.prev in ('', 'word', 'string', ';', '{', '}', ')', '=>', '>', '<>', ']'):
            return 'block', False
        return 'object', False

    def _close(self, op: str, end: int) -> int:
        """Close the bracket that *op* belongs to, with all that is open in it."""
        if op == '>' and self.frames[-1].angles:
            self.frames[-1].angles -= 1
            self.prev = '<>'  # the end of type arguments
            return end
        for depth in range(1, min(len(self.frames), _MAX_UNWIND)):
            frame = self.frames[-depth]
            if frame.closer == op:
                break
            if frame.kind in ('insert', 'text') or op == '>':
                self.prev = op
                return end
        else:
            self.prev = op
            return end
        del self.frames[-depth:]
        last, self.prev = self.prev, op
        if frame.string:
            return self._rest_of_string(frame.string[0], end, frame.string[1])
        if frame.kind == 'tag':
            if last == '/':
                self.prev = ')'
            else:
                self.frames.append(_Frame('', 'text', True))
        elif frame.kind == 'block' and op == '}' and not self._is_fixed(self.frames[-1]):
            self.frames[-1].new_statement()
        return end

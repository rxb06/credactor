"""
Reading shell scripts: which quotes, groups and heredocs are open at a place.
"""

from __future__ import annotations

import re
from typing import NamedTuple

_HEREDOC_RE = re.compile(r"""<<(-?)[ \t]*(?:(['"])([^'"\r\n]+)\2|(\\?)([\w.+-]+))""")
_SHELL_SIGN_RE = re.compile(r"""[\\'"`$()#<]""")


class _Heredoc(NamedTuple):
    end_word: str
    strip_tabs: bool
    expands: bool


def _read_shell(
    line: str, open_: list[str], stop: int, *, mark_comment: bool = False
) -> list[_Heredoc]:
    """Read shell code on *line* up to *stop* and return the heredocs it starts.
    *open_* is updated: it lists the quotes and groups that are open, the innermost
    last. These are the double and the single quote, "$'", a backtick, ')' for a
    '$(' or a bracket in it, '))' for arithmetic, '(' for a bracket in that, and
    'text' for the body of a heredoc in which variables expand. With *mark_comment*,
    '#' comes last when *stop* is in a comment."""
    heredocs = []
    i = 0
    while (
        len(open_) <= _MAX_SHELL_DEPTH
        and (sign := _SHELL_SIGN_RE.search(line, i, stop)) is not None
    ):
        i = sign.start()
        ch, inner = sign.group(), open_[-1] if open_ else ''
        step = 1
        if inner == "'" or (inner == "$'" and ch != '\\'):
            if ch == "'":
                open_.pop()
        elif ch == '\\':
            step = 2
        elif ch == '`':
            if '`' in open_:
                while open_.pop() != '`':
                    pass
            else:
                open_.append('`')
        elif line.startswith('$((', i):
            open_.append('))')
            step = 3
        elif line.startswith('$(', i):
            open_.append(')')
            step = 2
        elif inner in ('))', '('):
            if ch == '(':
                open_.append('(')
            elif ch == ')' and (inner == '(' or line.startswith('))', i)):
                open_.pop()
                step = len(inner)
        elif ch == inner == '"':
            open_.pop()
        elif inner in ('"', 'text'):
            pass
        elif ch in ('"', "'"):
            open_.append(ch)
        elif line.startswith("$'", i):
            open_.append("$'")
            step = 2
        elif line.startswith('((', i):
            open_.append('))')
            step = 2
        elif ch in '()' and inner == ')':
            if ch == '(':
                open_.append(')')
            else:
                open_.pop()
        elif ch == '#' and (i == 0 or line[i - 1] in ' \t;&|(`') and not _in_braces(line, i):
            if mark_comment:
                open_.append('#')
            break
        elif line.startswith('<<<', i):
            step = 3
        elif ch == '<' and (m := _HEREDOC_RE.match(line, i)):
            heredocs.append(_Heredoc(m[3] or m[5], bool(m[1]), not (m[2] or m[4])))
            step = m.end() - i
        i += step
    return heredocs


def _in_braces(line: str, at: int) -> bool:
    """Whether *at* is inside a ${...}, as the # in ${line%% #*} is."""
    before = line[max(0, at - 256) : at]
    return before.rfind('${') > before.rfind('}')


_MAX_SHELL_DEPTH = 100  # no script opens this much; each line keeps a copy of it


def _shell_line_states(lines: list[str]) -> list[list[str] | None]:
    """For each line of a shell script what is open where it starts (see _read_shell),
    or ['raw'] inside a heredoc in which nothing expands. All are None when a string
    or a heredoc never ends or too much is open: the script was then not read right."""
    states: list[list[str] | None] = []
    open_: list[str] = []
    heredocs: list[_Heredoc] = []
    body = ['text']
    for line in lines:
        if max(len(open_), len(body)) > _MAX_SHELL_DEPTH:
            return [None] * len(lines)
        if not heredocs:
            states.append(list(open_))
            heredocs = _read_shell(line, open_, len(line))
            body = ['text']
            continue
        doc = heredocs[0]
        states.append(list(body) if doc.expands else ['raw'])
        text = line.rstrip('\r\n')
        if (text.lstrip('\t') if doc.strip_tabs else text) == doc.end_word:
            heredocs.pop(0)
            body = ['text']
        elif doc.expands:
            _read_shell(line, body, len(line))
    return [None] * len(states) if open_ or heredocs else states

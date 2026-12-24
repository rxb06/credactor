"""Edge cases of URL parts, backtick strings, git history and replacement that
no other test noticed. Every secret is made up and built from parts."""

from __future__ import annotations

import base64
import io
import random
import subprocess
import sys
from pathlib import Path

import pytest

from credactor.config import Config
from credactor.redactor import fix_all
from credactor.scanner import _C_COMMENT_EXTS, _HASH_COMMENT_EXTS, scan_file, scan_lines
from credactor.walker import scan_git_history

HEX = ('9f8e7d6c5b4a3f2e' + '1d0c9b8a7f6e5d4c')[:32]
HEX2 = HEX[::-1]
PW = 'Tr0ub4dor' + 'X9k'
KEY = 'q7Rk2Lm9Pz4Xv8' + 'Bn3Jt6Wc5Hs1Dg'
KEY2 = KEY[::-1]


def values(name: str, text: str, **kw) -> list[tuple[int, str]]:
    found = scan_lines(name, text.splitlines(keepends=True), config=Config(no_color=True, **kw))
    return [(f['line'], f['full_value']) for f in found]


class _Pipe(io.StringIO):
    def isatty(self) -> bool:
        return False


def test_mask_prompt_ignores_a_piped_answer_when_output_is_a_terminal(tmp_path, monkeypatch):
    from credactor.cli import main

    src = tmp_path / 'app.py'
    src.write_text(f'token = "ghp_{KEY}{KEY[:8]}"\n', encoding='utf-8')
    before = src.read_bytes()
    monkeypatch.setattr(sys, 'stdin', _Pipe('y\n'))
    monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
    monkeypatch.setattr(sys.stderr, 'isatty', lambda: True)
    with pytest.raises(SystemExit) as exc:
        main(['--replace-with', 'mask', '--fix-all', '--yes', str(tmp_path)])
    assert exc.value.code == 1
    assert src.read_bytes() == before


def test_mask_prompt_discards_typed_ahead_input(tmp_path, monkeypatch):
    import credactor.cli as cli

    calls: list[str] = []
    monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
    monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
    monkeypatch.setattr(cli, '_flush_stdin', lambda: calls.append('flush'))
    monkeypatch.setattr('builtins.input', lambda *_a: calls.append('input') or 'n')
    with pytest.raises(SystemExit):
        cli._confirm_mask(Config(replace_mode='mask'))
    assert calls == ['flush', 'input']


@pytest.mark.parametrize(
    ('name', 'before', 'after'),
    [
        ('a.js', '// a lone ` here', '// and one ` after'),
        ('a.go', '// a lone ` here', '// and one ` after'),
        ('a.ts', '/* a lone ` here */', '/* and one ` after */'),
        ('a.jsx', 'const q = "`";', 'const r = "`";'),
        ('a.js', "const q = '`';", "const r = '`';"),
        ('a.js', "const q = 'it\\'s `';", "const r = 'it\\'s `';"),
        ('a.js', 'const q = /`/g;', 'const r = /`/g;'),
        ('a.js', 'const q = /[/`]/g;', 'const r = /[/`]/g;'),
        ('a.js', 'const q = /\\/`/g;', 'const r = /\\/`/g;'),
        ('a.js', 'function f(s) { return /`/.test(s); }', 'function g(s) { return /`/.test(s); }'),
        ('a.js', 'const h = 4 / 2; // `', 'const k = 4 / 2; // `'),
        ('a.js', "// it's a lone ` here", "// it's a lone ` too"),
        ('a.go', 'q := "`"', 'r := "`"'),
        ('a.py', '# a lone ` here', '# and one ` after'),
        ('a.py', '"""doc ` here"""', '"""doc ` after"""'),
        ('a.yaml', '# a lone ` here', '# and one ` after'),
    ],
)
def test_backtick_outside_a_string_does_not_shift_the_pairs(name, before, after):
    decl = 'const c = ' if name[2:] in ('js', 'ts', 'jsx') else 'c = '
    text = f'{before}\n{decl}`\n{HEX}\n`\n{after}\n'
    assert values(name, text) == [(3, HEX)]


def test_escaped_backtick_does_not_close_a_template():
    assert values('a.js', f'const c = `a \\` b\n{HEX}\n`;\n') == [(2, HEX)]
    assert values('a.go', f'c := `a \\`\nd := `\n{HEX}\n`\n') == [(3, HEX)]


@pytest.mark.parametrize(
    'tail',
    ["const q = 'open", 'const q = "open', 'const q = /open', "q = '''open", "const q = 'a\\"],
)
@pytest.mark.parametrize('name', ['a.js', 'a.py'])
def test_unclosed_quote_at_end_of_file(name, tail):
    assert (2, HEX) in values(name, f'c = `\n{HEX}\n`\n{tail}')


@pytest.mark.parametrize('name', ['a.sh', 'a.bash', 'a.sh (commit abcdef1)'])
def test_one_word_backtick_command_only_in_shell_files(name):
    word = 'fetch-key-' + '9q8w7e6r5t'
    assert values(name, f'api_key=`{word}`\n') == []
    assert values(name, f'# api_key=`{word}`\n') == [(1, word)]
    assert values('a.yaml', f'api_key=`{word}`\n') == [(1, word)]


@pytest.mark.parametrize('join', [',', ';', '|', '\\n', '\\r', '\\t', ')(', '<br>', '<br/>'])
def test_joined_urls_are_split_and_the_join_is_left_out(join):
    a, b = f'amqp://u:{PW}@h1/a', f'amqp://v:{KEY}@h2/b'
    assert [v for _, v in values('a.py', f'u = "{a}{join}{b}"\n')] == [a, b]


def test_letter_before_a_scheme_is_not_a_join():
    a = f'amqp://u:{PW}@h1/an'
    assert [v for _, v in values('a.py', f'u = "{a}"\n')] == [a]


@pytest.mark.parametrize('sep', ['&', ';', '#'])
def test_every_query_part_after_harmless_ones_is_checked(sep):
    head = f'https://app:${{PW}}@h.example.com/?mode=${{M}}&token_hash={KEY2}&key=short&sslmode=require'
    got = [v for _, v in values('a.py', f'u = "{head}{sep}api_key={KEY}"\n')]
    assert got == [KEY]


def test_query_secret_in_a_multiline_url_with_a_placeholder_password():
    text = f'DOC = """\nsee https://app:${{PW}}@api.example.com/x?sig={KEY} for more\n"""\n'
    assert values('a.py', text) == [(2, KEY)]


def _hidden_finding(path: str, value: str, line: int = 1) -> dict:
    return {
        'file': path,
        'line': line,
        'type': 'pattern:connection string',
        'severity': 'critical',
        'full_value': value,
        'value_preview': '',
        'raw': 'url = "x"',
        'no_sweep': True,
    }


def _plain(path: str, value: str, line: int, kind: str = 'variable:token') -> dict:
    return {
        'file': path,
        'line': line,
        'type': kind,
        'severity': 'high',
        'full_value': value,
        'value_preview': '',
        'raw': f'token = "{value}"',
    }


def _text(findings: list[dict], root: str) -> str:
    from credactor.report import print_report

    buf = io.StringIO()
    print_report(findings, root, no_color=True, stream=buf)
    return buf.getvalue()


@pytest.mark.parametrize('size', [2, 3, 4, 5, 6, 7, 8, 12, 24])
def test_text_report_shows_no_start_of_a_hidden_value(tmp_path, size):
    path = str(tmp_path / 'app.py')
    part = KEY[:size]
    out = _text(
        [_hidden_finding(path, part), _plain(path, part + '_tail' + KEY2, 2)], str(tmp_path)
    )
    assert part[:2] not in out.replace('app.py', '')


@pytest.mark.parametrize('size', [8, 12, 24])
def test_text_report_shows_no_start_of_a_cut_hidden_value(tmp_path, size):
    path = str(tmp_path / 'app.py')
    out = _text([_hidden_finding(path, KEY), _plain(path, KEY[:size], 2)], str(tmp_path))
    assert KEY[:3] not in out


def test_short_hidden_value_blocks_its_line(tmp_path):
    path = str(tmp_path / 'app.py')
    short = 'Zq' + '7w'
    f = _plain(path, KEY, 2)
    for raw in (f'x = {short} "{KEY}"', f'{short} = "{KEY}"', f'"{KEY}" {short}'):
        f['raw'] = raw
        assert short not in _text([_hidden_finding(path, short), f], str(tmp_path)), raw


def _url_parts(tmp_path: Path, text: str):
    path = tmp_path / 'app.py'
    path.write_text(text, encoding='utf-8')
    return scan_file(str(path), config=Config(no_color=True))


@pytest.mark.parametrize(
    'url',
    [
        f'https://app:${{PW}}@h.example.com/?api_key={KEY}',
        f'https://ghp_{KEY2}{KEY2[:8]}:x@h.example.com/?api_key={KEY}',
    ],
    ids=['placeholder', 'token_user'],
)
def test_reports_show_no_character_of_a_query_secret(tmp_path, url):
    from credactor.report import json_report, sarif_report

    found = _url_parts(tmp_path, f'u = "{url}"\n')
    assert KEY in [f['full_value'] for f in found]
    for out in (
        _text(found, str(tmp_path)),
        json_report(found, str(tmp_path)),
        sarif_report(found, str(tmp_path)),
    ):
        assert KEY[:3] not in out


def test_external_value_cut_from_a_hidden_part_is_hidden():
    from credactor.utils import hidden_values

    long_part = KEY + KEY2
    base = _hidden_finding('a.py', long_part)
    cut = long_part[3 : 3 + 40] + '-more-text'
    tail2 = long_part[-2:] + 'rest-of-report-value'
    for value in (long_part[5:20], cut, tail2):
        assert value in hidden_values([base, _plain('a.py', value, 2, 'external:gitleaks')])


def _repo(path: Path) -> Path:
    subprocess.run(['git', 'init', '-q', str(path)], check=True)
    for k, v in (('user.email', 't@t'), ('user.name', 't')):
        subprocess.run(['git', '-C', str(path), 'config', k, v], check=True)
    return path


def _commit(path: Path, msg: str) -> None:
    subprocess.run(['git', '-C', str(path), 'add', '-A'], check=True)
    subprocess.run(['git', '-C', str(path), 'commit', '-qm', msg], check=True)


def test_history_blocks_do_not_leak_between_files_and_commits(tmp_path):
    repo = _repo(tmp_path)
    filler = ''.join(f'n{i} = {i}\n' for i in range(9))
    (repo / 'a.py').write_text(f'{filler}A = """\n{HEX}\n"""\n')
    (repo / 'b.py').write_text('x = 1\n')
    _commit(repo, 'one')
    (repo / 'c.py').write_text(f'{filler}{filler}C = """\n{HEX2}\n"""\n')
    (repo / 'd.py').write_text('y = 1\n')
    _commit(repo, 'two')
    (repo / 'e.py').write_text('z = 1\n')
    _commit(repo, 'three')
    got = sorted(
        (f['file'].split(' ')[0], f['line'], f['full_value'])
        for f in scan_git_history(str(repo), config=Config(no_color=True))
    )
    assert got == [('a.py', 11, HEX), ('c.py', 20, HEX2)]


def test_history_blocks_in_two_hunks_of_one_file(tmp_path):
    repo = _repo(tmp_path)
    middle = ''.join(f'n{i} = {i}\n' for i in range(30))
    (repo / 'a.py').write_text(middle)
    _commit(repo, 'one')
    (repo / 'a.py').write_text(f'A = """\n{HEX}\n"""\n{middle}B = """\n{HEX2}\n"""\n')
    _commit(repo, 'two')
    got = sorted(
        (f['line'], f['full_value'])
        for f in scan_git_history(str(repo), config=Config(no_color=True))
    )
    assert got == [(2, HEX), (35, HEX2)]


@pytest.mark.parametrize('name', ['q"uote.py', 'back\\slash.py', 'new\nline.py', 'tab\there.py'])
@pytest.mark.skipif(sys.platform == 'win32', reason='names not allowed on Windows')
def test_history_reads_quoted_paths(tmp_path, name):
    repo = _repo(tmp_path)
    (repo / name).write_text(f'api_key = "{KEY}"\n')
    _commit(repo, 'one')
    got = scan_git_history(str(repo), config=Config(no_color=True))
    assert [f['file'].rsplit(' (commit', 1)[0] for f in got] == [name]


def _fix(tmp_path: Path, name: str, text: str, **kw) -> tuple[str, int]:
    path = tmp_path / name
    path.write_text(text, encoding='utf-8')
    config = Config(no_color=True, assume_yes=True, no_backup=True, **kw)
    found = scan_file(str(path), config=config)
    fix_all(found, str(tmp_path), config=config)
    return path.read_text(encoding='utf-8'), len(found)


def test_stray_copies_next_to_each_other_are_all_replaced(tmp_path):
    text = f'api_key = "{KEY}"\nnote {KEY} {KEY},{KEY} and {KEY}\n'
    after, n = _fix(tmp_path, 'a.py', text, replace_mode='sentinel')
    assert n >= 1
    assert KEY not in after


def test_two_secrets_where_one_starts_with_the_other(tmp_path):
    long_one = KEY + KEY2
    text = f'api_key = "{KEY}"\ntoken = "{long_one}"\n# {long_one} {KEY}\n'
    after, n = _fix(tmp_path, 'a.py', text, replace_mode='sentinel')
    assert n == 2
    assert KEY not in after and KEY2 not in after


def test_mask_mode_leaves_masks_whole_when_a_short_password_equals_a_piece(tmp_path):
    from credactor.masking import mask_spans

    head = KEY[:4]
    text = f'u = "https://ghp_{KEY2}{KEY2[:8]}:{head}@h.example.com/x"; api_key = "{KEY}"\n'
    after, _ = _fix(tmp_path, 'a.py', text, replace_mode='mask')
    assert KEY not in after and KEY2 not in after
    assert mask_spans(after)


@pytest.mark.parametrize('pw', [':' + PW, PW + '@x', ':' + PW + '@x'])
def test_password_with_a_colon_or_at_sign_is_replaced_whole(tmp_path, pw):
    text = f'u = "https://ghp_{KEY2}{KEY2[:8]}:{pw}@h.example.com/x"\n'
    after, n = _fix(tmp_path, 'a.py', text, replace_mode='sentinel')
    assert n >= 1
    assert after == 'u = "https://REDACTED_BY_CREDACTOR:REDACTED_BY_CREDACTOR@h.example.com/x"\n'


def test_mask_mode_counts_each_url_part_as_not_masked(tmp_path, capsys):
    path = tmp_path / 'a.py'
    path.write_text(f'u = "https://app:${{PW}}@h/?api_key={KEY}&sig={KEY2}"\n', encoding='utf-8')
    config = Config(no_color=True, assume_yes=True, no_backup=True, replace_mode='mask')
    found = scan_file(str(path), config=config)
    fix_all(found, str(tmp_path), config=config)
    assert (config.mask_masked, config.mask_fallback) == (0, 2)


def test_shorter_url_part_inside_a_longer_value_does_not_leave_a_tail(tmp_path):
    long_one = KEY + KEY2
    text = (
        f'u = "https://app:${{PW}}@h/?api_key={KEY}"; token = "{long_one}"; note = "{long_one}"\n'
    )
    after, _ = _fix(tmp_path, 'a.py', text, replace_mode='sentinel')
    assert KEY not in after and KEY2 not in after


def test_hash_named_key_keeps_only_values_in_quotes_or_after_the_sign():
    hexval = HEX + HEX[:8]
    assert values('a.py', f'DOC = """\nsha256: x{PW} password={hexval}\n"""\n')


GH = 'ghp_' + KEY2 + KEY2[:8]


def _external(path: Path, value: str, line: int) -> dict:
    return _plain(str(path), value, line, 'external:gitleaks:x')


def test_finding_past_the_end_of_the_file_does_not_stop_the_others(tmp_path):
    path = tmp_path / 'a.py'
    path.write_text(f'api_key = "{KEY}"\n', encoding='utf-8')
    config = Config(no_color=True, assume_yes=True, no_backup=True)
    found = scan_file(str(path), config=config)
    found += [_external(path, 'gone' + KEY2, line) for line in (0, 2, 9)]
    fix_all(found, str(tmp_path), config=config)
    assert KEY not in path.read_text(encoding='utf-8')


def fixed(tmp_path: Path, text: str) -> str:
    path = tmp_path / 'a.py'
    path.write_text(text, encoding='utf-8')
    config = Config(no_color=True, assume_yes=True, no_backup=True)
    fix_all(scan_file(str(path), config=config), str(tmp_path), config=config)
    return path.read_text(encoding='utf-8')


# Each harmless part must not end the loop
@pytest.mark.parametrize(
    'part',
    ['file_hash=' + HEX, 'mode=REDACTED_BY_CREDACTOR', 'user=$API_USER', 'old=Tr0u....kLw2', 'a=b'],
    ids=['hash_key', 'sentinel', 'variable', 'mask', 'short'],
)
@pytest.mark.parametrize(
    'login', ['app:${DB_PW}', f'{GH}:{HEX2[:20]}'], ids=['placeholder', 'token']
)
def test_query_secret_after_a_harmless_part(login, part):
    got = values('a.py', f'URL = "https://{login}@h.example.com/v1?{part}&api_key={KEY}"\n')
    assert (1, KEY) in got


# A dotted or path-like password is still a password
@pytest.mark.parametrize('pw', ['my.pass7', 'os.getenv', '~/pw7'])
def test_password_that_looks_like_code_is_replaced(tmp_path, pw):
    after = fixed(tmp_path, f'URL = "https://{GH}:{pw}@h.example.com/x"\n')
    assert pw not in after


# The tail of a password with an '@' must not stay
@pytest.mark.parametrize('pw', ['hu@nter', 'a@b@c'])
def test_userless_password_with_an_at_sign_is_replaced_whole(tmp_path, pw):
    after = fixed(tmp_path, f'URL = "https://:{pw}@h.example.com/x?key={GH}"\n')
    sentinel = 'REDACTED_BY_CREDACTOR'
    assert after == f'URL = "https://:{sentinel}@h.example.com/x?key={sentinel}"\n'


# Only the block pass sees text past column 4096
def test_query_secret_past_the_line_cap_in_a_block(tmp_path):
    url = 'https://app:${DB_PW}@h.example.com/v1?sig='
    after = fixed(tmp_path, f'DOC = """\n{"word " * 860}{url}{KEY} there\n"""\n')
    assert KEY not in after


# A stray backtick in a comment before and after keeps the count even
@pytest.mark.parametrize('ext', sorted(_C_COMMENT_EXTS))
@pytest.mark.parametrize('form', ['// a ` here', '/* a ` here */'], ids=['line', 'block'])
def test_c_comment_backtick_per_extension(ext, form):
    assert (3, HEX) in values('a' + ext, f'{form}\nc = `\n{HEX}\n`\n{form}\n')


@pytest.mark.parametrize('ext', sorted(_HASH_COMMENT_EXTS))
def test_hash_comment_backtick_per_extension(ext):
    name = '.env' if ext == '.env' else 'a' + ext
    assert (3, HEX) in values(name, f'# a ` here\nc = `\n{HEX}\n`\n# a ` here\n')


def _history(path: Path) -> list[tuple[str, int, str]]:
    found = scan_git_history(str(path), config=Config(no_color=True))
    return sorted((f['file'].split(' ')[0], f['line'], f['full_value']) for f in found)


def _fill(n: int) -> list[str]:
    return [f'n{i} = {i}\n' for i in range(n)]


def test_history_lines_of_one_file_do_not_pair_with_the_next(tmp_path):
    repo = _repo(tmp_path)
    (repo / 'b.py').write_text(''.join(_fill(20)))
    _commit(repo, 'one')
    (repo / 'a.py').write_text('x = 1\ny = 2\n"""doc\nmore\nmore\nend\n"""\n')
    lines = _fill(20)
    lines[8:8] = [f'B = """\n{HEX}\n"""\n']
    (repo / 'b.py').write_text(''.join(lines))
    _commit(repo, 'two')
    assert _history(repo) == [('b.py', 10, HEX)]


def test_history_context_line_is_not_taken_for_an_added_one(tmp_path):
    repo = _repo(tmp_path)
    (repo / 'b.py').write_text(f'B = """\n{HEX}\n"""\n')
    _commit(repo, 'one')
    (repo / 'a.py').write_text(''.join(_fill(6)))
    (repo / 'b.py').write_text(f'B = """\n{HEX}\n"""\nz = 3\n')
    _commit(repo, 'two')
    assert _history(repo) == [('b.py', 2, HEX)]


def test_history_same_value_in_two_files_is_found_in_both(tmp_path):
    repo = _repo(tmp_path)
    (repo / 'a.py').write_text(f'x = 1\napi_key = "{HEX}"\ny = 2\nz = 3\n')
    (repo / 'b.py').write_text(f'B = """\n{HEX}\n"""\nw = 4\n')
    _commit(repo, 'one')
    assert _history(repo) == [('a.py', 2, HEX), ('b.py', 2, HEX)]


def test_setup_guide_lists_every_file():
    root = Path(__file__).resolve().parents[1]
    guide = root / 'docs' / 'setup.md'
    if not guide.exists():
        pytest.skip('docs are not part of this tree')
    text = guide.read_text(encoding='utf-8')
    files = [*(root / 'credactor').glob('*.py'), *(root / 'tests').glob('*.py')]
    assert [f.name for f in files if f'    {f.name}' not in text] == []


def test_history_finds_a_key_added_to_a_list(tmp_path):
    # Three rows count as one block, which is reported at the first row a commit adds.
    keys = [base64.b64encode(random.Random(n).randbytes(48)).decode() for n in range(3)]
    repo = _repo(tmp_path)
    for count in (2, 3):
        rows = '\n'.join(keys[:count])
        (repo / 'a.py').write_text(f'KEYS = """\n{rows}\n"""\n', encoding='utf-8')
        _commit(repo, f'{count} keys')
    found = scan_git_history(str(repo), config=Config(no_color=True))
    assert sorted((f['line'], f['full_value']) for f in found) == [
        (line, key) for line, key in enumerate(keys, start=2)
    ]

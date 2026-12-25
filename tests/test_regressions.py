"""Single shapes that broke once and that no other test covers. Each test fails when
one small part of the code behind it is taken out. Every secret is made up."""

from __future__ import annotations

import base64
import json
import logging
import os
import random
import string
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from credactor.cli import main
from credactor.config import Config
from credactor.redactor import batch_replace_in_file
from credactor.scanner import scan_file, scan_line
from credactor.suppressions import AllowList
from credactor.utils import _HiddenParts
from credactor.walker import scan_git_history, scan_staged_files

MARK = 'REDACTED_BY_CREDACTOR'
ALNUM = string.ascii_letters + string.digits


def made_up(seed: str, size: int, alphabet: str = ALNUM) -> str:
    return ''.join(random.Random(seed).choices(alphabet, k=size))


PW, PW2 = made_up('pw', 18), made_up('pw2', 20)
HEX = made_up('hex', 32, '0123456789abcdef')
HEX2 = made_up('hex2', 32, '0123456789abcdef')
HEX3 = made_up('hex3', 32, '0123456789abcdef')
VAULT = 'hv' + 's.' + made_up('v', 24)
GITHUB = 'gh' + 'p_' + made_up('g', 36)
GITLAB = 'gl' + 'pat-' + made_up('l', 20)
URL = 'https://app:${DB_PW}@api.acme.io/v1'


def fixed(tmp_path: Path, name: str, text: str, ignore: str = '', **options) -> str:
    """*text* after --fix-all. *ignore* is a line for .credactorignore."""
    path = tmp_path / name
    path.write_text(text, encoding='utf-8')
    if ignore:
        (tmp_path / '.credactorignore').write_text(ignore + '\n', encoding='utf-8')
    config = Config(no_backup=True, no_color=True, target=str(tmp_path), **options)
    found = scan_file(str(path), config=config, allowlist=AllowList(str(tmp_path)))
    if found:
        batch_replace_in_file(str(path), found, config)
    return path.read_text(encoding='utf-8')


class TestUrls:
    @pytest.mark.parametrize('text', ['u := `{}`; run(u)\n', 'u := `\n{}\n`\n'])
    def test_placeholder_password_and_a_word_in_the_host(self, tmp_path, text):
        text = text.format('amqp://app:{%x%}@prod-todo-db')
        assert fixed(tmp_path, 'a.go', text) == text

    def test_weak_password_with_a_bracket_and_a_word_in_the_host(self, tmp_path):
        text = 'const d = `\nmongodb://app:Luwq5N(vWiy@prod-todo-db/x\n`;\n'
        assert 'Luwq5N' not in fixed(tmp_path, 'a.js', text)

    @pytest.mark.parametrize(
        'host',
        ['db.example.com/a(b)c', 'db.example.com/[a]', '<host>:5432/db', '<host>/[a]'],
    )
    def test_brackets_in_the_path(self, tmp_path, host):
        text = f'{{"u": "redis://svc:{PW}@{host}?client_secret={HEX}", "n": "keep"}}\n'
        after = fixed(tmp_path, 'a.json', text)
        assert PW not in after
        assert HEX not in after
        assert after.endswith('", "n": "keep"}\n')

    def test_weak_value_whose_text_stands_earlier_on_the_line(self, tmp_path):
        text = '# see amqp://admin:{}@10.0.0.4:5432?{}&client_id={}\n'
        after = fixed(tmp_path, 'a.py', text.format(PW, 'password=word', VAULT))
        assert after == text.format(MARK, MARK, MARK)

    @pytest.mark.parametrize('mark', ['# ', '// '])
    def test_commented_url_with_a_query_secret_in_a_block(self, tmp_path, mark):
        url = f'mongodb://:{PW}@prod-todo-db/${{name}}#client_secret=ab$&password=require'
        assert PW not in fixed(tmp_path, 'a.js', f'const d = `\nkeep me\n{mark}{url}\n`;\n')

    def test_commented_url_with_a_long_path_in_a_block(self, tmp_path):
        text = f'x := `\nkeep me\n  // mongodb://:{PW}@${{host}}{"/a" * 11}/`\n'
        assert PW not in fixed(tmp_path, 'a.js', text)

    def test_name_after_a_colon_in_a_query_stays(self, tmp_path):
        text = 'u = "https://app:{}@h1/x?client_secret=:tok"\n'
        assert fixed(tmp_path, 'a.py', text.format(GITHUB)) == text.format(MARK)

    def test_query_secret_after_a_repeated_one(self, tmp_path):
        text = f'u = "{URL}?api_key={PW}&key2={PW}&client_secret={PW2}"\n'
        after = fixed(tmp_path, 'a.py', text)
        assert PW not in after
        assert PW2 not in after

    def test_weak_query_secret_that_stands_earlier_goes_with_the_url(self, tmp_path):
        weak = 'wK4m' + 'npq1'
        text = f'client_secret={weak} x="{URL}?api_key={PW}&client_secret={weak}"\n'
        fixed(tmp_path, 'a.py', text)
        assert scan_file(str(tmp_path / 'a.py'), config=Config()) == []

    @pytest.mark.parametrize('token', [GITHUB, GITLAB], ids=['github', 'gitlab'])
    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    def test_token_in_two_urls_with_an_empty_report(self, tmp_path, monkeypatch, token, mode):
        urls = [f'"https://svc:{PW}@{h}.example.org/v1?key={token}"' for h in ('eu', 'us')]
        path = tmp_path / 'a.js'
        path.write_text(f'const hosts = [{", ".join(urls)}];\n')
        (tmp_path / 'r.json').write_text('[]')
        monkeypatch.chdir(tmp_path)
        args = ['--fix-all', '--yes', '--no-backup', '--replace-with', mode]
        with pytest.raises(SystemExit) as stop:
            main([*args, '--from-gitleaks', 'r.json', '.'])
        assert stop.value.code == 0
        assert token not in path.read_text()
        assert PW not in path.read_text()


class TestValues:
    def test_template_with_a_plain_word_after_the_variable(self, tmp_path):
        text = 'const API_KEY = `v1:${user.id}service-frontend`;\n'
        assert fixed(tmp_path, 'a.js', text) == text

    @pytest.mark.parametrize('value', [MARK + ':Orion962', MARK + ':word:Orion9621'])
    def test_weak_password_next_to_the_mark(self, value):
        assert scan_line(1, f'client_id = "{value}"\n', 'a.py', config=Config())

    def test_vault_recovery_token(self, tmp_path):
        token = 'hv' + 'r.' + made_up('r', 24)
        assert token not in fixed(tmp_path, 'a.txt', f'use {token} here\n')

    def test_encoded_block_with_an_ignored_middle_line(self, tmp_path):
        rows = [base64.b64encode(random.Random(i).randbytes(48)).decode() for i in (3, 4, 5)]
        text = 'D = `' + '\n'.join(rows) + '`\n'
        assert fixed(tmp_path, 'a.js', text, ignore='a.js:2') == text

    def test_query_secret_after_the_configured_replacement(self):
        config = Config(custom_replacement='GONE_X')
        found = scan_line(1, f'u = "{URL}?old_key=GONE_X&api_key={PW}"\n', 'a.py', config=config)
        assert [f['full_value'] for f in found] == [PW]

    def test_query_value_equal_to_the_configured_replacement(self):
        config = Config(custom_replacement='Gone9xKq2vLm')
        line = f'u = "{URL}?api_key=Gone9xKq2vLm"\n'
        assert scan_line(1, line, 'a.py', config=config) == []


@pytest.mark.skipif(os.name == 'nt', reason='needs bash')
@pytest.mark.parametrize(
    'text',
    [
        '# don\'t change\nX="a\npassword=\'{}\'\nb"\necho "$X"\n',
        'echo "line one\nand \\" two"\npassword=\'{}\'\necho "$password"\n',
        'cat <<-EOF\n\tx\n\tEOF\npassword=\'{}\'\necho "$password"\n',
    ],
    ids=['comment', 'escape', 'heredoc'],
)
def test_script_prints_the_same_after_env_mode(tmp_path, text):
    def output(script: str, **env: str) -> str:
        env['PATH'] = os.environ['PATH']
        run = subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=env)
        return run.stdout

    after = fixed(tmp_path, 'a.sh', text.format(PW), replace_mode='env')
    assert PW not in after
    assert output(after, PASSWORD=PW) == output(text.format(PW))


class TestReports:
    def test_reported_word_with_a_capital_stays_elsewhere(self, tmp_path):
        text = 'image: Admin:16\nPOSTGRES_PASSWORD: {}\nuser: Admin\n'
        path = tmp_path / 'c.yml'
        path.write_text(text.format('Admin'))
        row = {
            'file': str(path),
            'line': 2,
            'type': 'external:gitleaks:rule',
            'severity': 'high',
            'full_value': 'Admin',
            'value_preview': 'A',
            'raw': 'POSTGRES_PASSWORD: Admin',
        }
        batch_replace_in_file(str(path), [row], Config(no_backup=True, no_color=True))
        assert path.read_text() == text.format(MARK)

    def test_value_at_the_start_of_a_wider_one_counts_as_replaced(self, tmp_path):
        (tmp_path / 'r').mkdir()
        (tmp_path / 'r' / 'a.txt').write_text(f'{PW}:{PW2}\n')
        rows = [
            {
                'RuleID': 'x',
                'StartLine': 1,
                'EndLine': 1,
                'Secret': secret,
                'Match': secret,
                'File': 'a.txt',
            }
            for secret in (f'{PW}:{PW2}', PW)
        ]
        report = tmp_path / 'gl.json'
        report.write_text(json.dumps(rows))
        args = ['--fix-all', '--yes', '--no-backup', '--from-gitleaks', str(report)]
        with pytest.raises(SystemExit) as stop:
            main([*args, str(tmp_path / 'r')])
        assert not stop.value.code

    @pytest.mark.parametrize('fmt', ['text', 'json', 'sarif'])
    @pytest.mark.parametrize('first', ['k = "{}"; ', '/* {} */ '])
    def test_query_secret_that_stands_earlier_on_the_line_is_hidden(
        self, tmp_path, capsys, fmt, first
    ):
        path = tmp_path / 'a.js'
        path.write_text(first.format(PW) + f'u = "{URL}?api_key={PW}";\n')
        with pytest.raises(SystemExit):
            main(['--ci', '-f', fmt, str(path)])
        assert PW[:4] not in capsys.readouterr().out

    @pytest.mark.parametrize('size', [2, 8, 9, 16, 31, 32])
    def test_end_of_a_hidden_value_is_hidden(self, size):
        secret = made_up('hidden', 40)
        assert _HiddenParts({secret}).cover(secret[-size:] + '@api.acme.io')


def test_words_with_dashes_in_front_of_a_token_are_no_account_name(tmp_path):
    text = 'client_secret: "{}:{}"\n'
    assert fixed(tmp_path, 'c.yaml', text.format('lamp-oil-red', GITHUB)) == text.format(MARK, MARK)


@pytest.mark.parametrize('name', ['oauth2', 'x-access-token', 'x-oauth-basic', 'x-token-auth'])
def test_account_name_in_front_of_a_token_stays(tmp_path, name):
    text = 'client_secret: "{}:{}"\n'
    assert fixed(tmp_path, 'c.yaml', text.format(name, GITHUB)) == text.format(name, MARK)


@pytest.mark.parametrize('scheme', ['ApiKey', 'Basic', 'token', 'Bearer'])
def test_scheme_in_front_of_a_variable_with_a_digit_stays(tmp_path, scheme):
    text = f'token="{scheme} ${{DB2_PW}}"\n'
    assert fixed(tmp_path, 'run.sh', text) == text


def test_host_name_in_front_of_a_token_stays(tmp_path):
    text = 'client_id: "db1.example.com:{}"\n'
    assert fixed(tmp_path, 'c.yaml', text.format(GITHUB)) == text.format(MARK)


@pytest.mark.parametrize('sign', ['+', ' +', '+ ', ' + ', ', '])
def test_code_between_two_strings_stays(tmp_path, sign):
    text = f'log("token="+req.session.accessTokenValue{sign}"x");\n'
    assert fixed(tmp_path, 'a.js', text) == text


@pytest.mark.parametrize('value', ['${DB_PW=}', '${DB_PW:=}', '${DB_PW:=$OTHER}'])
def test_variable_with_an_empty_default_stays(tmp_path, value):
    text = f'DATABASE_PASSWORD={value}\n'
    assert fixed(tmp_path, 'c.properties', text) == text


@pytest.mark.parametrize(
    'ext', ['py', 'js', 'jsx', 'ts', 'tsx', 'go', 'java', 'kt', 'php', 'rb', 'cs']
)
def test_part_of_a_list_stays_in_code(tmp_path, ext):
    text = 'auth_token = session.accessTokenValue[1:]\n'
    assert fixed(tmp_path, f'a.{ext}', text) == text


@pytest.mark.parametrize('mark', ['#', '//'])
def test_password_with_a_bracket_in_a_comment_is_replaced(tmp_path, mark):
    name = 'a.py' if mark == '#' else 'a.js'
    assert PW[:6] not in fixed(tmp_path, name, f'{mark} password={PW[:6]}[{PW[6:]}]\n')


@pytest.mark.parametrize('tag', ['br', 'hr', 'li', 'p', 'td', 'th', 'tr', 'div', 'span', 'LI'])
def test_opening_tag_ends_a_value(tmp_path, tag):
    text = f'<p>password={{}}<{tag}>token:{{}}</p>\n'
    assert fixed(tmp_path, 'a.html', text.format(PW, PW2)) == text.format(MARK, MARK)


def test_short_key_in_front_of_a_tag(tmp_path):
    text = '<p>api_key={}</p><b>keep</b>\n'
    assert fixed(tmp_path, 'a.html', text.format('k3Vq7mRz')) == text.format(MARK)


def test_comment_about_classes_is_searched(tmp_path):
    assert PW not in fixed(tmp_path, 'a.js', f'// classes password = "{PW}"\n')


def test_token_with_a_prefix_as_user_name(tmp_path):
    text = 'u = "https://ci-{}:{}@git.example.org/a"\n'
    assert PW[:12] not in fixed(tmp_path, 'a.py', text.format(PW[:12], 'x'))
    plain = text.format(PW[:12], '${PW}')
    assert fixed(tmp_path, 'a.py', plain) == plain


def test_full_stop_after_a_query_secret_stays(tmp_path):
    text = '# see https://{}@h.example.com/x?key={}. Then go on\n'
    after = fixed(tmp_path, 'a.py', text.format('svc:' + GITHUB, PW))
    assert after == text.format('svc:' + MARK, MARK)


@pytest.mark.parametrize(
    'body',
    [
        f'{HEX * 4}  pkg-1.0.tar.gz\n',
        f'{HEX} *pkg-1.0.zip\n',
        f'{HEX.upper()}  pkg-1.0.zip\n',
        f'{(HEX * 2).upper()}  \n{(HEX2 * 2).upper()}\n{(HEX3 * 2).upper()}\n',
        f'{HEX}\n{HEX2}\n{HEX3}\n',
        f'tree:\t{HEX}\n',
        f'https/a/blob/{HEX}\n',
        f'parent {HEX}\n',
        f'Revision: {HEX}\n',
    ],
)
def test_more_checksums_are_left_alone(tmp_path, body):
    text = f'D = """\n{body}"""\n'
    assert fixed(tmp_path, 'a.py', text) == text


def test_heredoc_that_never_ends_is_not_read_as_text(tmp_path):
    text = "cat <<EOF\nx\nTOKEN='{}'\n"
    after = fixed(tmp_path, 'run.sh', text.format(GITHUB), replace_mode='env')
    assert after == 'cat <<EOF\nx\nTOKEN="${GITHUB_TOKEN}"\n'


def _git(repo, *args):
    subprocess.run(
        ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


def test_long_list_of_binary_files_is_cut(tmp_path, caplog):
    _git(tmp_path, 'init', '-q')
    for n in range(12):
        (tmp_path / f'f{n:02}.py').write_bytes(b'\0')
    (tmp_path / 'g.zz').write_bytes(b'\0')
    _git(tmp_path, 'add', '-A')
    _git(tmp_path, 'commit', '-qm', 'c')
    with caplog.at_level(logging.WARNING, logger='credactor'):
        scan_git_history(str(tmp_path), config=Config(no_color=True, extra_extensions={'.zz'}))
    assert '13 file(s) were NOT scanned' in caplog.text
    assert 'f09.py, ...' in caplog.text


def test_git_that_goes_missing_before_show_is_an_error(tmp_path):
    _git(tmp_path, 'init', '-q')
    (tmp_path / 'a.py').write_text('x = 1\n')
    _git(tmp_path, 'add', '-A')
    real = subprocess.run

    def run(args, **kwargs):
        if 'show' in args:
            raise FileNotFoundError('git')
        return real(args, **kwargs)

    with mock.patch('credactor.walker.subprocess.run', side_effect=run):
        _found, errors = scan_staged_files(str(tmp_path), config=Config(no_color=True))
    assert len(errors) == 1

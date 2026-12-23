"""Secrets with other text right next to them: a token, a mark, a tag, a bracket, a
backtick or a second secret. Every secret is made up and built from parts."""

from __future__ import annotations

from pathlib import Path

import pytest

from credactor.config import Config
from credactor.redactor import batch_replace_in_file
from credactor.scanner import scan_file

MARK = 'REDACTED_BY_CREDACTOR'
PW = 'Vq7mRz4k' + 'Tn9LwXs2'
PW2 = 'Hd3pYb8s' + 'Kf6QvJt5'
GITHUB = 'gh' + 'p_' + 'aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3bC6'
SHOPIFY = 'shp' + 'at_' + '3165abe410739f074bf1430a1b401443'


def _run(path: str, **options) -> list:
    config = Config(no_backup=True, **options)
    found = scan_file(path, config=config)
    if found:
        batch_replace_in_file(path, found, config)
    return found


def fix(make_file, name: str, text: str, **options) -> str:
    """*text* after --fix-all. The next scan has to be clean, so a second run
    changes nothing."""
    path = make_file(name, text)
    _run(path, **options)
    after = Path(path).read_text(encoding='utf-8')
    again = _run(path, **options)
    assert not again, [f['type'] for f in again]
    return after


class TestPasswordNextToAToken:
    @pytest.mark.parametrize('token', [GITHUB, SHOPIFY], ids=['github', 'shopify'])
    @pytest.mark.parametrize(
        'password',
        [
            'aB3x' + 'K7',
            'aB3x' + 'K7q',
            'qwXv' + 'KpLm',
            'lampen' + 'schirm',
            'Stone' + '!River',
            'Tr8wQz5n' + '.' + 'Yb2kLm7c',
            'river-stone' + '-candle',
        ],
    )
    @pytest.mark.parametrize(
        'name,line',
        [
            ('c.yaml', 'client_secret: "{P}:{T}"\n'),
            ('.env', 'DB_PASSWORD={P}:{T}\n'),
            ('a.py', 'auth_token = "{T}:{P}"\n'),
        ],
    )
    def test_nothing_of_a_pair_stays(self, make_file, name, line, password, token):
        text = line.replace('{P}', password).replace('{T}', token)
        want = line.replace('{P}', MARK).replace('{T}', MARK)
        assert fix(make_file, name, text) == want

    @pytest.mark.parametrize('password', ['aB3x' + 'K7', 'qwXv' + 'KpLm', PW])
    def test_password_and_a_space(self, make_file, password):
        after = fix(make_file, 'a.py', f'password = "{password} {GITHUB}"\n')
        assert after == f'password = "{MARK} {MARK}"\n'

    @pytest.mark.parametrize(
        'around',
        [
            'Bearer {}',
            'token {}',
            'GenieKey {}',
            'acme-bot:{}',
            'bob.smith:{}',
            'oauth2:{}',
            'x-access-token:{}',
            '{}:x-oauth-basic',
            'Bearer {}; charset=utf-8',
            '{}-prod',
            'eu1-{}',
        ],
    )
    def test_plain_text_stays(self, make_file, around):
        text = f'auth_token: "{around.format(GITHUB)}"\n'
        assert fix(make_file, 'c.yaml', text) == text.replace(GITHUB, MARK)


class TestCustomReplacementInsideAPassword:
    @pytest.mark.parametrize(
        'mark,password',
        [
            ('changeme', 'changeme' + '2031'),
            ('changeme', 'changeme' + '-2031!'),
            ('secret', 'Falcon' + '_secret_41'),
            ('x', 'Qz7xVn4mTb9wLk2p'),
            ('REDACTED', 'Kq7REDACTED' + 'vX92mLt'),
        ],
    )
    def test_password_that_holds_the_replacement_is_found(self, make_file, mark, password):
        text = 'db_password = "{}"\n'
        after = fix(make_file, 'a.py', text.format(password), custom_replacement=mark)
        assert after == text.format(mark)

    @pytest.mark.parametrize('mark', ['GONE', 'changeme', 'REMOVED_BY_CI', 'x'])
    @pytest.mark.parametrize('around', ['Bearer {}', '{}-prod', 'acme-bot:{}', 'eu1-{}'])
    def test_text_around_the_replacement_is_clean(self, make_file, mark, around):
        text = f'auth_token = "{around.format(GITHUB)}"\n'
        after = fix(make_file, 'a.py', text, custom_replacement=mark)
        assert after == text.replace(GITHUB, mark)


class TestSecondRun:
    @pytest.mark.parametrize(
        'line',
        ['AUTH_TOKEN="Bearer {T}"\n', 'AUTH_TOKEN="acme-bot:{T}"\n', 'AUTH_TOKEN="{T}:{P}"\n'],
    )
    @pytest.mark.parametrize('name', ['run.sh', '.env'])
    def test_env_mode_is_stable(self, make_file, name, line):
        text = line.replace('{T}', GITHUB).replace('{P}', PW)
        after = fix(make_file, name, text, replace_mode='env')
        assert GITHUB not in after
        assert PW not in after

    def test_password_before_a_variable_is_still_found(self, make_file):
        after = fix(make_file, 'run.sh', f'DB_PASSWORD="{PW}:' + '${DB_NAME}"\n')
        assert PW not in after

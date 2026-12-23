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

    @pytest.mark.parametrize(
        'second', ['https://ci:{P2}@git2.example.org/b?token={P2}', 'https://mirror.example.net/x']
    )
    @pytest.mark.parametrize('login', ['ci:${PW}', 'ci:{P}', '{T}:x'])
    def test_two_urls_in_a_list(self, make_file, login, second):
        url = f'https://{login}@git.example.org/a?token={{P}}'
        line = f'mirrors: {url},{second}\n'
        text = line.replace('{T}', GITHUB).replace('{P2}', PW2).replace('{P}', PW)
        after = fix(make_file, 'c.yaml', text)
        assert not any(s in after for s in (GITHUB, PW, PW2))
        assert '{P2}' in second or after.endswith(f',{second}\n')


SIGNS = [')', ')!', ').', ')-', ']!', '}%', '<', '<9', '>', '`']


class TestSignInAUrlSecret:
    """A bracket, an angle bracket or a backtick inside a query secret."""

    @pytest.mark.parametrize('sign', SIGNS)
    @pytest.mark.parametrize(
        'name,line',
        [
            ('.env', 'DB_URL={U}\n'),
            ('c.yaml', 'url: {U}\n'),
            ('a.json', '{"url": "{U}", "n": 1}\n'),
            ('a.py', 'u = connect("{U}", 5)\n'),
            ('run.sh', 'curl "{U}" > out.txt\n'),
            ('a.go', 'u := `{U}`\n'),
            ('a.html', '<a href="{U}">text</a>\n'),
            ('a.xml', '<url>{U}</url>\n'),
        ],
    )
    @pytest.mark.parametrize('query', ['?password={S}', '?password={S}&ssl=true'])
    def test_nothing_stays(self, make_file, name, line, query, sign):
        if sign == '`' and '`' in line:
            pytest.skip('a backtick ends this string')
        secret = PW2[:7] + sign + PW2[7:]
        text = line.replace('{U}', f'mysql://app:{PW}@db1/shop{query}'.replace('{S}', secret))
        assert fix(make_file, name, text) == line.replace('{U}', MARK)

    @pytest.mark.parametrize('sign', [')!', '>', '<', '`'])
    @pytest.mark.parametrize(
        'url',
        [
            'postgres://app:{P}@q/{S}@db1/shop',
            'postgres://app:{P}@q#{S}@db1/shop',
            'jdbc:mysql://db1:3306/shop?user=sa&password={P}@{S}',
            'jdbc:sqlserver://db1:1433;user=sa;password={P}@{S};encrypt=true',
        ],
    )
    def test_password_with_an_at_sign(self, make_file, url, sign):
        secret = PW2[:7] + sign + PW2[7:]
        text = 'DB_URL=' + url.replace('{P}', PW).replace('{S}', secret) + '\n'
        after = fix(make_file, '.env', text)
        assert PW not in after
        assert PW2[:7] not in after
        assert PW2[7:] not in after

    @pytest.mark.parametrize(
        'name,line',
        [
            ('README.md', '* [a]({U})! and `{U}`, <{U}>.\n'),
            ('README.md', '[a]({U})---next ![x]({U}){width=50}\n'),
            ('README.md', '|{U}|text|\n'),
            ('a.py', 'print("open({U})!")\n'),
            ('run.sh', 'x=$(curl {U})$(date)\n'),
            ('run.sh', 'curl {U}>out.txt\n'),
            ('run.sh', 'curl {U}|jq .x\n'),
            ('run.sh', 'curl {U}&&echo done\n'),
            ('c.yaml', 'urls: {U},https://mirror.example.net/x\n'),
            ('a.html', '<p>({U})!</p><a href={U}>text</a>\n'),
            ('a.csv', '1,({U})!,2\n'),
            ('a.js', 'const u = [`{U}`, f(`{U}`)];\n'),
        ],
    )
    @pytest.mark.parametrize('tail', ['/x', '/x?token={S}'])
    def test_text_after_the_url_stays(self, make_file, name, line, tail):
        url = f'https://svc:{PW}@h.example.net{tail}'.replace('{S}', PW2)
        assert fix(make_file, name, line.replace('{U}', url)) == line.replace('{U}', MARK)

    def test_hosts_of_a_list_belong_to_the_url(self, make_file):
        text = f'uri: mongodb://app:{PW}@h1:27017,h2:27017/db\n'
        assert fix(make_file, 'c.yaml', text) == f'uri: {MARK}\n'


class TestPortAndPath:
    @pytest.mark.parametrize(
        'query',
        ['keyword=programming', 'sort_key=created_at', 'compass=northwest', 'bypass=everything'],
    )
    def test_email_in_a_query_is_no_login(self, make_file, query):
        text = f'u = "http://localhost:3000/search?{query}&author=joe@example.com"\n'
        assert fix(make_file, 'a.py', text) == text

    @pytest.mark.parametrize(
        'key', ['password', 'sslpassword', 'pwd', 'client_secret', 'api_key', 'access_token']
    )
    def test_secret_with_an_at_sign_in_a_query(self, make_file, key):
        text = f'url=jdbc:mysql://db1:3306/shop?{key}={PW}@{PW2}\n'
        after = fix(make_file, 'a.properties', text)
        assert PW not in after
        assert PW2 not in after


class TestTokenAsUserName:
    HEX = '3f9a1c5e7b2d4f68' + 'a0c1e2b3d4f59687'

    @pytest.mark.parametrize('filler', ['x', '****', '${PW}', '<password>', '{pw}'])
    @pytest.mark.parametrize('token', [HEX, HEX + 'ab12cd34', 'Vq7mRz4kTn9LwXs2' + 'Hd3p'])
    def test_token_is_found(self, make_file, token, filler):
        text = f'git clone https://{token}:{filler}@git.example.org/a.git\n'
        assert token not in fix(make_file, 'run.txt', text)

    @pytest.mark.parametrize('filler', ['x', '****', '${PW}', '<password>', '{pw}'])
    @pytest.mark.parametrize(
        'user',
        [
            'readonly_analytics_user',
            'svc_account_eu_west_1',
            'my-app-production-2024',
            'github-actions-deploybot1',
            'postgresReplicaUser1',
            'terraformStateReader2',
            'c3a1f0',
        ],
    )
    def test_user_name_stays(self, make_file, user, filler):
        text = f'url: postgres://{user}:{filler}@db.example.org/app\n'
        assert fix(make_file, 'c.yaml', text) == text

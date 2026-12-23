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
        [
            'AUTH_TOKEN="Bearer {T}"\n',
            'AUTH_TOKEN="token={T}"\n',
            'AUTH_TOKEN="acme-bot:{T}"\n',
            'AUTH_TOKEN="{T}:{P}"\n',
        ],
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


class TestTwoSecretsOnALine:
    @pytest.mark.parametrize(
        'name,line',
        [
            ('a.xml', '<i>password={A}</i><i>api_key={B}</i>\n'),
            ('a.html', '<ul><li>https://ci:{A}@h.example.net/x</li><li>password:{B}</li></ul>\n'),
            ('a.html', '<ul><li>https://h.example.net/x</li><li>password:{B}</li></ul>\n'),
            ('a.md', 'https://ci:{A}@h.example.net/x<br>password:{B}<br>\n'),
            ('a.md', 'password:{A}<br>api_key:{B}<br/>token:{A}\n'),
            ('a.md', 'Use `https://ci:{A}@h.example.net/x`/`password={B}` here\n'),
            ('a.txt', '(password={A})(api_key={B})\n'),
            ('run.sh', 'x=$(run --password={A})$(run --token={B})\n'),
            ('run.sh', 'curl https://ci:{A}@h.example.net/x&&TOKEN={B} ./run\n'),
            ('run.sh', 'curl https://ci:{A}@h.example.net/x;TOKEN={B} ./run\n'),
            ('Help.jsx', '<td>Password:</td><td>{A}</td><td>api_key={B}</td>\n'),
            ('a.xml', '<i>password=</i><i>api_key={A}</i><i>token:{B}</i>\n'),
        ],
    )
    def test_both_are_replaced_and_nothing_else(self, make_file, name, line):
        text = line.replace('{A}', PW).replace('{B}', PW2)
        want = line.replace('{A}', MARK).replace('{B}', MARK)
        if 'https://ci:' in line:
            want = want.replace(f'https://ci:{MARK}@h.example.net/x', MARK)
        assert fix(make_file, name, text) == want


class TestTextAfterAnUnquotedValue:
    @pytest.mark.parametrize('password', [PW, 'Falcon' + '2031', 'aB3x' + 'K7q'])
    @pytest.mark.parametrize(
        'name,line',
        [
            ('a.html', '<p>password: {P}</p>\n'),
            ('a.xml', '<url>jdbc:mysql://db/shop?user=app;password={P}</url>\n'),
            ('a.js', 'const dsn = `host=db1\n  user=app\n  password={P}`;\n'),
            ('a.js', "const args = `run ${dry ? `--password={P}` : ''}`;\n"),
            ('a.go', 'const dsn = `host=db1\npassword={P}`\n'),
            ('run.sh', 'OUT=$(pg_dump \\\n  --host=db1 \\\n  --password={P})\n'),
            ('run.sh', '(mysql --password={P})&&echo ok\n'),
        ],
    )
    def test_only_the_value_goes(self, make_file, name, line, password):
        assert fix(make_file, name, line.replace('{P}', password)) == line.replace('{P}', MARK)

    def test_double_backticks(self, make_file):
        text = f'"""Set ``PASSWORD={PW}`` first."""\n'
        assert fix(make_file, 'a.py', text) == text.replace(PW, MARK)

    @pytest.mark.parametrize(
        'name,line',
        [
            ('a.html', '<label>Password:</label><input name="pw">\n'),
            ('a.html', '<label>Password:</label><br><input name="pw">\n'),
            ('a.py', 'passwd = passwd_from_prompt[:-1]\n'),
            ('a.py', 'token = self.read_tokens(line)[0]\n'),
            ('a.py', 'if check(a, password=args.db_password):\n    pass\n'),
            ('a.py', 'x = login(a, password=self.db_password).session\n'),
            ('a.py', 'ctx.load(cert, password=GetPassCallable().getpass)\n'),
        ],
    )
    def test_code_without_a_secret_stays(self, make_file, name, line):
        assert fix(make_file, name, line) == line


class TestCodeInTemplates:
    @pytest.mark.parametrize('name', ['a.js', 'a.ts', 'Form.tsx'])
    @pytest.mark.parametrize(
        'line',
        [
            'const b = `user=${login}&password=${form.pwdField}`;\n',
            'fetch(`/items?access_token=${session.current.value}&limit=20`);\n',
            'console.log(`New password: ${opts.password}`);\n',
            'const u = `${base}/login?client_secret=${encodeURIComponent(appSecret)}`;\n',
            'db.query(`ALTER USER app SET password = ${quote(newPassword)}`);\n',
            'const s = `api_key=${keys[0]}&x=1`;\n',
            'const s = `token=${user ? user.token : ""}`;\n',
            'const apiKey = `service-${env}-frontend`;\n',
            'const password = `Bearer ${session.accessToken}`;\n',
            'const token = `iOSAppStoreConnectAPIKeyID${n}`;\n',
            'log(`token=`, req.session.accessTokenValue, `done`);\n',
            'const s = "token="+req.session.accessTokenValue+"&v=2";\n',
            "log('token=', req.session.accessTokenValue, 'done');\n",
        ],
    )
    def test_code_stays(self, make_file, name, line):
        assert fix(make_file, name, line) == line

    @pytest.mark.parametrize(
        'secret',
        [PW, 'qwXvKpLm' + 'ZtRbHsGd', 'xK;pQ!vR' + '^wZ&nT~j', 'Kd+pQ|vR' + '/wZ,nT.j'],
    )
    def test_secret_next_to_a_variable_is_found(self, make_file, secret):
        after = fix(make_file, 'a.js', f'const dbPassword = `{secret}${{suffix}}`;\n')
        assert secret not in after

    @pytest.mark.parametrize('quote', ['"', "'"])
    def test_password_that_starts_and_ends_with_a_plus(self, make_file, quote):
        text = f'password = {quote}+{PW}+{quote}\n'
        assert fix(make_file, 'a.py', text) == f'password = {quote}{MARK}{quote}\n'


class TestVariables:
    @pytest.mark.parametrize('name', ['docker-compose.yml', '.env', 'app.properties', 'run.sh'])
    @pytest.mark.parametrize(
        'value',
        [
            'postgres://app:${DB_PASSWORD}@db:5432/app',
            'postgres://${DB_USER}:${DB_PASSWORD}@${DB_HOST}/app',
            '${db.password}',
            '${env.DB-PASSWORD}',
            '${DB_PASSWORD:?must}',
            '${DB_PASSWORD:-}',
            '${DB_PASSWORD:-$OTHER}',
        ],
    )
    @pytest.mark.parametrize('quote', ['', '"'])
    def test_variable_is_no_secret(self, make_file, name, value, quote):
        sep = ': ' if name.endswith('.yml') else '='
        text = f'DATABASE_PASSWORD{sep}{quote}{value}{quote}\n'
        assert fix(make_file, name, text) == text

    @pytest.mark.parametrize(
        'value',
        [
            '${DB_PASSWORD:-{P}}',
            '${DB_PASSWORD-{P}}',
            '${DB_PASSWORD:={P}}',
            '${db.password:{P}}',
            'postgres://app:{P}@${DB_HOST}/app',
        ],
    )
    def test_default_value_is_found(self, make_file, value):
        text = f'DATABASE_PASSWORD={value.replace("{P}", PW)}\n'
        assert PW not in fix(make_file, '.env', text)


class TestEnvLookupWithAFallback:
    @pytest.mark.parametrize(
        'value',
        [
            'process.env["DB_PASSWORD"] || "{P}"',
            "process.env['DB_PASSWORD'] ?? '{P}'",
            'process.env["DB_PASSWORD"] ? process.env["DB_PASSWORD"] : "{P}"',
            '(process.env["DB_PASSWORD"] || "{P}")',
            '((process.env["DB_PASSWORD"] || "{P}"))',
        ],
    )
    def test_only_the_fallback_goes(self, make_file, value):
        text = f'const password = {value};\n'
        after = fix(make_file, 'a.js', text.replace('{P}', PW))
        assert after == text.replace('{P}', MARK)

    @pytest.mark.parametrize(
        'value', ['process.env["DB_PASSWORD"]', 'process.env["DB_PASSWORD"] || ""']
    )
    def test_lookup_alone_stays(self, make_file, value):
        text = f'const password = {value};\n'
        assert fix(make_file, 'a.js', text) == text


class TestKnownLimits:
    """Secrets that are not found. The manual names each of these under Limitations:
    when one is found after a change, change the text there too."""

    @pytest.mark.parametrize(
        'name,line',
        [
            # The query of a URL without user:password@.
            ('a.py', 'u = "https://h.example.com/x?api_key={S}"\n'),
            ('a.js', 'const apiKey = `https://h.example.com/x?api_key={S}`;\n'),
            ('a.properties', 'url=jdbc:mysql://h.example.com/db?user=app&password={S}\n'),
            # The path and the fragment behind a placeholder password.
            ('a.py', 'u = "https://app:${PW}@h.example.com/hook/{S}"\n'),
            ('a.py', 'u = "https://app:${PW}@h.example.com/x#{S}"\n'),
            # A slash in the user name.
            ('a.sh', 'PROXY=http://CORP/user:{S}@proxy.example.com\n'),
            # Names that are not known, a name with a type, the default of a lookup.
            ('.env', 'ADMIN_PASSWORD={S}\n'),
            ('.env', 'PGPASSWORD={S}\n'),
            ('a.py', 'user_password = "{S}"\n'),
            ('a.py', 'token: str = "{S}"\n'),
            ('a.py', 'x = os.getenv("DB_PASSWORD", "{S}")\n'),
            ('a.js', 'const password = process.env.X || "{S}";\n'),
            # Behind a variable, in a quoted $(...), and the first argument of a call.
            ('.env', 'DB_PASSWORD="${STAGE}-{S}"\n'),
            ('a.sh', 'OUT="$(cmd --password={S} x)"\n'),
            ('a.py', 'db = connect(password="{S}")\n'),
        ],
    )
    def test_not_found(self, make_file, name, line):
        path = make_file(name, line.replace('{S}', PW))
        assert scan_file(path, config=Config()) == []

    @pytest.mark.parametrize(
        'query',
        [
            'sig=' + 'aB3xK7qLm2',
            'key=' + '4920175538',
            'client_secret=' + 'qmzkvtrw',
            'client_secret=' + 'aB3xK7q',
            'client_secret=' + 'QMZKVTRW',
        ],
    )
    def test_query_value_next_to_a_placeholder(self, make_file, query):
        path = make_file('a.py', f'u = "https://app:${{PW}}@h.example.com/x?{query}"\n')
        assert scan_file(path, config=Config()) == []

    @pytest.mark.parametrize('sign', ['#', ';', ',', ']', '}'])
    def test_unquoted_password_with_a_closing_sign(self, make_file, sign):
        after = fix(make_file, '.env', f'DB_PASSWORD={PW}{sign}{PW2}\n')
        assert after == f'DB_PASSWORD={MARK}{sign}{PW2}\n'

"""Credentials inside quoted text that is assigned to a name, and in triple quotes.

All values are synthetic and built while the tests run."""

import random
import string
import time

import pytest

from credactor.config import Config
from credactor.redactor import fix_all
from credactor.scanner import _scan_named_blocks, scan_file, scan_line, scan_lines

MARK = 'REDACTED_BY_CREDACTOR'
PW = 'aB3xK7' + 'qLm2Zt9R'

FORMS = [
    ('a.py', 'conn = "host=h password={S} dbname=x"\n'),
    ('a.py', "conn = 'host=h password={S} dbname=x'  # local\n"),
    ('a.py', 'cmd = "mysql --password={S} db"\n'),
    ('a.py', 'run(c="PASSWORD={S}&&run_me", t=3)\n'),
    ('a.py', 'cmd = "PASSWORD={S}|grep x"\n'),
    ('a.py', 'cmd = "sh -c \'mysql --password={S}\' x"\n'),
    ('a.py', 'cfg = {"dsn": "host=h password={S}"}\n'),
    ('a.py', 'dsn = os.environ.get("D", "host=h password={S} dbname=x")\n'),
    ('a.py', 'connect(dsn="host=h password={S}")\n'),
    ('a.py', 'def f(dsn="host=h password={S}"):\n'),
    ('a.py', 'msg = "login with password: {S} now"\n'),
    ('a.py', 'body = \'{"user": "bob", "password": "{S}"}\'\n'),
    ('a.py', 'body = "user=bob&password={S}&x=1"\n'),
    ('a.py', 'text = "password={S}\\n"\n'),
    ('a.js', 'const d = process.env.D || "host=h password={S} dbname=x";\n'),
    ('a.java', 'String j = "{\\"password\\": \\"{S}\\"}";\n'),
    ('a.cs', 'var c = "Server=h;Password={S};Db=x";\n'),
    ('web.config', '<add connectionString="Server=h;Password={S};Db=x" />\n'),
    ('a.yaml', 'dsn: "host=h password={S} dbname=x"\n'),
    ('.env', 'DSN="host=h password={S} dbname=x"\n'),
    ('a.py', 'password = """{S}"""\n'),
    ('a.py', "api_key = '''{S}'''\n"),
    ('a.py', 'f(password="""{S}""", t=3)\n'),
    ('a.py', 'password = """\n{S}\n"""\n'),
    ('a.py', 'password = """\\\n{S}"""\n'),
    ('a.py', 'x = """a b"""\npassword="""\n{S}\n"""\n'),
    ('a.py', 'password = r"""{S}"""\n'),
    ('a.py', 'conn = r"user=a|password={S}|x=2"\n'),
    ('a.py', 'conn = r"password={S}\\n"\n'),
    ('a.rb', 'c => "user=a password={S}\\nx=2",\n'),
    ('a.py', 'x = \'"\'; conn = "password={S}"\n'),
    ('a.py', 'x = "\\\\"; conn = "password={S}"\n'),
    ('a.xml', '<add connectionString="Server=h;Password=&quot;{S}&quot;;Db=x" />\n'),
    ('a.xml', '<add cfg="{&#34;password&#34;: &#34;{S}&#34;, &#34;a&#34;: 1}" />\n'),
    ('a.xml', '<add value="user=bob&amp;password={S}&amp;x=1" />\n'),
]


def fix(make_file, name, text, **options):
    path = make_file(name, text)
    config = Config(no_backup=True, **options)
    root = path[: -len(name)]
    assert fix_all(scan_file(path, config=config), root, config) == 0
    with open(path, encoding='utf-8') as fh:
        after = fh.read()
    assert scan_file(path, config=config) == []
    return after


def values(line, name='a.py'):
    return [f['full_value'] for f in scan_line(1, line, name)]


@pytest.mark.parametrize('name,text', FORMS)
def test_found_and_nothing_else_replaced(make_file, name, text):
    assert fix(make_file, name, text.replace('{S}', PW)) == text.replace('{S}', MARK)


@pytest.mark.parametrize('name,text', FORMS)
@pytest.mark.parametrize('mode', ['env', 'mask'])
def test_other_modes(make_file, name, text, mode):
    after = fix(make_file, name, text.replace('{S}', PW), replace_mode=mode)
    before, _, behind = text.partition('{S}')
    assert PW not in after
    assert after.startswith(before.rstrip('"\'\\'))
    assert after.endswith(behind.lstrip('"\'\\'))


@pytest.mark.parametrize('sign', list('!#$%&)*+,-/:<=>?@[]^_{|}~'))
@pytest.mark.parametrize(
    'text', ['conn = "host=h password={S} dbname=x"', 'c = "Server=h;Password={S};Db=x";']
)
def test_password_with_a_sign_is_taken_whole(text, sign):
    password = 'aB3xK7' + sign + 'Lm2Zt9R'
    assert values(text.replace('{S}', password)) == [password]


@pytest.mark.parametrize(
    'text',
    [
        'enter your password: then press OK',
        'Password: must have at least 8 characters',
        'missing token: check the documentation',
        'password: required, token: optional',
        'invalid password=%s for user=%s',
        'password={password} dbname={name}',
        'password=${DB_PASSWORD} dbname=x',
        'password=$DB_PASSWORD dbname=x',
        'password=<your-password> host=h',
        'password=request.form.password',
        'password=basic_credentials[1]',
        'password=your_password_here',
        'password=changeme host=h',
        'password=' + MARK + ' host=h',
        'token=([A-Za-z0-9]+)&',
        'UPDATE users SET password=:new_password',
        'grant_type=client_credentials&client_secret=',
        'https://h.example.com/x?page_token=next&token=first',
        "password='the name of the user'",
        'token=(?P<token>[0-9a-f]{40})',
        'token=[A-Za-z0-9_-]{20,}',
        '^token: ([a-zA-Z0-9]+)$',
        r'password: ^(?=.*[A-Z])(?=.*\d).{8,}$',
        r'password: \x1b[31m%s\x1b[0m',
        'docker login --password-file=/run/secrets/db_password',
    ],
)
@pytest.mark.parametrize('line', ['x = "{T}"', 'f(help="{T}")', 'x = os.getenv("X", "{T}")'])
def test_ordinary_text_is_not_reported(line, text):
    assert values(line.replace('{T}', text)) == []


@pytest.mark.parametrize('sign', ['.', '('])
def test_password_that_reads_as_code_is_missed(sign):
    # The same holds for password = "...": a member or a call. The manual says so.
    password = 'aB3xK7' + sign + 'Lm2Zt9R'
    assert values(f'password = "{password}"') == []
    assert values(f'conn = "host=h password={password} dbname=x"') == []


@pytest.mark.parametrize(
    ('name', 'line'),
    [
        ('a.py', """dsn = f"host={h} password={os.getenv('DB_PASSWORD', '')} dbname={d}\""""),
        ('a.py', """dsn = f'host={h} password={os.getenv("DB_PASSWORD", "")} dbname={d}'"""),
        ('a.py', """x = f"a password={c.get('db', {}).get('pw')} b\""""),
        ('a.tf', 'x = "h=a password=${jsondecode(data.sm.db.secret_string)["password"]} d=b"'),
        ('a.tf', 'x = "Server=a;Password=${lookup(var.secrets, "db_password")};Database=b"'),
        ('a.tf', 'x = "Password=${var.password != "" ? var.password : random.db.result};D=b"'),
        ('a.sh', 'DSN="Server=a;Password=$(urlencode "$DB_PASSWORD");Database=b"'),
        ('a.sh', 'DSN="h=a password=$(kubectl get secret db -o jsonpath="{.data.pw}") d=b"'),
        ('a.php', '$dsn = "Server=a;Password={$this->config->get("db.password")};x=1";'),
        ('a.sh', 'DSN="host=h password=$(get-secret "db/main") dbname=x"'),
        ('a.sh', 'DSN="Server=a;Password=$(./getpw.sh "$1");Database=b"'),
        ('a.sh', 'curl -d "user=a&password=$(~/bin/getpw "$1")&x=1" https://h'),
        ('a.sh', 'DSN="h=a password=$(jq -r ".a" "$f" | tr -d ")") d=b"'),
        ('a.sh', 'DSN="h=a password=$(vault read "a" \\'),
        ('a.tf', 'x = "h=a password=${module.prod-db.outputs["password"]} d=b"'),
        ('a.tf', 'x = "h=a password=${lookup(var.db-creds, "password")} d=b"'),
        ('a.tf', 'x = "h=a password=${!var.on ? "" : var.p} d=b"'),
        ('a.tf', 'x = "h=a password=${var.db_passwords[*]["x"]} d=b"'),
        ('a.php', '$x = "h=a password={$config?->get("db.password")} d=b";'),
        ('a.php', """$x = "h=a password={$row['a']["pw"]} d=b";"""),
        ('a.php', '$x = "h=a password={$c->get(\\App\\Cfg::X, "y")} d=b";'),
        ('a.rb', 'x = "h=a password=#{config&.dig("db", "password")} d=b"'),
        ('a.kt', 'val x = "h=a password=${config!!.getString("db.password")} d=b"'),
        ('a.yml', 'x: "h=a password=$(get-secret "x") d=b"'),
        ('a.rb', """x = "password=#{ENV.fetch('DB_PASSWORD', 'x1')}\""""),
        ('a.ps1', 'x = "Password=$($cred.GetNetworkCredential().Password)"'),
        ('a.py', 'password = f"""{cfg["password"]}"""'),
        ('a.py', 'api_key = f"""{self.api_key}"""'),
        ('a.cs', 'q = "UPDATE Users SET password=@NewPassword WHERE id=@Id";'),
        ('a.yaml', 'e: "DB_SECRET=arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db"'),
        ('a.yaml', 'e: "--password=((db_password))"'),
        ('a.yaml', 'e: "Password=@Microsoft.KeyVault(VaultName=v;SecretName=mysecret1)"'),
        ('a.yaml', 'e: "password=%DB_PASSWORD%"'),
        ('a.yaml', 'e: "password=__DB_PASSWORD1__"'),
        ('a.yaml', 'e: "token=projects/p1/secrets/s1/versions/latest"'),
        ('a.sh', 'CMD="mysql --password=`aws ssm get-parameter --name /prod/db1/pw`"'),
    ],
)
def test_reference_to_a_secret_is_not_reported(name, line):
    assert values(line, name) == []


@pytest.mark.parametrize('value', ['@' + PW, PW + '{ab,c}', '{user}' + PW, '{' + PW])
def test_password_that_looks_a_little_like_a_reference(value):
    assert values(f'x = "password={value} z"') == [value]


@pytest.mark.parametrize(
    ('text', 'left'),
    [
        ('c = "Server=h;Password={S}&Xy;Database=app"', 'c = "Server=h;Password={S};Database=app"'),
        (r'c = "user=b&password={S}\u0026scope=r"', None),
        (r'c = "user=b\u0026password={S}\u0026scope=r"', None),
        (r'c = "password={S}\x00scope"', None),
    ],
)
def test_text_behind_the_password_stays(make_file, text, left):
    after = fix(make_file, 'a.js', text.replace('{S}', PW) + '\n')
    assert after == (left or text).replace('{S}', MARK) + '\n'


@pytest.mark.parametrize('end', [';Wd4!pN', '&w=pN7'])
@pytest.mark.parametrize(
    'text',
    [
        'PASSWORD = "{S}"\ndsn = "host=h password={S} dbname=x"\n',
        'dsn = "host=h password={S} dbname=x"\nPASSWORD = "{S}"\n',
        'x = "password={S}?x=1"; password = "{S}"\n',
    ],
)
def test_end_of_a_password_that_the_file_holds_whole(make_file, text, end):
    # The text alone gives PASSWORD up to the sign, and the end stayed in the file.
    assert fix(make_file, 'a.py', text.replace('{S}', PW + end)) == text.replace('{S}', MARK)


def test_shorter_password_is_not_made_longer(make_file):
    text = 'a = "password={S} x"\nPASSWORD = "{S};Wd4!pN"\n'
    assert values(text.splitlines()[0].replace('{S}', PW)) == [PW]
    assert PW not in fix(make_file, 'a.py', text.replace('{S}', PW))


@pytest.mark.parametrize('value', ['{b8(GPJ7K#.TSJ.S', '{Sun[w7!Kd9xQ2', '{blue(w7Kd9xQ2mZLp'])
def test_password_with_an_open_bracket(value):
    # In a text it reads as a call that the quote cut, and is left.
    assert values(f'conn = "host=h password={value} dbname=x"') == []
    assert values(f'password = "{value}"') == [value]
    assert values(f'PASSWORD={value}', '.env') == [value.partition('#')[0]]


@pytest.mark.parametrize('sign', ['{^', '{9', '['])
def test_bracket_in_a_password_inside_json(make_file, sign):
    text = 'const s = \'{"dsn": "host=h password={S} dbname=app", "retries": 3}\';\n'
    after = fix(make_file, 'a.js', text.replace('{S}', PW + sign + '7d9^x'))
    assert after == text.replace('{S}', MARK)


@pytest.mark.parametrize(
    ('name', 'line', 'found'),
    [
        ('a.py', 'connect("host=h password={$ummer2024")', '{$ummer2024'),
        ('a.py', 'connect("host=h password=${Summer.Rain")', '${Summer.Rain'),
        ('a.sh', 'mysql "--password={$ecret2024"', '{$ecret2024'),
        ('a.yml', 'password: {Tiger.Lion}', '{Tiger.Lion'),
        ('.env', 'DB_PASSWORD={kQrbXwLe.ZmTpRvNs}', '{kQrbXwLe.ZmTpRvNs'),
        ('a.sh', 'PASSWORD={wKq.xQz}9mZpL3vTr7Kd', '{wKq.xQz'),
        ('a.py', 'connect("password={Tiger.Lion}-Kd9mQ2xV7pL")', '{Tiger.Lion'),
        ('a.js', 'const c = { password: `xQ{7kLm!9pRt2Wz`, user: "bob" };', 'xQ{7kLm!9pRt2Wz'),
        ('a.sh', 'f() { mysql --password=xQ{7kLm!9pRt2Wz -e "select 1"; }', 'xQ{7kLm!9pRt2Wz'),
        ('a.py', 'if (a) { f("h password=aB{9kQmZ2xv7 app=\'my\'"); }', 'aB{9kQmZ2xv7'),
        ('a.py', 'c = {"password": "${kL9mQ2xv!", "p": "a}b"}', '${kL9mQ2xv!'),
    ],
)
def test_password_that_starts_like_a_lookup(name, line, found):
    assert values(line, name) == [found]


@pytest.mark.parametrize(
    'line',
    [
        '''x="h password=$(get-secret "db" | tr -d '"') d=x"''',
        '''x="h password=$(getpw "$1" | awk -F'"' '{print $4}') d=x"''',
        '''x="h password=$(kubectl -n"$NS" get secret db) d=x"''',
        '''x="h password=$(get-secret db_"$ENV") d=x"''',
        '''x="h password=pre-$(get-secret "db") d=x"''',
        """x="h password=$(get-secret "db/main" &&""",
        """x = "h password=${lookup(var.db-creds, "password",""",
        '''x = "h password=#{config.password.delete('"')} d=x"''',
        """x = "Password=$(Get-Secret -Name "db" `""",
        """x = f'{{"user": "a", "password": "{os.environ["DB_PASSWORD"]}"}}\'""",
        '''x = f"user=a&password={db.password + suffix}&x=1"''',
    ],
)
def test_code_that_is_cut_in_a_text_is_left(line):
    assert values(line, 'a.sh') == values(line, 'a.py') == []


@pytest.mark.parametrize(
    'line',
    [
        'ARGS="-u bob ${DB_PASSWORD:+--password=$DB_PASSWORD} -h db"',
        'OPTS="${TOKEN:+--token=$TOKEN}"',
        'X="a ${DB_PASSWORD:?missing_env_v2} b"',
        'X="--set-secrets=DB_PASSWORD=db-password-$ENV:latest"',
        'X="--region x --set-secrets=API_KEY=payments-api-key-$STAGE:3"',
        'X="--set-secrets DB_PASSWORD=app-$_ENV-db --region x"',
        'X="--set-secrets=DB_PASSWORD=db-password-prod:latest,API_KEY=api-key-prod:3"',
        'X = "secret=app1-{env}:latest".format(env=e)',
        'X = "token=svc2-{region}-key".format(region=r)',
        'X="h password=pre-`cat pw.txt` d=x"',
        'X="--password=@/run/secrets/db -h db"',
        'X="--password=kv/prod/db#password -h db"',
        'X="--password=app/prod/db_password@2 -h db"',
        'X="--token=public_key_v2 -h db"',
        'X="--token=k8s-secret-name -h db"',
        'X = "password=\\(password) d=x"',
        'X="Server=a;Password=pre-%PASSWORD%;x=1"',
        'X="${DB_PASSWORD:-Qpu<$nL49{%tmc}"',
    ],
)
def test_name_with_a_variable_in_it_is_left(line):
    assert values(line, 'a.sh') == values(line, 'a.py') == []


def test_default_of_a_variable(make_file):
    text = 'e:\n  P: "${DB_PASSWORD:-{S}}"\n  D: "h=a password=${DB_PASSWORD:-{S}} d=x"\n'
    assert fix(make_file, 'a.yml', text.replace('{S}', PW)) == text.replace('{S}', MARK)


@pytest.mark.parametrize('password', ['@dmin1234', '@summer2024', '@London_Bridge'])
@pytest.mark.parametrize(
    'text',
    [
        'c = "Server=h;User Id=sa;Password={S};Database=app"',
        'c = "ALTER LOGIN sa WITH PASSWORD=\'{S}\'"',
        'c = "mysqldump -uroot --password={S} orders"',
    ],
)
def test_password_with_an_at_sign_is_no_sql_parameter(text, password):
    assert values(text.replace('{S}', password)) == [password]


def test_text_between_two_strings_is_code():
    assert values('u = "password=" + quote(password=user1.name9) + "&x=1"') == []


def test_two_passwords_on_one_line():
    other = PW[::-1]
    line = f'a, b = dict(d="password={PW} x"), dict(d="password={other} x")'
    assert values(line) == [PW, other]


def test_token_and_url_inside_a_quoted_value_are_kept_apart(make_file):
    # The whole value took the place of the two findings, and the URL stayed.
    token = 'AKIA' + 'RA5X6OW3KDHKGE4K'
    text = 'f(dsn=\'api_key = "{U}, Bearer {T} and more"\')\n'
    line = text.replace('{U}', f'https://bob:{PW}@h/db').replace('{T}', token)
    expected = text.replace('{U}', MARK).replace('{T}', MARK)
    assert fix(make_file, 'a.py', line) == expected


@pytest.mark.parametrize('password', ['yZIe*f7Ja1hR&&56', 'DByvp7KX7b75m8Q&'])
def test_whole_value_of_an_argument_is_kept(password):
    line = 'c = connect(dsn="host=h password={S} dbname=x")'
    assert values(line.replace('{S}', password)) == [password]


def test_ignore_comment_covers_the_block(make_file):
    path = make_file('a.py', f'password = """\n{PW}  # credactor:ignore\n"""\n')
    assert scan_file(path, config=Config()) == []


def test_random_passwords_are_found():
    rng = random.Random(5)
    signs = string.ascii_letters + string.digits
    for _ in range(300):
        password = 'a1' + ''.join(rng.choice(signs) for _ in range(14))
        assert values(f'conn = "host=h password={password} dbname=x"') == [password]


@pytest.mark.parametrize(
    'part',
    ['x="', 'x="\\"', 'x = "password=a,', 'x = "password: then" '],
)
def test_long_lines_stay_fast(part):
    line = part * (200_000 // len(part))
    start = time.perf_counter()
    scan_line(1, line, 'a.py')
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize(
    'line',
    [
        'x: "password={' + ' ' * 20_000 + '"',
        'x: "password=' + '${password:-' * 700 + '"',
        'x: "password=' + '${password:-' * 400 + '}' * 400 + '"',
        'x: "' + 'secret=${a:-' * 680 + '"',
        'x: "password=' + '{a' * 4_000 + '"',
        'x: "password=' + '{ ' * 4_000 + '"',
        'x: "password=' + ',' * 12_000 + '}"',
        'x: "' + '([{' + 'secret=$((' * 800 + '"',
        'x: "' + 'password={a( ' * 600 + '" "' + ')}' * 300,
    ],
)
def test_many_open_fields_stay_fast(line):
    # Under the length limit for a line, which would hide the time.
    start = time.perf_counter()
    for _ in range(3):
        scan_line(1, line, 'a.yml')
    assert time.perf_counter() - start < 4


def test_nested_defaults_stay_fast():
    line = 'x: "password=' + '${password:-' * 650 + '}' * 650 + '"'
    start = time.perf_counter()
    for _ in range(10):
        scan_line(1, line, 'a.yml')
    assert time.perf_counter() - start < 3


def test_long_default_is_found():
    value = 'aB3dE5gH7k' * 90
    found = scan_line(1, f'x: "run ${{DB_PASSWORD:-{value}}} now"', 'a.yml')
    assert [f['full_value'] for f in found] == [value]


def test_block_search_stays_fast_in_a_file_of_encoded_data():
    text = 'a' * 2_000_000 + '"""'
    start = time.perf_counter()
    findings = []
    _scan_named_blocks('a.py', text.splitlines(True), text, findings, None, None, 0, None)
    assert findings == []
    assert time.perf_counter() - start < 2


def test_many_values_with_the_same_start_take_linear_time():
    lines = []
    for n in range(8_000):
        lines += [f'a = "h password={PW};{n:06}Qz x=1"\n', f'password = "{PW};{n:06}Qz"\n']
    start = time.perf_counter()
    found = scan_lines('a.py', lines)
    assert time.perf_counter() - start < 10
    assert len({f['full_value'] for f in found}) == 8_000

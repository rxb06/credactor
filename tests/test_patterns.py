"""Unit tests for regex patterns in credactor.patterns."""

import random
import re
import string
import time

import pytest

from credactor import scanner
from credactor.config import Config
from credactor.patterns import (
    _AWS_RE,
    _CONN_STRING_RE,
    _CONN_USERINFO_RE,
    _GCP_RE,
    _GITHUB_RE,
    _GITLAB_RE,
    _KEYWORD_GATE,
    _NPM_RE,
    _PEM_KEY_RE,
    _PYPI_RE,
    _SLACK_RE,
    _STRIPE_LIVE_RE,
    _TELEGRAM_RE,
    _TWILIO_RE,
    ASSIGNMENT_RE,
    CRED_VAR_PATTERNS,
    DYNAMIC_LOOKUP_RE,
    SUPPRESS_RE,
    VALUE_PATTERNS,
    ValuePattern,
    xml_attr_finditer,
)


# ---------------------------------------------------------------------------
# Provider-specific token patterns (#19)
# ---------------------------------------------------------------------------
class TestProviderPatterns:
    def test_aws_key(self):
        assert _AWS_RE.search('AKIA' + 'IOSFODNN7EXAMPLE')

    def test_gcp_key(self):
        assert _GCP_RE.search('AIzaSyA12345678' + '90abcdefghijklmnopqrstuv')

    def test_stripe_live(self):
        assert _STRIPE_LIVE_RE.search('sk_live_abcdefghij' + 'klmnopqrstuvwx')

    def test_slack_token(self):
        assert _SLACK_RE.search('xoxb-12345678' + '90-abcdefghij')

    def test_github_pat(self):
        assert _GITHUB_RE.search('ghp_ABCDEFGHIJ' + 'KLMNOPqrstuvwxyz123456')

    def test_github_pat_v2(self):
        assert _GITHUB_RE.search('github_pat_ABCDEFGHIJ' + 'KLMNOPqrst')

    def test_gitlab_pat(self):
        assert _GITLAB_RE.search('glpat-xxxxxxxxxx' + 'xxxxxxxxxx')

    def test_npm_token(self):
        assert _NPM_RE.search('npm_abcdefghijklmnop' + 'qrstuvwxyz0123456789')

    def test_pypi_token(self):
        assert _PYPI_RE.search('pypi-AgEIcHlwaS5vcmc' + 'abcdefghij' + 'klmnop')

    def test_pem_header(self):
        assert _PEM_KEY_RE.search('-----BEGIN RSA PRIVATE KEY-----')
        assert _PEM_KEY_RE.search('-----BEGIN PRIVATE KEY-----')
        assert _PEM_KEY_RE.search('-----BEGIN EC PRIVATE KEY-----')

    def test_pem_header_encrypted_and_pgp(self):
        assert _PEM_KEY_RE.search('-----BEGIN ENCRYPTED PRIVATE KEY-----')
        assert _PEM_KEY_RE.search('-----BEGIN PGP PRIVATE KEY BLOCK-----')
        assert not _PEM_KEY_RE.search('-----BEGIN PGP PUBLIC KEY BLOCK-----')
        assert not _PEM_KEY_RE.search('-----BEGIN PGP PRIVATE KEY-----')

    def test_no_false_positive_aws(self):
        assert not _AWS_RE.search('AKIANOTLONG')  # too short

    def test_no_false_positive_gcp(self):
        assert not _GCP_RE.search('AIzaShort')  # too short


# ---------------------------------------------------------------------------
# Connection strings (#17)
# ---------------------------------------------------------------------------
class TestConnectionStrings:
    def test_postgres(self):
        conn = 'postgresql://admin:s3cretP' + '@ss@db.host.com:5432/mydb'
        assert _CONN_STRING_RE.search(conn)

    def test_mongodb(self):
        conn = 'mongodb+srv://user:p4ssw0rd' + '@cluster.mongodb.net/db'
        assert _CONN_STRING_RE.search(conn)

    def test_redis(self):
        conn = 'redis://default:mypassword' + '@redis.host.io:6379'
        assert _CONN_STRING_RE.search(conn)

    def test_no_match_without_creds(self):
        assert not _CONN_STRING_RE.search('https://example.com/path')

    @pytest.mark.parametrize(
        'scheme',
        ['postgres', 'mysql', 'redis', 'amqp', 'mongodb+srv', 'https'],
    )
    def test_userless_url_matches_conn_and_userinfo(self, scheme):
        pw = 's3cr3t' + 'P4ssw0rd'
        conn = f'{scheme}://:{pw}@host.example.com:6379/app'
        m_conn = _CONN_STRING_RE.search(conn)
        assert m_conn is not None
        assert m_conn.group(0) == conn
        m_info = _CONN_USERINFO_RE.search(conn)
        assert m_info is not None
        assert m_info.group('userinfo') == f':{pw}'
        assert m_info.group('password') == pw

    def test_port_and_email_query_param_does_not_match(self):
        assert not _CONN_STRING_RE.search('https://example.com:8080/path?email=user@example.com')
        assert not _CONN_USERINFO_RE.search('https://example.com:8080/path?email=user@example.com')

    def test_port_and_scoped_path_does_not_match(self):
        assert not _CONN_STRING_RE.search('https://registry.npmjs.org:443/@scope/pkg')
        assert not _CONN_USERINFO_RE.search('https://registry.npmjs.org:443/@scope/pkg')

    def test_password_starting_with_digits_and_slash_matches_conn_and_userinfo(self):
        pw_pg = '2024/' + 'aB3cD6eF' + '9gH2jK5m'
        pg_url = f'postgres://admin:{pw_pg}@db.example.com/app'
        m_conn = _CONN_STRING_RE.search(pg_url)
        assert m_conn is not None
        assert m_conn.group(0) == pg_url
        m_info = _CONN_USERINFO_RE.search(pg_url)
        assert m_info is not None
        assert m_info.group('userinfo') == f'admin:{pw_pg}'
        assert m_info.group('password') == pw_pg

        pw_redis = '7/' + 'xK9mL2vQ' + '7nR5pT8w'
        tok = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'
        redis_url = f'redis://:{pw_redis}@host:6379/0?key={tok}'
        m_conn = _CONN_STRING_RE.search(redis_url)
        assert m_conn is not None
        assert m_conn.group(0) == redis_url
        m_info = _CONN_USERINFO_RE.search(redis_url)
        assert m_info is not None
        assert m_info.group('userinfo') == f':{pw_redis}'
        assert m_info.group('password') == pw_redis

    def test_long_url_with_query_past_256_chars_matches_whole(self):
        pw = 'xK9mL2' + 'vQ7nR5pT8w'
        sec = 'Ab3Cd6' + 'Ef9Gh2Jk5Mn8Pq1Rs4'
        long_path = 'segment/' * 36
        conn = f'https://svc:{pw}@api.example.com/{long_path}v1?client_secret={sec}'
        at_pos = conn.index('@')
        assert conn.index('client_secret=') - (at_pos + 1) > 256
        m = _CONN_STRING_RE.search(conn)
        assert m is not None
        assert m.group(0) == conn


# ---------------------------------------------------------------------------
# Assignment regex (#13 fix)
# ---------------------------------------------------------------------------
class TestAssignmentRegex:
    def test_quoted_value(self):
        m = ASSIGNMENT_RE.search('api_key = "sk-abc123xyz"')
        assert m
        assert m.group('val_q') == 'sk-abc123xyz'

    def test_single_quoted(self):
        m = ASSIGNMENT_RE.search("api_key = 'sk-abc123xyz'")
        assert m
        assert m.group('val_q') == 'sk-abc123xyz'

    def test_unquoted_stops_at_comment(self):
        m = ASSIGNMENT_RE.search('api_key = sk-abc123xyz  # my key')
        assert m
        val = m.group('val_u')
        assert val == 'sk-abc123xyz'

    def test_unquoted_does_not_include_quotes(self):
        m = ASSIGNMENT_RE.search('key = value"extra"')
        assert m
        val = m.group('val_u')
        assert '"' not in (val or '')

    def test_dict_colon(self):
        m = ASSIGNMENT_RE.search('"api_key": "sk-abc123xyz"')
        assert m
        assert m.group('val_q') == 'sk-abc123xyz'

    def test_unquoted_env_interpolation_captures_closing_brace(self):
        # A complete ${POSIX_NAME} must reach the safe-value check intact;
        # stopping at '}' delivered '${DB_PASSWORD' — unclosed, so the
        # compose/CI idiom flagged as a hardcoded secret.
        m = ASSIGNMENT_RE.search('password: ${DB_PASSWORD}')
        assert m
        assert m.group('val_u') == '${DB_PASSWORD}'

    def test_unquoted_shell_default_still_stops_at_brace(self):
        # ${VAR:-fallback} is NOT a pure name interpolation — the fallback
        # can be a real secret, so it must keep arriving unclosed (and flag).
        # Pins that the broad \$\{[^}]+\} capture variant can never land.
        m = ASSIGNMENT_RE.search('password: ${PW:-hunter2secret99}')
        assert m
        assert m.group('val_u') == '${PW:-hunter2secret99'

    def test_oversized_var_name_truncates_without_dropping_match(self):
        # The var capture is bounded to {1,128} (quadratic-backtracking guard).
        # A longer identifier must still match — with the captured name
        # truncated to its trailing 128 chars — so the value is never lost.
        m = ASSIGNMENT_RE.search('x' * 129 + ' = "v1secret"')
        assert m
        assert len(m.group('var')) == 128
        assert m.group('val_q') == 'v1secret'

    def test_backtick_quoted_value_captured_without_backticks(self):
        rng = random.Random(20261218)
        token = ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(30))
        for line in (
            f'var apiToken = `{token}`',
            f'apiToken := `{token}`',
            f'const apiToken = `{token}`;',
        ):
            m = ASSIGNMENT_RE.search(line)
            assert m
            assert m.group('q') == '`'
            assert m.group('val_q') == token
            assert m.group('val_u') is None

    def test_unquoted_keeps_internal_backticks(self):
        m = ASSIGNMENT_RE.search('key = value`extra`')
        assert m
        val = m.group('val_u')
        assert val == 'value`extra`'

    def test_unclosed_leading_backtick_stripped_from_val_u(self):
        m = ASSIGNMENT_RE.search('var apiToken = `mySecretValue123456')
        assert m
        assert m.group('val_q') is None
        assert m.group('val_u') == 'mySecretValue123456'

    def test_double_and_single_quoted_value_containing_backtick(self):
        val = 'abc' + '`' + 'def123456'
        for line in (f'password = "{val}"', f"password = '{val}'"):
            m = ASSIGNMENT_RE.search(line)
            assert m
            assert m.group('val_q') == val
            assert m.group('val_u') is None


# ---------------------------------------------------------------------------
# XML attribute (#21)
# ---------------------------------------------------------------------------
class TestXmlAttr:
    def test_xml_password_key_first(self):
        line = '<add key="Password" value="s3cretP@ssw0rd123!!" />'
        results = list(xml_attr_finditer(line))
        assert len(results) >= 1
        key, val, span = results[0]
        assert key == 'Password'
        assert val == 's3cretP@ssw0rd123!!'
        assert line[span[0] : span[1]] == val

    def test_xml_value_first(self):
        line = '<add value="s3cretP@ssw0rd123!!" key="Password" />'
        results = list(xml_attr_finditer(line))
        assert len(results) >= 1
        key, val, span = results[0]
        assert key == 'Password'
        assert val == 's3cretP@ssw0rd123!!'
        # L2: the span must locate the value within the line for dedup
        assert line[span[0] : span[1]] == val

    def test_xml_name_variant(self):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        line = f'<setting name="api_key" value="{key}" />'
        results = list(xml_attr_finditer(line))
        assert len(results) >= 1
        assert results[0][0] == 'api_key'


class TestValuePattern:
    def test_named_fields_and_positional_unpacking(self):
        vp = VALUE_PATTERNS[0]
        assert isinstance(vp, ValuePattern)
        assert vp.severity == 'critical'
        assert isinstance(vp.keywords, tuple) and len(vp.keywords) > 0
        assert vp.env_name is None
        assert vp.context == ()
        # Positional unpacking covers all 7 fields.
        pattern, label, min_ent, severity, keywords, env_name, context = vp
        assert (pattern, label, min_ent, severity, keywords, env_name, context) == (
            vp.pattern,
            vp.label,
            vp.min_entropy,
            vp.severity,
            vp.keywords,
            vp.env_name,
            vp.context,
        )
        default_vp = ValuePattern(re.compile(r'x'), 'default test', 0.0, 'critical')
        assert default_vp.keywords == ()
        assert default_vp.env_name is None


# ---------------------------------------------------------------------------
# Variable name patterns
# ---------------------------------------------------------------------------
class TestCredVarPatterns:
    @pytest.mark.parametrize(
        'name',
        [
            'api_key',
            'API_KEY',
            'apikey',
            'api-key',
            'password',
            'PASSWD',
            'db_password',
            'access_token',
            'auth_token',
            'bearer_token',
            'client_secret',
            'secret_key',
            'private_key',
            'webhook_secret',
            'bot_token',
            'database_url',
            'db_conn_string',
            # bare `token` is in the manual's verified high-tier examples
            'token',
            'TOKEN',
            # hyphen-delimited keys are word-boundary-visible (k8s/YAML
            # manifests): vault/session/id tokens are genuine secrets —
            # fail-closed. Kebab pagination cursors ride along as an ACCEPTED
            # false-positive tradeoff (suppressible); pinned here so the
            # behaviour is deliberate, not accidental.
            'vault-token',
            'session-token',
            'next-page-token',
            # prefixed api_key forms: \b cannot match after '_', so these need
            # the explicit prefix alternative (manual: "a real secret in a
            # variable merely named test_api_key is still flagged")
            'test_api_key',
            'my_api_key',
            'aws_api_key',
            'stripe_api_key',
            'sendgrid_apikey',
            'TWILIO_AUTH_TOKEN',
            'twilio_auth_token',
            'my-auth-token',
            'SLACK_BOT_TOKEN',
            'GITHUB_OAUTH_TOKEN',
            'GOOGLE_REFRESH_TOKEN',
            'STRIPE_ACCESS_TOKEN',
            'API_BEARER_TOKEN',
        ],
    )
    def test_matches(self, name):
        assert CRED_VAR_PATTERNS.search(name)

    @pytest.mark.parametrize(
        'name',
        [
            'username',
            'email',
            'name',
            'description',
            'is_active',
            'count',
            'filepath',
            # the api_key prefix demands an explicit _/- separator: substrings
            # and lookalikes stay unmatched
            'okapi_key',
            'monkey',
            'keyword',
            'api_key_id',
            # \b cannot match after '_' or inside camelCase: the bare `token`
            # alternative must NOT drag in compound names — especially
            # pagination cursors, whose opaque high-entropy values would
            # otherwise become a standing FP source.
            'csrf_token',
            'next_page_token',
            'pageToken',
            'max_tokens',
            'token_count',
            'tokenizer',
            'unauthtoken',
            'myoauth_token',
            'robot_token',
            'reaccess_token',
            'unrefresh_token',
            'prebearer_token',
        ],
    )
    def test_no_match(self, name):
        assert not CRED_VAR_PATTERNS.search(name)


# ---------------------------------------------------------------------------
# Dynamic lookup patterns (#20)
# ---------------------------------------------------------------------------
class TestDynamicLookup:
    @pytest.mark.parametrize(
        'line',
        [
            'os.getenv("API_KEY")',
            'os.environ["API_KEY"]',
            'os.environ.get("API_KEY")',
            'Variable.get("my_key")',
            'config.get("key")',
            'keyring.get_password("service", "user")',
            'vault:secret/data/myapp#key',
            'ENC[AES256_GCM,data:abc123]',
            'hvac.Client(url="https://vault")',
            'password = var.db_password',
            'token = "${data.aws_secretsmanager_secret_version.x.secret_string}"',
            'value = local.api_token',
            'key = module.vault.secret',
            'pw = random_password.db.result',
        ],
    )
    def test_matches(self, line):
        assert DYNAMIC_LOOKUP_RE.search(line)

    @pytest.mark.parametrize(
        'line',
        [
            'api_key = "hardcoded_secret_value"',
            'secret = "AKIAIOSFODNN7EXAMPLE"',
            'password = "p4$$w0rd!"',
            'just_a_string',
            # T29e: a reference word inside a longer name is not a reference
            'see metadata.json',
            'import mymodule.py',
            'globalvar.name',
            'db.local.host',
            'my_random_password.value',
            'cfg.var.name',
            'x.module.y',
            'x.data.y',
            'x.random_password.y',
            'see user-data.sh',
            'see config/data.json',
            'module.exports = { password: "x" }',
        ],
    )
    def test_no_match(self, line):
        assert not DYNAMIC_LOOKUP_RE.search(line)


# ---------------------------------------------------------------------------
# Inline suppression (#3)
# ---------------------------------------------------------------------------
class TestSuppressPattern:
    def test_basic(self):
        assert SUPPRESS_RE.search('api_key = "secret"  # credactor:ignore')

    def test_case_insensitive(self):
        assert SUPPRESS_RE.search('key = "val"  # Credactor: Ignore')

    def test_no_match(self):
        assert not SUPPRESS_RE.search('api_key = "secret"  # this is fine')


class TestConnStringReDoS:
    """S4: the connection-string regex must be linear, not O(n^2)."""

    def test_real_connection_strings_still_match(self):
        for conn in (
            'postgresql://admin:s3cretP' + '@ss@db.host.com:5432/mydb',
            'mongodb+srv://user:p4ssw0rd' + '@cluster.mongodb.net/db',
            'redis://default:mypassword' + '@redis.host.io:6379',
        ):
            assert _CONN_STRING_RE.search(conn)

    def test_adversarial_input_is_bounded(self):
        import time

        # long no-@ runs separated by ':' -> O(n^2) on an unbounded regex.
        line = 'http://' + 'a' * 16000 + ':' + 'b' * 16000
        t = time.perf_counter()
        _CONN_STRING_RE.search(line)
        elapsed = time.perf_counter() - t
        assert elapsed < 0.1, f'{elapsed * 1000:.0f}ms - regex is not bounded'


def _pick(rng: random.Random, alphabet: str, n: int) -> str:
    return ''.join(rng.choice(alphabet) for _ in range(n))


_ALNUM = string.ascii_letters + string.digits
_ALNUM_DASH = _ALNUM + '_-'
_HEX_LOWER = '0123456789abcdef'
_UPPER_ALNUM = string.ascii_uppercase + string.digits
_LOWER_ALNUM = string.ascii_lowercase + string.digits


def _gen_aws(rng: random.Random) -> str:
    pfx = rng.choice(('AKIA', 'ASIA', 'ABIA', 'ACCA', 'AROA', 'AIDA', 'ANPA', 'ANVA', 'AIPA'))
    return pfx + _pick(rng, _UPPER_ALNUM, 16)


def _gen_github(rng: random.Random) -> str:
    pfx = rng.choice(('ghp_', 'gho_', 'ghs_', 'ghu_', 'ghr_', 'github_pat_'))
    return pfx + _pick(rng, _ALNUM + '_', rng.randint(16, 40))


def _gen_slack(rng: random.Random) -> str:
    if rng.random() < 0.25:
        return (
            f'xapp-{rng.randint(1, 9)}-{_pick(rng, _UPPER_ALNUM, 10)}-'
            f'{_pick(rng, string.digits, 12)}-{_pick(rng, _LOWER_ALNUM, 32)}'
        )
    pfx = rng.choice(('xoxb-', 'xoxp-', 'xoxs-', 'xoxa-', 'xoxe-', 'xoxo-', 'xoxr-'))
    # xoxe-/xoxo-/xoxr- bodies start with a digit.
    lead = _pick(rng, string.digits, 1) if pfx[3] in 'eor' else ''
    return pfx + lead + _pick(rng, _ALNUM + '-', rng.randint(11, 31)) + _pick(rng, _ALNUM, 1)


def _gen_row_sample(label: str, rng: random.Random) -> str:
    if label == 'AWS access key':
        return _gen_aws(rng)
    if label == 'GCP API key':
        return 'AIza' + _pick(rng, _ALNUM_DASH, 34) + _pick(rng, _ALNUM, 1)
    if label == 'Stripe live key':
        return rng.choice(('sk_live_', 'rk_live_')) + _pick(rng, _ALNUM, rng.randint(24, 36))
    if label == 'GitHub token':
        return _gen_github(rng)
    if label == 'GitLab token':
        pfx = rng.choice(
            (
                'glpat-',
                'gldt-',
                'glrt-',
                'glft-',
                'glsoat-',
                'glffct-',
                'glimt-',
                'glagent-',
                'gloas-',
                'glcbt-',
                'glptt-',
            )
        )
        if pfx == 'glpat-':
            return pfx + _pick(rng, _ALNUM_DASH, rng.randint(19, 29)) + _pick(rng, _ALNUM, 1)
        return pfx + _pick(rng, _ALNUM_DASH, rng.randint(20, 40))
    if label == 'Slack token':
        return _gen_slack(rng)
    if label == 'npm token':
        return 'npm_' + _pick(rng, _ALNUM, 36)
    if label == 'PyPI token':
        mac = rng.choice(('IcHlwaS5vcmc', 'NdGVzdC5weXBpLm9yZw'))
        return 'pypi-AgE' + mac + _pick(rng, _ALNUM_DASH, rng.randint(16, 40))
    if label == 'private key header':
        hdr = rng.choice(
            (
                'RSA PRIVATE KEY',
                'PRIVATE KEY',
                'EC PRIVATE KEY',
                'DSA PRIVATE KEY',
                'OPENSSH PRIVATE KEY',
                'ENCRYPTED PRIVATE KEY',
            )
        )
        return f'-----BEGIN {hdr}-----'
    if label == 'JWT token':
        p1, p2, p3 = (
            _pick(rng, _ALNUM_DASH, 14),
            _pick(rng, _ALNUM_DASH, 14),
            _pick(rng, _ALNUM_DASH, 14),
        )
        return f'eyJ{p1}.{p2}.{p3}'
    if label == 'connection string':
        return f'postgresql://user:{_pick(rng, _ALNUM, 10)}@db.example.com:5432/app'
    if label == 'Stripe test key':
        return rng.choice(('sk_test_', 'rk_test_')) + _pick(rng, _ALNUM, rng.randint(24, 36))
    return _gen_vendor_row(label, rng)


_B64_CHARS = _ALNUM + '+/'
_AZ_CHARS = _ALNUM + '_~.'


def _gen_openai(rng: random.Random) -> str:
    if rng.random() < 0.25:
        return f'sk-{_pick(rng, _ALNUM, 20)}T3BlbkFJ{_pick(rng, _ALNUM, 20)}'
    pfx = rng.choice(('sk-proj-', 'sk-svcacct-', 'sk-admin-'))
    return pfx + _pick(rng, _ALNUM_DASH, rng.randint(40, 80))


def _gen_dockerhub(rng: random.Random) -> str:
    if rng.random() < 0.5:
        return 'dckr_pat_' + _pick(rng, _ALNUM_DASH, 27)
    return 'dckr_oat_' + _pick(rng, _ALNUM_DASH, 32)


def _gen_discord_webhook(rng: random.Random) -> str:
    host = rng.choice(('discord.com', 'discordapp.com', 'canary.discord.com', 'ptb.discord.com'))
    ver = rng.choice(('', 'v10/'))
    wid = _pick(rng, string.digits, 18)
    wtok = _pick(rng, _ALNUM_DASH, 68)
    return f'{host}/api/{ver}webhooks/{wid}/{wtok}'


def _gen_square(rng: random.Random) -> str:
    return rng.choice(('sq0atp-', 'sq0csp-')) + _pick(rng, _ALNUM_DASH, rng.randint(22, 43))


def _gen_sentry(rng: random.Random) -> str:
    if rng.random() < 0.5:
        return 'sntryu_' + _pick(rng, _HEX_LOWER, 64)
    return 'sntrys_eyJ' + _pick(rng, _ALNUM + '+/=_-', 80)


def _gen_new_relic(rng: random.Random) -> str:
    kind = rng.choice(('ak', 'ii', 'js'))
    if kind == 'ak':
        return 'NRAK-' + _pick(rng, _ALNUM, 27)
    if kind == 'ii':
        return 'NRII-' + _pick(rng, _ALNUM + '-', 31) + _pick(rng, _ALNUM, 1)
    return 'NRJS-' + _pick(rng, _HEX_LOWER, 19)


def _gen_grafana(rng: random.Random) -> str:
    if rng.random() < 0.5:
        return f'glsa_{_pick(rng, _ALNUM, 32)}_{_pick(rng, _HEX_LOWER, 8)}'
    return 'glc_' + _pick(rng, _B64_CHARS, 48) + '=='


_VENDOR_GENS = {
    'OpenAI API key': _gen_openai,
    'Anthropic API key': lambda r: (
        r.choice(('sk-ant-api03-', 'sk-ant-admin01-')) + _pick(r, _ALNUM_DASH, 93) + 'AA'
    ),
    'Hugging Face token': lambda r: (
        r.choice(('hf_', 'api_org_')) + _pick(r, string.ascii_letters, 34)
    ),
    'Groq API key': lambda r: 'gsk_' + _pick(r, _ALNUM, 52),
    'Atlassian API token': lambda r: 'ATATT3' + _pick(r, _ALNUM + '_=-', 186),
    'Docker Hub token': _gen_dockerhub,
    'DigitalOcean token': lambda r: (
        r.choice(('doo_v1_', 'dop_v1_', 'dor_v1_')) + _pick(r, _HEX_LOWER, 64)
    ),
    'Azure AD client secret': lambda r: (
        _pick(r, _AZ_CHARS, 3) + r.choice(string.digits) + 'Q~' + _pick(r, _AZ_CHARS, 32)
    ),
    'Azure storage key': lambda r: 'AccountKey=' + _pick(r, _B64_CHARS, 86) + '==',
    'Vercel token': lambda r: (
        r.choice(('vcp_', 'vca_', 'vcr_', 'vci_', 'vck_')) + _pick(r, _ALNUM_DASH, 56)
    ),
    'Cloudflare API token': lambda r: (
        r.choice(('cfut_', 'cfat_')) + _pick(r, _ALNUM, 40) + _pick(r, _HEX_LOWER, 8)
    ),
    'Databricks token': lambda r: (
        'dapi' + _pick(r, _HEX_LOWER, 32) + (f'-{r.randint(0, 9)}' if r.random() < 0.5 else '')
    ),
    'Vault token': lambda r: r.choice(('hvs.', 'hvb.')) + _pick(r, _ALNUM_DASH, r.randint(90, 120)),
    'Terraform Cloud token': lambda r: (
        _pick(r, _ALNUM, 14) + '.atlasv1.' + _pick(r, _ALNUM + '_=-', 64)
    ),
    'Slack webhook URL': lambda r: (
        f'hooks.slack.com/{r.choice(("services", "workflows", "triggers"))}/'
        + _pick(r, _B64_CHARS, 46)
    ),
    'Discord webhook URL': _gen_discord_webhook,
    'Telegram bot token': lambda r: f'{_pick(r, string.digits, 9)}:AA{_pick(r, _ALNUM_DASH, 33)}',
    'SendGrid API key': lambda r: f'SG.{_pick(r, _ALNUM_DASH, 22)}.{_pick(r, _ALNUM_DASH, 43)}',
    'Twilio API key': lambda r: 'SK' + _pick(r, _HEX_LOWER, 32),
    'Stripe webhook secret': lambda r: 'whsec_' + _pick(r, _ALNUM, r.randint(32, 64)),
    'Square token': _gen_square,
    'Square access token': lambda r: 'EAAA' + _pick(r, _ALNUM_DASH, 60),
    'Shopify token': lambda r: (
        r.choice(('shpat_', 'shpca_', 'shppa_', 'shpss_')) + _pick(r, _HEX_LOWER, 32)
    ),
    'Sentry auth token': _gen_sentry,
    'New Relic key': _gen_new_relic,
    'Grafana token': _gen_grafana,
    'Postman API key': lambda r: f'PMAK-{_pick(r, _HEX_LOWER, 24)}-{_pick(r, _HEX_LOWER, 34)}',
    'Notion token': lambda r: 'ntn_' + _pick(r, string.digits, 11) + _pick(r, _ALNUM, 35),
    'Google OAuth client secret': lambda r: 'GOCSPX-' + _pick(r, _ALNUM_DASH, r.randint(24, 36)),
}


def _gen_vendor_row(label: str, rng: random.Random) -> str:
    return _VENDOR_GENS[label](rng)


_BASELINE_LABELS = frozenset(
    {
        'AWS access key',
        'GCP API key',
        'Stripe live key',
        'GitHub token',
        'GitLab token',
        'Slack token',
        'npm token',
        'PyPI token',
        'private key header',
        'JWT token',
        'connection string',
        'Stripe test key',
        'hex credential',
        'high-entropy string',
    }
)


class TestKeywordGate:
    def test_keywords_present_and_no_ignorecase(self):
        ungated = {'hex credential', 'high-entropy string'}
        for vp in VALUE_PATTERNS:
            assert not (vp.pattern.flags & re.IGNORECASE), f'{vp.label} has re.IGNORECASE'
            if vp.label in ungated:
                assert vp.keywords == (), f'{vp.label} should be ungated'
            else:
                assert len(vp.keywords) > 0, f'{vp.label} is missing keywords'

    def test_v7_deterministic_matches_critical_on_baseline_rows(self):
        for vp in VALUE_PATTERNS:
            if vp.label in _BASELINE_LABELS:
                assert (vp.min_entropy == 0.0) == (vp.severity == 'critical'), vp.label

    def test_generated_positives_contain_keyword(self):
        rng = random.Random(20261209)
        for vp in VALUE_PATTERNS:
            if not vp.keywords:
                continue
            for idx in range(200):
                sample = _gen_row_sample(vp.label, rng)
                matched = vp.pattern.search(sample) is not None
                has_kw = any(kw in sample for kw in vp.keywords)
                gate_ok = _KEYWORD_GATE.search(sample) is not None
                assert matched, f'{vp.label} sample {idx} did not match own regex'
                assert has_kw, f'{vp.label} sample {idx} missing row keyword'
                assert gate_ok, f'{vp.label} sample {idx} missed _KEYWORD_GATE'

    def test_gate_equivalence_over_corpora_and_random_lines(self, monkeypatch):
        from tests.benchmark.corpus import CASES as BENCH_CASES
        from tests.differential.corpus import CASES as DIFF_CASES

        ungated = [vp._replace(keywords=()) for vp in VALUE_PATTERNS]
        cfg = Config(no_color=True)

        def scan_both(lines: list[str], filepath: str):
            gated_out = scanner.scan_lines(filepath, list(lines), config=cfg)
            with monkeypatch.context() as mp:
                mp.setattr(scanner, 'VALUE_PATTERNS', ungated)
                mp.setattr(scanner, '_UNGATED_PATTERNS', tuple(ungated))
                open_out = scanner.scan_lines(filepath, list(lines), config=cfg)
            assert gated_out == open_out, f'gate mismatch on {filepath}'

        for case in BENCH_CASES:
            scan_both(case.content.splitlines(keepends=True), case.filename)

        for dcase in DIFF_CASES:
            for rel, raw_bytes in dcase.files.items():
                try:
                    text = raw_bytes.decode('utf-8')
                except UnicodeDecodeError:
                    continue
                scan_both(text.splitlines(keepends=True), rel)

        rng = random.Random(20261210)
        all_kws = [kw for vp in VALUE_PATTERNS for kw in vp.keywords]
        pool = [*all_kws, _ALNUM, ' = ', '"', "'", '# ', '://', 'https://example.com', 'x', '\n']
        random_lines: list[str] = []
        for _ in range(2000):
            if rng.random() < 0.25 and all_kws:
                kw = rng.choice(all_kws)
                prefix = rng.choice(('', '# ', 'x = "', 'api_key = "'))
                suffix = rng.choice(('"', _pick(rng, _ALNUM_DASH, 18) + '"', ' not_a_key'))
                random_lines.append(f'{prefix}{kw}{_pick(rng, _ALNUM, 12)}{suffix}\n')
            else:
                parts = [rng.choice(pool if rng.random() < 0.3 else [_ALNUM[:8]]) for _ in range(4)]
                random_lines.append(' '.join(parts) + '\n')
        scan_both(random_lines, 'fuzz.py')


def _changed_rule_samples() -> list[tuple[str, str, str, list[str]]]:
    return [
        (
            'aws_abia',
            'AWS access key',
            'ABIA' + 'IOSFODNN7EXAMPLE',
            [
                'ABIA' + 'IOSFODNN7EXAMP',  # too short
                'ABIA' + 'IOSFODNN7EXAMPLEZ',  # too long
                'ABIA' + 'iosfodnn7example',  # lowercase outside alphabet
                'x' + 'ABIA' + 'IOSFODNN7EXAMPLE',  # glued after word char
            ],
        ),
        (
            'aws_acca',
            'AWS access key',
            'ACCA' + 'IOSFODNN7EXAMPLE',
            [
                'ACCA' + 'IOSFODNN7EXAMP',
                'ACCA' + 'IOSFODNN7EXAMPLEZ',
                'ACCA' + 'iosfodnn7example',
                'x' + 'ACCA' + 'IOSFODNN7EXAMPLE',
            ],
        ),
        (
            'github_ghr',
            'GitHub token',
            'ghr_' + '1234567890abcdef' + 'ABCDEFGH',
            [
                'ghr_' + '1234567890abcde',  # 15 chars, 1 short
                'ghr_' + '1234567890!@#$%^' + 'ABCDEFGH',  # invalid chars
                'x' + 'ghr_' + '1234567890abcdef' + 'ABCDEFGH',  # glued
            ],
        ),
        (
            'slack_xoxe',
            'Slack token',
            'xoxe-' + '1234567890ab-' + 'Zq8Wm3Nx7Kp2',
            [
                'xoxe-' + '123456789',  # 9 chars, 1 short
                'xoxe-' + '12345!67890',  # invalid char inside minimum run
                'x' + 'xoxe-' + '1234567890ab',  # glued
            ],
        ),
        (
            'slack_xoxo',
            'Slack token',
            'xoxo-' + '1234567890ab-' + 'Zq8Wm3Nx7Kp2',
            [
                'xoxo-' + '123456789',
                'x' + 'xoxo-' + '1234567890ab',
                'xoxo-' + 'message-container',
                'xoxo-' + 'gossip-girl-recap',
            ],
        ),
        (
            'slack_xoxr',
            'Slack token',
            'xoxr-' + '1234567890ab-' + 'Zq8Wm3Nx7Kp2',
            ['xoxr-' + '123456789', 'x' + 'xoxr-' + '1234567890ab'],
        ),
        (
            'slack_xapp',
            'Slack token',
            'xapp-1-' + 'A01B2C3D4E5-' + '1234567890123-' + 'abcdef0123456789abcdef0123456789',
            [
                'xapp-1-' + 'A01B2-' + '12345-' + '!abcdef',  # bad char at start of last field
                'x' + 'xapp-1-' + 'A01B2-' + '12345-' + 'abcdef0123456789',
            ],
        ),
        (
            'gitlab_gldt',
            'GitLab token',
            'gldt-' + 'aB1cD2eF3gH4iJ5kL6mN',
            [
                'gldt-' + 'aB1cD2eF3gH4iJ5kL6m',  # 19 chars, 1 short
                'gldt-' + 'a' * 301,  # 301 chars, 1 long
                'gldt-' + 'aB1cD2eF3gH4iJ5k!6mN',  # invalid char
                'x' + 'gldt-' + 'aB1cD2eF3gH4iJ5kL6mN',  # glued
            ],
        ),
        (
            'gitlab_glrt',
            'GitLab token',
            'glrt-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['glrt-' + 'aB1cD2eF3gH4iJ5kL6m', 'x' + 'glrt-' + 'aB1cD2eF3gH4iJ5kL6mN'],
        ),
        (
            'gitlab_glft',
            'GitLab token',
            'glft-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['glft-' + 'aB1cD2eF3gH4iJ5kL6m'],
        ),
        (
            'gitlab_glsoat',
            'GitLab token',
            'glsoat-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['glsoat-' + 'aB1cD2eF3gH4iJ5kL6m'],
        ),
        (
            'gitlab_glffct',
            'GitLab token',
            'glffct-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['glffct-' + 'aB1cD2eF3gH4iJ5kL6m'],
        ),
        (
            'gitlab_glimt',
            'GitLab token',
            'glimt-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['glimt-' + 'aB1cD2eF3gH4iJ5kL6m'],
        ),
        (
            'gitlab_glagent',
            'GitLab token',
            'glagent-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['glagent-' + 'aB1cD2eF3gH4iJ5kL6m'],
        ),
        (
            'gitlab_gloas',
            'GitLab token',
            'gloas-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['gloas-' + 'aB1cD2eF3gH4iJ5kL6m'],
        ),
        (
            'gitlab_glcbt',
            'GitLab token',
            'glcbt-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['glcbt-' + 'aB1cD2eF3gH4iJ5kL6m'],
        ),
        (
            'gitlab_glptt',
            'GitLab token',
            'glptt-' + 'aB1cD2eF3gH4iJ5kL6mN',
            ['glptt-' + 'aB1cD2eF3gH4iJ5kL6m'],
        ),
        (
            'pypi_org',
            'PyPI token',
            'pypi-AgEIcHlwaS5vcmc' + 'aB1cD2eF3gH4iJ5kL6mN' + 'oP7qR8sT9uV0wX1yZ2aB3cD4eF5gH6',
            [
                'pypi-' + 'simple-repository-browser',
                'pypi-AgEIcHlwaS5vcmc' + 'aB1cD2eF3gH4iJ5',  # 15 chars, 1 short
                'pypi-AgEIcHlwaS5vcmc' + 'aB1cD2eF' + '!' + 'gH4iJ5k',  # bad char
                'x' + 'pypi-AgEIcHlwaS5vcmc' + 'aB1cD2eF3gH4iJ5kL6mN',  # glued
            ],
        ),
        (
            'pypi_test',
            'PyPI token',
            'pypi-AgENdGVzdC5weXBpLm9yZw'
            + 'aB1cD2eF3gH4iJ5kL6mN'
            + 'oP7qR8sT9uV0wX1yZ2aB3cD4eF5gH6',
            ['pypi-AgENdGVzdC5weXBpLm9yZw' + 'aB1cD2eF3gH4iJ5'],
        ),
    ]


_CHANGED_SAMPLES = {row[0]: row[1:] for row in _changed_rule_samples()}


class TestChangedRules:
    @pytest.mark.parametrize(
        'case_id',
        list(_CHANGED_SAMPLES),
        ids=list(_CHANGED_SAMPLES),
    )
    def test_changed_rule_positive_and_nearmiss(self, case_id):
        label, positive, negatives = _CHANGED_SAMPLES[case_id]
        vp = next(r for r in VALUE_PATTERNS if r.label == label)
        matched = vp.pattern.search(positive) is not None
        assert matched, f'{case_id}: positive did not match'
        for idx, neg in enumerate(negatives):
            neg_hit = vp.pattern.search(neg) is not None
            assert not neg_hit, f'{case_id}: near-miss #{idx} matched unexpectedly'

    @pytest.mark.parametrize(
        'label,kw,body_char,breaker',
        [
            ('AWS access key', 'AKIA', 'A', '!'),
            ('GitHub token', 'ghr_', 'a', '!'),
            ('Slack token', 'xapp-1-AAAA-1111-', 'a', '!'),
            ('GitLab token', 'gldt-', 'a', '!'),
            ('PyPI token', 'pypi-AgEIcHlwaS5vcmc', 'a', '!'),
        ],
        ids=['aws', 'github', 'slack', 'gitlab', 'pypi'],
    )
    def test_changed_rule_redos_bounded(self, label, kw, body_char, breaker):
        import time

        vp = next(r for r in VALUE_PATTERNS if r.label == label)
        single = kw + body_char * 4096 + breaker
        repeated = ((kw + body_char * 12) * 300)[:4096]
        for line in (single, repeated):
            t0 = time.perf_counter()
            vp.pattern.search(line)
            elapsed = time.perf_counter() - t0
            assert elapsed < 0.25, f'{label}: {elapsed:.3f}s exceeds 0.25s'


def _vendor_rule_samples() -> dict[str, tuple[str, list[str], list[str]]]:
    """Return case_id -> (label, positives, near-miss negatives)."""
    return {
        'openai': (
            'OpenAI API key',
            [
                'sk-proj-' + 'aB1cD2eF3gH4iJ5kL6mN_' + 'oP7qR8sT9uV0wX1yZ2aB',
                'sk-svcacct-' + 'aB1cD2eF3gH4iJ5kL6mN_' + 'oP7qR8sT9uV0wX1yZ2aB',
                'sk-admin-' + 'aB1cD2eF3gH4iJ5kL6mN_' + 'oP7qR8sT9uV0wX1yZ2aB',
                'sk-' + 'aB1cD2eF3gH4iJ5kL6mN' + 'T3BlbkFJ' + 'oP7qR8sT9uV0wX1yZ2aB',
            ],
            [
                'sk-proj-' + 'a' * 39,
                'sk-proj-' + 'a' * 201,
                'sk-proj-' + 'a' * 20 + '!' + 'a' * 20,
                'x' + 'sk-proj-' + 'a' * 40,
            ],
        ),
        'anthropic': (
            'Anthropic API key',
            [
                'sk-ant-api03-' + 'aB1c_' * 18 + 'xyzAA',
                'sk-ant-admin01-' + 'aB1c_' * 18 + 'xyzAA',
            ],
            [
                'sk-ant-api03-' + 'a' * 92 + 'AA',
                'sk-ant-api03-' + 'a' * 94 + 'AA',
                'sk-ant-api03-' + 'a' * 93 + 'AB',
                'x' + 'sk-ant-api03-' + 'a' * 93 + 'AA',
            ],
        ),
        'huggingface': (
            'Hugging Face token',
            [
                'hf_' + 'AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh',
                'api_org_' + 'AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh',
            ],
            [
                'hf_' + 'A' * 33,
                'hf_' + 'A' * 35,
                'hf_' + 'A' * 16 + '1' + 'A' * 17,
                'x' + 'hf_' + 'A' * 34,
            ],
        ),
        'groq': (
            'Groq API key',
            ['gsk_' + 'aB1c' * 13],
            [
                'gsk_' + 'a' * 51,
                'gsk_' + 'a' * 53,
                'gsk_' + 'a' * 51 + '!',
                'x' + 'gsk_' + 'a' * 52,
            ],
        ),
        'atlassian': (
            'Atlassian API token',
            ['ATATT3' + 'aB1c_=' * 31],
            [
                'ATATT3' + 'a' * 185,
                'ATATT3' + 'a' * 10 + '!' + 'a' * 175,
                'x' + 'ATATT3' + 'a' * 186,
            ],
        ),
        'dockerhub': (
            'Docker Hub token',
            [
                'dckr_pat_' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9',
                'dckr_oat_' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV',
            ],
            [
                'dckr_pat_' + 'a' * 26,
                'dckr_pat_' + 'a' * 28,
                'dckr_pat_' + 'a' * 10 + '!' + 'a' * 16,
                'x' + 'dckr_pat_' + 'a' * 27,
            ],
        ),
        'digitalocean': (
            'DigitalOcean token',
            ['dop_v1_' + 'a1b2c3d4' * 8, 'doo_v1_' + 'a1b2c3d4' * 8, 'dor_v1_' + 'a1b2c3d4' * 8],
            [
                'dop_v1_' + 'a' * 63,
                'dop_v1_' + 'a' * 65,
                'dop_v1_' + 'g' * 64,
                'x' + 'dop_v1_' + 'a' * 64,
            ],
        ),
        'azure_ad': (
            'Azure AD client secret',
            ['abc8Q~' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456'],
            [
                'ab8Q~' + 'A' * 32,
                'abc8Q~' + 'A' * 30,
                'abc8Q~' + 'A' * 35,
                'abc8Q~' + 'A' * 10 + '!' + 'A' * 21,
                'xabc8Q~' + 'A' * 32,
            ],
        ),
        'azure_storage': (
            'Azure storage key',
            ['AccountKey=' + 'AbCd12+/' * 10 + 'AbCd12' + '=='],
            [
                'AccountKey=' + 'A' * 85 + '==',
                'AccountKey=' + 'A' * 86 + '=',
                'AccountKey=' + 'A' * 80 + '!' + 'A' * 5 + '==',
                'OtherKey=' + 'A' * 86 + '==',
            ],
        ),
        'vercel': (
            'Vercel token',
            [
                'vcp_' + 'aB1cD2eF' * 7,
                'vca_' + 'aB1cD2eF' * 7,
                'vcr_' + 'aB1cD2eF' * 7,
                'vci_' + 'aB1cD2eF' * 7,
                'vck_' + 'aB1cD2eF' * 7,
            ],
            [
                'vcp_' + 'a' * 55,
                'vcp_' + 'a' * 57,
                'vcp_' + 'a' * 20 + '!' + 'a' * 35,
                'x' + 'vcp_' + 'a' * 56,
            ],
        ),
        'cloudflare': (
            'Cloudflare API token',
            ['cfut_' + 'Ab12' * 10 + 'a1b2c3d4', 'cfat_' + 'Ab12' * 10 + 'a1b2c3d4'],
            [
                'cfut_' + 'a' * 47,
                'cfut_' + 'a' * 49,
                'cfut_' + 'a' * 40 + 'z' * 8,
                'x' + 'cfut_' + 'a' * 48,
            ],
        ),
        'databricks': (
            'Databricks token',
            ['dapi' + '0123456789abcdef' * 2, 'dapi' + '0123456789abcdef' * 2 + '-2'],
            ['dapi' + 'a' * 31, 'dapi' + 'a' * 33, 'dapi' + 'g' * 32, 'x' + 'dapi' + 'a' * 32],
        ),
        'vault': (
            'Vault token',
            ['hvs.' + 'aB1cD2eF3gH4iJ5kL6' * 5, 'hvb.' + 'aB1cD2eF3gH4iJ5kL6' * 5],
            [
                'hvs.' + 'a' * 23,
                'hvs.' + 'a' * 401,
                'hvs.' + 'a' * 20 + '!' + 'a' * 20,
                'x' + 'hvs.' + 'a' * 90,
            ],
        ),
        'terraform': (
            'Terraform Cloud token',
            ['AbCd1234EfGh56' + '.atlasv1.' + 'aB1cD2eF3g' * 6],
            [
                'AbCd1234EfGh5' + '.atlasv1.' + 'a' * 60,
                'AbCd1234EfGh56' + '.atlasv1.' + 'a' * 59,
                'AbCd1234EfGh56' + '.atlasv1.' + 'a' * 10 + '!' + 'a' * 50,
                'x' + 'AbCd1234EfGh56' + '.atlasv1.' + 'a' * 60,
            ],
        ),
        'slack_webhook': (
            'Slack webhook URL',
            [
                'hooks.slack.com/services/' + 'T12345678/B12345678/' + 'AbCdEfGhIjKlMnOpQrStUvWx',
                'hooks.slack.com/workflows/' + 'T12345678/A12345678/' + 'AbCdEfGhIjKlMnOpQrStUvWx',
                'hooks.slack.com/triggers/' + 'T12345678/F12345678/' + 'AbCdEfGhIjKlMnOpQrStUvWx',
            ],
            [
                'hooks.slack.com/services/' + 'A' * 42,
                'hooks.slack.com/services/' + 'A' * 20 + '!' + 'A' * 25,
                'xhooks.slack.com/services/' + 'A' * 45,
            ],
        ),
        'discord_webhook': (
            'Discord webhook URL',
            [
                'discord.com/api/webhooks/' + '123456789012345678/' + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
                'discord.com/api/v10/webhooks/'
                + '123456789012345678/'
                + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
                'discordapp.com/api/webhooks/' + '123456789012345678/' + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
                'canary.discord.com/api/webhooks/'
                + '123456789012345678/'
                + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
                'ptb.discord.com/api/webhooks/'
                + '123456789012345678/'
                + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
            ],
            [
                'discord.com/api/webhooks/' + '1234567890123456/' + 'a' * 65,
                'discord.com/api/webhooks/' + '123456789012345678/' + 'a' * 59,
                'discord.com/api/webhooks/' + '123456789012345678/' + 'a' * 30 + '!' + 'a' * 30,
                'xdiscord.com/api/webhooks/' + '123456789012345678/' + 'a' * 65,
            ],
        ),
        'telegram': (
            'Telegram bot token',
            ['123456789:AA' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVw'],
            [
                '1234567:AA' + 'a' * 33,
                '123456789:AA' + 'a' * 32,
                '123456789:AA' + 'a' * 34,
                '123456789:AA' + 'a' * 10 + '!' + 'a' * 22,
                'x123456789:AA' + 'a' * 33,
            ],
        ),
        'sendgrid': (
            'SendGrid API key',
            [
                'SG.'
                + 'aB1cD2eF3gH4iJ5kL6mN7o'
                + '.'
                + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ1234567'
            ],
            [
                'SG.' + 'a' * 21 + '.' + 'b' * 43,
                'SG.' + 'a' * 22 + '.' + 'b' * 42,
                'SG.' + 'a' * 22 + '.' + 'b' * 44,
                'SG.' + 'a' * 22 + '.' + 'b' * 10 + '!' + 'b' * 32,
                'xSG.' + 'a' * 22 + '.' + 'b' * 43,
            ],
        ),
        'twilio': (
            'Twilio API key',
            ['SK' + '0123456789abcdef' * 2],
            ['SK' + 'a' * 31, 'SK' + 'a' * 33, 'SK' + 'g' * 32, 'xSK' + 'a' * 32],
        ),
        'stripe_webhook': (
            'Stripe webhook secret',
            ['whsec_' + 'aB1cD2eF' * 4, 'whsec_' + 'a1b2c3d4' * 8],
            [
                'whsec_' + 'a' * 31,
                'whsec_' + 'a' * 89,
                'whsec_' + 'a' * 16 + '!' + 'a' * 16,
                'xwhsec_' + 'a' * 32,
            ],
        ),
        'square': (
            'Square token',
            [
                'sq0atp-' + 'aB1cD2eF3gH4iJ5kL6mN7o',
                'sq0csp-' + 'aB1cD2eF3gH4iJ5kL6mN7o',
            ],
            [
                'sq0atp-' + 'a' * 21,
                'sq0atp-' + 'a' * 44,
                'sq0atp-' + 'a' * 10 + '!' + 'a' * 11,
                'xsq0atp-' + 'a' * 22,
            ],
        ),
        'square_eaaa': (
            'Square access token',
            ['EAAA' + 'aB1cD2eF3gH4' * 5],
            [
                'EAAA' + 'a' * 59,
                'EAAA' + 'a' * 61,
                'x' + 'EAAA' + 'a' * 60,
                # Inside a base64 run (encoded binary data): + and / are base64.
                'AAD+' + 'EAAA' + 'a' * 60,
                '/' + 'EAAA' + 'a' * 60 + '+AAA',
            ],
        ),
        'shopify': (
            'Shopify token',
            [
                'shpat_' + 'a1b2c3d4' * 4,
                'shpca_' + 'A1B2C3D4' * 4,
                'shppa_' + 'a1b2c3d4' * 4,
                'shpss_' + 'a1b2c3d4' * 4,
            ],
            ['shpat_' + 'a' * 31, 'shpat_' + 'a' * 33, 'shpat_' + 'g' * 32, 'xshpat_' + 'a' * 32],
        ),
        'sentry': (
            'Sentry auth token',
            ['sntryu_' + 'a1b2c3d4' * 8, 'sntrys_eyJ' + 'aB1cD2eF3gH4' * 6],
            [
                'sntryu_' + 'a' * 63,
                'sntryu_' + 'a' * 65,
                'sntryu_' + 'g' * 64,
                'xsntryu_' + 'a' * 64,
            ],
        ),
        'newrelic': (
            'New Relic key',
            ['NRAK-' + 'A1b2C3d4E' * 3, 'NRII-' + 'A1b2C3d4' * 4, 'NRJS-' + '0123456789abcdef012'],
            ['NRAK-' + 'A' * 26, 'NRAK-' + 'A' * 28, 'NRJS-' + 'G' * 19, 'xNRAK-' + 'A' * 27],
        ),
        'grafana': (
            'Grafana token',
            ['glsa_' + 'aB1cD2eF' * 4 + '_1234abcd', 'glc_' + 'aB1cD2eF' * 6 + '=='],
            [
                'glsa_' + 'a' * 31 + '_1234abcd',
                'glsa_' + 'a' * 32 + '_1234abcde',
                'glsa_' + 'a' * 32 + '_1234abcg',
                'glc_' + 'a' * 31,
                'xglsa_' + 'a' * 32 + '_1234abcd',
            ],
        ),
        'postman': (
            'Postman API key',
            ['PMAK-' + 'a1b2c3d4' * 3 + '-' + '0123456789abcdef' * 2 + '01'],
            [
                'PMAK-' + 'a' * 23 + '-' + 'b' * 34,
                'PMAK-' + 'a' * 24 + '-' + 'b' * 33,
                'PMAK-' + 'a' * 24 + '-' + 'b' * 35,
                'PMAK-' + 'g' * 24 + '-' + 'b' * 34,
                'xPMAK-' + 'a' * 24 + '-' + 'b' * 34,
            ],
        ),
        'notion': (
            'Notion token',
            ['ntn_' + '12345678901' + 'aB1cD' * 7],
            [
                'ntn_' + '1234567890' + 'a' * 35,
                'ntn_' + '12345678901' + 'a' * 34,
                'ntn_' + '12345678901' + 'a' * 36,
                'ntn_' + '12345678901' + 'a' * 10 + '!' + 'a' * 24,
                'xntn_' + '1' * 11 + 'a' * 35,
            ],
        ),
        'google_oauth': (
            'Google OAuth client secret',
            ['GOCSPX-' + 'aB1cD2eF' * 3, 'GOCSPX-' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9s'],
            [
                'GOCSPX-' + 'a' * 23,
                'GOCSPX-' + 'a' * 65,
                'GOCSPX-' + 'a' * 10 + '!' + 'a' * 14,
                'xGOCSPX-' + 'a' * 28,
            ],
        ),
    }


_VENDOR_SAMPLES = _vendor_rule_samples()


class TestVendorRules:
    @pytest.mark.parametrize('case_id', list(_VENDOR_SAMPLES), ids=list(_VENDOR_SAMPLES))
    def test_vendor_positive_and_nearmiss(self, case_id):
        label, positives, negatives = _VENDOR_SAMPLES[case_id]
        vp = next(r for r in VALUE_PATTERNS if r.label == label)
        for p_idx, pos in enumerate(positives):
            matched = vp.pattern.search(pos) is not None
            assert matched, f'{case_id}: positive #{p_idx} did not match'
        for n_idx, neg in enumerate(negatives):
            neg_hit = vp.pattern.search(neg) is not None
            assert not neg_hit, f'{case_id}: near-miss #{n_idx} matched unexpectedly'

    @pytest.mark.parametrize(
        'case_id,kw,body_char,breaker',
        [
            ('openai', 'sk-proj-', 'a', '!'),
            ('anthropic', 'sk-ant-api03-', 'a', '!'),
            ('huggingface', 'hf_', 'A', '1'),
            ('groq', 'gsk_', 'a', '!'),
            ('atlassian', 'ATATT3', 'a', '!'),
            ('dockerhub', 'dckr_pat_', 'a', '!'),
            ('digitalocean', 'dop_v1_', 'a', 'g'),
            ('azure_ad', 'abc8Q~', 'a', '!'),
            ('azure_storage', 'AccountKey=', 'A', '!'),
            ('vercel', 'vcp_', 'a', '!'),
            ('cloudflare', 'cfut_', 'a', 'z'),
            ('databricks', 'dapi', 'a', 'g'),
            ('vault', 'hvs.', 'a', '!'),
            ('terraform', 'AbCd1234EfGh56.atlasv1.', 'a', '!'),
            ('slack_webhook', 'hooks.slack.com/services/', 'A', '!'),
            ('discord_webhook', 'discord.com/api/v10/webhooks/123456789012345678/', 'a', '!'),
            ('telegram', '123456789:AA', 'a', '!'),
            ('sendgrid', 'SG.', 'a', '!'),
            ('twilio', 'SK', 'a', 'g'),
            ('stripe_webhook', 'whsec_', 'a', '!'),
            ('square', 'sq0atp-', 'a', '!'),
            ('square_eaaa', 'EAAA', 'a', '!'),
            ('shopify', 'shpat_', 'a', 'g'),
            ('sentry', 'sntrys_eyJ', 'a', '!'),
            ('newrelic', 'NRAK-', 'A', '!'),
            ('grafana', 'glc_', 'a', '!'),
            ('postman', 'PMAK-', 'a', 'g'),
            ('notion', 'ntn_12345678901', 'a', '!'),
            ('google_oauth', 'GOCSPX-', 'a', '!'),
        ],
        ids=list(_VENDOR_SAMPLES),
    )
    def test_vendor_redos_bounded(self, case_id, kw, body_char, breaker):
        import time

        label = _VENDOR_SAMPLES[case_id][0]
        vp = next(r for r in VALUE_PATTERNS if r.label == label)
        single = kw + body_char * 4096 + breaker
        repeated = ((kw + body_char * 12) * 300)[:4096]
        for line in (single, repeated):
            t0 = time.perf_counter()
            vp.pattern.search(line)
            elapsed = time.perf_counter() - t0
            assert elapsed < 0.25, f'{case_id}: {elapsed:.3f}s exceeds 0.25s'


def _end_guard_cases() -> dict[str, tuple[str, str]]:
    """Return case_id -> (label, synthetic overlong/tailed token)."""
    rng = random.Random(2026)
    return {
        'atlassian_overlong': (
            'Atlassian API token',
            'ATATT3' + _pick(rng, _ALNUM + '_=-', 210),
        ),
        'atlassian_eq_hex_tail': (
            'Atlassian API token',
            'ATATT3' + _pick(rng, _ALNUM + '_=-', 186) + '===' + _pick(rng, _HEX_LOWER, 16),
        ),
        'terraform_overlong': (
            'Terraform Cloud token',
            _pick(rng, _ALNUM, 14) + '.atlasv1.' + _pick(rng, _ALNUM + '_=-', 90),
        ),
        'terraform_eq_alnum_tail': (
            'Terraform Cloud token',
            _pick(rng, _ALNUM, 14)
            + '.atlasv1.'
            + _pick(rng, _ALNUM + '_=-', 64)
            + '=='
            + _pick(rng, _ALNUM, 12),
        ),
        'grafana_overlong': (
            'Grafana token',
            'glc_' + _pick(rng, _B64_CHARS, 424) + '==',
        ),
        'grafana_dash_tail': (
            'Grafana token',
            'glc_' + _pick(rng, _B64_CHARS, 48) + '-' + _pick(rng, _ALNUM, 12),
        ),
        'sentry_overlong': (
            'Sentry auth token',
            'sntrys_eyJ' + _pick(rng, _ALNUM + '+/=_-', 525),
        ),
        'sentry_dot_tail': (
            'Sentry auth token',
            'sntrys_eyJ' + _pick(rng, _ALNUM + '+/=_-', 80) + '.' + _pick(rng, _ALNUM + '_-', 24),
        ),
        'pypi_dot_tail': (
            'PyPI token',
            'pypi-AgEIcHlwaS5vcmc'
            + _pick(rng, _ALNUM_DASH, 24)
            + '.'
            + _pick(rng, _ALNUM_DASH, 16),
        ),
        'pypi_test_dot_tail': (
            'PyPI token',
            'pypi-AgENdGVzdC5weXBpLm9yZw'
            + _pick(rng, _ALNUM_DASH, 24)
            + '.'
            + _pick(rng, _ALNUM_DASH, 16),
        ),
    }


_END_GUARD_CASES = _end_guard_cases()


class TestVendorEndGuards:
    """Overlong bodies and trailing segments match whole without absorbing sentence periods."""

    @pytest.mark.parametrize('case_id', list(_END_GUARD_CASES), ids=list(_END_GUARD_CASES))
    def test_overlong_and_tailed_tokens_match_whole(self, case_id):
        label, token = _END_GUARD_CASES[case_id]
        vp = next(r for r in VALUE_PATTERNS if r.label == label)
        m = vp.pattern.search(token)
        assert m is not None, f'{case_id}: token did not match'
        assert m.group(0) == token, f'{case_id}: partial match {len(m.group(0))} != {len(token)}'
        m_quoted = vp.pattern.search(f'"{token}"')
        assert m_quoted is not None and m_quoted.group(0) == token

    @pytest.mark.parametrize('case_id', list(_END_GUARD_CASES), ids=list(_END_GUARD_CASES))
    def test_sentence_ending_period_not_absorbed(self, case_id):
        label, token = _END_GUARD_CASES[case_id]
        vp = next(r for r in VALUE_PATTERNS if r.label == label)
        for text in (f'Use {token}.', f'Use {token}. Then rotate it.'):
            m = vp.pattern.search(text)
            assert m is not None, f'{case_id}: did not match in {text!r}'
            assert m.group(0) == token, f'{case_id}: absorbed trailing period in {text!r}'


class TestTwilioPairAndBoundary:
    @staticmethod
    def _build_pairs():
        rng = random.Random(20261216)
        ac_sid = 'A' + 'C' + _pick(rng, _HEX_LOWER, 32)
        sk_sid = 'S' + 'K' + _pick(rng, _HEX_LOWER, 32)
        hex_secret = _pick(rng, _HEX_LOWER, 32)
        alnum_31 = _pick(rng, _ALNUM, 31)
        alnum_32 = _pick(rng, _ALNUM, 32)
        alnum_33 = _pick(rng, _ALNUM, 33)
        dashed = _pick(rng, _ALNUM, 16) + '-' + _pick(rng, _ALNUM, 15)
        return (
            ac_sid,
            sk_sid,
            [
                ('ac_hex32', f'{ac_sid}:{hex_secret}'),
                ('sk_alnum31', f'{sk_sid}:{alnum_31}'),
                ('sk_alnum32', f'{sk_sid}:{alnum_32}'),
                ('sk_alnum33', f'{sk_sid}:{alnum_33}'),
                ('sk_dashed', f'{sk_sid}:{dashed}'),
            ],
        )

    @pytest.mark.parametrize(
        'case_idx',
        [0, 1, 2, 3, 4],
        ids=['ac_hex32', 'sk_alnum31', 'sk_alnum32', 'sk_alnum33', 'sk_dashed'],
    )
    def test_twilio_pairs_match_full_pair(self, case_idx):
        _, _, pairs = self._build_pairs()
        case_id, pair = pairs[case_idx]
        match = _TWILIO_RE.search(pair)
        assert match is not None, f'{case_id}: did not match _TWILIO_RE'
        assert match.group(0) == pair, (
            f'{case_id}: matched {match.group(0)!r} instead of whole pair'
        )
        assert _KEYWORD_GATE.search(pair) is not None, f'{case_id}: missed _KEYWORD_GATE'
        vp = next(r for r in VALUE_PATTERNS if r.label == 'Twilio API key')
        assert any(kw in pair for kw in vp.keywords), f'{case_id}: missing keyword in {vp.keywords}'

    def test_bare_ac_sid_does_not_match(self):
        ac_sid, _, _ = self._build_pairs()
        assert _TWILIO_RE.search(ac_sid) is None

    def test_sk_sid_followed_by_colon_space_matches_only_sid(self):
        _, sk_sid, _ = self._build_pairs()
        line = f'{sk_sid}: val'
        match = _TWILIO_RE.search(line)
        assert match is not None
        assert match.group(0) == sk_sid


class TestTelegramBotBoundary:
    @staticmethod
    def _build_token() -> str:
        rng = random.Random(20261217)
        return f'{_pick(rng, string.digits, 9)}:AA{_pick(rng, _ALNUM_DASH, 33)}'

    @pytest.mark.parametrize(
        ('case_id', 'template'),
        [
            ('bot_api_url', 'https://api.telegram.org/bot{token}/getMe'),
            ('quoted_bot_prefix', '"bot{token}"'),
            ('leading_bot_prefix', 'bot{token}'),
            ('bare_token', '{token}'),
            ('myrobot_comment', '# see myrobot{token}'),
            ('chatbot_prefix', 'name = "chatbot{token}"'),
        ],
        ids=[
            'bot_api_url',
            'quoted_bot_prefix',
            'leading_bot_prefix',
            'bare_token',
            'myrobot_comment',
            'chatbot_prefix',
        ],
    )
    def test_valid_bot_prefix_and_bare_token_match_only_token(self, case_id, template):
        token = self._build_token()
        line = template.format(token=token)
        match = _TELEGRAM_RE.search(line)
        assert match is not None, f'{case_id}: did not match _TELEGRAM_RE'
        assert match.group(0) == token
        findings = scanner.scan_line(1, line, 'sample.py', config=Config())
        assert [(f['type'], f['full_value']) for f in findings] == [
            ('pattern:Telegram bot token', token)
        ]


class TestTokensWithDots:
    """Tokens in several dot-separated parts match to their end."""

    _PAYLOAD = 'aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2h'

    def _whole(self, text):
        return [m.group() for vp in VALUE_PATTERNS for m in vp.pattern.finditer(text)]

    def test_github_installation_token_with_a_jwt(self):
        jwt = 'eyJ' + 'hbGciOiJ9' * 4 + '.eyJ' + 'pc3MiOiI3' * 20 + '.' + 'Sg4k_-7Z' * 40
        token = 'ghs' + '_12345678_' + jwt
        assert token in self._whole(f'git clone https://x-access-token:{token}@github.com/a/b')

    def test_classic_github_token_leaves_the_full_stop(self):
        token = 'gh' + 's_' + self._PAYLOAD[:36]
        assert self._whole(f'the token {token}. Next') == [token]

    @pytest.mark.parametrize('prefix', ['glpat-', 'glrt-', 'glrt-t1_', 'gldt-', 'glptt-'])
    @pytest.mark.parametrize('size', [27, 43, 200])
    @pytest.mark.parametrize('tail', ['.01.0a1b2c3d4', '.120a1b2c3', ''])
    def test_gitlab_token(self, prefix, size, tail):
        token = prefix[:2] + prefix[2:] + (self._PAYLOAD * 5)[:size] + tail
        for text in (f'x = "{token}"', f'see {token}. Next'):
            rule = next(vp for vp in VALUE_PATTERNS if vp.label == 'GitLab token')
            assert [m.group() for m in rule.pattern.finditer(text)] == [token]

    @pytest.mark.parametrize(('prefix', 'size'), [('hvs.', 24), ('hvb.', 330), ('hvr.', 24)])
    def test_vault_token_lengths(self, prefix, size):
        token = prefix + (self._PAYLOAD * 9)[:size]
        assert token in self._whole(f'VAULT_TOKEN={token}')


class TestRegexTimeOnLongLines:
    def _seconds(self, func, *args):
        start = time.perf_counter()
        func(*args)
        return time.perf_counter() - start

    def test_xml_attributes_on_a_line_of_open_tags(self):
        line = '<' * 1300 + 'name="a" ' * 420
        assert self._seconds(lambda: list(xml_attr_finditer(line))) < 1

    @pytest.mark.parametrize(
        ('line', 'found'),
        [
            ('<a key="k1" value="v1"/>', [('k1', 'v1')]),
            ('<a value="v1" key="k1"/>', [('k1', 'v1')]),
            (
                '<a><b name="k1" value="v1"/></a><c key="k2" value="v2"/>',
                [('k1', 'v1'), ('k2', 'v2')],
            ),
            ('<a x="<" key="k1" value="v1"/>', [('k1', 'v1')]),
            ('<a key="k1" <b key="k2" value="v2"/>', [('k1', 'v2')]),
            ('<a <a <a key="k1" value="v1"', [('k1', 'v1')]),
            ('<a> key="k1" value="v1"', []),
        ],
    )
    def test_xml_attributes_found(self, line, found):
        assert [(k, v) for k, v, _ in xml_attr_finditer(line)] == found

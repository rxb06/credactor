"""Tests for the core scanning logic.

All test credential values are synthetic/example-only and appear in public
documentation.  They MUST NOT be redacted — add this directory to
.credactorignore to prevent self-redaction.
"""

import contextlib
import io
import logging
import os
import random
import string
import time
import tracemalloc
from pathlib import Path

import pytest

from credactor.config import Config
from credactor.redactor import batch_replace_in_file, fix_all
from credactor.scanner import (
    _MAX_BLOCK_SIZE,
    _MAX_LINE_LENGTH,
    scan_file,
    scan_line,
    scan_lines,
    should_scan_file,
)
from credactor.suppressions import AllowList
from tests._straddle_samples import (
    CAP_ALNUM,
    CAP_ALNUM_DASH,
    CAP_B64,
    CAP_DIGITS,
    CAP_HEX_LOWER,
    CAP_UPPER_DIGITS,
    DETERMINISTIC_STRADDLE_SAMPLES,
    SPECIFIC_STRADDLE_CASES,
    cap_rand,
    place_at_column,
)


class TestMinValueLengthCriticalExemption:
    """min_value_length gates heuristic/assignment values only: deterministic
    critical provider patterns pin their own length in the regex, mirroring
    the entropy-floor exemption they already have. A user raising the knob to
    cut hex noise must not silently disable AWS/GitHub/Stripe detection."""

    _GHP = 'ghp_' + 'x9Kp2mQv8rT4wYbN7jHs3fLd6gZc1aEu'

    def test_provider_token_found_at_min_value_length_200(self):
        cfg = Config(no_color=True, min_value_length=200)
        findings = scan_line(1, f'gh = "{self._GHP}"', 'a.py', config=cfg)
        assert [
            f
            for f in findings
            if f['type'] == 'pattern:GitHub token' and f['severity'] == 'critical'
        ]

    def test_provider_token_in_triple_quoted_block_found_at_200(self):
        # The multiline pass shares the exemption — both call sites move
        # together or the staged-parity guarantee re-drifts.
        cfg = Config(no_color=True, min_value_length=200)
        lines = ['doc = """\n', f'old key: {self._GHP}\n', '"""\n']
        findings = scan_lines('a.py', lines, config=cfg)
        assert [f for f in findings if 'GitHub token' in f['type']]

    def test_heuristic_assignment_still_gated_at_200(self):
        # The knob keeps doing its documented job for non-deterministic
        # values: a generic password assignment is suppressed at 200.
        cfg = Config(no_color=True, min_value_length=200)
        findings = scan_line(1, 'password = "vN8kQz2wXr5LmP9jT4bYc6Fd"', 'a.py', config=cfg)
        assert findings == []


class TestPrefixedApiKeyVariable:
    """Manual: safe values 'match by value: a real secret in a variable
    merely *named* test_api_key is still flagged' — which requires the
    name detector to see through prefixes like test_/my_/aws_."""

    _VALUE = 'ZP35TmHVWyvc3d9Bf8tFbqRIzRogAqwJENsp4cm2'

    @pytest.mark.parametrize('var', ['test_api_key', 'my_api_key', 'aws_api_key', 'stripe_api_key'])
    def test_prefixed_name_with_real_value_flags_high(self, var):
        findings = scan_line(1, f'{var} = "{self._VALUE}"', 'conf.py', config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['severity'] == 'high'
        assert findings[0]['type'] == f'variable:{var}'

    def test_safe_placeholder_value_stays_clean(self):
        # The value-side safe list keeps suppressing fixture literals.
        for value in ('test_api_key', 'your_api_key'):
            findings = scan_line(
                1, f'test_api_key = "{value}"', 'conf.py', config=Config(no_color=True)
            )
            assert findings == []


class TestBareTokenVariable:
    """The manual's high tier lists bare `token = …` as a verified example;
    the variable regex had every prefixed form but not `token` itself."""

    def test_bare_token_high_entropy_flags_high(self):
        findings = scan_line(
            1, 'token = "x9Kp2mQv8rT4wYbN7jHs3fLd6gZc1aEu"', 'a.py', config=Config(no_color=True)
        )
        assert len(findings) == 1
        assert findings[0]['type'] == 'variable:token'
        assert findings[0]['severity'] == 'high'

    def test_bare_token_placeholder_stays_clean(self):
        findings = scan_line(1, 'token = "xxxxxxxx"', 'a.py', config=Config(no_color=True))
        assert findings == []

    def test_unquoted_vault_token_env_ref_clean(self):
        # Dependency guard on the ${VAR} capture fix: without it, this line
        # would have become a fresh HIGH FP the moment bare `token` landed.
        findings = scan_line(1, 'token: ${VAULT_TOKEN}', 'config.yml', config=Config(no_color=True))
        assert findings == []


class TestTxtScanning:
    """.txt is scanned by default as of 2.5.0. The viability of default-on
    rests on the hash-pin/quote-prefix guards keeping requirements.txt-style
    content clean — that property is load-bearing and pinned here."""

    _KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_secret_in_txt_found_in_directory_walk(self, make_file):
        # Through the walker, not scan_file — a directly-named file always
        # bypasses the extension list; the walk is what changes here.
        from credactor.walker import walk_and_scan

        path = make_file('deploy-notes.txt', f'aws_key = "{self._KEY}"\n')
        findings, _, _, _ = walk_and_scan(os.path.dirname(path), config=Config(no_color=True))
        assert [f for f in findings if f['type'] == 'pattern:AWS access key']

    def test_hash_pinned_requirements_txt_stays_clean(self, make_file):
        # The exact shape pip-compile emits: hash pins are 64-char hex —
        # protected by the quote-prefix guard plus the hash-context rule.
        h1 = '4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6'
        h2 = '08695f5cb7ed6e0531a20572697297273c47b8cae5a63ffc6d6ed5c201be6e44'
        h3 = '965370d062bce11e73868e0335abac31b4d3de0e82f4007408d242b4f8610761'
        content = (
            f'colorama==0.4.6 \\\n'
            f'    --hash=sha256:{h1} \\\n'
            f'    --hash=sha256:{h2}\n'
            f'pytest==8.3.4 \\\n'
            f'    --hash=sha256:{h3}\n'
        )
        path = make_file('requirements.txt', content)
        findings = scan_file(path, config=Config(no_color=True))
        assert findings == []


class TestEnvInterpolationUnquoted:
    """An unquoted, complete ${VAR} is a runtime reference (the standard
    docker-compose/CI idiom), not a hardcoded secret — while unclosed and
    fallback-bearing forms must keep flagging."""

    def test_unquoted_yaml_env_ref_clean(self):
        findings = scan_line(
            1, 'password: ${DB_PASSWORD}', 'compose.yml', config=Config(no_color=True)
        )
        assert findings == []

    def test_unclosed_brace_still_flags(self):
        findings = scan_line(
            1, 'password: ${DB_PASSWORD', 'compose.yml', config=Config(no_color=True)
        )
        assert findings

    def test_shell_default_fallback_still_flags(self):
        # The fallback after :- can be a real secret.
        findings = scan_line(
            1, 'password: ${PW:-hunter2secret99}', 'compose.yml', config=Config(no_color=True)
        )
        assert findings

    def test_interpolation_with_suffix_is_clean_known_limit(self):
        # Known limit: the capture ends at the interpolation's closing brace,
        # so a secret glued directly onto ${VAR} is not seen. Accepted —
        # provider-prefixed values in that position are still caught by the
        # value-pattern pass, and the idiom is vanishingly rare.
        findings = scan_line(
            1,
            'password: ${DB_PASSWORD}realSecretSuffix99x',
            'compose.yml',
            config=Config(no_color=True),
        )
        assert findings == []


class TestLongLineTruncationWarning:
    """Content past _MAX_LINE_LENGTH is not pattern-matched; the truncation
    must be loud (once per file) instead of a silent false negative."""

    _KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_secret_past_cap_warns_once(self, credactor_caplog):
        long_line = '# ' + 'x' * 5000 + f' aws = "{self._KEY}"\n'
        findings = scan_lines('big.py', [long_line], config=Config(no_color=True))
        # The cap itself is deliberate (hot-path cost is superlinear in line
        # length) — the miss stays, but it is no longer silent.
        assert findings == []
        warns = [
            r
            for r in credactor_caplog.records
            if r.levelname == 'WARNING' and 'big.py' in r.getMessage()
        ]
        assert len(warns) == 1
        assert str(_MAX_LINE_LENGTH) in warns[0].getMessage()

    def test_secret_before_cap_found_without_warning(self, credactor_caplog):
        findings = scan_lines(
            'ok.py', [f'aws = "{self._KEY}"\n', 'x = 1\n'], config=Config(no_color=True)
        )
        assert [f for f in findings if f['full_value'] == self._KEY]
        assert not [r for r in credactor_caplog.records if r.levelname == 'WARNING']

    def test_multiple_long_lines_one_warning_with_count(self, credactor_caplog):
        lines = ['# ' + 'x' * 5000 + '\n', '# ' + 'y' * 5000 + '\n', 'z = 1\n']
        scan_lines('big2.py', lines, config=Config(no_color=True))
        warns = [
            r
            for r in credactor_caplog.records
            if r.levelname == 'WARNING' and 'big2.py' in r.getMessage()
        ]
        assert len(warns) == 1
        assert '2 line(s)' in warns[0].getMessage()


class TestMultilineBlockTruncationWarning:
    """Multiline blocks longer than _MAX_BLOCK_SIZE are truncated before
    value-pattern matching. A warning names the file and opening line
    without echoing any block content."""

    def test_oversized_triple_quoted_block_warns_without_leaking_content(self, credactor_caplog):
        rng = random.Random(2026)
        hex_val = ''.join(rng.choice('0123456789abcdef') for _ in range(40))
        filler = 'filler_line_marker_padding_00\n'
        lines = [
            'first = 1\n',
            'second = 2\n',
            'blob = """\n',
            *(filler for _ in range(300)),
            f'{hex_val}\n',
            '"""\n',
        ]
        scan_lines('big_block.py', lines, config=Config(no_color=True))
        warns = [
            r
            for r in credactor_caplog.records
            if r.levelname == 'WARNING' and 'big_block.py' in r.getMessage()
        ]
        assert len(warns) == 1
        msg = warns[0].getMessage()
        assert 'big_block.py:3:' in msg
        assert str(_MAX_BLOCK_SIZE) in msg
        assert 'content past that limit was not scanned' in msg
        assert 'filler_line_marker' not in msg
        assert hex_val not in msg

    def test_block_at_or_below_cap_emits_no_warning(self, credactor_caplog):
        line = 'a' * 63 + '\n'
        body_lines = [line] * (_MAX_BLOCK_SIZE // len(line))
        assert sum(len(ln) for ln in body_lines) == _MAX_BLOCK_SIZE
        lines = ['blob = """', *body_lines, '"""\n']
        scan_lines('exact_block.py', lines, config=Config(no_color=True))
        assert not [r for r in credactor_caplog.records if r.levelname == 'WARNING']


# ---------------------------------------------------------------------------
# True positives — these MUST be detected
# ---------------------------------------------------------------------------
class TestTruePositives:
    def test_aws_key_in_assignment(self, config):
        # credactor:ignore
        findings = scan_line(1, 'aws_key = "AKIA' + 'IOSFODNN7EXAMPLE"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('AWS' in f['type'] or 'variable' in f['type'] for f in findings)

    def test_scan_line_finding_shape(self, config):
        """Every Finding must carry the full canonical key set."""
        # credactor:ignore
        findings = scan_line(1, 'aws_key = "AKIA' + 'IOSFODNN7EXAMPLE"', 'test.py', config=config)
        required = {'file', 'line', 'type', 'severity', 'full_value', 'value_preview', 'raw'}
        for f in findings:
            missing = required - set(f.keys())
            assert not missing, f'Finding missing keys: {missing}'

    def test_jwt_token(self, config):
        # credactor:ignore
        jwt = (
            'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'
            '.eyJzdWIiOiIxMjM0NTY3ODkwIn0'
            '.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
        )
        findings = scan_line(1, f'token = "{jwt}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('JWT token' in f['type'] for f in findings)

    def test_high_entropy_password(self, config):
        # credactor:ignore
        pwd = 'xK9#mL2' + '$vQ7@nR5pZ3'
        findings = scan_line(1, f'password = "{pwd}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('variable:' in f['type'] for f in findings)

    def test_github_pat(self, config):
        # credactor:ignore
        tok = 'ghp_ABCDEFGHIJ' + 'KLMNOPqrstuvwxyz123456'
        findings = scan_line(1, f'token = "{tok}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('GitHub token' in f['type'] for f in findings)

    def test_stripe_live_key(self, config):
        # credactor:ignore
        key = 'sk_live_abcdefghij' + 'klmnopqrstuvwx'
        findings = scan_line(1, f'key = "{key}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('Stripe live key' in f['type'] for f in findings)

    def test_connection_string(self, config):
        # credactor:ignore
        conn = 'postgresql://admin:s3cretP' + '@ss@db.host.com:5432/mydb'
        findings = scan_line(1, f'db_url = "{conn}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('connection string' in f['type'] for f in findings)

    def test_slack_token(self, config):
        # credactor:ignore
        tok = 'xoxb-12345678' + '90-abcdefghij'
        findings = scan_line(1, f'bot = "{tok}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('Slack token' in f['type'] for f in findings)

    def test_severity_is_present(self, config):
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        findings = scan_line(1, f'key = "{key}"', 'test.py', config=config)
        assert all('severity' in f for f in findings)
        assert any('AWS access key' in f['type'] for f in findings)

    def test_gcp_api_key(self, config):
        # credactor:ignore
        key = 'AIzaSyA12345678' + '90abcdefghijklmnopqrstuv'
        findings = scan_line(1, f'gcp_key = "{key}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('GCP API key' in f['type'] for f in findings)

    def test_gitlab_pat(self, config):
        # credactor:ignore
        tok = 'glpat-a1B2c3D4e5' + 'F6g7H8i9J0k1L2m3N4o5'
        findings = scan_line(1, f'token = "{tok}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('GitLab token' in f['type'] for f in findings)

    def test_npm_token(self, config):
        # credactor:ignore
        tok = 'npm_abcdefghijklmnop' + 'qrstuvwxyz0123456789'
        findings = scan_line(1, f'token = "{tok}"', 'test.py', config=config)
        assert len(findings) >= 1
        assert any('npm token' in f['type'] for f in findings)


# ---------------------------------------------------------------------------
# True negatives — these MUST NOT be flagged
# ---------------------------------------------------------------------------
class TestTrueNegatives:
    def test_placeholder_value(self, config):
        findings = scan_line(1, 'api_key = "your_api_key"', 'test.py', config=config)
        assert len(findings) == 0

    def test_env_var_reference(self, config):
        findings = scan_line(1, 'api_key = os.getenv("API_KEY")', 'test.py', config=config)
        assert len(findings) == 0

    def test_function_call(self, config):
        findings = scan_line(1, 'password = get_password()', 'test.py', config=config)
        assert len(findings) == 0

    def test_file_path(self, config):
        findings = scan_line(1, 'key_path = "/home/user/.ssh/id_rsa"', 'test.py', config=config)
        assert len(findings) == 0

    def test_url_without_creds(self, config):
        findings = scan_line(
            1,
            'api_url = "https://api.example.com/v1/key"',
            'test.py',
            config=config,
        )
        assert len(findings) == 0

    def test_inline_suppression(self, config):
        # credactor:ignore
        pwd = 'xK9#mL2' + '$vQ7@nR5'
        findings = scan_line(
            1,
            f'api_key = "{pwd}"  # credactor:ignore',
            'test.py',
            config=config,
        )
        assert len(findings) == 0

    def test_vault_reference(self, config):
        findings = scan_line(1, 'secret = "vault:secret/data/myapp#key"', 'test.py', config=config)
        assert len(findings) == 0

    def test_def_line_skipped(self, config):
        findings = scan_line(
            1,
            'def get_password(self, password="default_value"):',
            'test.py',
            config=config,
        )
        assert len(findings) == 0

    def test_short_value_skipped(self, config):
        findings = scan_line(1, 'password = "short"', 'test.py', config=config)
        assert len(findings) == 0

    def test_comment_line_no_value_patterns(self, config):
        findings = scan_line(1, '# api_key = "not_real"', 'test.py', config=config)
        assert len(findings) == 0

    def test_sentinel_not_reflagged(self, config):
        findings = scan_line(1, 'api_key = "REDACTED_BY_CREDACTOR"', 'test.py', config=config)
        assert len(findings) == 0

    def test_sops_encrypted(self, config):
        findings = scan_line(
            1,
            'secret = "ENC[AES256_GCM,data:abc123xyz]"',
            'test.py',
            config=config,
        )
        assert len(findings) == 0


class TestPasswordFamilyFloor:
    """H7: password-family variables get a lower entropy floor (3.0) so memorable
    weak passwords are caught, without lowering the floor for other variables."""

    def test_weak_password_in_password_var_detected(self, config):
        # entropy('Summer2024!') == 3.096: below 3.5, above the 3.0 password floor
        findings = scan_line(1, 'password = "Summer2024!"', 'test.py', config=config)
        assert len(findings) == 1
        assert findings[0]['type'] == 'variable:password'

    def test_carveout_is_scoped_to_password_family(self, config):
        # api_key matches CRED_VAR_PATTERNS but is NOT password-family, so it
        # keeps the 3.5 floor and the same weak value stays below threshold
        findings = scan_line(1, 'api_key = "Summer2024!"', 'test.py', config=config)
        assert len(findings) == 0

    def test_low_entropy_password_value_still_filtered(self, config):
        # below even the 3.0 password floor -> still filtered (precision guard)
        findings = scan_line(1, 'password = "aaaaaaaaaa"', 'test.py', config=config)
        assert len(findings) == 0


class TestSecretFamilyVars:
    """H11: secret-family variable names are recognized by CRED_VAR_PATTERNS."""

    _SECRET = 'r4nd0mSecretVal9876'

    def test_bare_secret_var_detected(self, config):
        findings = scan_line(1, f'secret = "{self._SECRET}"', 'test.py', config=config)
        assert len(findings) == 1
        assert findings[0]['type'] == 'variable:secret'

    def test_api_secret_var_detected(self, config):
        findings = scan_line(1, f'api_secret = "{self._SECRET}"', 'test.py', config=config)
        assert len(findings) == 1

    def test_auth_secret_var_detected(self, config):
        findings = scan_line(1, f'auth_secret = "{self._SECRET}"', 'test.py', config=config)
        assert len(findings) == 1

    def test_compound_secret_vars_detected(self, config):
        # common *_secret names must match (the bare `\bsecret\b` alone never
        # matched after an underscore)
        for var in ('jwt_secret', 'my_secret', 'user_secret'):
            findings = scan_line(1, f'{var} = "{self._SECRET}"', 'test.py', config=config)
            assert len(findings) == 1, var

    def test_vault_reference_not_flagged(self, config):
        # adding bare `secret` must not flag a Vault reference (a dynamic lookup)
        findings = scan_line(1, 'secret = "vault:secret/data/app"', 'test.py', config=config)
        assert len(findings) == 0

    def test_secretary_and_secrets_not_matched(self, config):
        # the secret-family pattern must not match `secretary` or `secrets`
        for var in ('secretary', 'secrets'):
            findings = scan_line(1, f'{var} = "{self._SECRET}"', 'test.py', config=config)
            assert len(findings) == 0, var


class TestRecallCoverage:
    """M1/M2/M4: scan standalone key files, .config files, and Go := assignments."""

    _KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_key_and_config_files_scanned(self):
        for name in (
            'server.pem',
            'cert.key',
            'public.crt',
            'web.config',
            'app.config',
            'id_rsa',
            'id_ed25519',
        ):
            assert should_scan_file(name), name

    def test_public_key_and_unrelated_files_not_scanned(self):
        assert not should_scan_file('id_rsa.pub')
        # .txt is scanned by default as of 2.5.0 (measured clean on prose
        # and hash-pinned requirements; notes files are a real leak vector).
        assert should_scan_file('notes.txt')
        # .md stays out: example-credential-dense by convention — this pin
        # keeps the deferred boundary deliberate and test-visible.
        assert not should_scan_file('notes.md')

    def test_extensionless_private_key_file_detected(self, make_file, config):
        content = (
            '-----BEGIN RSA PRIVATE KEY-----\n'
            'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\n'
            '-----END RSA PRIVATE KEY-----\n'
        )
        path = make_file('id_rsa', content)
        findings = scan_file(path, config=config)
        assert any('private key' in f['type'].lower() for f in findings)

    def test_web_config_xml_attribute_detected(self, make_file, config):
        # high-entropy generic value (>= 3.5) so this isolates the .config
        # extension gap from the entropy floor
        path = make_file('web.config', '<add key="Password" value="Xy9KmL2vQ7nR5tW8pA3bC6dE" />\n')
        findings = scan_file(path, config=config)
        assert any('xml-attr' in f['type'] for f in findings)

    def test_go_short_var_declaration_detected(self, config):
        findings = scan_line(1, f'apiKey := "{self._KEY}"', 'main.go', config=config)
        assert len(findings) == 1
        assert findings[0]['full_value'] == self._KEY

    def test_comparison_operators_not_matched(self, config):
        for line in ('a == b', 'x != y', 'cond <= 5', 'count := len(items)'):
            assert scan_line(1, line, 'main.go', config=config) == [], line


# ---------------------------------------------------------------------------
# File scanning
# ---------------------------------------------------------------------------
class TestScanFile:
    def test_pem_block_detected(self, make_file, config):
        content = (
            '-----BEGIN RSA PRIVATE KEY-----\n'
            'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\n'
            '-----END RSA PRIVATE KEY-----\n'
        )
        path = make_file('test_key.py', content)
        findings = scan_file(path, config=config)
        assert len(findings) >= 1
        assert any('private key' in f['type'].lower() for f in findings)

    def test_pem_block_suppressed_skips_contents(self, make_file, config):
        content = (
            '-----BEGIN RSA PRIVATE KEY-----  # credactor:ignore\n'
            'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\n'
            '-----END RSA PRIVATE KEY-----\n'
        )
        path = make_file('test_key_suppressed.py', content)
        findings = scan_file(path, config=config)
        assert len(findings) == 0

    # SR-08: a suppressed header must not hide the lines after it.
    _KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_inline_suppressed_pem_header_does_not_hide_following_lines(
        self, make_file, config, credactor_caplog
    ):
        path = make_file(
            'k.py',
            f'-----BEGIN RSA PRIVATE KEY-----  # credactor:ignore\napi_key = "{self._KEY}"\n',
        )
        with credactor_caplog.at_level(logging.DEBUG, logger='credactor'):
            findings = scan_file(path, config=config)
        assert [f['full_value'] for f in findings] == [self._KEY]
        assert [f['line'] for f in findings] == [2]
        assert f'{path}:1 suppressed by inline credactor:ignore' in [
            r.getMessage() for r in credactor_caplog.records
        ]

    def test_allowlisted_pem_header_does_not_hide_following_lines(self, tmp_path, config):
        (tmp_path / '.credactorignore').write_text('k.py:1\n', encoding='utf-8')
        path = tmp_path / 'k.py'
        path.write_text(
            f'-----BEGIN RSA PRIVATE KEY-----\napi_key = "{self._KEY}"\n', encoding='utf-8'
        )
        findings = scan_file(str(path), config=config, allowlist=AllowList(str(tmp_path)))
        assert [f['full_value'] for f in findings] == [self._KEY]

    def test_suppressed_pem_header_body_and_end_give_no_findings(self, make_file, config):
        body = ['MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB'] * 20
        content = (
            '-----BEGIN RSA PRIVATE KEY-----  # credactor:ignore\n'
            + ''.join(line + '\n' for line in body)
            + '-----END RSA PRIVATE KEY-----\n'
        )
        assert scan_file(make_file('k.pem.py', content), config=config) == []

    _BODY = 'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB'

    def test_quoted_python_fixture_after_an_ignored_header(self, make_file, config):
        # The body of a suppressed key is skipped in its usual in-code forms.
        content = (
            'TEST_KEY = (\n'
            '    "-----BEGIN RSA PRIVATE KEY-----\\n"  # credactor:ignore\n'
            + ''.join(f'    "{self._BODY}\\n"\n' for _ in range(6))
            + '    "-----END RSA PRIVATE KEY-----\\n"\n'
            ')\n'
        )
        assert scan_file(make_file('fixture.py', content), config=config) == []

    def test_concatenated_js_fixture_after_an_ignored_header(self, make_file, config):
        content = (
            'const KEY =\n'
            '  "-----BEGIN RSA PRIVATE KEY-----\\n" + // credactor:ignore\n'
            + ''.join(f'  "{self._BODY}\\n" +\n' for _ in range(6))
            + '  "-----END RSA PRIVATE KEY-----\\n";\n'
        )
        assert scan_file(make_file('fixture.js', content), config=config) == []

    def test_line_that_is_not_a_body_line_is_scanned_inside_a_suppressed_block(
        self, make_file, config
    ):
        token = 'ghp_' + 'Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78'
        content = (
            '-----BEGIN RSA PRIVATE KEY-----  # credactor:ignore\n'
            f'{self._BODY}\n'
            f'{token}\n'
            f'{self._BODY}\n'
            '-----END RSA PRIVATE KEY-----\n'
        )
        findings = scan_file(make_file('k.py', content), config=config)
        assert [f['full_value'] for f in findings] == [token]

    def test_one_line_pem_does_not_hide_the_lines_after_it(self, make_file, config):
        content = (
            f'TEST_KEY = "-----BEGIN RSA PRIVATE KEY-----\\n{self._BODY}\\n'
            '-----END RSA PRIVATE KEY-----\\n"\n'
            f'aws_key = "{self._KEY}"\n'
        )
        findings = scan_file(make_file('one.py', content), config=config)
        assert self._KEY in [f['full_value'] for f in findings]

    @pytest.mark.parametrize(
        ('begin', 'end'),
        [
            ('-----BEGIN ENCRYPTED PRIVATE KEY-----', '-----END ENCRYPTED PRIVATE KEY-----'),
            ('-----BEGIN PGP PRIVATE KEY BLOCK-----', '-----END PGP PRIVATE KEY BLOCK-----'),
        ],
    )
    def test_encrypted_and_pgp_key_blocks_detected(self, make_file, config, begin, end):
        content = f'{begin}\n{self._BODY}\n{end}\naws_key = "{self._KEY}"\n'
        findings = scan_file(make_file('k.py', content), config=config)
        assert [(f['line'], f['type']) for f in findings] == [
            (1, 'pattern:private key block'),
            (4, 'pattern:AWS access key'),
        ]

    @pytest.mark.parametrize('kind', ['ENCRYPTED PRIVATE KEY', 'PGP PRIVATE KEY BLOCK'])
    def test_one_line_encrypted_or_pgp_key_does_not_hide_the_lines_after_it(
        self, make_file, config, kind
    ):
        content = (
            f'TEST_KEY = "-----BEGIN {kind}-----\\n{self._BODY}\\n-----END {kind}-----\\n"\n'
            f'aws_key = "{self._KEY}"\n'
        )
        findings = scan_file(make_file('one.py', content), config=config)
        assert self._KEY in [f['full_value'] for f in findings]

    def test_suppressed_pgp_armour_gives_no_findings(self, make_file, config):
        # Armour headers and the blank line before the body are scanned (they
        # are not body-shaped) and hold nothing; the checksum line is skipped.
        content = (
            '-----BEGIN PGP PRIVATE KEY BLOCK-----  # credactor:ignore\n'
            'Version: GnuPG v2\n'
            'Comment: test fixture\n'
            '\n' + ''.join(f'{self._BODY}\n' for _ in range(6)) + '=AbCd\n'
            '-----END PGP PRIVATE KEY BLOCK-----\n'
        )
        assert scan_file(make_file('k.asc.py', content), config=config) == []

    def test_clean_file_no_findings(self, make_file, config):
        content = 'import os\napi_key = os.getenv("API_KEY")\nprint("hello world")\n'
        path = make_file('clean.py', content)
        findings = scan_file(path, config=config)
        assert len(findings) == 0

    def test_bom_file(self, make_file, config):
        """UTF-8 BOM should not break detection on line 1."""
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        content = f'\ufeffapi_key = "{key}"\n'
        path = make_file('bom.py', content)
        findings = scan_file(path, config=config)
        assert len(findings) >= 1

    def test_unclosed_pem_does_not_suppress_rest(
        self,
        make_file,
        config,
    ):
        """CVE-02: unclosed PEM block must not suppress subsequent lines."""
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        # PEM header with no END marker, followed by >500 filler lines,
        # then a real credential that MUST be detected.
        lines = ['-----BEGIN RSA PRIVATE KEY-----\n']
        lines += ['filler line\n'] * 505
        lines.append(f'api_key = "{key}"\n')
        content = ''.join(lines)
        path = make_file('unclosed_pem.py', content)
        findings = scan_file(path, config=config)
        # Should find the PEM header AND the AWS key after recovery
        types = [f['type'] for f in findings]
        assert any('private key' in t for t in types)
        assert any('AWS' in t or 'variable' in t for t in types)


# ---------------------------------------------------------------------------
# should_scan_file (#15)
# ---------------------------------------------------------------------------
class TestShouldScanFile:
    @pytest.mark.parametrize(
        'name',
        [
            'app.py',
            'config.js',
            'main.ts',
            'run.sh',
            '.env',
            '.env.local',
            '.env.production',
            '.env.staging',
            'settings.yaml',
            'config.toml',
            'App.java',
            'main.go',
            'config.rb',
            'main.php',
            'app.cs',
            'main.kt',
            'infra.tf',
        ],
    )
    def test_scannable(self, name):
        assert should_scan_file(name)

    @pytest.mark.parametrize(
        'name',
        [
            'image.png',
            'data.csv',
            'binary.exe',
            'archive.zip',
            'readme.md',
            'document.pdf',
        ],
    )
    def test_not_scannable(self, name):
        assert not should_scan_file(name)

    def test_env_dash_variant(self):
        """MED-04: .env-local should still be scannable."""
        assert should_scan_file('.env-local')

    def test_env_prefix_not_overbroad(self):
        """MED-04: .environment or .envrc should NOT match."""
        assert not should_scan_file('.environment')
        assert not should_scan_file('.envrc')


class TestCommentProviderScan:
    """M3: deterministic rules (no entropy floor: provider prefixes and webhook
    URLs) are scanned on comment lines, since a commented-out live key is a
    common leak shape, while the heuristic/structural patterns stay code-only
    to avoid prose false-positives."""

    _AWS = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_bare_provider_token_in_hash_comment_detected(self, config):
        findings = scan_line(1, f'# {self._AWS}', 'test.py', config=config)
        assert len(findings) == 1
        assert findings[0]['severity'] == 'critical'
        assert findings[0]['full_value'] == self._AWS

    def test_bare_provider_token_in_slash_comment_detected(self, config):
        tok = 'ghp_ABCDEFGHIJ' + 'KLMNOPqrstuvwxyz123456'
        findings = scan_line(1, f'// {tok}', 'app.js', config=config)
        assert len(findings) == 1
        assert any('GitHub token' in f['type'] for f in findings)

    def test_commented_assignment_still_detected(self, config):
        # `# api_key = "AKIA..."` was already caught (pass 3); still one finding
        findings = scan_line(1, f'# api_key = "{self._AWS}"', 'test.py', config=config)
        assert len(findings) == 1

    def test_structural_pattern_in_comment_stays_code_only(self, config):
        # a bare JWT is detected in code (structural, high) but NOT inside a
        # comment — M3 runs only critical provider prefixes on comment lines
        jwt = (
            'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'
            '.eyJzdWIiOiIxMjM0NTY3ODkwIn0'
            '.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
        )
        assert len(scan_line(1, jwt, 'a.py', config=config)) == 1
        assert len(scan_line(1, f'# {jwt}', 'a.py', config=config)) == 0


class TestCompactJwt:
    """L1: a compact JWT (all 3 segments <=40 chars) must not be dropped as
    dotted-property access, while real dotted access stays safe."""

    _COMPACT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.aZ9bY8cX7dW6eV5f'

    def test_compact_jwt_detected(self, config):
        findings = scan_line(1, f'token = "{self._COMPACT}"', 'a.py', config=config)
        assert any('JWT token' in f['type'] for f in findings), findings

    def test_dotted_access_still_safe(self, config):
        for v in ('self.config.password', 'context.config.apiKey'):
            assert scan_line(1, f'x = {v}', 'a.py', config=config) == [], v

    def test_realistic_long_jwt_still_detected(self, config):
        jwt = (
            'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'
            '.eyJzdWIiOiIxMjM0NTY3ODkwIn0'
            '.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
        )
        findings = scan_line(1, f'token = "{jwt}"', 'a.py', config=config)
        assert any('JWT token' in f['type'] for f in findings)


class TestMultipleSecretsPerLine:
    """L2: distinct secrets on one line are all reported; one secret matched by
    several patterns/passes is still reported exactly once."""

    _AWS = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_two_distinct_secrets_both_reported(self, config):
        conn = 'postgres://u:pw' + '@h.example.com/db'
        line = f'url = "{conn}"; key = "{self._AWS}"'
        findings = scan_line(1, line, 'a.py', config=config)
        types = ' '.join(f['type'] for f in findings)
        assert len(findings) == 2, findings
        assert 'AWS access key' in types and 'connection string' in types

    def test_single_hex_not_double_reported(self, config):
        # a 64-char hex matches BOTH the hex and base64 patterns -> ONE finding
        h = '0123456789abcdef' * 4  # 64 chars, entropy 4.0 (clears both floors)
        findings = scan_line(1, f'token = "{h}"', 'a.py', config=config)
        assert len(findings) == 1, findings

    def test_aws_and_password_cross_pass(self, config):
        line = f'key = "{self._AWS}"; password = "Summer2024!"'
        findings = scan_line(1, line, 'a.py', config=config)
        types = ' '.join(f['type'] for f in findings)
        assert len(findings) == 2, findings
        assert 'AWS access key' in types and 'variable:password' in types

    def test_single_secret_cross_pass_collapses(self, config):
        # `api_key = "AKIA..."` matches BOTH pass-1 (AWS pattern) and pass-3
        # (api_key assignment) on the same span -> ONE finding (critical AWS wins)
        findings = scan_line(1, f'api_key = "{self._AWS}"', 'a.py', config=config)
        assert len(findings) == 1, findings
        assert 'AWS access key' in findings[0]['type']

    def test_dedup_keeps_higher_severity_discovered_later(self):
        # the dedup priority branch: a higher-severity candidate with a LATER
        # discovery index must still win over an overlapping lower-severity one
        from credactor.scanner import _dedup_findings

        low = (
            0,
            10,
            {
                'type': 'low',
                'severity': 'low',
                'file': 'f',
                'line': 1,
                'full_value': 'x',
                'value_preview': 'x',
                'raw': '',
            },
        )
        crit = (
            0,
            10,
            {
                'type': 'crit',
                'severity': 'critical',
                'file': 'f',
                'line': 1,
                'full_value': 'x',
                'value_preview': 'x',
                'raw': '',
            },
        )
        result = _dedup_findings([low, crit])
        assert len(result) == 1
        assert result[0]['severity'] == 'critical'


class TestProviderEntropyFloor:
    """L12: deterministic provider tokens are detected regardless of entropy."""

    _AWS = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_low_entropy_aws_token_detected(self, config):
        tok = 'AKIA' + 'A' * 16  # format-valid, near-zero entropy
        findings = scan_line(1, f'key = "{tok}"', 'a.py', config=config)
        assert any('AWS access key' in f['type'] for f in findings), findings

    def test_low_entropy_github_token_detected(self, config):
        tok = 'ghp_' + 'a' * 36
        findings = scan_line(1, f'tok = "{tok}"', 'a.py', config=config)
        assert any('GitHub token' in f['type'] for f in findings), findings

    def test_realistic_aws_still_detected(self, config):
        findings = scan_line(1, f'key = "{self._AWS}"', 'a.py', config=config)
        assert any('AWS access key' in f['type'] for f in findings)

    @pytest.mark.parametrize(
        'tok',
        [
            'AKIA' + 'A' * 16,  # AWS
            'ghp_' + 'a' * 36,  # GitHub
            'glpat-' + 'a' * 20,  # GitLab
            'AIza' + 'A' * 35,  # GCP
            'npm_' + 'a' * 36,  # npm
            'xoxb-' + '1' * 20,  # Slack
            'sk_live_' + '0' * 24,  # Stripe live
            'pypi-AgEIcHlwaS5vcmc' + 'a' * 16,  # PyPI
        ],
    )
    def test_low_entropy_provider_tokens_detected(self, config, tok):
        # all 8 deterministic provider rows must fire at 0.0 entropy
        findings = scan_line(1, f'k = "{tok}"', 'a.py', config=config)
        assert findings, tok


class TestEvaluateCandidate:
    """P6/#10: the shared gate's `floor > 0` short-circuit is load-bearing —
    provider keys (min_ent=0.0) must never acquire an entropy gate."""

    def test_zero_floor_keeps_low_entropy_value(self):
        from credactor.scanner import _evaluate_candidate

        val = 'AKIA' + 'A' * 16  # format-valid, near-zero entropy
        assert (
            _evaluate_candidate(
                val, min_len=8, floor=0.0, filepath='f.py', lineno=1, allowlist=None
            )
            == val
        )

    def test_positive_floor_drops_low_entropy_value(self):
        from credactor.scanner import _evaluate_candidate

        assert (
            _evaluate_candidate(
                'a' * 16, min_len=8, floor=3.5, filepath='f.py', lineno=1, allowlist=None
            )
            is None
        )

    def test_short_value_dropped_unless_allow_short(self):
        from credactor.scanner import _evaluate_candidate

        assert (
            _evaluate_candidate(
                'abcd', min_len=8, floor=0.0, filepath='f.py', lineno=1, allowlist=None
            )
            is None
        )
        assert (
            _evaluate_candidate(
                'abcd',
                min_len=8,
                floor=0.0,
                filepath='f.py',
                lineno=1,
                allowlist=None,
                allow_short=True,
            )
            == 'abcd'
        )


class TestDynamicLookupAuditTrail:
    """SEC-27: a dynamic-lookup line suppresses the assignment pass — that
    suppression must show on the --verbose audit trail (auditability, not
    detection: the hardcoded default is still not scanned)."""

    def test_dynamic_lookup_emits_skip_log(self, credactor_caplog):
        # password = config.get("db_pass", "summer2024") — only the assignment
        # pass would catch the weak default, and it is (correctly) suppressed.
        scan_line(1, 'password = config.get("db_pass", "summer2024")', 'f.py')
        assert any('runtime/dynamic lookup' in r.message for r in credactor_caplog.records)


class TestTerraformLookupBoundary:
    """T29e: a Terraform reference word inside another name (metadata.json,
    mymodule.py) is not a runtime lookup, so the assignment pass still runs."""

    @pytest.mark.parametrize(
        'comment',
        [
            '# see metadata.json',
            '# see mymodule.py',
            '# from userdata.yaml',
            '# db.local.host',
            '# see user-data.sh',
        ],
    )
    def test_secret_found_next_to_a_name_holding_a_reference_word(self, config, comment):
        line = f'password = "Summer2024!xyzQ"  {comment}'
        findings = scan_line(1, line, 'f.py', config=config)
        assert [f['full_value'] for f in findings] == ['Summer2024!xyzQ']

    def test_module_exports_is_not_a_terraform_reference(self, config):
        line = 'module.exports = { password: "Summer2024!xyzQ" };'
        findings = scan_line(1, line, 'config.js', config=config)
        assert [f['full_value'] for f in findings] == ['Summer2024!xyzQ']

    def test_terraform_reference_still_skips_the_assignment_pass(self, config):
        assert scan_line(1, 'password = var.db_password', 'main.tf', config=config) == []


class TestHashContextWidened:
    """S3: quoted hex/base64 on a line keyed like a commit/checksum/integrity/
    digest field is treated as a hash, not a credential — so --fix-all does not
    corrupt it. A generic-named quoted hash-shaped value still flags."""

    _HEX40 = 'a1b2c3d4' + 'e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0'  # 40-char hex

    def test_hash_keyed_lines_not_flagged(self):
        cfg = Config(no_color=True)
        for line in (
            f'commit = "{self._HEX40}"',
            f'git_commit = "{self._HEX40}"',
            f'GIT_REV = "{self._HEX40}"',
            f'checksum = "{self._HEX40}"',
            f'digest = "{self._HEX40}"',
            f'integrity = "{self._HEX40}"',
            # The documented claim names 'revision' fields and commit SHAs —
            # these natural spellings need their own suffixes (rev$ does not
            # match 'revision'; sha\d+$ does not match a bare '_sha').
            f'revision = "{self._HEX40}"',
            f'db_revision = "{self._HEX40}"',
            f'commit_sha = "{self._HEX40}"',
            f'git_sha = "{self._HEX40}"',
        ):
            findings = scan_line(1, line, 'f.py', config=cfg)
            assert findings == [], line

    def test_generic_named_quoted_hash_still_flagged(self):
        # over-suppression guard: a generic var still flags (entropy cannot
        # distinguish a hash-shaped value from a real secret).
        cfg = Config(no_color=True)
        findings = scan_line(1, f'data = "{self._HEX40}"', 'f.py', config=cfg)
        assert any(f['type'] == 'pattern:hex credential' for f in findings)


class TestHashContextCredentialKeyVeto:
    """SCAN-1 regression: the widened hash-context terms (commit/rev/sri/...) must
    NOT silently suppress the hex/base64 detector for credential-keyed names that
    merely end in a hash-ish suffix (api_key_rev, token_rev, ...) — a credential
    keyword in the key takes precedence, so those still flag as on origin/main.
    And the suppression is scoped to the matched value's own key, so a hash key on
    one part of a multi-assignment line cannot suppress an unrelated secret."""

    _HEX32 = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6'  # 32-char hex

    def test_credential_keyed_hash_suffix_still_flags(self):
        # These were silently MISSED on develop (the FN regression) but flag on
        # origin/main: a credential keyword in the key must veto the hash-context
        # suppression so a real hex secret is not dropped.
        cfg = Config(no_color=True)
        for var in (
            'api_key_rev',
            'token_rev',
            'private_key_rev',
            'oauth_token_sri',
            'password_rev',
            'apikey_sri',
            'api_key_commit',
            'token_integrity',
            'auth_token_rev',
            'api_key_sha',
            'token_revision',
        ):
            line = f'{var} = "{self._HEX32}"'
            findings = scan_line(1, line, 'f.py', config=cfg)
            assert any(f['type'] == 'pattern:hex credential' for f in findings), line

    def test_genuine_hash_keys_still_suppressed(self):
        # The documented happy-path hash keys must keep suppressing (these names
        # carry no credential keyword, so the hash-context guard still applies).
        cfg = Config(no_color=True)
        for var in (
            'commit',
            'git_commit',
            'GIT_REV',
            'checksum',
            'digest',
            'integrity',
            'md5',
            'sha256',
            'config_hash',
        ):
            line = f'{var} = "{self._HEX32}"'
            assert scan_line(1, line, 'f.py', config=cfg) == [], line

    def test_hash_key_does_not_suppress_unrelated_secret_on_same_line(self):
        # Collateral suppression: a hash-context key (commit=...) elsewhere on a
        # multi-assignment line must NOT suppress an unrelated real secret. The
        # apisecret hex value must still flag.
        cfg = Config(no_color=True)
        line = f'commit = "deadbeef"; apisecret = "{self._HEX32}"'
        findings = scan_line(1, line, 'f.py', config=cfg)
        assert any(f['type'] == 'pattern:hex credential' for f in findings), line


class TestPartialMaskSafeValue:
    def test_near_miss_mask_still_evaluated_x4(self):
        cfg = Config(entropy_threshold=0.0, min_value_length=1, no_color=True)
        near_miss = 'abcde' + '....' + 'wxyz'
        findings = scan_line(1, f'api_key = "{near_miss}"', 'app.py', config=cfg)
        assert len(findings) == 1

    def test_real_provider_token_on_same_line_as_mask_still_reported_x4(self):
        cfg = Config(no_color=True)
        masked = 'ghp_' + '....' + 'e4Io'
        real_tok = 'ghp_' + 'x9Kq2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2Ue4Io'
        line = f'old = "{masked}"; new = "{real_tok}"'
        findings = scan_line(1, line, 'app.py', config=cfg)
        assert len(findings) == 1
        assert findings[0]['type'].startswith('pattern:')

    @pytest.mark.parametrize(
        'filename,line',
        [
            ('app.js', 'const db_password = `{m}`;'),
            ('main.go', 'var apiKey = `{m}`'),
            ('App.kt', 'val apiKey = """{m}"""'),
        ],
        ids=['js-template', 'go-raw', 'kt-triple'],
    )
    @pytest.mark.parametrize('lowest', [False, True], ids=['default', 'lowest'])
    def test_masks_in_backticks_and_triple_quotes_rescan_clean(self, filename, line, lowest):
        # A mask written inside backticks must re-scan clean too, or the next
        # --fix-all overwrites it with the sentinel and a --ci gate fails.
        cfg = (
            Config(entropy_threshold=0.0, min_value_length=1, no_color=True)
            if lowest
            else Config(no_color=True)
        )
        masked = 'glpa' + '....' + 'DBzA'
        findings = scan_line(1, line.format(m=masked), filename, config=cfg)
        assert findings == []

    def test_real_token_in_backticks_still_reported(self):
        cfg = Config(no_color=True)
        real_tok = 'ghp_' + 'x9Kq2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2Ue4Io'
        findings = scan_line(1, f'const token = `{real_tok}`;', 'app.js', config=cfg)
        assert len(findings) == 1

    def test_masked_tree_rescans_clean_at_zero_entropy_x5(self):
        cfg = Config(entropy_threshold=0.0, min_value_length=1, no_color=True)
        samples = [
            f'token = "{"ghp_" + "...." + "e4Io"}"',
            f'tail_only = "{"...." + "e4Io"}"',
            f'head_only = "{"gh" + "...."}"',
            f'mid = "{"x9" + "...." + "Yb"}"',
            f'short = "{"x" + "...." + "8"}"',
            f'TOKEN={"AK" + "...." + "LE"}',
        ]
        for idx, line in enumerate(samples):
            findings = scan_line(idx + 1, line, 'app.py', config=cfg)
            assert findings == [], f'sample {idx} was unexpectedly flagged'


_CHANGED_SCANNER_CASES: dict[str, tuple[str, str]] = {
    'aws_abia': ('AWS access key', 'ABIA' + 'IOSFODNN7EXAMPLE'),
    'aws_acca': ('AWS access key', 'ACCA' + 'IOSFODNN7EXAMPLE'),
    'github_ghr': ('GitHub token', 'ghr_' + '1234567890abcdef' + 'ABCDEFGH'),
    'slack_xoxe': ('Slack token', 'xoxe-' + '1234567890ab-' + 'Zq8Wm3Nx7Kp2'),
    'slack_xapp': (
        'Slack token',
        'xapp-1-' + 'A01B2C3D4E5-' + '1234567890123-' + 'abcdef0123456789abcdef0123456789',
    ),
    'gitlab_gldt': ('GitLab token', 'gldt-' + 'aB1cD2eF3gH4iJ5kL6mN'),
    'pypi_org': (
        'PyPI token',
        'pypi-AgEIcHlwaS5vcmc' + 'aB1cD2eF3gH4iJ5kL6mNoP7qR8sT9uV0wX1yZ2aB3cD4eF5gH6',
    ),
    'pypi_test': (
        'PyPI token',
        'pypi-AgENdGVzdC5weXBpLm9yZw' + 'aB1cD2eF3gH4iJ5kL6mNoP7qR8sT9uV0wX1yZ2aB3cD4eF5gH6',
    ),
}


class TestChangedRulesScanner:
    @pytest.mark.parametrize(
        'case_id',
        list(_CHANGED_SCANNER_CASES),
        ids=list(_CHANGED_SCANNER_CASES),
    )
    def test_changed_rule_contexts_and_comment(self, case_id):
        label, token = _CHANGED_SCANNER_CASES[case_id]
        cfg = Config(no_color=True)
        for ctx_id, line in [
            ('assign', f'x = "{token}"'),
            ('arg', f'call("{token}")'),
            ('list', f'items = ["{token}"]'),
            ('comment', f'# {token}'),
        ]:
            findings = scan_line(1, line, 'app.py', config=cfg)
            has_expected = any(
                f['type'] == f'pattern:{label}' and f['severity'] == 'critical' for f in findings
            )
            assert has_expected, f'{case_id} ({ctx_id}): expected pattern:{label}'

    def test_old_pypi_package_name_not_flagged(self):
        cfg = Config(no_color=True)
        line = 'pkg = "pypi-' + 'simple-repository-browser"'
        findings = scan_line(1, line, 'app.py', config=cfg)
        assert findings == [], 'PyPI package name should not flag'


_VENDOR_SCANNER_CASES: dict[str, tuple[str, str, str]] = {
    'openai': ('OpenAI API key', 'critical', 'sk-proj-' + 'aB1cD2eF3gH4iJ5kL6mN_' * 2 + 'xy'),
    'openai_legacy': (
        'OpenAI API key',
        'critical',
        'sk-' + 'aB1cD2eF3gH4iJ5kL6mN' + 'T3BlbkFJ' + 'oP7qR8sT9uV0wX1yZ2aB',
    ),
    'anthropic': ('Anthropic API key', 'critical', 'sk-ant-api03-' + 'aB1c_' * 18 + 'xyzAA'),
    'huggingface': (
        'Hugging Face token',
        'critical',
        'hf_' + 'AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh',
    ),
    'groq': ('Groq API key', 'critical', 'gsk_' + 'aB1c' * 13),
    'atlassian': ('Atlassian API token', 'critical', 'ATATT3' + 'aB1c_=' * 31),
    'dockerhub': ('Docker Hub token', 'critical', 'dckr_pat_' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9'),
    'digitalocean': ('DigitalOcean token', 'critical', 'dop_v1_' + 'a1b2c3d4' * 8),
    'azure_ad': (
        'Azure AD client secret',
        'critical',
        'abc8Q~' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456',
    ),
    'azure_storage': (
        'Azure storage key',
        'critical',
        'AccountKey=' + 'AbCd12+/' * 10 + 'AbCd12' + '==',
    ),
    'vercel': ('Vercel token', 'critical', 'vcp_' + 'aB1cD2eF' * 7),
    'cloudflare': ('Cloudflare API token', 'critical', 'cfut_' + 'Ab12' * 10 + 'a1b2c3d4'),
    'databricks': ('Databricks token', 'critical', 'dapi' + '0123456789abcdef' * 2),
    'vault': ('Vault token', 'critical', 'hvs.' + 'aB1cD2eF3gH4iJ5kL6' * 5),
    'terraform': (
        'Terraform Cloud token',
        'critical',
        'AbCd1234EfGh56.atlasv1.' + 'aB1cD2eF3g' * 6,
    ),
    'slack_webhook': (
        'Slack webhook URL',
        'high',
        'https://'
        + 'hooks.slack.com/services/'
        + 'T12345678/B12345678/'
        + 'AbCdEfGhIjKlMnOpQrStUvWx',
    ),
    'discord_webhook': (
        'Discord webhook URL',
        'high',
        'https://'
        + 'discord.com/api/v10/webhooks/'
        + '123456789012345678/'
        + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
    ),
    'telegram': (
        'Telegram bot token',
        'critical',
        '123456789:AA' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVw',
    ),
    'sendgrid': (
        'SendGrid API key',
        'critical',
        'SG.' + 'aB1cD2eF3gH4iJ5kL6mN7o' + '.' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ1234567',
    ),
    'twilio': ('Twilio API key', 'critical', 'SK' + '0123456789abcdef' * 2),
    'stripe_webhook': ('Stripe webhook secret', 'critical', 'whsec_' + 'aB1cD2eF' * 4),
    'square': ('Square token', 'critical', 'sq0atp-' + 'aB1cD2eF3gH4iJ5kL6mN7o'),
    'shopify': ('Shopify token', 'critical', 'shpat_' + 'a1b2c3d4' * 4),
    'sentry': ('Sentry auth token', 'critical', 'sntryu_' + 'a1b2c3d4' * 8),
    'newrelic': ('New Relic key', 'critical', 'NRAK-' + 'A1b2C3d4E' * 3),
    'grafana': ('Grafana token', 'critical', 'glsa_' + 'aB1cD2eF' * 4 + '_1234abcd'),
    'postman': (
        'Postman API key',
        'critical',
        'PMAK-' + 'a1b2c3d4' * 3 + '-' + '0123456789abcdef' * 2 + '01',
    ),
    'notion': ('Notion token', 'critical', 'ntn_' + '12345678901' + 'aB1cD' * 7),
    'google_oauth': (
        'Google OAuth client secret',
        'critical',
        'GOCSPX-' + 'aB1cD2eF3gH4iJ5kL6mN7oP8',
    ),
}


class TestVendorRulesScanner:
    @pytest.mark.parametrize(
        'case_id',
        list(_VENDOR_SCANNER_CASES),
        ids=list(_VENDOR_SCANNER_CASES),
    )
    def test_vendor_contexts_and_comments(self, case_id):
        label, expected_sev, token = _VENDOR_SCANNER_CASES[case_id]
        cfg = Config(no_color=True)
        for ctx_id, line in [
            ('assign', f'x = "{token}"'),
            ('arg', f'call("{token}")'),
            ('list', f'items = ["{token}"]'),
            ('comment', f'# {token}'),
        ]:
            findings = scan_line(1, line, 'app.py', config=cfg)
            has_expected = any(
                f['type'] == f'pattern:{label}' and f['severity'] == expected_sev for f in findings
            )
            assert has_expected, f'{case_id} ({ctx_id}): expected pattern:{label} ({expected_sev})'

    @pytest.mark.parametrize(
        'case_id',
        ['sendgrid', 'vault', 'terraform'],
        ids=['sendgrid', 'vault', 'terraform'],
    )
    def test_dotted_tokens_detected_under_api_key_and_neutral(self, case_id):
        label, expected_sev, token = _VENDOR_SCANNER_CASES[case_id]
        cfg = Config(no_color=True)
        for var in ('api_key', 'x'):
            findings = scan_line(1, f'{var} = "{token}"', 'app.py', config=cfg)
            has_expected = any(
                f['type'] == f'pattern:{label}' and f['severity'] == expected_sev for f in findings
            )
            assert has_expected, f'{case_id} ({var}): dotted token missed'


class TestDeterministicRulesSkipUrlAndPathChecks:
    """A deterministic rule's match is reported even when it looks like a plain
    link or a slash-heavy path, which the safe-value checks would drop."""

    _SLACK = 'hooks.slack.com/services/' + 'T12345678/B12345678/' + 'AbCdEfGhIjKlMnOpQrStUvWx'

    @pytest.mark.parametrize('scheme', ['https://', 'http://', ''])
    def test_webhook_with_or_without_scheme(self, config, scheme):
        url = scheme + self._SLACK
        findings = scan_line(1, f'x = "{url}"', 'a.py', config=config)
        assert [(f['type'], f['full_value']) for f in findings] == [
            ('pattern:Slack webhook URL', url)
        ]

    def test_webhook_in_comment_keeps_scheme(self, config):
        url = 'https://' + self._SLACK
        findings = scan_line(1, f'# post to {url}', 'a.py', config=config)
        assert [f['full_value'] for f in findings] == [url]

    def test_slash_heavy_azure_storage_key(self, config):
        key = 'a/b/' * 21 + 'ab' + '=='
        findings = scan_line(1, f'conn = "AccountKey={key};"', 'a.py', config=config)
        assert [(f['type'], f['full_value']) for f in findings] == [
            ('pattern:Azure storage key', key)
        ]

    def test_plain_links_and_paths_stay_safe(self, config):
        for line in (
            'x = "https://hooks.slack.com/services/"',
            'x = "https://discord.com/api/webhooks/"',
            'x = "/usr/local/share/a/b/c"',
        ):
            assert scan_line(1, line, 'a.py', config=config) == []


class TestVendorRuleFalsePositivesAndContexts:
    _TG = '123456789:AA' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVw'
    _EAAA = 'EAAA' + 'aB1cD2eF3gH4' * 5

    def _types(self, line, config, name='a.py'):
        return [(f['type'], f['full_value']) for f in scan_line(1, line, name, config=config)]

    def test_telegram_token_in_bot_api_url(self, config):
        line = f'URL = "https://api.telegram.org/bot{self._TG}/sendMessage"'
        assert self._types(line, config) == [('pattern:Telegram bot token', self._TG)]

    @pytest.mark.parametrize(
        'line',
        [
            'const slug = "xoxo-gossip-girl-recap";',
            '<div className="xoxo-message-container">hi</div>',
            '// Love you xoxo-forever-and-always',
        ],
    )
    def test_xoxo_words_are_not_slack_tokens(self, config, line):
        assert scan_line(1, line, 'a.js', config=config) == []

    @pytest.mark.parametrize(
        'line',
        [
            f'SQUARE_ACCESS_TOKEN = "{_EAAA}"',
            f'SQUARE_ACCESS_TOKEN={_EAAA}',
            f'square_token: {_EAAA}',
            f'# Square sandbox token {_EAAA}',
            f'headers = {{"Authorization": "Bearer {_EAAA}"}}',
        ],
    )
    def test_square_eaaa_token_with_square_context(self, config, line):
        assert self._types(line, config) == [('pattern:Square access token', self._EAAA)]

    @pytest.mark.parametrize(
        'line',
        [
            # base64 of binary data wrapped at 64 or 76 columns
            'EAAA' + 'AAorugA3ADMACiu6ACYAKwAKK7oACAAYAAorQRsAFgAQACYAEAA2ABAARgAQ',
            '"/tkAAP4xAAD+'
            + 'EAAA'
            + 'AIMAAABWAAAAhwAAAG4AAABWAAAAVgAAAH8AAABaAAAAYgAAAHoAAAByAAAA"',
            f'blob = "{_EAAA}"',
        ],
    )
    def test_eaaa_without_square_context_is_not_a_square_token(self, config, line):
        assert not any('Square' in t for t, _v in self._types(line, config))

    def test_webhook_in_multiline_block_on_a_long_line(self, config, tmp_path):
        url = (
            'https://hooks.slack.com/services/'
            + 'T12345678/B12345678/'
            + 'AbCdEfGhIjKlMnOpQrStUvWx'
        )
        # The line is longer than the per-line cap, so only the multiline pass
        # sees the URL.
        body = 'x ' * 2100 + url
        path = tmp_path / 'a.py'
        path.write_text(f'DOC = """\n{body}\n"""\n', encoding='utf-8')
        findings = scan_file(str(path), config=config)
        assert ('multiline:Slack webhook URL', url) in [
            (f['type'], f['full_value']) for f in findings
        ]

    def test_square_context_applies_to_the_multiline_pass(self, config, tmp_path):
        filler = 'x ' * 2100
        no_ctx = tmp_path / 'a.py'
        no_ctx.write_text(f'DOC = """\n{filler}{self._EAAA}\n"""\n', encoding='utf-8')
        assert not any('Square' in f['type'] for f in scan_file(str(no_ctx), config=config))
        ctx = tmp_path / 'b.py'
        ctx.write_text(f'DOC = """\nsquare\n{filler}{self._EAAA}\n"""\n', encoding='utf-8')
        found = [(f['type'], f['full_value']) for f in scan_file(str(ctx), config=config)]
        assert ('multiline:Square access token', self._EAAA) in found

    @pytest.mark.parametrize(
        'line',
        [
            'GUIDES = {"BRCA1_1": "ACCAGTTGACCTAGGCTAAG", "TP53_1": "ACCATGGCGTACGATCGATT"}',
            '# primer: ACCAGGTCATGCATGCAAGT',
            'sgRNA,ACCATGGCGTACGATCGATT,BRCA1',
        ],
    )
    def test_dna_sequence_after_acca_is_not_an_aws_key(self, config, line):
        assert scan_line(1, line, 'a.py', config=config) == []

    def test_acca_key_with_a_real_body_is_still_found(self, config):
        key = 'ACCA' + 'Z7Q2M9X4K8P3W6N1'
        assert self._types(f'k = "{key}"', config) == [('pattern:AWS access key', key)]

    @pytest.mark.parametrize('scheme', ['bearer', 'BEARER'])
    def test_square_token_after_any_case_bearer(self, config, scheme):
        line = f'headers = {{"Authorization": "{scheme} {self._EAAA}"}}'
        assert self._types(line, config) == [('pattern:Square access token', self._EAAA)]

    @pytest.mark.parametrize(
        'line',
        [
            f'square_logo = "{_EAAA}+AAAA"',
            f'square_logo = "{_EAAA}/wD"',
            f'square_logo = "{_EAAA}="',
            f'square_logo = "AAAA/{_EAAA}"',
            f'square_logo = "AAAA+{_EAAA}"',
        ],
    )
    def test_square_eaaa_glued_to_base64_is_not_a_square_token(self, config, line):
        assert not any('Square' in t for t, _v in self._types(line, config))


class TestMultilineSkipsValuesTheLineScanFound:
    """A token on a normal line inside a triple-quoted or template block is
    reported once, at its own line, so --fix-all does not count a stale
    duplicate at the block's opening line as failed."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    @pytest.mark.parametrize(
        ('name', 'template'),
        [
            ('a.py', 'DOC = """\nconfig:\n  key: {tok}\n"""\n'),
            ('a.js', 'const doc = `\nconfig:\n  key: {tok}\n`;\n'),
        ],
    )
    @pytest.mark.parametrize('kind', ['github', 'openai', 'sendgrid'])
    def test_token_in_block_is_reported_once_and_fixed(self, tmp_path, name, template, kind):
        import random

        from credactor.redactor import fix_all

        rng = random.Random(4)

        def r(n):
            return ''.join(rng.choice(self._ALNUM) for _ in range(n))

        tok = {
            'github': 'gh' + 'p_' + r(36),
            'openai': 'sk-' + 'proj-' + r(60),
            'sendgrid': 'SG.' + r(22) + '.' + r(43),
        }[kind]
        path = tmp_path / name
        path.write_text(template.format(tok=tok), encoding='utf-8')
        cfg = Config(no_backup=True)
        findings = scan_file(str(path), config=cfg)
        assert [f['line'] for f in findings if f['full_value'] == tok] == [3]
        assert not [f for f in findings if f['type'].startswith('multiline:')]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        assert tok not in path.read_text(encoding='utf-8')

    def test_one_block_value_is_reported_once(self, tmp_path):
        tok = 'EA' + 'AA' + 'Mn34Op56Qr78St90Uv12Wx34Yz56Ab78Cd90Ef12Gh34Ij56Kl78Mn90Op12'
        path = tmp_path / 'cfg.js'
        path.write_text(
            f'const cfg = `\nprimary: {tok}\nnote: Bearer, rotate\n`;\n', encoding='utf-8'
        )
        cfg = Config(no_backup=True)
        findings = scan_file(str(path), config=cfg)
        assert [(f['line'], f['type']) for f in findings] == [(2, 'multiline:Square access token')]
        from credactor.redactor import fix_all

        assert fix_all(findings, str(tmp_path), cfg) == 0
        assert tok not in path.read_text(encoding='utf-8')

    def test_copy_on_a_block_opening_line_is_still_reported(self, tmp_path):
        from credactor.redactor import fix_all

        hexval = 'eee65f53e9421ce5' + '0211670eae679f02e8d28a79'
        path = tmp_path / 'a.py'
        path.write_text(
            f'HELP = """\nUse the service key below:\n  {hexval}\n"""\n\n'
            f'CFG = """apikey {hexval}\nregion: eu\n"""\n',
            encoding='utf-8',
        )
        cfg = Config(no_backup=True)
        findings = scan_file(str(path), config=cfg)
        assert 6 in [f['line'] for f in findings]
        fix_all(findings, str(tmp_path), cfg)
        assert hexval not in path.read_text(encoding='utf-8')

    def test_hash_keyed_copy_in_block_keeps_its_finding(self, tmp_path):
        from credactor.redactor import fix_all

        hexval = 'c7f0b0eca9c98f07' + '8743e6b6d655d1c7a568e79a'
        path = tmp_path / 'a.py'
        path.write_text(
            f'api_secret = "{hexval}"\ndoc = """\nsha256 = "{hexval}"\n"""\n', encoding='utf-8'
        )
        cfg = Config(no_backup=True)
        findings = scan_file(str(path), config=cfg)
        # The sweep keeps a hash-keyed copy (SR-21), so the block's copy has a
        # finding of its own, at its line, and is replaced there.
        assert sorted(f['line'] for f in findings) == [1, 3]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        assert hexval not in path.read_text(encoding='utf-8')


class TestMultilineFindingIsAtTheValueLine:
    """A value the multiline pass alone finds (past the per-line cap, or a
    bare value on a line inside a block) is reported at its own line, where
    --fix-all can replace it."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    def _tok(self, kind):
        import random

        rng = random.Random(11)

        def r(n):
            return ''.join(rng.choice(self._ALNUM) for _ in range(n))

        return {
            'github': 'gh' + 'p_' + r(36),
            'openai': 'sk-' + 'proj-' + r(60),
            'groq': 'gsk_' + r(52),
        }[kind]

    @pytest.mark.parametrize(
        ('name', 'template', 'line'),
        [
            ('a.py', 'DOC = """\n{pad} key: {tok}\n"""\n', 2),
            ('a.py', 'X = 1\nDOC = """\nintro\n\n{pad} key: {tok}\n"""\n', 5),
            ('a.js', 'const doc = `\n{pad} key: {tok}\n`;\n', 2),
            ('a.py', 'DOC = """{pad} key: {tok}\n"""\n', 1),
        ],
    )
    @pytest.mark.parametrize('kind', ['github', 'openai', 'groq'])
    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    def test_value_past_the_line_cap_is_fixed(self, tmp_path, name, template, line, kind, mode):
        from credactor.redactor import fix_all

        tok = self._tok(kind)
        path = tmp_path / name
        path.write_text(template.format(pad='x' * 4100, tok=tok), encoding='utf-8')
        cfg = Config(no_backup=True, replace_mode=mode)
        findings = scan_file(str(path), config=cfg)
        assert [(f['line'], f['full_value']) for f in findings] == [(line, tok)]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        assert tok not in path.read_text(encoding='utf-8')

    def test_file_line_suppression_of_either_line_holds(self, tmp_path):
        from credactor.suppressions import AllowList

        tok = self._tok('github')
        path = tmp_path / 'a.py'
        path.write_text(f'DOC = """\n{"x" * 4100} key: {tok}\n"""\n', encoding='utf-8')
        for lineno in (1, 2):
            (tmp_path / '.credactorignore').write_text(f'a.py:{lineno}\n', encoding='utf-8')
            allow = AllowList(str(tmp_path))
            assert scan_file(str(path), config=Config(), allowlist=allow) == []

    def test_every_value_in_a_block_is_reported_and_fixed(self, tmp_path):
        from credactor.redactor import fix_all

        h1 = 'c7f0b0eca9c98f07' + '8743e6b6d655d1c7a568e79a'
        h2 = '9a1d33e0f4b2c6a8' + '7e5d1f0b3c2a9e8d7f6a5b4c'
        path = tmp_path / 'a.py'
        path.write_text(f'DOC = """\nalpha {h1}\nbeta {h2}\n"""\n', encoding='utf-8')
        cfg = Config(no_backup=True)
        findings = scan_file(str(path), config=cfg)
        assert sorted((f['line'], f['full_value']) for f in findings) == [(2, h1), (3, h2)]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        after = path.read_text(encoding='utf-8')
        assert h1 not in after and h2 not in after

    def test_suppressing_one_line_keeps_the_others(self, tmp_path):
        from credactor.suppressions import AllowList

        h1 = 'c7f0b0eca9c98f07' + '8743e6b6d655d1c7a568e79a'
        h2 = '9a1d33e0f4b2c6a8' + '7e5d1f0b3c2a9e8d7f6a5b4c'
        (tmp_path / '.credactorignore').write_text('a.py:2\n', encoding='utf-8')
        allow = AllowList(str(tmp_path))
        path = tmp_path / 'a.py'
        path.write_text(f'DOC = """\nalpha {h1}\nbeta {h2}\ngamma {h1}\n"""\n', encoding='utf-8')
        found = sorted(
            (f['line'], f['full_value'])
            for f in scan_file(str(path), config=Config(), allowlist=allow)
        )
        assert found == [(3, h2), (4, h1)]

    def test_hash_field_alone_in_a_block_is_not_reported(self, tmp_path):
        hexval = 'c7f0b0eca9c98f07' + '8743e6b6d655d1c7a568e79a'
        path = tmp_path / 'a.py'
        path.write_text(f'DOC = """\nstart\nsha256 = "{hexval}"\n"""\n', encoding='utf-8')
        assert scan_file(str(path), config=Config()) == []

    @pytest.mark.parametrize(
        'template',
        [
            'A = """\nsha: {h}\n"""\nB = """\ntoken {h}\n"""\n',
            'B = """\ntoken {h}\n"""\nA = """\nsha: {h}\n"""\n',
            'B = \'\'\'\ntoken {h}\n\'\'\'\nA = """\nsha: {h}\n"""\n',
        ],
    )
    def test_hash_copy_counts_whatever_the_block_order(self, tmp_path, template):
        from credactor.redactor import fix_all

        hexval = 'c7f0b0eca9c98f07' + '8743e6b6d655d1c7a568e79a'
        path = tmp_path / 'a.py'
        path.write_text(template.format(h=hexval), encoding='utf-8')
        cfg = Config(no_backup=True)
        findings = scan_file(str(path), config=cfg)
        assert sorted(f['line'] for f in findings) == [2, 5]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        assert hexval not in path.read_text(encoding='utf-8')

    def test_inline_ignore_on_a_block_line_holds(self, tmp_path):
        h1 = 'c7f0b0eca9c98f07' + '8743e6b6d655d1c7a568e79a'
        h2 = '9a1d33e0f4b2c6a8' + '7e5d1f0b3c2a9e8d7f6a5b4c'
        path = tmp_path / 'a.py'
        path.write_text(
            f'DOC = """\nfirst {h1}  # credactor:ignore\nsecond {h2}\n"""\n', encoding='utf-8'
        )
        found = [(f['line'], f['full_value']) for f in scan_file(str(path), config=Config())]
        assert found == [(3, h2)]

    def test_hash_field_copy_of_a_block_secret_is_reported(self, tmp_path):
        hexval = 'c7f0b0eca9c98f07' + '8743e6b6d655d1c7a568e79a'
        path = tmp_path / 'a.py'
        path.write_text(f'DOC = """\nkey {hexval}\nsha256 = "{hexval}"\n"""\n', encoding='utf-8')
        assert sorted(f['line'] for f in scan_file(str(path), config=Config())) == [2, 3]


class TestTwilioPairsAndAuthToken:
    @staticmethod
    def _build_values():
        import random

        rng = random.Random(20261216)
        hex_chars = '0123456789abcdef'
        alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        ac_sid = 'A' + 'C' + ''.join(rng.choice(hex_chars) for _ in range(32))
        sk_sid = 'S' + 'K' + ''.join(rng.choice(hex_chars) for _ in range(32))
        hex_secret = ''.join(rng.choice(hex_chars) for _ in range(32))
        alnum_31 = ''.join(rng.choice(alnum) for _ in range(31))
        alnum_32 = ''.join(rng.choice(alnum) for _ in range(32))
        alnum_33 = ''.join(rng.choice(alnum) for _ in range(33))
        dashed = (
            ''.join(rng.choice(alnum) for _ in range(16))
            + '-'
            + ''.join(rng.choice(alnum) for _ in range(15))
        )
        pairs = [
            f'{ac_sid}:{hex_secret}',
            f'{sk_sid}:{alnum_31}',
            f'{sk_sid}:{alnum_32}',
            f'{sk_sid}:{alnum_33}',
            f'{sk_sid}:{dashed}',
        ]
        return pairs, hex_secret

    @pytest.mark.parametrize(
        'case_idx',
        [0, 1, 2, 3, 4],
        ids=['ac_hex32', 'sk_alnum31', 'sk_alnum32', 'sk_alnum33', 'sk_dashed'],
    )
    def test_twilio_pairs_reported_as_single_critical_finding(self, tmp_path, case_idx):
        pairs, _ = self._build_values()
        pair = pairs[case_idx]
        path = tmp_path / 'a.py'
        path.write_text(f'creds = "{pair}"\n', encoding='utf-8')
        findings = scan_file(str(path), config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['type'] == 'pattern:Twilio API key'
        assert findings[0]['severity'] == 'critical'
        assert findings[0]['full_value'] == pair

    @pytest.mark.parametrize(
        ('filename', 'var_name', 'template'),
        [
            ('.env', 'TWILIO_AUTH_TOKEN', 'TWILIO_AUTH_TOKEN={tok}\n'),
            ('config.yaml', 'twilio_auth_token', 'twilio_auth_token: {tok}\n'),
            ('settings.py', 'TWILIO_AUTH_TOKEN', 'TWILIO_AUTH_TOKEN = "{tok}"\n'),
        ],
        ids=['dotenv', 'yaml', 'python'],
    )
    def test_twilio_auth_token_reported_across_formats(
        self, tmp_path, filename, var_name, template
    ):
        _, auth_token = self._build_values()
        path = tmp_path / filename
        path.write_text(template.format(tok=auth_token), encoding='utf-8')
        findings = scan_file(str(path), config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['type'] == f'variable:{var_name}'
        assert findings[0]['severity'] == 'high'
        assert findings[0]['full_value'] == auth_token

    @pytest.mark.parametrize(
        'var_name',
        [
            'SLACK_BOT_TOKEN',
            'GITHUB_OAUTH_TOKEN',
            'GOOGLE_REFRESH_TOKEN',
            'STRIPE_ACCESS_TOKEN',
            'API_BEARER_TOKEN',
        ],
    )
    @pytest.mark.parametrize(
        ('filename', 'template'),
        [
            ('.env', '{name}={tok}\n'),
            ('config.yaml', '{name}: {tok}\n'),
        ],
        ids=['dotenv', 'yaml'],
    )
    def test_prefixed_token_names_reported_in_dotenv_and_yaml(
        self, tmp_path, var_name, filename, template
    ):
        _, auth_token = self._build_values()
        path = tmp_path / filename
        path.write_text(template.format(name=var_name, tok=auth_token), encoding='utf-8')
        findings = scan_file(str(path), config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['type'] == f'variable:{var_name}'
        assert findings[0]['severity'] == 'high'
        assert findings[0]['full_value'] == auth_token


class TestMultilineOpeningLineAndInnerSecret:
    """When a multiline block's opening line already has a finding, inner
    block-only secrets must still be scanned without emitting duplicates on
    the opening line."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    _HEX = '0123456789abcdef'

    @classmethod
    def _ghp(cls, seed: int = 19) -> str:
        import random

        rng = random.Random(seed)
        return 'gh' + 'p_' + ''.join(rng.choice(cls._ALNUM) for _ in range(36))

    @classmethod
    def _hex40(cls, seed: int = 23) -> str:
        import random

        rng = random.Random(seed)
        return ''.join(rng.choice(cls._HEX) for _ in range(40))

    @pytest.mark.parametrize('delim', ['"""', "'''"])
    @pytest.mark.parametrize('prefix', ['', 'f'])
    def test_python_opening_vendor_token_and_inner_hex(self, tmp_path, delim, prefix):
        from credactor.redactor import fix_all

        ghp = self._ghp()
        hex40 = self._hex40()
        path = tmp_path / 'a.py'
        path.write_text(
            f'DOC = {prefix}{delim}{ghp}\n  {hex40}\n{delim}\n',
            encoding='utf-8',
        )
        cfg = Config(no_color=True, no_backup=True)
        findings = scan_file(str(path), config=cfg)

        assert [(f['line'], f['full_value']) for f in findings] == [(1, ghp), (2, hex40)]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        text = path.read_text(encoding='utf-8')
        assert ghp not in text and hex40 not in text
        assert scan_file(str(path), config=cfg) == []

    @pytest.mark.parametrize('delim', ['"""', "'''"])
    def test_python_opening_conn_string_and_inner_hex(self, tmp_path, delim):
        from credactor.redactor import fix_all

        conn = 'postgres://u:pw' + '@h/db'
        hex40 = self._hex40(31)
        path = tmp_path / 'b.py'
        path.write_text(
            f'DOC = {delim}{conn}\n  {hex40}\n{delim}\n',
            encoding='utf-8',
        )
        cfg = Config(no_color=True, no_backup=True)
        findings = scan_file(str(path), config=cfg)

        assert sorted((f['line'], f['full_value']) for f in findings) == [
            (1, conn),
            (2, hex40),
        ]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        text = path.read_text(encoding='utf-8')
        assert conn not in text and hex40 not in text
        assert scan_file(str(path), config=cfg) == []

    @pytest.mark.parametrize('delim', ['"""', "'''"])
    def test_python_opening_conn_string_with_token_and_inner_hex(self, tmp_path, delim):
        from credactor.redactor import fix_all

        ghp = self._ghp(37)
        conn = 'https://u:pw' + f'@h/?k={ghp}'
        hex40 = self._hex40(41)
        path = tmp_path / 'c.py'
        path.write_text(
            f'DOC = {delim}{conn}\n  {hex40}\n{delim}\n',
            encoding='utf-8',
        )
        cfg = Config(no_color=True, no_backup=True)
        findings = scan_file(str(path), config=cfg)

        line1_vals = [f['full_value'] for f in findings if f['line'] == 1]
        line2_vals = [f['full_value'] for f in findings if f['line'] == 2]
        assert ghp in line1_vals
        assert conn not in line1_vals
        assert len(line1_vals) == len(set(line1_vals))
        assert line2_vals == [hex40]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        text = path.read_text(encoding='utf-8')
        assert ghp not in text and 'u:pw' not in text and hex40 not in text
        assert scan_file(str(path), config=cfg) == []

    def test_js_template_opening_token_and_inner_hex(self, tmp_path):
        from credactor.redactor import fix_all

        ghp = self._ghp(43)
        hex40 = self._hex40(47)
        path = tmp_path / 'a.js'
        path.write_text(
            f'const doc = `{ghp}\n  {hex40}\n`;\n',
            encoding='utf-8',
        )
        cfg = Config(no_color=True, no_backup=True)
        findings = scan_file(str(path), config=cfg)

        assert [(f['line'], f['full_value']) for f in findings] == [(1, ghp), (2, hex40)]
        assert fix_all(findings, str(tmp_path), cfg) == 0
        text = path.read_text(encoding='utf-8')
        assert ghp not in text and hex40 not in text
        assert scan_file(str(path), config=cfg) == []


class TestUrlPlaceholderPasswordAndQueryParts:
    """URLs whose password is a placeholder, a redaction marker or allowlisted stay clean unless
    an unredacted secret query parameter remains."""

    @pytest.mark.parametrize(
        'placeholder',
        ['REDACTED_BY_CREDACTOR', '${DB_PASS}', 'XXXX....XXXX'],
    )
    @pytest.mark.parametrize(
        'template',
        [
            'U = "https://user:{pw}@example.com/api"\n',
            'DATABASE_URL = "postgres://user:{pw}@example.com/db"\n',
            '<add database_url="postgres://user:{pw}@example.com/db" />\n',
            'DOC = """\npostgres://user:{pw}@example.com/db\n"""\n',
        ],
    )
    def test_placeholder_password_url_is_not_reported(self, tmp_path, placeholder, template):
        path = tmp_path / 'a.py'
        path.write_text(template.format(pw=placeholder), encoding='utf-8')
        assert scan_file(str(path), config=Config()) == []

    @pytest.mark.parametrize(
        'placeholder',
        ['REDACTED_BY_CREDACTOR', '${DB_PASS}', 'XXXX....XXXX'],
    )
    @pytest.mark.parametrize(
        'template',
        [
            'U = "https://user:{pw}@example.com/api?client_secret={sec}"\n',
            'DATABASE_URL = "https://user:{pw}@example.com/api?client_secret={sec}"\n',
            'DOC = """\nhttps://user:{pw}@example.com/api?client_secret={sec}\n"""\n',
        ],
    )
    def test_placeholder_password_still_reports_unredacted_client_secret(
        self, tmp_path, placeholder, template
    ):
        sec = 'xK9mL2vQ7nR5pT8w'
        path = tmp_path / 'a.py'
        path.write_text(template.format(pw=placeholder, sec=sec), encoding='utf-8')
        findings = scan_file(str(path), config=Config())
        assert len(findings) == 1
        assert findings[0]['full_value'] == sec

    def test_custom_replacement_password_is_placeholder(self, tmp_path):
        sec = 'xK9mL2vQ7nR5pT8w'
        cfg = Config(custom_replacement='MYREPL')
        clean_path = tmp_path / 'clean.py'
        clean_path.write_text(
            'DATABASE_URL = "postgres://user:MYREPL@example.com/db?token=MYREPL"\n',
            encoding='utf-8',
        )
        assert scan_file(str(clean_path), config=cfg) == []

        dirty_path = tmp_path / 'dirty.py'
        dirty_path.write_text(
            f'U = "https://user:MYREPL@example.com/api?client_secret={sec}"\n',
            encoding='utf-8',
        )
        findings = scan_file(str(dirty_path), config=cfg)
        assert [f['full_value'] for f in findings] == [sec]

    def test_allowlisted_url_password_with_redacted_token_is_clean(
        self, tmp_path, credactor_caplog
    ):
        from credactor.suppressions import AllowList

        pw = 'allowlistedPw99'
        (tmp_path / '.credactorignore').write_text(f'value:{pw}\n', encoding='utf-8')
        allow = AllowList(str(tmp_path))
        path = tmp_path / 'a.py'
        path.write_text(
            f'U = "postgres://app:{pw}@db.example.com/app?token=REDACTED_BY_CREDACTOR"\n'
            f'DATABASE_URL = "postgres://app:{pw}@db.example.com/app?token=REDACTED_BY_CREDACTOR"\n'
            f'DOC = """\npostgres://app:{pw}@db.example.com/app?token=REDACTED_BY_CREDACTOR\n"""\n',
            encoding='utf-8',
        )
        assert scan_file(str(path), config=Config(), allowlist=allow) == []
        assert 'suppressed by allowlist' in credactor_caplog.text

    @pytest.mark.parametrize(
        ('template', 'expected_in_value'),
        [
            ('U = "https://user:{pw}@example.com/api"\n', True),
            ('DATABASE_URL = "postgres://admin:{pw}@db.example.com/app"\n', True),
            (
                'U = "https://user:REDACTED_BY_CREDACTOR@example.com/api?client_secret={pw}"\n',
                True,
            ),
        ],
        ids=['bare_url', 'database_url', 'query_behind_placeholder'],
    )
    def test_dollar_prefixed_high_entropy_password_is_reported(
        self, tmp_path, template, expected_in_value
    ):
        pw = '$' + 'Xk9mL2vQ' + '7nR5pT8w'
        path = tmp_path / 'a.py'
        path.write_text(template.format(pw=pw), encoding='utf-8')
        findings = scan_file(str(path), config=Config())
        assert len(findings) == 1
        assert (pw in findings[0]['full_value']) is expected_in_value

    @pytest.mark.parametrize(
        'wrap',
        [
            lambda s: '{{' + s + '}}',
            lambda s: '${{' + s + '}}',
        ],
        ids=['double_brace', 'dollar_double_brace'],
    )
    def test_template_wrapped_high_entropy_url_password_is_reported(self, tmp_path, wrap):
        inner = 'Xk9mL2vQ' + '7nR5pT8w'
        pw = wrap(inner)
        path = tmp_path / 'a.py'
        path.write_text(f'U = "https://user:{pw}@example.com/api"\n', encoding='utf-8')
        findings = scan_file(str(path), config=Config())
        assert len(findings) == 1
        assert pw in findings[0]['full_value']

    @pytest.mark.parametrize(
        'raw_pw',
        [
            '{{ ' + 'Xk9mL2vQ' + '7nR5pT8w' + ' }}',
            '${{ ' + 'Xk9mL2vQ' + '7nR5pT8w' + ' }}',
        ],
        ids=['spaced_double_brace', 'spaced_dollar_double_brace'],
    )
    def test_spaced_template_high_entropy_value_is_not_placeholder(self, raw_pw):
        from credactor.scanner import _is_url_password_placeholder, _make_accept_part

        accept = _make_accept_part(
            ent_threshold=3.5,
            min_len=8,
            filepath='a.py',
            lineno=1,
            allowlist=None,
            safe_set=set(),
        )
        assert not _is_url_password_placeholder(
            raw_pw,
            config=Config(),
            accept=accept,
            allowlist=None,
            filepath='a.py',
            lineno=1,
        )

    @pytest.mark.parametrize(
        'placeholder',
        [
            '${DB_PASSWORD}',
            '${' + 'Xk9mL2vQ' + '7nR5pT8w' + '}',
            '$PASS',
            '{{secrets.DB_PASS}}',
            '${{secrets.DB_PASS}}',
        ],
        ids=[
            'brace_env_name',
            'brace_env_high_entropy',
            'dollar_short_pass',
            'template_secret_ref',
            'dollar_template_secret_ref',
        ],
    )
    def test_genuine_env_and_template_url_placeholders_stay_clean(self, tmp_path, placeholder):
        path = tmp_path / 'a.py'
        path.write_text(f'U = "https://user:{placeholder}@example.com/api"\n', encoding='utf-8')
        assert scan_file(str(path), config=Config()) == []

    @pytest.mark.parametrize(
        'placeholder',
        [
            '{{ secrets.DB_PASS }}',
            '${{ secrets.DB_PASS }}',
        ],
        ids=['spaced_template_secret_ref', 'spaced_dollar_template_secret_ref'],
    )
    def test_spaced_template_placeholders_remain_placeholders(self, placeholder):
        from credactor.scanner import _is_url_password_placeholder, _make_accept_part

        accept = _make_accept_part(
            ent_threshold=3.5,
            min_len=8,
            filepath='a.py',
            lineno=1,
            allowlist=None,
            safe_set=set(),
        )
        assert _is_url_password_placeholder(
            placeholder,
            config=Config(),
            accept=accept,
            allowlist=None,
            filepath='a.py',
            lineno=1,
        )


class TestVendorPlaceholderHeuristic:
    """Deterministic vendor tokens with accidental placeholder words in a
    random body must still be reported, while whole-body placeholders stay
    unreported."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    @classmethod
    def _rand(cls, seed: int, length: int) -> str:
        import random

        rng = random.Random(seed)
        return ''.join(rng.choice(cls._ALNUM) for _ in range(length))

    @classmethod
    def _positive_cases(cls) -> list[tuple[str, str, str]]:
        r = cls._rand
        openai_tok = 'sk-' + 'proj-' + r(101, 30) + '-todo-' + r(102, 38)
        docker_set_add = 'dckr_' + 'pat_' + r(103, 5) + '-set-add-' + r(104, 13)
        docker_change = 'dckr_' + 'pat_' + r(105, 5) + '_change_' + r(106, 14)
        gitlab_fixme = 'gl' + 'rt-' + r(107, 10) + '-FIXME-' + r(108, 20)
        vault_your_here = 'hv' + 's.' + r(109, 40) + '_your_' + r(110, 20) + '_here_' + r(111, 30)
        vercel_example = 'vc' + 'a_' + r(112, 20) + '-Example-sample-' + r(113, 20)
        return [
            ('openai_todo', f'key = "{openai_tok}"', openai_tok),
            ('docker_set_add', f'tok = "{docker_set_add}"', docker_set_add),
            ('docker_comment_change', f'# {docker_change}', docker_change),
            ('gitlab_fixme', f'runner = "{gitlab_fixme}"', gitlab_fixme),
            ('vault_your_here', f'vault = "{vault_your_here}"', vault_your_here),
            ('vercel_example_sample', f'vc = "{vercel_example}"', vercel_example),
        ]

    @classmethod
    def _negative_cases(cls) -> list[tuple[str, str]]:
        return [
            ('openai_x_body', 'sk-' + 'proj-' + 'x' * 50),
            ('github_x_body', 'gh' + 'p_' + 'x' * 36),
            ('docker_x_body', 'dckr_' + 'pat_' + 'x' * 27),
            ('aws_upper_x_body', 'AK' + 'IA' + 'X' * 16),
            ('docker_words', 'dckr_' + 'pat_' + 'your-placeholder-token-here'),
            ('gitlab_words', 'gl' + 'rt-' + 'replace-your-token-here'),
            (
                'openai_words',
                'sk-' + 'proj-' + 'your-api-key-here-replace-this-placeholder-token',
            ),
        ]

    def test_vendor_tokens_with_embedded_placeholder_words_reported_by_scan_line(self):
        cfg = Config(no_color=True)
        for case_id, line, tok in self._positive_cases():
            findings = scan_line(1, line, 'a.py', config=cfg)
            assert [f['full_value'] for f in findings] == [tok], (case_id, findings)

    def test_vendor_tokens_with_embedded_placeholder_words_reported_in_multiline(self):
        cfg = Config(no_color=True)
        pad = ' ' * (_MAX_LINE_LENGTH + 50)
        for case_id, line, tok in self._positive_cases():
            lines = ['DOC = """\n', f'{pad}{line}\n', '"""\n']
            findings = scan_lines('a.py', lines, config=cfg)
            assert [f['full_value'] for f in findings] == [tok], (case_id, findings)

    def test_whole_body_vendor_placeholders_stay_unreported(self):
        cfg = Config(no_color=True)
        pad = ' ' * (_MAX_LINE_LENGTH + 50)
        for case_id, tok in self._negative_cases():
            assert scan_line(1, f'val = "{tok}"', 'a.py', config=cfg) == [], case_id
            lines = ['DOC = """\n', f'{pad}{tok}\n', '"""\n']
            assert scan_lines('a.py', lines, config=cfg) == [], case_id

    @pytest.mark.parametrize(
        'tok',
        [
            'AK' + 'IA' + 'A' * 16,
            'gh' + 'p_' + 'a' * 36,
            'gl' + 'pat-' + 'a' * 20,
            'xox' + 'b-' + '1' * 20,
            'sk_' + 'live_' + '0' * 24,
        ],
    )
    def test_low_entropy_non_x_provider_tokens_still_report(self, tok):
        cfg = Config(no_color=True)
        findings = scan_line(1, f'k = "{tok}"', 'a.py', config=cfg)
        assert [f['full_value'] for f in findings] == [tok]


class TestUserlessAndLongUrlScanning:
    """Userless connection strings and long URLs with query secrets past 256 chars."""

    @staticmethod
    def _token() -> str:
        return 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'

    @staticmethod
    def _password() -> str:
        return 'xK9mL2' + 'vQ7nR5pT8w'

    @staticmethod
    def _client_secret() -> str:
        return 'Zt4Yw7' + 'Vu1Ts8Rq5Po2Nm9Lk6Jh3Gf0'

    @pytest.mark.parametrize(
        'scheme',
        ['postgres', 'mysql', 'redis', 'amqp', 'mongodb+srv', 'https'],
    )
    def test_userless_url_reports_password_and_token(self, tmp_path, scheme):
        pw = self._password()
        tok = self._token()
        path = tmp_path / 'a.py'
        path.write_text(
            f'U = "{scheme}://:{pw}@host.example.com:6379/app?key={tok}"\n',
            encoding='utf-8',
        )
        findings = scan_file(str(path), config=Config())
        assert sorted(f['full_value'] for f in findings) == sorted([pw, tok])

    @pytest.mark.parametrize('user', ['admin', ''])
    def test_url_password_with_slash_is_still_reported(self, tmp_path, user):
        # Generated passwords are often base64 and hold '/'. Only the user name
        # is barred from holding one.
        pw = 'xK9mL2vQ' + '/' + '7nR5pT8wZt4Y'
        path = tmp_path / 'a.py'
        path.write_text(f'DB = "postgres://{user}:{pw}@db.example.com/app"\n', encoding='utf-8')
        findings = scan_file(str(path), config=Config())
        assert findings, 'a URL password holding / must be reported'
        assert any(pw in f['full_value'] for f in findings)

    def test_port_then_path_is_not_a_password(self, tmp_path):
        path = tmp_path / 'a.py'
        path.write_text('REG = "https://registry.npmjs.org:443/@scope/pkg"\n', encoding='utf-8')
        assert scan_file(str(path), config=Config()) == []

    def test_userless_url_repeated_password_on_line_keeps_delimiters(self, tmp_path):
        pw = self._password()
        tok = self._token()
        path = tmp_path / 'a.py'
        path.write_text(
            f'note = "{pw}"; U = "redis://:{pw}@cache.example.com:6379/0?key={tok}"\n',
            encoding='utf-8',
        )
        findings = scan_file(str(path), config=Config())
        assert sorted(f['full_value'] for f in findings) == sorted([f':{pw}@', tok])
        pw_finding = next(f for f in findings if f['full_value'] == f':{pw}@')
        assert pw_finding.get('no_sweep') is True

    @pytest.mark.parametrize('weak_pw', ['secret', 'xy', 'admin1'])
    def test_userless_url_weak_password_with_token_reports_delimited_part(self, tmp_path, weak_pw):
        tok = self._token()
        path = tmp_path / 'a.py'
        path.write_text(
            f'REDIS_URL = "redis://:{weak_pw}@cache.example.com:6379/0?key={tok}"\n',
            encoding='utf-8',
        )
        findings = scan_file(str(path), config=Config())
        assert sorted(f['full_value'] for f in findings) == sorted([f':{weak_pw}@', tok])

    @pytest.mark.parametrize('position', ['past_256', 'straddles_256'])
    def test_long_url_client_secret_past_or_straddling_256_is_reported(self, tmp_path, position):
        pw = self._password()
        tok = self._token()
        cs = self._client_secret()
        prefix = f'https://svc:{pw}@api.example.com/v1?token={tok}&pad='
        at_pos = prefix.index('@')
        used_after_at = len(prefix) - (at_pos + 1)
        if position == 'past_256':
            pad_len = max(1, 270 - used_after_at)
        else:
            # Place the start of client_secret value just before char 256 after '@'.
            target_val_start = 250
            pad_len = max(1, target_val_start - used_after_at - len('&client_secret='))
        url = f'{prefix}{"a" * pad_len}&client_secret={cs}'
        val_offset = url.index(cs) - (at_pos + 1)
        if position == 'past_256':
            assert url.index('client_secret=') - (at_pos + 1) > 256
        else:
            assert val_offset < 256 < val_offset + len(cs)

        path = tmp_path / 'a.py'
        path.write_text(f'ENDPOINT = "{url}"\n', encoding='utf-8')
        findings = scan_file(str(path), config=Config())
        assert sorted(f['full_value'] for f in findings) == sorted([pw, tok, cs])

    def test_port_and_email_query_url_is_not_flagged(self, tmp_path):
        path = tmp_path / 'a.py'
        path.write_text(
            'URL = "https://example.com:8080/path?email=user@example.com"\n',
            encoding='utf-8',
        )
        assert scan_file(str(path), config=Config()) == []

    def test_password_starting_with_digits_and_slash_is_reported(self, tmp_path):
        pw_pg = '2024/' + 'aB3cD6eF' + '9gH2jK5m'
        pg_path = tmp_path / 'pg.py'
        pg_path.write_text(
            f'DB = "postgres://admin:{pw_pg}@db.example.com/app"\n',
            encoding='utf-8',
        )
        pg_findings = scan_file(str(pg_path), config=Config())
        assert len(pg_findings) == 1
        assert pw_pg in pg_findings[0]['full_value']

        pw_redis = '7/' + 'xK9mL2vQ' + '7nR5pT8w'
        tok = self._token()
        redis_path = tmp_path / 'redis.py'
        redis_path.write_text(
            f'U = "redis://:{pw_redis}@host:6379/0?key={tok}"\n',
            encoding='utf-8',
        )
        redis_findings = scan_file(str(redis_path), config=Config())
        assert sorted(f['full_value'] for f in redis_findings) == sorted([pw_redis, tok])

    def test_userless_dollar_prefixed_redis_password_is_reported(self, tmp_path):
        pw = '$' + 'Xk9mL2vQ' + '7nR5pT8w'
        path = tmp_path / 'redis_dollar.py'
        path.write_text(f'U = "redis://:{pw}@host:6379/0"\n', encoding='utf-8')
        findings = scan_file(str(path), config=Config())
        assert len(findings) == 1
        assert pw in findings[0]['full_value']


class TestLineCapStraddlingTokens:
    """Tokens starting before _MAX_LINE_LENGTH and crossing it match whole."""

    def test_sample_table_covers_every_deterministic_vendor_rule(self):
        from credactor.patterns import VALUE_PATTERNS

        expected = {
            vp.label
            for vp in VALUE_PATTERNS
            if vp.min_entropy == 0.0 and vp.label != 'private key header'
        }
        covered = {label for label, _prefix, _tok in DETERMINISTIC_STRADDLE_SAMPLES}
        assert covered == expected

    @pytest.mark.parametrize(
        ('label', 'inline_prefix', 'token'),
        DETERMINISTIC_STRADDLE_SAMPLES,
        ids=[row[0] for row in DETERMINISTIC_STRADDLE_SAMPLES],
    )
    def test_every_deterministic_vendor_rule_straddling_cap_detected_whole(
        self, label, inline_prefix, token
    ):
        start_col = _MAX_LINE_LENGTH - max(1, len(token) // 2)
        assert start_col < _MAX_LINE_LENGTH < start_col + len(token)
        line = place_at_column(start_col, inline_prefix, token)

        findings = scan_line(1, line, 'straddle.py', config=Config(no_color=True))
        assert len(findings) == 1, (label, findings)
        assert findings[0]['type'] == f'pattern:{label}'
        assert findings[0]['full_value'] == token
        assert token in findings[0]['raw']

    @pytest.mark.parametrize(
        ('case_id', 'token', 'chars_before_cap'),
        SPECIFIC_STRADDLE_CASES,
        ids=[row[0] for row in SPECIFIC_STRADDLE_CASES],
    )
    def test_specific_long_shapes_straddling_cap_match_whole(
        self, case_id, token, chars_before_cap
    ):
        start_col = _MAX_LINE_LENGTH - chars_before_cap
        assert start_col < _MAX_LINE_LENGTH < start_col + len(token)
        line = place_at_column(start_col, '', token)

        findings = scan_line(1, line, 'straddle.py', config=Config(no_color=True))
        assert len(findings) == 1, (case_id, findings)
        assert findings[0]['full_value'] == token
        assert token in findings[0]['raw']

    def test_straddling_openai_token_in_triple_quoted_string_single_finding(self):
        rng = random.Random(2026121703)
        token = 'sk-' + 'proj-' + cap_rand(rng, CAP_ALNUM, 100)
        start_col = _MAX_LINE_LENGTH - 60
        body_line = ' ' * start_col + token + '\n'
        assert body_line.index(token) == start_col

        lines = ['DOC = """\n', body_line, '"""\n']
        findings = scan_lines('doc.py', lines, config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['full_value'] == token
        assert findings[0]['line'] == 2

    def test_token_crossing_overlap_window_extended_whole(self):
        rng = random.Random(2026121704)
        token = 'gh' + 'r_' + cap_rand(rng, CAP_ALNUM, 1200)
        start_col = _MAX_LINE_LENGTH - 20
        line = place_at_column(start_col, '', token)

        findings = scan_line(1, line, 'long_tok.py', config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['full_value'] == token
        assert token in findings[0]['raw']

    def test_overlap_cut_false_match_is_skipped(self):
        token = 'xo' + 'xb-' + 'a' * 1030 + '_tail'
        start_col = _MAX_LINE_LENGTH - 6
        line = place_at_column(start_col, '', token)

        findings = scan_line(1, line, 'cut.py', config=Config(no_color=True))
        assert findings == []

    def test_straddling_assignments_and_xml_attr_detected_whole(self):
        rng = random.Random(2026121705)
        val = cap_rand(rng, CAP_ALNUM, 40)
        # Quoted variable assignment straddling column 4096
        lead = 'p = "'
        mid = '"; api_key = "'
        start_col = _MAX_LINE_LENGTH - 15
        pad = 'c' * (start_col - len(lead) - len(mid))
        quoted_line = f'{lead}{pad}{mid}{val}"\n'
        assert quoted_line.index(val) == start_col
        findings = scan_line(1, quoted_line, 'cfg.py', config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [val]

        # Unquoted variable assignment crossing both 4096 and 4096 + 1024
        long_val = cap_rand(rng, CAP_ALNUM, 1200)
        mid_u = '"; api_key='
        pad_u = 'c' * (start_col - len(lead) - len(mid_u))
        unquoted_line = f'{lead}{pad_u}{mid_u}{long_val} # note\n'
        assert unquoted_line.index(long_val) == start_col
        u_findings = scan_line(1, unquoted_line, 'cfg.env', config=Config(no_color=True))
        assert [f['full_value'] for f in u_findings] == [long_val]

        # XML attribute value straddling column 4096
        xml_mid = '<!-- '
        xml_attr = ' --><add key="api_key" value="'
        xml_pad = 'c' * (start_col - len(xml_mid) - len(xml_attr))
        xml_line = f'{xml_mid}{xml_pad}{xml_attr}{val}" />\n'
        assert xml_line.index(val) == start_col
        xml_findings = scan_line(1, xml_line, 'app.xml', config=Config(no_color=True))
        assert [f['full_value'] for f in xml_findings] == [val]

    def test_token_starting_at_or_past_cap_not_matched_by_scan_line(self):
        rng = random.Random(2026121706)
        tok = 'sk-' + 'proj-' + cap_rand(rng, CAP_ALNUM, 60)
        secret_val = cap_rand(rng, CAP_ALNUM, 32)
        for col in (_MAX_LINE_LENGTH, _MAX_LINE_LENGTH + 4, _MAX_LINE_LENGTH + 500):
            line = place_at_column(col, '', tok)
            assert scan_line(1, line, 'bound.py', config=Config(no_color=True)) == []

            lead = 'p = "'
            mid = '"; api_key = "'
            pad = 'c' * (col - len(lead) - len(mid))
            assign_line = f'{lead}{pad}{mid}{secret_val}"\n'
            assert assign_line.index(secret_val) == col
            assert scan_line(1, assign_line, 'bound.py', config=Config(no_color=True)) == []

            xml_prefix = '<!-- '
            xml_mid = ' --><add key="api_key" value="'
            xml_pad = 'c' * (col - len(xml_prefix) - len(xml_mid))
            xml_line = f'{xml_prefix}{xml_pad}{xml_mid}{secret_val}" />\n'
            assert xml_line.index(secret_val) == col
            assert scan_line(1, xml_line, 'bound.xml', config=Config(no_color=True)) == []

    def test_short_line_and_early_finding_raw_cap(self):
        rng = random.Random(2026121707)
        tok = 'sk-' + 'proj-' + cap_rand(rng, CAP_ALNUM, 60)
        short_findings = scan_line(1, f'k = "{tok}"\n', 'short.py', config=Config(no_color=True))
        assert [f['full_value'] for f in short_findings] == [tok]

        early_line = f'early = "{tok}"; pad = "' + 'c' * 4500 + '"\n'
        early_findings = scan_line(1, early_line, 'early.py', config=Config(no_color=True))
        assert [f['full_value'] for f in early_findings] == [tok]
        assert len(early_findings[0]['raw']) == _MAX_LINE_LENGTH

    def test_long_quoted_json_assignment_crossing_overlap_detected_whole(self):
        rng = random.Random(2026121720)
        secret = cap_rand(rng, CAP_B64, 1200)
        line = '{"pad":"' + 'x' * 3990 + '","client_secret":"' + secret + '"}\n'
        start_col = line.index(secret)
        assert start_col < _MAX_LINE_LENGTH
        assert start_col + len(secret) > _MAX_LINE_LENGTH + 1024

        findings = scan_line(1, line, 'payload.json', config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['type'] == 'variable:client_secret'
        assert findings[0]['full_value'] == secret
        assert secret in findings[0]['raw']

    def test_long_jwt_with_second_dot_past_overlap_detected_whole(self):
        rng = random.Random(2026121721)
        jwt = (
            'eyJ'
            + cap_rand(rng, CAP_ALNUM_DASH, 50)
            + '.'
            + cap_rand(rng, CAP_ALNUM_DASH, 1150)
            + '.'
            + cap_rand(rng, CAP_ALNUM_DASH, 400)
        )
        start_col = 4000
        line = place_at_column(start_col, '', jwt)
        second_dot = line.index('.', line.index('.', start_col) + 1)
        assert second_dot > _MAX_LINE_LENGTH + 1024

        findings = scan_line(1, line, 'auth.py', config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['type'] == 'pattern:JWT token'
        assert findings[0]['full_value'] == jwt
        assert jwt in findings[0]['raw']


class TestBacktickQuotedAssignments:
    """Backtick-quoted literals in Go raw strings and JS template literals."""

    @staticmethod
    def _synthetic_tokens(seed: int) -> tuple[str, str]:
        rng = random.Random(seed)
        alphabet = string.ascii_letters + string.digits
        plain = ''.join(rng.choice(alphabet) for _ in range(30))
        ghp = 'gh' + 'p_' + ''.join(rng.choice(alphabet) for _ in range(36))
        return plain, ghp

    def test_go_backtick_assignments_report_plain_values(self, make_file):
        plain, ghp = self._synthetic_tokens(2026121801)
        content = f'package main\n\nvar apiToken = `{plain}`\nvar ghKey = `{ghp}`\n'
        path = make_file('main.go', content)

        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [plain, ghp]
        assert all('`' not in f['full_value'] for f in findings)
        assert [f['type'] for f in findings] == ['variable:apiToken', 'pattern:GitHub token']

    def test_js_backtick_assignments_report_plain_values(self, make_file):
        plain, ghp = self._synthetic_tokens(2026121802)
        content = f'const apiToken = `{plain}`;\nconst ghKey = `{ghp}`;\n'
        path = make_file('app.js', content)

        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [plain, ghp]
        assert all('`' not in f['full_value'] for f in findings)
        assert [f['type'] for f in findings] == ['variable:apiToken', 'pattern:GitHub token']

    @pytest.mark.parametrize('quote', ['"', "'"])
    def test_quoted_secret_containing_backtick_detected_whole(self, quote):
        val = 'abc' + '`' + 'def123456'
        line = f'password = {quote}{val}{quote}\n'

        findings = scan_line(1, line, 'cfg.py', config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['full_value'] == val

    def test_multiline_backtick_literal_opening_line_reports_value_without_backtick(
        self, make_file
    ):
        plain, _ = self._synthetic_tokens(2026121804)
        go_path = make_file('multi.go', f'package main\n\nvar apiToken = `{plain}\nmore text\n`\n')
        js_path = make_file('multi.js', f'const apiToken = `{plain}\nmore text\n`;\n')

        for path in (go_path, js_path):
            findings = scan_file(path, config=Config(no_color=True))
            assert [f['full_value'] for f in findings] == [plain]
            assert all('`' not in f['full_value'] for f in findings)

    def test_unquoted_env_value_with_internal_backtick_detected_whole(self, make_file):
        val = 'abc' + '`' + 'def1234567890'
        path = make_file('.env', f'API_KEY={val}\n')

        findings = scan_file(path, config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['full_value'] == val

    @pytest.mark.parametrize('ext', ['.sh', '.bash'])
    def test_shell_backtick_command_substitution_skipped(self, make_file, ext):
        path = make_file(f'setup{ext}', 'PASSWORD=`openssl rand -base64 32`\n')
        assert scan_file(path, config=Config(no_color=True)) == []

        # Commit suffix used by git-history scanning still resolves as shell.
        findings = scan_line(
            1,
            'PASSWORD=`openssl rand -base64 32`\n',
            f'setup{ext} (commit deadbeef)',
            config=Config(no_color=True),
        )
        assert findings == []

    @pytest.mark.parametrize(
        'line',
        [
            'TS=`date` DB_PASSWORD={pw} ./run\n',
            'export DB_PASSWORD="{pw}" TS=`date`\n',
            'DB_PASSWORD="{pw}"  # was DB_PASSWORD=`old-cmd`\n',
            'TOKEN=`curl -d password={pw} https://api.example.com`\n',
        ],
        ids=['command_before', 'command_after', 'command_in_comment', 'inside_command'],
    )
    def test_shell_secret_next_to_command_substitution_reported(self, make_file, line):
        plain, _ = self._synthetic_tokens(2026122101)
        path = make_file('run.sh', line.format(pw=plain))
        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [plain]

    def test_backtick_value_past_the_line_cap_excludes_the_closing_backtick(self):
        val = cap_rand(random.Random(2026122102), CAP_ALNUM, 1200)
        line = f'pad = "{"x" * 3990}"; const client_secret = `{val}`;\n'
        findings = scan_lines('app.js', [line], config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [val]

    def test_js_backtick_password_still_reported(self, make_file):
        plain, _ = self._synthetic_tokens(2026121805)
        path = make_file('pw.js', f'const password = `{plain}`;\n')
        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [plain]

    def test_shell_backtick_command_with_real_github_token_still_reported(self, make_file):
        _, ghp = self._synthetic_tokens(2026121806)
        path = make_file(
            'fetch.sh',
            f'TOKEN=`curl -H "Bearer {ghp}" https://api.example.com`\n',
        )
        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [ghp]
        assert findings[0]['type'] == 'pattern:GitHub token'


def _multiline_vendor_samples() -> list[tuple[str, str, str]]:
    """Build synthetic (case_id, expected_label, token) for block vendor dedup tests."""
    rng = random.Random(2026121901)
    return [
        ('vault_hvs', 'Vault token', 'hv' + 's.' + cap_rand(rng, CAP_ALNUM_DASH, 100)),
        ('vault_hvb', 'Vault token', 'hv' + 'b.' + cap_rand(rng, CAP_ALNUM_DASH, 100)),
        (
            'terraform_cloud',
            'Terraform Cloud token',
            cap_rand(rng, CAP_ALNUM, 14) + '.atlas' + 'v1.' + cap_rand(rng, CAP_ALNUM_DASH, 72),
        ),
        (
            'slack_workflow_webhook',
            'Slack webhook URL',
            'https://'
            + 'hooks.slack.com/workflows/'
            + 'T'
            + cap_rand(rng, CAP_UPPER_DIGITS, 8)
            + '/A'
            + cap_rand(rng, CAP_UPPER_DIGITS, 8)
            + '/'
            + cap_rand(rng, CAP_DIGITS, 10)
            + '/'
            + cap_rand(rng, CAP_ALNUM, 36),
        ),
        (
            'discord_webhook',
            'Discord webhook URL',
            'https://'
            + 'discord.com/api/webhooks/'
            + cap_rand(rng, CAP_DIGITS, 18)
            + '/'
            + cap_rand(rng, CAP_ALNUM_DASH, 68),
        ),
        (
            'postman_pmak',
            'Postman API key',
            'PM'
            + 'AK-'
            + cap_rand(rng, CAP_HEX_LOWER, 24)
            + '-'
            + cap_rand(rng, CAP_HEX_LOWER, 34),
        ),
    ]


_MULTILINE_VENDOR_SAMPLES = _multiline_vendor_samples()


def _wrap_block(style: str, body_lines: list[str]) -> tuple[str, list[str]]:
    if style == 'py_triple':
        return 'doc.py', ['DOC = """\n', *body_lines, '"""\n']
    return 'doc.js', ['const DOC = `\n', *body_lines, '`;\n']


class TestMultilineVendorSpanDedup:
    """Block-pass deterministic vendor matches suppress inner heuristic duplicates."""

    @pytest.mark.parametrize('order', ['{body} {token}', '{token} {body}'])
    def test_body_copy_beside_the_token_on_one_line_reported(self, order):
        body = cap_rand(random.Random(2026122103), CAP_ALNUM, 95)
        token = 'hv' + 's.' + body
        lines = ['x = """\n', order.format(body=body, token=token) + '\n', '"""\n']
        findings = scan_lines('app.py', lines, config=Config(no_color=True))
        assert {(f['line'], f['full_value']) for f in findings} == {(2, body), (2, token)}
        assert len(findings) == 2

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize(
        ('case_id', 'expected_label', 'token'),
        _MULTILINE_VENDOR_SAMPLES,
        ids=[row[0] for row in _MULTILINE_VENDOR_SAMPLES],
    )
    def test_long_line_vendor_token_emits_single_finding(
        self, style, case_id, expected_label, token
    ):
        pad = ' ' * (_MAX_LINE_LENGTH + 50)
        filename, lines = _wrap_block(style, [f'{pad}{token}\n'])
        findings = scan_lines(filename, lines, config=Config(no_color=True))

        assert len(findings) == 1, (case_id, style, findings)
        assert findings[0]['type'] == f'multiline:{expected_label}'
        assert findings[0]['full_value'] == token
        assert findings[0]['line'] == 2

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    def test_duplicate_vendor_token_in_block_suppresses_second_span_heuristic(self, style):
        rng = random.Random(2026121902)
        token = 'hv' + 's.' + cap_rand(rng, CAP_ALNUM_DASH, 100)
        pad = ' ' * (_MAX_LINE_LENGTH + 50)
        filename, lines = _wrap_block(style, [f'{pad}{token} {token}\n'])
        findings = scan_lines(filename, lines, config=Config(no_color=True))

        assert len(findings) == 1, (style, findings)
        assert findings[0]['type'] == 'multiline:Vault token'
        assert findings[0]['full_value'] == token

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize(
        ('case_id', 'expected_label', 'token'),
        _MULTILINE_VENDOR_SAMPLES,
        ids=[row[0] for row in _MULTILINE_VENDOR_SAMPLES],
    )
    def test_short_line_vendor_token_emits_single_finding(
        self, style, case_id, expected_label, token
    ):
        filename, lines = _wrap_block(style, [f'  {token}\n'])
        findings = scan_lines(filename, lines, config=Config(no_color=True))

        assert len(findings) == 1, (case_id, style, findings)
        assert findings[0]['full_value'] == token
        assert findings[0]['type'].endswith(f':{expected_label}')

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize('layout', ['other_line', 'same_long_line'])
    @pytest.mark.parametrize('heuristic_kind', ['hex40', 'b64_64'])
    def test_separate_heuristic_secret_in_same_block_still_reported(
        self, style, layout, heuristic_kind
    ):
        rng = random.Random(2026121903)
        vault_tok = 'hv' + 's.' + cap_rand(rng, CAP_ALNUM_DASH, 100)
        extra = (
            cap_rand(rng, CAP_HEX_LOWER, 40)
            if heuristic_kind == 'hex40'
            else cap_rand(rng, CAP_ALNUM, 64)
        )
        pad = ' ' * (_MAX_LINE_LENGTH + 50)
        if layout == 'other_line':
            body = [f'{pad}{vault_tok}\n', f'{extra}\n']
        else:
            body = [f'{pad}{vault_tok} {extra}\n']
        filename, lines = _wrap_block(style, body)
        findings = scan_lines(filename, lines, config=Config(no_color=True))

        assert sorted(f['full_value'] for f in findings) == sorted([vault_tok, extra])
        assert len(findings) == 2

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize('line_kind', ['short', 'long'])
    @pytest.mark.parametrize(
        'case_kind',
        ['discord_slack', 'vault_slash_path', 'terraform_plus_extra'],
    )
    def test_overlapping_heuristic_suffix_outside_vendor_span_suppressed(
        self, style, line_kind, case_kind
    ):
        rng = random.Random(2026121904)
        if case_kind == 'discord_slack':
            token = (
                'https://'
                + 'discord.com/api/webhooks/'
                + cap_rand(rng, CAP_DIGITS, 18)
                + '/'
                + cap_rand(rng, CAP_ALNUM_DASH, 68)
            )
            line_text = f'{token}/slack'
            expected_label = 'Discord webhook URL'
        elif case_kind == 'vault_slash_path':
            token = 'hv' + 's.' + cap_rand(rng, CAP_ALNUM, 95)
            line_text = f'{token}/path'
            expected_label = 'Vault token'
        else:
            token = cap_rand(rng, CAP_ALNUM, 14) + '.atlas' + 'v1.' + cap_rand(rng, CAP_ALNUM, 67)
            line_text = f'{token}+extra'
            expected_label = 'Terraform Cloud token'

        pad = '  ' if line_kind == 'short' else ' ' * (_MAX_LINE_LENGTH + 50)
        filename, lines = _wrap_block(style, [f'{pad}{line_text}\n'])
        findings = scan_lines(filename, lines, config=Config(no_color=True))

        assert len(findings) == 1, (style, line_kind, case_kind, findings)
        assert findings[0]['full_value'] == token
        assert findings[0]['type'].endswith(f':{expected_label}')

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize('line_kind', ['short', 'long'])
    def test_residual_secret_adjacent_to_vendor_span_still_reported(self, style, line_kind):
        rng = random.Random(2026121905)
        vault_tok = 'hv' + 's.' + cap_rand(rng, CAP_ALNUM, 95)
        residual = cap_rand(rng, CAP_ALNUM, 64)
        pad = '  ' if line_kind == 'short' else ' ' * (_MAX_LINE_LENGTH + 50)
        filename, lines = _wrap_block(style, [f'{pad}{vault_tok}/{residual}\n'])
        findings = scan_lines(filename, lines, config=Config(no_color=True))

        assert len(findings) == 2, (style, line_kind, findings)
        assert any(
            f['full_value'] == vault_tok and f['type'].endswith(':Vault token') for f in findings
        )
        other = [f for f in findings if f['full_value'] != vault_tok]
        assert len(other) == 1
        assert residual in other[0]['full_value']
        assert vault_tok[4:] not in other[0]['full_value']

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize('line_kind', ['short', 'long'])
    def test_standalone_copy_of_vendor_body_reports_at_standalone_line(self, style, line_kind):
        rng = random.Random(2026121906)
        body_part = cap_rand(rng, CAP_ALNUM, 95)
        vault_tok = 'hv' + 's.' + body_part
        if line_kind == 'short':
            body = [f'  {vault_tok}\n', f'  {body_part}\n']
        else:
            pad = ' ' * (_MAX_LINE_LENGTH + 50)
            comment = '# ' if style == 'py_triple' else '// '
            body = [f'{pad}{vault_tok}\n', f'{comment}{body_part}\n']
        filename, lines = _wrap_block(style, body)
        findings = scan_lines(filename, lines, config=Config(no_color=True))

        assert len(findings) == 2, (style, line_kind, findings)
        by_val = {f['full_value']: f for f in findings}
        assert by_val[vault_tok]['line'] == 2
        assert by_val[vault_tok]['type'].endswith(':Vault token')
        assert by_val[body_part]['line'] == 3
        assert by_val[body_part]['type'].endswith(':high-entropy string')


def _hex_secret(seed: int, length: int = 64) -> str:
    rng = random.Random(seed)
    return ''.join(rng.choice('0123456789abcdef') for _ in range(length))


class TestBacktickTemplateLiteralPairing:
    """Stray backticks outside template literals do not shift block parity."""

    def test_lone_backtick_in_line_comment_before_template_literal(self):
        secret = _hex_secret(2026122001)
        lines = [
            '// a lone ` in a comment\n',
            'const cfg = `\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('app.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]
        assert findings[0]['type'] == 'multiline:hex credential'
        assert findings[0]['line'] == 3

    def test_triple_backtick_in_double_quoted_string_before_template_literal(self):
        secret = _hex_secret(2026122002)
        lines = [
            'const help = "use ``` to fence code";\n',
            'const cfg = `\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('app.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]
        assert findings[0]['type'] == 'multiline:hex credential'

    def test_lone_backtick_in_block_comment_before_template_literal(self):
        secret = _hex_secret(2026122003)
        lines = [
            '/* lone ` inside block comment */\n',
            'const cfg = `\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('app.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_single_quoted_backtick_char_before_template_literal(self):
        secret = _hex_secret(2026122004)
        lines = [
            "const ch = '`';\n",
            'const cfg = `\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('app.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_escaped_backtick_inside_template_literal_before_secret(self):
        secret = _hex_secret(2026122005)
        lines = [
            'const tpl = `prefix \\` still inside\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('app.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]
        assert findings[0]['line'] == 2

    def test_commit_suffixed_js_path_comment_from_history_scan(self):
        secret = _hex_secret(2026122006)
        lines = [
            '// a lone ` in a comment\n',
            'const cfg = `\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('a.js (commit 1234567)', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_commit_suffixed_js_path_escaped_backtick_from_history_scan(self):
        secret = _hex_secret(2026122013)
        lines = [
            'const cfg = `prefix \\`\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('a.js (commit 1234567)', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_matched_backticks_in_comment_control(self):
        secret = _hex_secret(2026122007)
        lines = [
            '// the `name` field\n',
            'const cfg = `\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('app.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_js_private_class_field_with_template_literal(self):
        secret = _hex_secret(2026122008)
        lines = [
            'class Client {\n',
            '  #secret;\n',
            '  constructor() {\n',
            '    this.#secret = `\n',
            f'{secret}\n',
            '`;\n',
            '  }\n',
            '}\n',
        ]
        findings = scan_lines('client.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_js_regex_with_single_quote_before_template_literal(self):
        secret = _hex_secret(2026122009)
        lines = [
            "const re = /'/; const tpl = `\n",
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('app.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_go_raw_string_ending_in_backslash_followed_by_secret(self):
        secret = _hex_secret(2026122010)
        lines = [
            'package main\n',
            'var a = `foo\\`\n',
            'var b = `\n',
            f'{secret}\n',
            '`\n',
        ]
        findings = scan_lines('main.go', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_far_apart_template_literals_with_comment_hash_no_fp_or_warning(self, credactor_caplog):
        hex40 = _hex_secret(2026122011, length=40)
        filler = '// ' + ('x' * 100) + '\n'
        gap_lines = [f'// {hex40}\n', *(filler for _ in range(90))]
        lines = [
            '// the `name` field\n',
            'const a = `hello`;\n',
            *gap_lines,
            'const b = `world`;\n',
        ]
        findings = scan_lines('long.js', lines, config=Config(no_color=True))
        assert findings == []
        warnings = [
            r.getMessage()
            for r in credactor_caplog.records
            if 'multiline string longer than' in r.getMessage()
        ]
        assert warnings == []

    def test_python_docstring_backtick_skip(self):
        secret = _hex_secret(2026122012)
        lines = [
            '"""Docstring with a stray ` backtick."""\n',
            'tpl = `\n',
            f'{secret}\n',
            '`\n',
        ]
        findings = scan_lines('script.py', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_python_hash_comment_backtick_skip(self):
        secret = _hex_secret(2026122014)
        lines = [
            '# a lone ` in a hash comment\n',
            'tpl = `\n',
            f'{secret}\n',
            '`\n',
        ]
        findings = scan_lines('script.py', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_env_variant_commit_suffix_hash_comment_skip(self):
        secret = _hex_secret(2026122015)
        lines = [
            '# lone ` in env comment\n',
            'CERT=`\n',
            f'{secret}\n',
            '`\n',
        ]
        findings = scan_lines('.env.local (commit abcdef1)', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    def test_shebang_backtick_skip_in_js_file(self):
        secret = _hex_secret(2026122016)
        lines = [
            '#!/usr/bin/env node `shebang\n',
            'const cfg = `\n',
            f'{secret}\n',
            '`;\n',
        ]
        findings = scan_lines('cli.js', lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

    @pytest.mark.parametrize(
        ('case_id', 'seed', 'filename', 'lines_tpl'),
        [
            (
                'jsx_apostrophe_same_line_template',
                2026122017,
                'app.jsx',
                ["<p>don't say `it's\n", '{secret}\n', '`</p>\n'],
            ),
            (
                'jsx_apostrophe_braced_template_with_quote',
                2026122018,
                'app.jsx',
                ["<p>don't</p> {{`prefix 'tag'\n", '{secret}\n', '`}}\n'],
            ),
            (
                'jsx_apostrophe_multiline_template',
                2026122019,
                'app.jsx',
                ["<p>don't panic</p>\n", 'const cfg = `\n', '{secret}\n', '`;\n'],
            ),
            (
                'js_regex_quote_replace_same_line_template',
                2026122020,
                'app.js',
                ["const s = raw.replace(/'/g, '') + `prefix 'tag'\n", '{secret}\n', '`;\n'],
            ),
            (
                'js_regex_quote_replace_next_line_template',
                2026122021,
                'app.js',
                ["const s = raw.replace(/'/g, '');\n", 'const cfg = `\n', '{secret}\n', '`;\n'],
            ),
            (
                'js_regex_backtick_test_before_template',
                2026122022,
                'app.js',
                ['if (/`/.test(s)) {{}}\n', 'const cfg = `\n', '{secret}\n', '`;\n'],
            ),
            (
                'js_regex_backtick_bracketing_template',
                2026122023,
                'app.js',
                [
                    'if (/`/.test(a)) {{}}\n',
                    'const cfg = `\n',
                    '{secret}\n',
                    '`;\n',
                    'if (/`/.test(b)) {{}}\n',
                ],
            ),
            (
                'markdown_fence_in_string_before_template',
                2026122024,
                'app.js',
                ['const fence = "```";\n', 'const cfg = `\n', '{secret}\n', '`;\n'],
            ),
            (
                'markdown_fence_lang_in_string_before_template',
                2026122025,
                'app.js',
                ['const fence = "```js";\n', 'const cfg = `\n', '{secret}\n', '`;\n'],
            ),
        ],
        ids=[
            'jsx_apostrophe_same_line_template',
            'jsx_apostrophe_braced_template_with_quote',
            'jsx_apostrophe_multiline_template',
            'js_regex_quote_replace_same_line_template',
            'js_regex_quote_replace_next_line_template',
            'js_regex_backtick_test_before_template',
            'js_regex_backtick_bracketing_template',
            'markdown_fence_in_string_before_template',
            'markdown_fence_lang_in_string_before_template',
        ],
    )
    def test_jsx_regex_and_fence_before_template_literal(self, case_id, seed, filename, lines_tpl):
        secret = _hex_secret(seed)
        lines = [line.format(secret=secret) for line in lines_tpl]
        findings = scan_lines(filename, lines, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret], case_id

    @pytest.mark.parametrize('unit', ['\\"', '/['], ids=['escaped_quote', 'open_regex_class'])
    def test_unclosed_quotes_and_regexes_scan_linearly(self, unit):
        secret = _hex_secret(2026122026)
        lines = [
            unit * 160_000 + '\n',
            'const cfg = `\n',
            f'{secret}\n',
            '`;\n',
        ]
        t0 = time.perf_counter()
        findings = scan_lines('stress.js', lines, config=Config(no_color=True))
        elapsed = time.perf_counter() - t0
        assert [f['full_value'] for f in findings] == [secret]
        assert elapsed < 10, f'backtick scan took {elapsed:.2f}s'


class TestMultilineFindingRawLine:
    """Each multiline finding stores only its own line, never suppressed sibling lines."""

    def test_suppressed_lines_in_triple_quoted_block_do_not_appear_in_raw(self, tmp_path):
        inline_hex = _hex_secret(2026122101)
        fileline_hex = _hex_secret(2026122102)
        reported_hex = _hex_secret(2026122103)
        weak_pw = 'Maple' + 'Winter99!'
        app = tmp_path / 'block.py'
        app.write_text(
            'DATA = """\n'
            f'ignored_a = {inline_hex}  # credactor:ignore\n'
            f'ignored_b = {fileline_hex}\n'
            f'password = "{weak_pw}"  # credactor:ignore\n'
            f'active = {reported_hex}\n'
            '"""\n',
            encoding='utf-8',
        )
        (tmp_path / '.credactorignore').write_text('block.py:3\n', encoding='utf-8')
        allowlist = AllowList(str(tmp_path))
        findings = scan_file(str(app), config=Config(), allowlist=allowlist)

        assert [f['full_value'] for f in findings] == [reported_hex]
        finding = findings[0]
        assert finding['type'].startswith('multiline:')
        assert finding['line'] == 5
        assert finding['raw'] == f'active = {reported_hex}'
        for hidden in (inline_hex, fileline_hex, weak_pw):
            assert hidden not in finding['raw']
            assert hidden[:8] not in finding['raw']
            assert hidden[-8:] not in finding['raw']


class TestMultilineAllowlistVerboseLogging:
    """Verbose skip logging for file:line allowlist entries inside multiline blocks."""

    @pytest.mark.parametrize(
        ('filename', 'open_line', 'close_line'),
        [
            ('a.js', 'const cfg = `\n', '`;\n'),
            ('a.py', 'cfg = """\n', '"""\n'),
        ],
    )
    def test_inner_line_file_line_suppression_logs_once(
        self, tmp_path, credactor_caplog, filename, open_line, close_line
    ):
        suppressed_hex = _hex_secret(2026122201, length=40)
        active_hex = _hex_secret(2026122202, length=40)
        app = tmp_path / filename
        app.write_text(
            f'{open_line}{suppressed_hex}\n{active_hex}\n{close_line}',
            encoding='utf-8',
        )
        (tmp_path / '.credactorignore').write_text(f'{filename}:2\n', encoding='utf-8')
        allowlist = AllowList(str(tmp_path))

        findings = scan_file(str(app), config=Config(), allowlist=allowlist)

        assert [f['full_value'] for f in findings] == [active_hex]
        assert [f['line'] for f in findings] == [3]
        allowlist_logs = [
            r.getMessage()
            for r in credactor_caplog.records
            if 'suppressed by allowlist (file:line)' in r.getMessage()
        ]
        assert allowlist_logs == [f'{app}:2 suppressed by allowlist (file:line)']

    @pytest.mark.parametrize(
        ('filename', 'open_line', 'close_line', 'duplicate_same'),
        [
            ('a.js', 'const cfg = `\n', '`;\n', True),
            ('a.js', 'const cfg = `\n', '`;\n', False),
            ('a.py', 'cfg = """\n', '"""\n', True),
            ('a.py', 'cfg = """\n', '"""\n', False),
        ],
    )
    def test_inner_line_multiple_matches_on_same_line_log_once(
        self, tmp_path, credactor_caplog, filename, open_line, close_line, duplicate_same
    ):
        first_hex = _hex_secret(2026122203, length=40)
        second_hex = first_hex if duplicate_same else _hex_secret(2026122204, length=40)
        active_hex = _hex_secret(2026122205, length=40)
        app = tmp_path / filename
        app.write_text(
            f'{open_line}{first_hex} {second_hex}\n{active_hex}\n{close_line}',
            encoding='utf-8',
        )
        (tmp_path / '.credactorignore').write_text(f'{filename}:2\n', encoding='utf-8')
        allowlist = AllowList(str(tmp_path))

        findings = scan_file(str(app), config=Config(), allowlist=allowlist)

        assert [f['full_value'] for f in findings] == [active_hex]
        allowlist_logs = [
            r.getMessage()
            for r in credactor_caplog.records
            if 'suppressed by allowlist (file:line)' in r.getMessage()
        ]
        assert allowlist_logs == [f'{app}:2 suppressed by allowlist (file:line)']

    def test_opening_line_file_line_suppression_logs_once(self, tmp_path, credactor_caplog):
        suppressed_hex = _hex_secret(2026122206, length=40)
        app = tmp_path / 'a.js'
        app.write_text(
            f'const cfg = `\n{suppressed_hex}\n`;\n',
            encoding='utf-8',
        )
        (tmp_path / '.credactorignore').write_text('a.js:1\n', encoding='utf-8')
        allowlist = AllowList(str(tmp_path))

        findings = scan_file(str(app), config=Config(), allowlist=allowlist)

        assert findings == []
        allowlist_logs = [
            r.getMessage()
            for r in credactor_caplog.records
            if 'suppressed by allowlist (file:line)' in r.getMessage()
        ]
        assert allowlist_logs == [f'{app}:1 suppressed by allowlist (file:line)']

    @pytest.mark.parametrize(
        ('filename', 'open_line', 'close_line', 'comment'),
        [
            ('a.js', 'const cfg = `\n', '`;\n', '// credactor:ignore'),
            ('a.py', 'cfg = """\n', '"""\n', '# credactor:ignore'),
        ],
    )
    def test_inner_line_inline_ignore_logs_once(
        self, tmp_path, credactor_caplog, filename, open_line, close_line, comment
    ):
        suppressed_hex = _hex_secret(2026122207, length=40)
        active_hex = _hex_secret(2026122208, length=40)
        app = tmp_path / filename
        app.write_text(
            f'{open_line}{suppressed_hex} {comment}\n{active_hex}\n{close_line}',
            encoding='utf-8',
        )
        allowlist = AllowList(str(tmp_path))

        findings = scan_file(str(app), config=Config(), allowlist=allowlist)

        assert [f['full_value'] for f in findings] == [active_hex]
        inline_logs = [
            r.getMessage()
            for r in credactor_caplog.records
            if 'suppressed by inline credactor:ignore' in r.getMessage()
        ]
        assert inline_logs == [f'{app}:2 suppressed by inline credactor:ignore']
        assert not any(
            'suppressed by allowlist (file:line)' in r.getMessage()
            for r in credactor_caplog.records
        )

    @pytest.mark.parametrize(
        ('filename', 'open_line', 'close_line'),
        [
            ('a.js', 'const cfg = `\n', '`;\n'),
            ('a.py', 'cfg = """\n', '"""\n'),
        ],
    )
    def test_inner_line_with_vendor_token_and_block_secret_logs_once(
        self, tmp_path, credactor_caplog, filename, open_line, close_line
    ):
        vendor_tok = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'
        block_hex = _hex_secret(2026122209, length=64)
        active_hex = _hex_secret(2026122210, length=64)
        app = tmp_path / filename
        app.write_text(
            f'{open_line}{vendor_tok} {block_hex}\n{active_hex}\n{close_line}',
            encoding='utf-8',
        )
        (tmp_path / '.credactorignore').write_text(f'{filename}:2\n', encoding='utf-8')
        allowlist = AllowList(str(tmp_path))

        findings = scan_file(str(app), config=Config(), allowlist=allowlist)

        assert [f['full_value'] for f in findings] == [active_hex]
        allowlist_logs = [
            r.getMessage()
            for r in credactor_caplog.records
            if 'suppressed by allowlist (file:line)' in r.getMessage()
        ]
        assert allowlist_logs == [f'{app}:2 suppressed by allowlist (file:line)']


class TestUrlPasswordsNextToOtherText:
    """URL passwords the scan could leave behind: a second URL joined to the
    first, a raw '@', and text shaped like a code reference."""

    PW = 'Kq7' + 'vR2mZx9Lt'
    PW2 = 'Hn4' + 'wB8sYc6Pd'
    TOKEN = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'

    @staticmethod
    def _fix(make_file, name, text):
        path = make_file(name, text)
        config = Config(no_backup=True, no_color=True)
        findings = scan_file(path, config=config)
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            assert fix_all(findings, str(Path(path).parent), config) == 0
        assert scan_file(path, config=config) == []
        return Path(path).read_text(encoding='utf-8')

    @pytest.mark.parametrize('sep', [',', ';', '|', ')(', '\\n', '<br>'])
    @pytest.mark.parametrize('first', ['${DB_PW}', '<password>', '{pw}', '$PW'])
    def test_url_joined_to_a_placeholder_url_is_reported(self, make_file, sep, first):
        start = f'BROKERS=amqp://u:{first}@h1.example.com{sep}'
        text = self._fix(make_file, '.env', f'{start}amqp://u:{self.PW}@h2.example.com\n')
        assert text == f'{start}REDACTED_BY_CREDACTOR\n'

    @pytest.mark.parametrize(
        'template',
        [
            'x = "https://{tok}:{a}@h1.example.com,https://u:{b}@h2.example.com"\n',
            'x = "https://u:{a}@h1.example.com/?k={tok};https://u:{b}@h2.example.com"\n',
            'x = """\nhttps://u:{a}@h1.example.com/?k={tok},https://u:{b}@h2.example.com\n"""\n',
        ],
        ids=['token_user', 'token_query', 'block'],
    )
    def test_every_joined_url_next_to_a_token_is_fixed(self, make_file, template):
        source = template.format(tok=self.TOKEN, a=self.PW, b=self.PW2)
        text = self._fix(make_file, 'app.py', source)
        assert not any(v in text for v in (self.TOKEN, self.PW, self.PW2))
        assert 'h1.example.com' in text

    def test_credential_free_url_in_a_query_stays_part_of_the_url(self):
        url = f'https://u:{self.PW}@h.example.com/?next=https://other.example.com/a:b'
        findings = scan_line(1, f'x = "{url}"\n', 'a.py', config=Config())
        assert [f['full_value'] for f in findings] == [url]

    @pytest.mark.parametrize(
        'template',
        [
            'https://{tok}:{pw}@h.example.com/x',
            'https://u:{pw}@h.example.com/x?k={tok}',
        ],
        ids=['token_user', 'token_query'],
    )
    @pytest.mark.parametrize(
        'password',
        [
            PW + '@' + PW2,
            ':' + PW + '@' + PW2,
            '$' + PW,
            'fetch(' + PW,
            PW[:6] + '.' + PW2[:6],
            '~/' + PW,
            'vault:' + PW,
        ],
        ids=['at_sign', 'colon_and_at_sign', 'dollar', 'call', 'dotted', 'home_path', 'vault'],
    )
    def test_whole_password_next_to_a_token_is_fixed(self, make_file, template, password):
        source = 'U=' + template.format(tok=self.TOKEN, pw=password) + '\n'
        text = self._fix(make_file, '.env', source)
        assert (
            text
            == 'U='
            + template.format(tok='REDACTED_BY_CREDACTOR', pw='REDACTED_BY_CREDACTOR')
            + '\n'
        )

    @pytest.mark.parametrize('password', ['${DB_PASSWORD}', '$db_password'])
    def test_reference_next_to_a_token_is_kept(self, password):
        line = f'U=https://{self.TOKEN}:{password}@github.com/x\n'
        values = [f['full_value'] for f in scan_line(1, line, '.env', config=Config())]
        assert values == [self.TOKEN]

    def test_host_list_after_a_placeholder_password_is_not_reported(self):
        line = 'U=amqp://u:${PW}@h1.example.com:5672,u2:x@h2.example.com:5672\n'
        assert scan_line(1, line, '.env', config=Config()) == []

    def test_many_joined_urls_on_one_line_scan_in_linear_time(self):
        line = 'x = "' + 'http://a:b@' * 20000 + '"\n'
        started = time.perf_counter()
        scan_lines('a.py', [line], config=Config(no_color=True))
        assert time.perf_counter() - started < 8


class TestBacktickCommandOrValue:
    SECRET = 'Kq7' + 'vR2mZx9LtHn4'

    @pytest.mark.parametrize('name', ['ci.yml', '.env', 'a.php', 'a.py', 'a.rb', 'a.tf', 'a.sh'])
    @pytest.mark.parametrize(
        'command',
        ['gcloud auth print-access-token', 'cat /run/secrets/db_password', 'openssl rand -hex 16'],
    )
    def test_command_is_not_a_secret(self, make_file, name, command):
        path = make_file(name, f'run: |\n  DB_PASSWORD=`{command}`\n')
        assert scan_file(path, config=Config(no_color=True)) == []

    @pytest.mark.parametrize(
        'template',
        ['# db_password: `{}`\n', '# old password=`{}`, rotate it\n', "echo 'password: `{}`'\n"],
        ids=['comment', 'comment_text', 'single_quotes'],
    )
    def test_value_in_backticks_in_a_shell_script_is_reported(self, make_file, template):
        path = make_file('a.sh', template.format(self.SECRET))
        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [self.SECRET]

    def test_passphrase_in_a_template_literal_is_reported(self):
        value = 'correct horse9 ' + 'Battery staple'
        findings = scan_line(1, f'const password = `{value}`;\n', 'a.js', config=Config())
        assert [f['full_value'] for f in findings] == [value]

    @pytest.mark.parametrize(
        ('name', 'line'),
        [
            ('a.go', 'dsn := `host=h password={} dbname=x`'),
            ('a.js', 'const cmd = `mysqldump --password={}`;'),
            ('a.ts', 'const u = `${{base}}/x?access_token={}`;'),
            ('a.ts', 'const body = `{{"password": "{}", "id": 1}}`;'),
            ('a.jsx', 'const a = `x`, b = `password={}`, c = `y`;'),
            ('a.go', 'log := `api_key: {}` + tail'),
            ('a.js', 'const password = `host=h password={} db=x`;'),
            ('a.sh', 'D=`mysqldump --password={}`'),
        ],
    )
    def test_secret_inside_a_backtick_string(self, name, line):
        findings = scan_line(1, line.format(self.SECRET) + '\n', name, config=Config())
        assert len(findings) == 1
        assert self.SECRET in findings[0]['full_value']
        assert '`' not in findings[0]['full_value']

    @pytest.mark.parametrize('ticks', ['``', '```'])
    @pytest.mark.parametrize(
        ('name', 'text'),
        [
            ('a.txt', 'password: {0}{1}{0}, rotate it\n'),
            ('a.py', '"""\npassword: {0}{1}{0}\n"""\n'),
            ('a.py', '# password: {0}{1}{0}\n'),
        ],
    )
    def test_value_in_doubled_backticks(self, make_file, ticks, name, text):
        path = make_file(name, text.format(ticks, self.SECRET))
        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [self.SECRET]

    @pytest.mark.parametrize(
        'name', ['a.js', 'a.jsx', 'a.ts', 'a.tsx', 'a.js (commit 0123456789ab)']
    )
    @pytest.mark.parametrize(
        'line',
        [
            'const token = `Bearer ${session.accessToken}`;',
            'const token = `Basic ${btoa(`${user}:${pass}`)}`;',
            'const token = `refresh:${userId}:${deviceId}`;',
            'const password = `Your password is ${newPassword}`;',
            'const client_id = `service-${env}-frontend`;',
            'const password = ``;',
        ],
    )
    def test_template_that_only_inserts_variables(self, name, line):
        assert scan_line(1, line + '\n', name, config=Config()) == []

    @pytest.mark.parametrize(
        'value',
        [
            'v1:${id}:' + 'd41f8c03b97e4a51' + '96f2c7e80b3da61f',
            'Bearer ${x}' + 'Kq7vR2mZx9LtHn4WbC3d',
            '$' + '{x-Kq7vR2mZx9Lt',
        ],
    )
    def test_template_with_a_secret_in_its_fixed_text(self, value):
        findings = scan_line(1, f'const token = `{value}`;\n', 'a.js', config=Config())
        assert [f['full_value'] for f in findings] == [value]

    @pytest.mark.parametrize('q', ['"', "'", '`'])
    def test_code_between_two_strings_is_not_a_value(self, q):
        line = f'send({q}token={q} + getAccessToken(user) + {q}&v=2{q});\n'
        assert scan_line(1, line, 'a.js', config=Config()) == []

    def test_password_that_starts_with_a_plus(self):
        for value in ('+ Kq7vR2mZx9Lt', '+Kq7vR2mZx9Lt', ' +Kq7vR2mZx9Lt'):
            findings = scan_line(1, f'password = "{value}"\n', 'a.py', config=Config())
            assert [f['full_value'] for f in findings] == [value.strip()]


class TestConnectionStringForms:
    PW = 'Vq7mRz4k' + 'Tn9LwXs2'

    def _values(self, url, name='a.py'):
        text = f'U={url}\n' if name == '.env' else f'u = "{url}"\n'
        return [f['full_value'] for f in scan_line(1, text, name, config=Config())]

    @pytest.mark.parametrize('name', ['.env', 'a.sh', 'a.py'])
    @pytest.mark.parametrize('filler', ['x', 'X', '_', '-', 'xxxx', '****'])
    @pytest.mark.parametrize(
        'token', ['k9Zq2LmX7vTb4NcR8wYp3HsD6fGj1KaE', 'd41f8c03b97e4a5196f2c7e80b3da61f']
    )
    def test_token_as_the_user_name(self, name, filler, token):
        url = f'https://{token}:{filler}@git.example.com/r.git'
        assert self._values(url, name) == [url]

    @pytest.mark.parametrize(
        'user',
        [
            'readonly_analytics_user',
            'svc_billing_prod_01',
            'billing-service-prod',
            'my_application_user',
            'build-agent-2024-eu-west-1',
            'administrator',
        ],
    )
    def test_ordinary_user_name_with_a_masked_password(self, user):
        assert self._values(f'postgres://{user}:xxxx@h.example.com/db') == []

    @pytest.mark.parametrize(
        'url',
        [
            'jdbc:mysql://h.example.com:3306/db?user=svc&password=p@{}',
            'jdbc:postgresql://h.example.com:5432/db?user=svc&password={}@19x',
            'jdbc:mysql://h.example.com:3306/db?user=svc&PASSWORD=p@{}&useSSL=true',
            'redis://h.example.com:6379/0?password=p@{}',
            'https://h.example.com:8443/hook?token={}@x9z',
        ],
    )
    def test_password_in_the_query(self, url):
        values = self._values(url.format(self.PW))
        assert any(self.PW in v for v in values), values

    @pytest.mark.parametrize(
        'url',
        [
            'https://h.example.com:8080/path?email=ann@example.com',
            'https://h.example.com:8080/x?key=abc&mail=ann@example.com',
            'https://h.example.com:8080/x?sort_key=name&u=ann@example.com',
            'https://h.example.com:8080/x?token=${TOKEN_VALUE}&u=ann@example.com',
            'https://h.example.com:8080/x?token={token_value}&u=ann@example.com',
            'https://h.example.com:443/@scope/package/tree/main',
            'docker://library/ubuntu:20.04@sha256:' + '0123456789abcdef' * 4,
        ],
    )
    def test_port_and_path_is_not_a_login(self, url):
        assert self._values(url) == []

    @pytest.mark.parametrize(
        'query',
        [
            'application_name=order-change-feed',
            'appName=orders-bulk-update-insert',
            'comment=your-example-placeholder',
            'pad=' + 'a' * 400,
        ],
    )
    @pytest.mark.parametrize('hosts', [1, 6, 12])
    def test_text_far_down_the_query_does_not_hide_the_password(self, make_file, query, hosts):
        names = ','.join(f'shard{i}.prod.db.example.com:27017' for i in range(hosts))
        url = f'mongodb://svc:{self.PW}@{names}/orders?retryWrites=true&w=majority'
        url += '&readPreference=secondaryPreferred' * 6 + '&' + query
        path = make_file('a.py', f'u = "{url}"\n')
        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [url]


class TestBlockScanLimits:
    AWS = 'AKIA' + 'Q7RT2MZX5LHN4WBC'

    @pytest.mark.parametrize('mark', ['', '  # credactor:ignore'])
    @pytest.mark.parametrize('name', ['a.py', 'a.go'])
    def test_key_header_without_an_end_does_not_hide_later_blocks(self, make_file, mark, name):
        q = '"""' if name == 'a.py' else '`'
        head = '-----BEGIN RSA PRIVATE KEY-----'
        path = make_file(name, f'H = "{head}"{mark}\nx = 1\nT = {q}\n{self.AWS}\n{q}\n')
        findings = scan_file(path, config=Config(no_color=True))
        assert (4, self.AWS) in {(f['line'], f['full_value']) for f in findings}
        assert len(findings) == (1 if mark else 2)

    def test_many_values_on_one_line_do_not_copy_the_line(self):
        rng = random.Random(5)
        values = [''.join(rng.sample('0123456789abcdef' * 3, k=40)) for _ in range(3_000)]
        line = ''.join(f'a(`{v}`);' for v in values) + '\n'
        tracemalloc.start()
        try:
            findings = scan_lines('a.js', [line], config=Config(no_color=True))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert len(findings) == 3_000
        # About 10 MB. A copy of the line for each value takes over 400 MB.
        assert peak < 60_000_000


class TestUrlPasswordIsJudgedAlone:
    """What stands in the host, path or query of a URL does not hide its password."""

    PW = 'Vq7mRz4k' + 'Tn9LwXs2'

    def _both_passes(self, url):
        line = scan_line(1, f'u = "{url}"\n', 'a.py', config=Config())
        block = scan_lines('a.py', ['D = """\n', f'see {url} x\n', '"""\n'], config=Config())
        return len(line), len(block)

    @pytest.mark.parametrize(
        'rest',
        [
            '@prod-todo-db/x',
            '@h/x?mode=bulk-insert',
            '@h/' + 'a/' * 11,
            '@h/x?p=' + '0' * 200,
            '@h/x?p=' + '0' * 2000,
            '@h/' + 'x9' * 140 + '/placeholder',
        ],
    )
    def test_found(self, rest):
        assert self._both_passes(f'postgres://svc:{self.PW}{rest}') == (1, 1)

    @pytest.mark.parametrize('pw', ['changeme', 'password', 'secret', 'guest', 'test'])
    def test_weak_password_is_still_found(self, pw):
        assert self._both_passes(f'postgres://admin:{pw}@prod-db.internal:5432/app') == (1, 1)

    @pytest.mark.parametrize('pw', ['${DB_PASS}', '{{ vault.pw }}', '$DB_PASS', '$db_pass'])
    def test_variable_is_not(self, pw):
        assert self._both_passes(f'postgres://svc:{pw}@prod-todo-db/x?mode=bulk-insert') == (0, 0)


class TestVariablesInUrlPasswords:
    TOKEN = 'gh' + 'p_' + 'aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3bC6'
    PW = 'Falcon' + '2291'

    def _values(self, password):
        url = f'https://svc:{password}@h.example.com/x?key={self.TOKEN}'
        return ''.join(
            f['full_value'] for f in scan_line(1, f'u = "{url}"\n', 'a.py', config=Config())
        )

    @pytest.mark.parametrize('form', ['${{VAR:-{}}}', '${{VAR}}{}', '{{{{x}}}}{}', '{{%x%}}{}'])
    def test_password_after_a_variable_is_reported(self, form):
        assert self.PW in self._values(form.format(self.PW))

    @pytest.mark.parametrize(
        'password', ['${VAR}', '${VAR:-}', '${VAR:?missing}', '${env.PW}', '{{vault.pw}}', '$VAR']
    )
    def test_variable_alone_is_not(self, password):
        assert password not in self._values(password)

    def test_word_with_digits_after_a_dollar_sign_is_a_password(self):
        found = scan_line(
            1, f'u = "postgres://u:${self.PW.lower()}@h/x"\n', 'a.py', config=Config()
        )
        assert len(found) == 1


class TestTokensNearTheLineAndBlockLimits:
    @pytest.mark.parametrize('size', [1500, 3000, 6000])
    @pytest.mark.parametrize('column', [1000, 2000, 3000, 3500, 3790, 4090])
    def test_long_jwt_on_a_long_line(self, size, column):
        rng = random.Random(size + column)
        body = ''.join(rng.choices(string.ascii_letters + string.digits, k=size))
        jwt = 'eyJ' + 'hbGciOiJIUzI1NiJ9' + '.eyJ' + body + '.' + body[:43]
        line = 'x ' * (column // 2) + f'"{jwt}"' + ' y' * 3000 + '\n'
        assert jwt in [f['full_value'] for f in scan_line(1, line, 'a.js', config=Config())]

    @pytest.mark.parametrize('before_limit', range(1, 40, 3))
    def test_token_across_the_block_limit(self, tmp_path, before_limit):
        token = 'gh' + 'p_' + 'aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3bC6'
        path = tmp_path / 'a.js'
        path.write_text('const t = `' + 'x ' * 4096 + '`;\n')
        text = path.read_text()
        at = text.index('`') + 1 + 8192 - before_limit
        path.write_text(text[: at - 1] + ' ' + token + ' ' + text[at:])
        config = Config(no_backup=True)
        batch_replace_in_file(str(path), scan_file(str(path), config=config), config)
        assert not any(token[i : i + 8] in path.read_text() for i in range(len(token) - 8))


class TestRedactedValuesAreNotReportedAgain:
    MARK = 'REDACTED_BY_CREDACTOR'

    @pytest.mark.parametrize(
        ('name', 'line'),
        [
            ('.env', 'DB_URL={}@h.example.com/?key={}'),
            ('.env', 'TELEGRAM_TOKEN=bot{}'),
            ('a.yml', 'authorization_token: Bearer {}'),
            ('a.yml', 'auth_token: "token {}"'),
            ('a.py', 'API_TOKEN = "{}-prod"'),
            ('a.xml', '<add key="AuthToken" value="id=app;key={}"/>'),
        ],
    )
    def test_plain_text_around_the_mark(self, name, line):
        text = line.format(self.MARK, self.MARK) + '\n'
        assert scan_line(1, text, name, config=Config()) == []

    def test_configured_replacement(self):
        config = Config(custom_replacement='<gone>')
        assert scan_line(1, 'API_TOKEN = "Bearer-<gone>-prod"\n', 'a.py', config=config) == []

    @pytest.mark.parametrize('rest', ['Falcon' + '2291', 'Vq7mRz4k' + 'Tn9LwXs2'])
    def test_secret_next_to_the_mark_still_is(self, rest):
        found = scan_line(1, f'CLIENT_SECRET={rest}:{self.MARK}\n', '.env', config=Config())
        assert len(found) == 1

    @pytest.mark.parametrize('name', ['a.js', 'a.ts', 'a.jsx', 'a.tsx'])
    @pytest.mark.parametrize('var', ['password', 'dbPassword', 'secret_key'])
    def test_env_mode_output_is_clean_and_stable(self, tmp_path, name, var):
        path = tmp_path / name
        path.write_text(f'const {var} = "Vq7mRz4k' + 'Tn9LwXs2";\n')
        config = Config(no_backup=True, replace_mode='env')
        batch_replace_in_file(str(path), scan_file(str(path), config=config), config)
        assert 'process.env[' in path.read_text()
        assert scan_file(str(path), config=config) == []

    def test_second_secret_after_an_env_lookup_is_found(self):
        line = 'x = { password: process.env["X"], token: "Vq7mRz4k' + 'Tn9LwXs2" }\n'
        assert len(scan_line(1, line, 'a.js', config=Config())) == 1

    def test_fallback_of_an_env_lookup_is_found(self):
        line = 'const password = process.env["X"] || "Vq7mRz4k' + 'Tn9LwXs2";\n'
        plain = line.replace('["X"]', '.X')
        found = [len(scan_line(1, text, 'a.js', config=Config())) for text in (line, plain)]
        assert found[0] == found[1]


class TestCommentedUrlWithToken:
    TOKEN = 'shp' + 'at_' + '3165abe410739f074bf1430a1b401443'
    PW = 'Vq7mRz4k' + 'Tn9LwXs2'

    @pytest.mark.parametrize(('name', 'mark'), [('a.py', '#'), ('a.js', '//'), ('a.sh', '#')])
    @pytest.mark.parametrize('url', ['https://app:{pw}@h/?key={t}', 'https://{t}:{pw}@h/x'])
    def test_password_goes_with_the_token(self, tmp_path, name, mark, url):
        path = tmp_path / name
        path.write_text(f'{mark} see ' + url.format(pw=self.PW, t=self.TOKEN) + '\n')
        config = Config(no_backup=True)
        batch_replace_in_file(str(path), scan_file(str(path), config=config), config)
        after = path.read_text()
        assert self.PW not in after and self.TOKEN not in after
        assert scan_file(str(path), config=config) == []

    @pytest.mark.parametrize('extra', ['', f' key={TOKEN}'])
    def test_url_without_a_token_in_it_stays_unreported(self, extra):
        line = f'# see https://app:{self.PW}@h/x{extra}\n'
        values = [f['full_value'] for f in scan_line(1, line, 'a.py', config=Config())]
        assert values == ([self.TOKEN] if extra else [])


def test_long_run_of_spaces_after_an_ignored_key_header(tmp_path):
    path = tmp_path / 'a.py'
    header = '-----BEGIN RSA ' + 'PRIVATE KEY-----'
    path.write_text(f'k = "{header}"  # credactor:ignore\n{" " * 100_000}!\n')
    start = time.perf_counter()
    scan_file(str(path), config=Config())
    assert time.perf_counter() - start < 2

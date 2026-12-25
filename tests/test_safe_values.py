"""Tests for safe-value detection."""

import pytest

from credactor.scanner import (
    _is_safe_value,
    _is_whole_body_placeholder,
    _strip_vendor_prefix,
)


class TestSafeValues:
    @pytest.mark.parametrize(
        'val',
        [
            'your_api_key',
            'placeholder',
            'changeme',
            'xxxxx',
            'REDACTED_BY_CREDACTOR',
            'none',
            'null',
            'true',
            'false',
        ],
    )
    def test_known_placeholders(self, val):
        assert _is_safe_value(val)

    def test_placeholder_case_insensitive(self):
        assert _is_safe_value('PLACEHOLDER')
        assert _is_safe_value('Changeme')
        assert _is_safe_value('NULL')

    @pytest.mark.parametrize(
        'val',
        [
            '$API_KEY',
            '${SECRET}',
        ],
    )
    def test_env_var_references(self, val):
        assert _is_safe_value(val)

    def test_template_refs_safe(self):
        """${VAR} and {%...%} are template refs — safe."""
        assert _is_safe_value('${MY_SECRET}')
        assert _is_safe_value('{%- env "SECRET" %}')

    def test_bare_curly_not_safe(self):
        """CVE-03 fix: bare {value} must NOT be auto-safe."""
        assert not _is_safe_value('{real_credential_here_12345}')

    @pytest.mark.parametrize(
        'val',
        [
            'get_secret()',
            'Variable.get("key")',
            'config.get("password")',
        ],
    )
    def test_function_calls(self, val):
        assert _is_safe_value(val)

    def test_parens_in_value_not_safe(self):
        """CVE-01 fix: credential containing ( should NOT be marked safe."""
        assert not _is_safe_value('my_p@ss(word)123')
        assert not _is_safe_value('sk_live_abc(def)ghijk')

    @pytest.mark.parametrize(
        'val',
        [
            './relative/path/to/key',
            '~/config/secrets.yaml',
            'C:\\Users\\key.pem',
        ],
    )
    def test_file_paths(self, val):
        assert _is_safe_value(val)

    def test_slash_prefix_not_auto_safe(self):
        """HIGH-01 fix: bare / prefix should NOT auto-mark safe."""
        assert not _is_safe_value('/tmp/AKIAIOSFODNN7EXAMPLE')

    def test_real_path_with_high_slash_density(self):
        """Genuine paths with many slashes are still safe."""
        assert _is_safe_value('./a/b/c/d/e/f/g/config.yaml')

    @pytest.mark.parametrize(
        'val',
        [
            'https://api.example.com/v1/endpoint',
            'http://localhost:8080/api',
            'ftp://files.example.com/data',
        ],
    )
    def test_urls_without_creds(self, val):
        assert _is_safe_value(val)

    def test_url_with_embedded_creds_not_safe(self):
        # Connection strings with user:pass@host should NOT be safe
        conn = 'postgresql://admin:secret' + '@host/db'
        assert not _is_safe_value(conn)

    def test_real_credentials_not_safe(self):
        # credactor:ignore
        pwd = 'xK9#mL2' + '$vQ7@nR5'
        assert not _is_safe_value(pwd)
        # credactor:ignore
        key = 'sk_live_abcdefghij' + 'klmnopqrstuvwx'
        assert not _is_safe_value(key)

    def test_sentinel_is_safe(self):
        # The redaction sentinel must be safe so we don't re-flag already-redacted files
        assert _is_safe_value('REDACTED_BY_CREDACTOR')

    def test_extra_safe_values(self):
        assert _is_safe_value('custom_safe_val', extra_safe={'custom_safe_val'})
        assert not _is_safe_value('not_custom', extra_safe={'custom_safe_val'})

    @pytest.mark.parametrize(
        'case_id,val,expected',
        [
            ('mask_4_4', 'ghp_' + '....' + 'e4Io', True),
            ('mask_quoted', '"ghp_' + '....' + 'e4Io"', True),
            ('mask_tail_only', '....' + 'e4Io', True),
            ('mask_head_only', 'gh' + '....', True),
            ('mask_1_1', 'x' + '....' + '8', True),
            ('mask_dots_only', '....', False),
            ('mask_5_lead', 'abcde' + '....' + 'wxyz', False),
            ('mask_3_dots', 'abcd' + '...' + 'wxyz', False),
            ('mask_5_dots', 'abcd' + '.....' + 'wxyz', False),
        ],
        ids=[
            'mask_4_4',
            'mask_quoted',
            'mask_tail_only',
            'mask_head_only',
            'mask_1_1',
            'mask_dots_only',
            'mask_5_lead',
            'mask_3_dots',
            'mask_5_dots',
        ],
    )
    def test_partial_mask_shape_d8_x4(self, case_id, val, expected):
        actual = _is_safe_value(val)
        assert actual is expected, f'{case_id}: unexpected safe decision'


class TestVendorPlaceholderHelpers:
    @pytest.mark.parametrize(
        'val,keywords,expected',
        [
            ('sk-ant-' + 'api03-' + 'body123' + 'AA', ('sk-ant-',), 'body123'),
            ('sk-ant-' + 'admin01-' + 'body456' + 'AA', ('sk-ant-',), 'body456'),
            ('dckr_' + 'pat_' + 'abc123', ('dckr_',), 'abc123'),
            ('dckr_' + 'oat_' + 'abc456', ('dckr_',), 'abc456'),
            ('xox' + 'b-' + '123-456', ('xox', 'xapp-'), '123-456'),
            ('xox' + 'e-' + '1-234', ('xox', 'xapp-'), '1-234'),
            ('pypi-AgE' + 'IcHlwaS5vcmc' + 'tail99', ('pypi-AgE',), 'tail99'),
            ('pypi-AgE' + 'NdGVzdC5weXBpLm9yZw' + 'tail88', ('pypi-AgE',), 'tail88'),
            ('sntrys_' + 'eyJ' + 'payload', ('sntryu_', 'sntrys_'), 'payload'),
            ('sk_' + 'live_' + 'body789', ('k_live_',), 'body789'),
            ('1234567890abcd' + '.atlasv1.' + 'tfe_body', ('.atlasv1.',), 'tfe_body'),
            ('AccountKey=' + 'storage_body==', ('AccountKey=',), 'storage_body=='),
            ('123456789' + ':AA' + 'bot_body', (':AA',), 'bot_body'),
            ('sk-' + 'proj-' + 'longest_kw', ('sk-', 'sk-proj-'), 'longest_kw'),
        ],
    )
    def test_strip_vendor_prefix_cases(self, val, keywords, expected):
        assert _strip_vendor_prefix(val, keywords) == expected

    @pytest.mark.parametrize(
        'val,keywords',
        [
            ('sk-ant-' + 'api03-' + 'x' * 93 + 'AA', ('sk-ant-',)),
            ('xox' + 'b-' + 'xxxx-xxxx-xxxx', ('xox', 'xapp-')),
            ('pypi-AgE' + 'IcHlwaS5vcmc' + 'x' * 16, ('pypi-AgE',)),
            ('sntrys_' + 'eyJ' + 'x' * 60, ('sntryu_', 'sntrys_')),
            ('1234567890abcd' + '.atlasv1.' + 'x' * 60, ('.atlasv1.',)),
            ('AccountKey=' + 'x' * 86 + '==', ('AccountKey=',)),
            ('123456789' + ':AA' + 'x' * 33, (':AA',)),
            ('gh' + 'p_' + 'xxxx_your_token_here_xxxx', ('ghp_',)),
            ('sk_' + 'live_' + 'x' * 24, ('k_live_',)),
        ],
    )
    def test_whole_body_placeholder_true_for_compound_prefixes(self, val, keywords):
        assert _is_whole_body_placeholder(val, keywords)

    @pytest.mark.parametrize(
        'val,keywords',
        [
            ('gh' + 'p_', ('ghp_',)),
            ('gl' + 'rt-' + '----', ('glrt-',)),
            ('gl' + 'rt-' + 'api-key-token-secret', ('glrt-',)),
            ('AK' + 'IA' + 'A' * 16, ('AKIA',)),
            ('sk-' + 'proj-' + 'qW8rT2yU4iO6pA9s-todo-dF3gH5jK7lZ1xC6v', ('sk-proj-',)),
        ],
    )
    def test_whole_body_placeholder_false_for_non_placeholders(self, val, keywords):
        assert not _is_whole_body_placeholder(val, keywords)

    def test_vendor_mode_keeps_other_safe_checks_active(self):
        assert _is_safe_value('REDACTED_BY_CREDACTOR', is_vendor_pattern=True, vendor_keywords=())
        assert _is_safe_value('gh' + 'p_' + '....' + 'e4Io', is_vendor_pattern=True)
        assert _is_safe_value('${SECRET_TOKEN}', is_vendor_pattern=True)
        assert _is_safe_value('$2b$12$' + 'a' * 53, is_vendor_pattern=True)

    def test_vendor_mode_differs_from_generic_placeholder_heuristic(self):
        tok = 'sk-' + 'proj-' + 'qW8rT2yU4iO6pA9s-todo-dF3gH5jK7lZ1xC6v'
        assert _is_safe_value(tok, is_vendor_pattern=False)
        assert not _is_safe_value(tok, is_vendor_pattern=True, vendor_keywords=('sk-proj-',))

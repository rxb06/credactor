"""Tests for the redaction/replacement logic."""

import ast
import base64
import errno
import hashlib
import io
import json
import os
import random
import re
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

import pytest

from credactor.config import Config
from credactor.ingest import deduplicate_findings
from credactor.masking import MASK_FILL, partial_mask
from credactor.redactor import (
    _derive_env_var_name,
    _final_file_sweep,
    batch_replace_in_file,
    fix_all,
    interactive_review,
)
from credactor.report import print_report
from credactor.scanner import scan_file, scan_line, scan_lines
from credactor.suppressions import AllowList
from credactor.utils import preview
from credactor.walker import walk_and_scan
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

# Construct test credentials via concatenation so the tool doesn't self-redact
_AWS_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'
_PASSWORD = 'xK9#mL2' + '$vQ7@nR5'


def _mk_finding(path, value, ftype='variable:api_key', line=1):
    return {
        'file': path,
        'line': line,
        'type': ftype,
        'severity': 'high',
        'full_value': value,
        'value_preview': '',
        'raw': '',
    }


class TestSecureDelete:
    """P3: --secure-delete must leave no plaintext .bak behind (was untested)."""

    def test_secure_delete_removes_backup(self, make_file):
        config = Config(no_backup=False, secure_delete=True)
        path = make_file('secret.py', f'api_key = "{_AWS_KEY}"\n')
        replaced, failed = batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config)
        assert replaced == 1
        assert not os.path.exists(path + '.bak')  # backup securely deleted
        with open(path) as f:
            assert _AWS_KEY not in f.read()  # original redacted

    def test_backup_kept_without_secure_delete(self, make_file):
        config = Config(no_backup=False, secure_delete=False)
        path = make_file('secret.py', f'api_key = "{_AWS_KEY}"\n')
        batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config)
        assert os.path.exists(path + '.bak')  # contrast: .bak lingers


class TestBackup:
    def test_backup_created(self, make_file):
        config = Config(no_backup=False)
        path = make_file('secret.py', f'api_key = "{_AWS_KEY}"\n')
        finding = {
            'file': path,
            'line': 1,
            'type': 'variable:api_key',
            'severity': 'high',
            'full_value': _AWS_KEY,
            'value_preview': _AWS_KEY,
            'raw': f'api_key = "{_AWS_KEY}"',
        }
        batch_replace_in_file(path, [finding], config)
        assert os.path.exists(path + '.bak')
        with open(path + '.bak') as f:
            assert _AWS_KEY in f.read()

    def test_no_backup_flag(self, make_file):
        config = Config(no_backup=True)
        path = make_file('secret2.py', f'api_key = "{_AWS_KEY}"\n')
        finding = {
            'file': path,
            'line': 1,
            'type': 'variable:api_key',
            'severity': 'high',
            'full_value': _AWS_KEY,
            'value_preview': _AWS_KEY,
            'raw': f'api_key = "{_AWS_KEY}"',
        }
        batch_replace_in_file(path, [finding], config)
        assert not os.path.exists(path + '.bak')


class TestBatchReplace:
    def test_multiple_findings_same_file(self, make_file):
        config = Config(no_backup=True)
        content = f'api_key = "{_AWS_KEY}"\npassword = "{_PASSWORD}"\n'
        path = make_file('multi.py', content)
        findings = [
            {
                'file': path,
                'line': 1,
                'type': 'variable:api_key',
                'severity': 'high',
                'full_value': _AWS_KEY,
                'value_preview': '',
                'raw': '',
            },
            {
                'file': path,
                'line': 2,
                'type': 'variable:password',
                'severity': 'high',
                'full_value': _PASSWORD,
                'value_preview': '',
                'raw': '',
            },
        ]
        replaced, failed = batch_replace_in_file(path, findings, config)
        assert replaced == 2
        assert failed == 0
        with open(path) as f:
            text = f.read()
        assert _AWS_KEY not in text
        assert _PASSWORD not in text
        assert 'REDACTED_BY_CREDACTOR' in text

    def test_sentinel_replacement(self, make_file):
        config = Config(
            no_backup=True, replace_mode='sentinel', custom_replacement='REDACTED_BY_CREDACTOR'
        )
        path = make_file('sent.py', 'api_key = "mysecretkey123456"\n')
        finding = {
            'file': path,
            'line': 1,
            'type': 'variable:api_key',
            'severity': 'high',
            'full_value': 'mysecretkey123456',
            'value_preview': '',
            'raw': '',
        }
        batch_replace_in_file(path, [finding], config)
        with open(path) as f:
            assert 'REDACTED_BY_CREDACTOR' in f.read()

    @pytest.mark.skipif(
        sys.platform == 'win32', reason='Windows does not support Unix-style permission bits'
    )
    def test_preserves_file_permissions(self, make_file):
        config = Config(no_backup=True)
        path = make_file('perms.py', 'api_key = "mysecretkey123456"\n')
        os.chmod(path, 0o644)
        finding = {
            'file': path,
            'line': 1,
            'type': 'variable:api_key',
            'severity': 'high',
            'full_value': 'mysecretkey123456',
            'value_preview': '',
            'raw': '',
        }
        batch_replace_in_file(path, [finding], config)
        stat = os.stat(path)
        assert stat.st_mode & 0o777 == 0o644


class TestEnvVarReplacement:
    """H2: env-mode replacement must emit syntactically valid code — the env
    reference replaces the quoted literal, never nests inside the source quotes.

    Assertions check the FULL line (the prior substring checks passed on the
    broken nested-quote output, which is why the bug shipped).
    """

    _SECRET = 'mysecretkey123456'

    def _redact_env(self, make_file, name, content, value=None, ftype='variable:api_key'):
        config = Config(no_backup=True, replace_mode='env')
        path = make_file(name, content)
        finding = _mk_finding(path, value or self._SECRET, ftype)
        batch_replace_in_file(path, [finding], config)
        with open(path) as f:
            return f.read()

    def test_python_env_ref(self, make_file):
        out = self._redact_env(make_file, 'envtest.py', 'api_key = "mysecretkey123456"\n')
        assert out == 'api_key = os.environ["API_KEY"]\n'
        compile(out, 'envtest.py', 'exec')  # H2: must be valid Python

    def test_python_env_ref_single_quote_source(self, make_file):
        # a single-quoted source must also have its quotes consumed, else the
        # env ref becomes a string literal instead of a lookup
        out = self._redact_env(make_file, 'sq.py', "api_key = 'mysecretkey123456'\n")
        assert out == 'api_key = os.environ["API_KEY"]\n'
        compile(out, 'sq.py', 'exec')

    def test_js_env_ref(self, make_file):
        out = self._redact_env(make_file, 'envtest.js', 'const api_key = "mysecretkey123456";\n')
        assert out == 'const api_key = process.env["API_KEY"];\n'

    def test_ruby_env_ref(self, make_file):
        out = self._redact_env(make_file, 'app.rb', 'api_key = "mysecretkey123456"\n')
        assert out == "api_key = ENV['API_KEY']\n"

    def test_go_env_ref(self, make_file):
        out = self._redact_env(make_file, 'app.go', 'var api_key = "mysecretkey123456"\n')
        assert out == 'var api_key = os.Getenv("API_KEY")\n'

    def test_java_env_ref(self, make_file):
        out = self._redact_env(make_file, 'App.java', 'String api_key = "mysecretkey123456";\n')
        assert out == 'String api_key = System.getenv("API_KEY");\n'

    def test_php_env_ref(self, make_file):
        out = self._redact_env(make_file, 'app.php', '$api_key = "mysecretkey123456";\n')
        assert out == "$api_key = getenv('API_KEY');\n"

    def test_embedded_secret_uses_sentinel(self, make_file):
        # a secret inside a LARGER quoted literal (Bearer header / URL) cannot
        # host a bare env ref without nesting quotes, so the sentinel is used
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        out = self._redact_env(
            make_file,
            'embed.py',
            f'auth = "Bearer {key}"\n',
            value=key,
            ftype='pattern:AWS access key',
        )
        assert out == 'auth = "Bearer REDACTED_BY_CREDACTOR"\n'
        assert key not in out
        compile(out, 'embed.py', 'exec')

    def test_nested_quote_embedded_uses_sentinel(self, make_file):
        # a pattern secret SINGLE-quoted inside a DOUBLE-quoted string: inlining a
        # "-bearing env ref (os.environ["X"]) would break the outer string, so the
        # sentinel is used instead — output must stay valid and secret-free
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        out = self._redact_env(
            make_file,
            'nested.py',
            f'auth = "Bearer \'{key}\'"\n',
            value=key,
            ftype='pattern:AWS access key',
        )
        assert out == 'auth = "Bearer \'REDACTED_BY_CREDACTOR\'"\n'
        assert key not in out
        compile(out, 'nested.py', 'exec')

    # --- guard cases: behaviour that must NOT change ---
    def test_shell_env_ref_stays_quoted(self, make_file):
        out = self._redact_env(
            make_file, 'app.sh', 'API_KEY="mysecretkey123456"\n', ftype='variable:API_KEY'
        )
        assert out == 'API_KEY="${API_KEY}"\n'

    def test_yaml_unquoted_env_ref(self, make_file):
        out = self._redact_env(make_file, 'app.yaml', 'api_key: mysecretkey123456\n')
        assert out == 'api_key: ${API_KEY}\n'

    def test_sentinel_mode_keeps_quotes(self, make_file):
        config = Config(
            no_backup=True, replace_mode='sentinel', custom_replacement='REDACTED_BY_CREDACTOR'
        )
        path = make_file('sent2.py', 'api_key = "mysecretkey123456"\n')
        batch_replace_in_file(path, [_mk_finding(path, 'mysecretkey123456')], config)
        with open(path) as f:
            out = f.read()
        assert out == 'api_key = "REDACTED_BY_CREDACTOR"\n'
        compile(out, 'sent2.py', 'exec')


class TestNoLeakOnRepeatedValue:
    """H10: when the same secret value appears more than once on a line but
    scans to a single finding, no copy may survive the redaction."""

    _SECRET = 'r4nd0mSecretVal9876'

    def test_repeated_value_fully_removed(self, make_file):
        # one finding (only api_key is a credential var), but the value is also
        # in a second, non-credential variable on the same line
        config = Config(no_backup=True, replace_mode='sentinel')
        path = make_file('dup.py', f'api_key = "{self._SECRET}"; note = "{self._SECRET}"\n')
        batch_replace_in_file(path, [_mk_finding(path, self._SECRET)], config)
        with open(path) as f:
            out = f.read()
        assert self._SECRET not in out
        compile(out, 'dup.py', 'exec')

    def test_env_mode_primary_keeps_ref_stray_sentinelled(self, make_file):
        config = Config(no_backup=True, replace_mode='env')
        path = make_file('dupe.py', f'api_key = "{self._SECRET}"; note = "{self._SECRET}"\n')
        batch_replace_in_file(path, [_mk_finding(path, self._SECRET)], config)
        with open(path) as f:
            out = f.read()
        assert self._SECRET not in out
        assert 'os.environ["API_KEY"]' in out  # primary kept the env ref
        compile(out, 'dupe.py', 'exec')

    def test_duplicate_value_on_other_lines_swept(self, make_file):
        # The detector-dedup case (benchmark): a secret reported once but present
        # verbatim on lines NO finding cited. The single finding must clear every
        # copy in this file in one pass, not just its own line.
        config = Config(no_backup=True, replace_mode='sentinel')
        path = make_file(
            'dups.env',
            f'TOKEN={self._SECRET}\n'  # the reported finding (line 1)
            f'COPY_A={self._SECRET}\n'  # un-reported duplicate (line 2)
            f'COPY_B={self._SECRET}\n',
        )  # un-reported duplicate (line 3)
        # only one finding, on line 1
        batch_replace_in_file(path, [_mk_finding(path, self._SECRET, line=1)], config)
        with open(path) as f:
            out = f.read()
        assert self._SECRET not in out  # no copy survives
        assert out.count('REDACTED_BY_CREDACTOR') == 3

    def test_sweep_stays_within_the_redacted_file(self, make_file):
        # The sweep is bounded to the file being rewritten; a verbatim copy of
        # the same secret in a DIFFERENT, un-scanned file is left alone.
        config = Config(no_backup=True, replace_mode='sentinel')
        target = make_file('a.py', f'api_key = "{self._SECRET}"\n')
        other = make_file('b.py', f'api_key = "{self._SECRET}"\n')
        batch_replace_in_file(target, [_mk_finding(target, self._SECRET)], config)
        with open(target) as f:
            assert self._SECRET not in f.read()
        with open(other) as f:
            assert self._SECRET in f.read()  # untouched — different file

    def test_sweep_skips_substring_of_larger_token(self, make_file):
        # the secret value is also a substring of an adjacent numeric literal —
        # the sweep must redact the credential but NOT corrupt the other token
        config = Config(no_backup=True, replace_mode='sentinel')
        path = make_file('emb.py', 'db_password = "12345678"; timeout = 123456789\n')
        batch_replace_in_file(path, [_mk_finding(path, '12345678', 'variable:db_password')], config)
        with open(path) as f:
            out = f.read()
        assert '"12345678"' not in out  # the credential literal is gone
        assert 'timeout = 123456789' in out  # the adjacent number is untouched
        compile(out, 'emb.py', 'exec')

    def test_sweep_redacts_value_in_nonword_bounded_token(self, make_file):
        # Documented boundary of the word-anchor protection: a copy of the
        # exact secret inside a LARGER token bounded by a non-word char
        # (-, ., @, =, /) IS swept. That is over-redaction, not under: it fails
        # safe (the .bak keeps the original; the result over-redacts, never
        # leaks). Pinned so the boundary cannot shift silently. Contrast
        # test_sweep_skips_substring_of_larger_token, where a \w-adjacent
        # substring (123456789) stays protected.
        config = Config(no_backup=True, replace_mode='sentinel')
        path = make_file(
            'tok.py',
            f'api_key = "{self._SECRET}"\n'  # line 1: the reported finding
            f'name = "{self._SECRET}-extended"\n'  # line 2: hyphen-bounded copy
            f'backup = "{self._SECRET}.bak"\n',
        )  # line 3: dot-bounded copy
        batch_replace_in_file(path, [_mk_finding(path, self._SECRET, line=1)], config)
        with open(path) as f:
            out = f.read()
        assert self._SECRET not in out  # every literal copy is gone
        assert 'REDACTED_BY_CREDACTOR-extended' in out  # larger token's prefix swept
        assert 'REDACTED_BY_CREDACTOR.bak' in out
        compile(out, 'tok.py', 'exec')

    def test_distinct_values_both_replaced(self, make_file):
        # the sweep must not interfere with the normal two-findings case
        s1, s2 = 'aaa1bbb2ccc3ddd4', 'zzz9yyy8xxx7www6'
        config = Config(no_backup=True, replace_mode='sentinel')
        path = make_file('two.py', f'api_key = "{s1}"; token = "{s2}"\n')
        batch_replace_in_file(
            path,
            [_mk_finding(path, s1), _mk_finding(path, s2, 'variable:token')],
            config,
        )
        with open(path) as f:
            out = f.read()
        assert s1 not in out and s2 not in out


class TestDeriveEnvVarName:
    def test_variable_type(self):
        assert _derive_env_var_name({'type': 'variable:api_key'}) == 'API_KEY'

    def test_dotted_variable(self):
        assert _derive_env_var_name({'type': 'variable:self.api_key'}) == 'API_KEY'

    def test_pattern_type(self):
        assert _derive_env_var_name({'type': 'pattern:AWS access key'}) == 'AWS_ACCESS_KEY'

    # T15b: the name comes from text the scanned file or a report supplied, so
    # it can spell the secret; written into the file it would leave a copy.
    @pytest.mark.parametrize(
        ('ftype', 'value'),
        [
            ('external:gitleaks:Zq7wPx2mTr9vLk3nQ8sB', 'Zq7wPx2mTr9vLk3nQ8sB'),
            ('external:gitleaks:rule-zq7wpx2mtr', 'Zq7wPx2mTr9vLk3nQ8sB'),
            ('variable:token_Hx7Kq2Lm9Pz4', 'Hx7Kq2Lm9Pz4'),
            ('xml-attr:ab-cd-ef-gh', 'AB_CD_EF_GH_99'),
        ],
        ids=['equal', 'prefix-other-case', 'variable', 'separators'],
    )
    def test_name_that_holds_the_secret_falls_back(self, ftype, value):
        assert _derive_env_var_name({'type': ftype, 'full_value': value}) == 'CREDENTIAL'

    @pytest.mark.parametrize(
        ('ftype', 'value'),
        [('external:gitleaks:Zq7wPx', 'Zq7wPx'), ('external:gitleaks:key-Zq7w', 'Zq7w')],
        ids=['short-equal', 'short-inside'],
    )
    def test_name_that_holds_a_short_secret_falls_back(self, ftype, value):
        # A reported secret can be as short as 4 characters, fewer than the
        # 8 the shared-run check needs.
        assert _derive_env_var_name({'type': ftype, 'full_value': value}) == 'CREDENTIAL'

    def test_name_sharing_seven_characters_is_kept(self):
        finding = {
            'type': 'external:gitleaks:aws-access-token',
            'full_value': 'x' + 'WSACCES' + 'y' * 9,
        }
        assert _derive_env_var_name(finding) == 'AWS_ACCESS_TOKEN'

    @pytest.mark.parametrize(
        ('ftype', 'value', 'name'),
        [
            (
                'external:trufflehog:Postgres',
                'postgresql://app:S3cr3tPassw0rdXyz@db.example.com:5432/app',
                'POSTGRES',
            ),
            (
                'variable:postgres_url',
                'postgresql://app:S3cr3tPassw0rdXyz@db.example.com/app',
                'POSTGRES_URL',
            ),
            (
                'variable:mongodb_uri',
                'mongodb://user:Hx7Kq2Lm9Pz4Wr5@mongodb.internal/db',
                'MONGODB_URI',
            ),
            (
                'external:gitleaks:private-key',
                '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJ\n'
                '-----END RSA PRIVATE KEY-----',
                'PRIVATE_KEY',
            ),
        ],
        ids=['postgres', 'postgres-url', 'mongodb-uri', 'private-key'],
    )
    def test_scheme_host_and_armor_are_not_the_secret(self, ftype, value, name):
        assert _derive_env_var_name({'type': ftype, 'full_value': value}) == name

    def test_password_in_a_url_still_counts(self):
        finding = {
            'type': 'variable:S3cr3tPassw0rdXyz',
            'full_value': 'postgres://a:S3cr3tPassw0rdXyz@h/d',
        }
        assert _derive_env_var_name(finding) == 'CREDENTIAL'

    def test_provider_prefix_in_the_label_is_kept(self):
        finding = {'type': 'pattern:Stripe live key', 'full_value': 'sk_live_' + 'Ab12Cd34Ef56Gh78'}
        assert _derive_env_var_name(finding) == 'STRIPE_LIVE_KEY'

    def test_pattern_env_name_lookup_and_sec53_fallback(self, monkeypatch):
        from credactor import redactor

        monkeypatch.setitem(redactor.VALUE_PATTERN_ENV_NAMES, 'Vendor token', 'VENDOR_API_KEY')
        normal = {'type': 'pattern:Vendor token', 'full_value': 'vtok_' + 'Ab12Cd34Ef56Gh78'}
        assert _derive_env_var_name(normal) == 'VENDOR_API_KEY'
        # Existing rows with env_name=None still derive from the label.
        existing = {'type': 'pattern:AWS access key', 'full_value': _AWS_KEY}
        assert _derive_env_var_name(existing) == 'AWS_ACCESS_KEY'
        # SEC-53 still overrides env_name when the secret shares 8 characters with it.
        leaking = {'type': 'pattern:Vendor token', 'full_value': 'vtok_' + 'VENDORAP' + '12345678'}
        assert _derive_env_var_name(leaking) == 'CREDENTIAL'

    def test_env_mode_leaves_no_copy_of_the_secret(self, make_file):
        value = 'Zq7wPx2mTr9vLk3nQ8sB'
        path = make_file('handle.py', f'handle = lookup("{value}")\n')
        finding = _mk_finding(path, value, f'external:gitleaks:{value}')
        config = Config(no_backup=True, replace_mode='env')
        fix_all([finding], os.path.dirname(path), config)
        with open(path, encoding='utf-8') as f:
            out = f.read()
        assert value.upper() not in out.upper()
        assert 'CREDENTIAL' in out

    def test_sec30_sanitizes_xml_injection(self):
        """SEC-30: Adversarial xml_key with JS syntax must be stripped."""
        result = _derive_env_var_name(
            {'type': 'xml-attr:password]);require("child_process").exec("pwned")//'}
        )
        # Only alphanumeric + underscore should survive
        assert result.isidentifier()
        assert ']' not in result
        assert ')' not in result
        assert ';' not in result
        assert '(' not in result
        assert '"' not in result

    def test_sec30_sanitizes_shell_injection(self):
        """SEC-30: Adversarial xml_key with shell metacharacters must be stripped."""
        result = _derive_env_var_name({'type': 'xml-attr:password};rm -rf /;${x'})
        assert result.isidentifier()
        assert ';' not in result
        assert ' ' not in result
        assert '{' not in result

    def test_sec30_empty_after_sanitize_returns_credential(self):
        """SEC-30: If sanitization strips everything, return fallback."""
        result = _derive_env_var_name({'type': 'xml-attr:]);()'})
        assert result == 'CREDENTIAL'

    def test_derive_env_var_external_gitleaks(self):
        """external:gitleaks:aws-access-token -> AWS_ACCESS_TOKEN"""
        result = _derive_env_var_name({'type': 'external:gitleaks:aws-access-token'})
        assert result == 'AWS_ACCESS_TOKEN'

    def test_derive_env_var_external_trufflehog(self):
        """external:trufflehog:AWS -> AWS"""
        assert _derive_env_var_name({'type': 'external:trufflehog:AWS'}) == 'AWS'

    def test_derive_env_var_external_sanitised(self):
        """Non-identifier chars stripped from external label."""
        result = _derive_env_var_name({'type': 'external:gitleaks:foo.bar@baz'})
        assert result.isidentifier()
        assert '.' not in result
        assert '@' not in result


class TestSecureBackupDirSymlink:
    """M11: refuse a --secure-backup-dir reached through a symlink — leaf OR
    ancestor — so a symlinked parent can't redirect the plaintext backup outside
    the intended directory."""

    def _finding(self, path):
        return {
            'file': path,
            'line': 1,
            'type': 'variable:api_key',
            'severity': 'high',
            'full_value': _AWS_KEY,
            'value_preview': '',
            'raw': '',
        }

    def test_plain_backup_dir_works(self, make_file, tmp_dir):
        backup = os.path.join(tmp_dir, 'backups')
        config = Config(secure_backup_dir=backup)
        path = make_file('s.py', f'api_key = "{_AWS_KEY}"\n')
        replaced, _ = batch_replace_in_file(path, [self._finding(path)], config)
        assert replaced == 1
        assert os.listdir(backup)  # backup landed where requested

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks need admin on Windows')
    def test_leaf_symlink_refused(self, make_file, tmp_dir):
        real = os.path.join(tmp_dir, 'real')
        os.makedirs(real)
        link = os.path.join(tmp_dir, 'backups')
        os.symlink(real, link)
        config = Config(secure_backup_dir=link)
        path = make_file('s.py', f'api_key = "{_AWS_KEY}"\n')
        replaced, _ = batch_replace_in_file(path, [self._finding(path)], config)
        assert replaced == 0  # backup refused -> redaction skipped
        with open(path) as f:
            assert _AWS_KEY in f.read()  # file untouched
        assert not os.listdir(real)  # nothing escaped into the target

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks need admin on Windows')
    def test_parent_symlink_refused(self, make_file, tmp_dir):
        # symlinked PARENT with a real leaf dir — the case the old leaf-only
        # os.path.islink() guard missed
        realdest = os.path.join(tmp_dir, 'realdest')
        os.makedirs(realdest)
        symparent = os.path.join(tmp_dir, 'symparent')
        os.symlink(realdest, symparent)
        config = Config(secure_backup_dir=os.path.join(symparent, 'backups'))
        path = make_file('s.py', f'api_key = "{_AWS_KEY}"\n')
        replaced, _ = batch_replace_in_file(path, [self._finding(path)], config)
        assert replaced == 0
        with open(path) as f:
            assert _AWS_KEY in f.read()
        escaped = os.path.join(realdest, 'backups')
        assert not (os.path.isdir(escaped) and os.listdir(escaped))


class TestSecureBackupDirUnwritable:
    """L10: an unwritable --secure-backup-dir fails closed — no in-repo .bak is
    left behind and the file is not redacted (matches the symlink branch)."""

    @pytest.mark.skipif(
        sys.platform == 'win32' or (hasattr(os, 'getuid') and os.getuid() == 0),
        reason='chmod-based unwritability is unreliable on Windows / as root',
    )
    def test_unwritable_backup_dir_fails_closed(self, make_file, tmp_dir):
        ro_parent = os.path.join(tmp_dir, 'ro')
        os.makedirs(ro_parent)
        os.chmod(ro_parent, 0o500)  # read+execute, no write -> mkdir fails
        try:
            config = Config(secure_backup_dir=os.path.join(ro_parent, 'backups'))
            path = make_file('s.py', f'api_key = "{_AWS_KEY}"\n')
            finding = {
                'file': path,
                'line': 1,
                'type': 'variable:api_key',
                'severity': 'high',
                'full_value': _AWS_KEY,
                'value_preview': '',
                'raw': '',
            }
            replaced, _ = batch_replace_in_file(path, [finding], config)
            assert replaced == 0  # fail-closed: skipped
            assert not os.path.exists(path + '.bak')  # no in-repo bak left
            with open(path) as f:
                assert _AWS_KEY in f.read()  # file unchanged
        finally:
            os.chmod(ro_parent, 0o700)


class TestInteractiveBackupOncePerFile:
    """B2: interactive redaction of several findings in ONE file must back the
    file up once per session — on the first approval — so the single .bak holds
    the true original (every secret), not the already-redacted state after the
    first approval (which would lose all-but-the-last original)."""

    def test_two_approvals_bak_restores_all_originals(self, make_file, monkeypatch):
        secret_a = 'AKIA' + 'IOSFODNN7AAAAAAA'
        secret_b = 'AKIA' + 'IOSFODNN7BBBBBBB'
        path = make_file('t.py', f'a = "{secret_a}"\nb = "{secret_b}"\n')
        findings = [_mk_finding(path, secret_a, line=1), _mk_finding(path, secret_b, line=2)]
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        interactive_review(findings, os.path.dirname(path), Config(no_backup=False))

        with open(path) as fh:  # file fully redacted
            redacted = fh.read()
        assert secret_a not in redacted
        assert secret_b not in redacted

        bak = path + '.bak'
        assert os.path.exists(bak)
        with open(bak) as fh:  # the .bak restores BOTH originals, not just the last
            restored = fh.read()
        assert secret_a in restored
        assert secret_b in restored

    def test_two_approvals_secure_backup_dir_restores_all_originals(
        self, make_file, tmp_dir, monkeypatch
    ):
        backup = os.path.join(tmp_dir, 'securebak')
        secret_a = 'AKIA' + 'IOSFODNN7AAAAAAA'
        secret_b = 'AKIA' + 'IOSFODNN7BBBBBBB'
        path = make_file('proj/t.py', f'a = "{secret_a}"\nb = "{secret_b}"\n')
        findings = [_mk_finding(path, secret_a, line=1), _mk_finding(path, secret_b, line=2)]
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        interactive_review(findings, os.path.dirname(path), Config(secure_backup_dir=backup))

        baks = os.listdir(backup)
        assert len(baks) == 1  # one backup for the one file (not clobbered per approval)
        with open(os.path.join(backup, baks[0])) as fh:
            restored = fh.read()
        assert secret_a in restored
        assert secret_b in restored


class TestSecureBackupDirCollision:
    """R1: two scanned files that share a basename in different directories must
    map to DISTINCT backups in one --secure-backup-dir, so the second redaction
    cannot silently clobber the first file's only recovery copy."""

    def _finding(self, path):
        return _mk_finding(path, _AWS_KEY)

    def test_same_basename_distinct_subdirs_both_recoverable(self, make_file, tmp_dir):
        backup = os.path.join(tmp_dir, 'securebak')
        config = Config(secure_backup_dir=backup, replace_mode='sentinel')

        # Two same-basename sources in different subdirs, each with its own secret.
        secret_a = 'AKIA' + 'IOSFODNN7AAAAAAA'
        secret_b = 'AKIA' + 'IOSFODNN7BBBBBBB'
        path_a = make_file('a/config.py', f'api_key = "{secret_a}"\n')
        path_b = make_file('b/config.py', f'api_key = "{secret_b}"\n')

        ra, _ = batch_replace_in_file(path_a, [_mk_finding(path_a, secret_a)], config)
        rb, _ = batch_replace_in_file(path_b, [_mk_finding(path_b, secret_b)], config)
        assert ra == 1
        assert rb == 1

        # Both backups must coexist in the secure dir (no basename collision).
        baks = os.listdir(backup)
        assert len(baks) == 2

        # Nothing landed beside either original.
        assert not os.path.exists(path_a + '.bak')
        assert not os.path.exists(path_b + '.bak')

        # Each original must be recoverable from its OWN distinct backup — neither
        # secret was clobbered by the other.
        recovered = []
        for name in baks:
            with open(os.path.join(backup, name)) as f:
                recovered.append(f.read())
        joined = '\n'.join(recovered)
        assert secret_a in joined
        assert secret_b in joined

    def test_backup_name_stable_across_runs(self, make_file, tmp_dir):
        # Re-running on the same source maps to the same backup name (the source
        # owns its backup), so a re-run overwrites its own copy, not a sibling's.
        backup = os.path.join(tmp_dir, 'securebak')
        config = Config(secure_backup_dir=backup, replace_mode='sentinel')
        path = make_file('pkg/config.py', f'api_key = "{_AWS_KEY}"\n')

        batch_replace_in_file(path, [self._finding(path)], config)
        first = sorted(os.listdir(backup))

        # Restore the secret and redact again — same source, same backup name.
        with open(path, 'w') as f:
            f.write(f'api_key = "{_AWS_KEY}"\n')
        batch_replace_in_file(path, [self._finding(path)], config)
        second = sorted(os.listdir(backup))

        assert first == second
        assert len(second) == 1


class TestEnvRefForLanguage:
    """SEC-30: Verify bracket notation for JS and quoting for other languages."""

    def test_js_bracket_notation(self):
        from credactor.redactor import _env_ref_for_language

        assert _env_ref_for_language('API_KEY', '.js') == 'process.env["API_KEY"]'

    def test_ts_bracket_notation(self):
        from credactor.redactor import _env_ref_for_language

        assert _env_ref_for_language('API_KEY', '.ts') == 'process.env["API_KEY"]'

    def test_python_quoted(self):
        from credactor.redactor import _env_ref_for_language

        assert _env_ref_for_language('API_KEY', '.py') == 'os.environ["API_KEY"]'

    def test_go_quoted(self):
        from credactor.redactor import _env_ref_for_language

        assert _env_ref_for_language('API_KEY', '.go') == 'os.Getenv("API_KEY")'


class TestSweepRespectsAdjudication:
    """The sweep clears UNREPORTED copies only. A finding the
    user explicitly skipped — or one whose own replacement failed — owns its
    line, and the sweep must not override that adjudication; the summary
    then matches the file state."""

    def test_interactive_skip_preserves_skipped_copies(self, make_file, monkeypatch, capsys):
        content = f'a = "{_AWS_KEY}"\nb = "{_AWS_KEY}"\nc = "{_AWS_KEY}"\n'
        path = make_file('m.py', content)
        findings = [_mk_finding(path, _AWS_KEY, line=i) for i in (1, 2, 3)]
        answers = iter(['y', 'n', 'n'])
        monkeypatch.setattr('builtins.input', lambda *a: next(answers))
        unresolved = interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        assert unresolved == 2
        with open(path) as fh:
            text = fh.read()
        assert text.count(_AWS_KEY) == 2  # the skipped copies live on
        assert 'REDACTED_BY_CREDACTOR' in text.splitlines()[0]
        assert '1 replaced  |  2 skipped  |  3 total' in capsys.readouterr().out

    def test_fix_all_still_sweeps_unreported_copies(self, make_file, credactor_caplog):
        # The ingest-dedup case the sweep exists for: one reported finding,
        # copies on lines no finding cites — all cleared, and said so.
        content = f'a = "{_AWS_KEY}"\n# backup copy: {_AWS_KEY}\nc = "{_AWS_KEY}"\n'
        path = make_file('d.py', content)
        fix_all(
            [_mk_finding(path, _AWS_KEY, line=1)], os.path.dirname(path), Config(no_backup=True)
        )
        with open(path) as fh:
            assert _AWS_KEY not in fh.read()
        notes = [
            r
            for r in credactor_caplog.records
            if 'of the same secret(s) in this file' in r.getMessage()
        ]
        assert len(notes) == 1
        assert '2 more copies' in notes[0].getMessage()

    def test_no_sweep_note_when_nothing_unreported(self, make_file, credactor_caplog):
        path = make_file('e.py', f'a = "{_AWS_KEY}"\n')
        fix_all(
            [_mk_finding(path, _AWS_KEY, line=1)], os.path.dirname(path), Config(no_backup=True)
        )
        assert not [
            r
            for r in credactor_caplog.records
            if 'of the same secret(s) in this file' in r.getMessage()
        ]

    def test_all_approved_cross_value_copy_swept(self, make_file, monkeypatch):
        # Value A approved on line 1; line 2 holds finding B (different
        # value, also approved) PLUS a bare copy of A. Once B is resolved its
        # line is no longer owned by a pending adjudication — the approved
        # A-copy must not silently survive the session (exit 0, no warn).
        content = f'password = "{_AWS_KEY}"\ntoken = "{_PASSWORD}"  # legacy {_AWS_KEY}\n'
        path = make_file('cross.py', content)
        findings = [
            _mk_finding(path, _AWS_KEY, 'variable:password', line=1),
            _mk_finding(path, _PASSWORD, 'variable:token', line=2),
        ]
        answers = iter(['y', 'y'])
        monkeypatch.setattr('builtins.input', lambda *a: next(answers))
        unresolved = interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        assert unresolved == 0
        with open(path) as fh:
            text = fh.read()
        assert _AWS_KEY not in text
        assert _PASSWORD not in text

    def test_skipped_line_preserves_other_values_copies(self, make_file, monkeypatch):
        # Contract pin: adjudication owns the LINE. Skipping finding B
        # preserves B's line wholesale — including a bare copy of approved
        # value A sitting on it. The .bak/manual document this boundary.
        content = f'password = "{_AWS_KEY}"\ntoken = "{_PASSWORD}"  # legacy {_AWS_KEY}\n'
        path = make_file('skipline.py', content)
        findings = [
            _mk_finding(path, _AWS_KEY, 'variable:password', line=1),
            _mk_finding(path, _PASSWORD, 'variable:token', line=2),
        ]
        answers = iter(['y', 'n'])
        monkeypatch.setattr('builtins.input', lambda *a: next(answers))
        interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        with open(path) as fh:
            lines = fh.read().splitlines()
        assert _AWS_KEY not in lines[0]
        assert _PASSWORD in lines[1] and _AWS_KEY in lines[1]

    def test_same_line_same_value_single_prompt(self, make_file, monkeypatch, capsys):
        # Two findings, one line, one value: line-granularity adjudication
        # cannot represent them separately — they are deduplicated into one
        # prompt, and a 'y' clears both occurrences / an 'n' keeps both.
        content = f'password = "{_AWS_KEY}"; token = "{_AWS_KEY}"\n'
        path = make_file('twin.py', content)
        findings = [
            _mk_finding(path, _AWS_KEY, 'variable:password', line=1),
            _mk_finding(path, _AWS_KEY, 'variable:token', line=1),
        ]
        answers = iter(['y'])
        monkeypatch.setattr('builtins.input', lambda *a: next(answers))
        unresolved = interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        assert unresolved == 0
        out = capsys.readouterr().out
        assert '1 replaced  |  0 skipped  |  1 total' in out
        with open(path) as fh:
            assert _AWS_KEY not in fh.read()

    def test_same_line_same_value_single_n_keeps_both(self, make_file, monkeypatch, capsys):
        # The other branch of the dedupe contract: one 'n' keeps every
        # occurrence on the line.
        content = f'password = "{_AWS_KEY}"; token = "{_AWS_KEY}"\n'
        path = make_file('twin_n.py', content)
        findings = [
            _mk_finding(path, _AWS_KEY, 'variable:password', line=1),
            _mk_finding(path, _AWS_KEY, 'variable:token', line=1),
        ]
        answers = iter(['n'])
        monkeypatch.setattr('builtins.input', lambda *a: next(answers))
        unresolved = interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        assert unresolved == 1
        assert '0 replaced  |  1 skipped  |  1 total' in capsys.readouterr().out
        with open(path) as fh:
            assert fh.read().count(_AWS_KEY) == 2

    def test_interrupt_preserves_pending_lines_in_final_sweep(self, make_file, monkeypatch):
        # Ctrl-C with finding B pending: B's line (holding a copy of approved
        # value A) stays preserved — pending adjudication owns it.
        content = f'password = "{_AWS_KEY}"\ntoken = "{_PASSWORD}"  # legacy {_AWS_KEY}\n'
        path = make_file('intr.py', content)
        findings = [
            _mk_finding(path, _AWS_KEY, 'variable:password', line=1),
            _mk_finding(path, _PASSWORD, 'variable:token', line=2),
        ]
        answers = iter(['y', KeyboardInterrupt])

        def fake_input(*a):
            v = next(answers)
            if v is KeyboardInterrupt:
                raise KeyboardInterrupt
            return v

        monkeypatch.setattr('builtins.input', fake_input)
        interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        with open(path) as fh:
            lines = fh.read().splitlines()
        assert _AWS_KEY not in lines[0]
        assert _AWS_KEY in lines[1]  # pending line untouched

    def test_fix_all_cross_value_copy_swept(self, make_file):
        # The batch path has no such hole (one call, full knowledge) — pin it.
        content = f'password = "{_AWS_KEY}"\ntoken = "{_PASSWORD}"  # legacy {_AWS_KEY}\n'
        path = make_file('batchcross.py', content)
        findings = [
            _mk_finding(path, _AWS_KEY, 'variable:password', line=1),
            _mk_finding(path, _PASSWORD, 'variable:token', line=2),
        ]
        fix_all(findings, os.path.dirname(path), Config(no_backup=True))
        with open(path) as fh:
            text = fh.read()
        assert _AWS_KEY not in text and _PASSWORD not in text

    def test_failed_finding_line_not_swept(self, make_file):
        # Line 2's own finding fails (value drifted since scan); the line
        # also carries a copy of line 1's value. A drifted line is reported
        # 'failed' — silently rewriting it anyway would mask the failure.
        content = f'a = "{_AWS_KEY}"\nb = "{_AWS_KEY}"  # drifted\n'
        path = make_file('f.py', content)
        findings = [
            _mk_finding(path, _AWS_KEY, line=1),
            _mk_finding(path, 'VALUE_NOT_ON_THIS_LINE', line=2),
        ]
        replaced, failed = batch_replace_in_file(path, findings, Config(no_backup=True))
        assert (replaced, failed) == (1, 1)
        with open(path) as fh:
            lines = fh.read().splitlines()
        assert _AWS_KEY not in lines[0]
        assert _AWS_KEY in lines[1]  # its own adjudication failed


class TestUnreadableFileFailsAlone:
    """A read failure (incl. UnicodeDecodeError from a truncated multibyte
    encoding) must fail THAT file only — an ingested finding pointing at a
    corrupt UTF-16 file previously aborted the whole redaction run."""

    def test_truncated_utf16_counts_failed_not_crash(self, tmp_dir, monkeypatch):
        monkeypatch.setattr('credactor.utils.charset_normalizer', None)
        path = os.path.join(tmp_dir, 'trunc.py')
        with open(path, 'wb') as f:
            f.write(f'aws_key = "{_AWS_KEY}"\n'.encode('utf-16-le')[:-1])
        replaced, failed = batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        )
        assert (replaced, failed) == (0, 1)


class TestSummaryBackupFooter:
    """The plaintext-.bak SECURITY footer must reflect the backup mode: under
    --no-backup no .bak ever exists, and --secure-delete wipes it — telling
    users to go delete nonexistent files is misleading."""

    def test_no_backup_suppresses_footer(self, make_file, capsys):
        path = make_file('a.py', f'api_key = "{_AWS_KEY}"\n')
        fix_all([_mk_finding(path, _AWS_KEY)], os.path.dirname(path), Config(no_backup=True))
        out = capsys.readouterr().out
        assert '1 replaced' in out
        assert 'SECURITY: .bak' not in out
        assert 'rotate / revoke' in out  # rotation advice is mode-independent

    def test_secure_delete_suppresses_footer(self, make_file, capsys):
        path = make_file('b.py', f'api_key = "{_AWS_KEY}"\n')
        fix_all(
            [_mk_finding(path, _AWS_KEY)],
            os.path.dirname(path),
            Config(no_backup=False, secure_delete=True),
        )
        out = capsys.readouterr().out
        assert 'SECURITY: .bak' not in out
        assert not os.path.exists(path + '.bak')

    def test_default_keeps_footer(self, make_file, capsys):
        path = make_file('c.py', f'api_key = "{_AWS_KEY}"\n')
        fix_all([_mk_finding(path, _AWS_KEY)], os.path.dirname(path), Config(no_backup=False))
        out = capsys.readouterr().out
        assert 'SECURITY: .bak' in out

    def test_secure_backup_dir_keeps_footer(self, make_file, tmp_dir, capsys):
        # Plaintext backups still exist (moved into DIR) — suppressing the
        # footer there would be fail-open messaging.
        path = make_file('d.py', f'api_key = "{_AWS_KEY}"\n')
        backup = os.path.join(tmp_dir, 'backups')
        fix_all(
            [_mk_finding(path, _AWS_KEY)],
            os.path.dirname(path),
            Config(no_backup=False, secure_backup_dir=backup),
        )
        out = capsys.readouterr().out
        assert 'SECURITY: .bak' in out

    def test_interrupt_under_secure_delete_does_not_claim_baks_exist(
        self, make_file, monkeypatch, capsys
    ):
        # The Ctrl-C path said '.bak backups exist for modified files.' even
        # under --secure-delete, which wipes each .bak right after its
        # replacement — pointing an interrupted user at a recovery artifact
        # that is not there.
        p1 = make_file('a.py', f'api_key = "{_AWS_KEY}"\n')
        p2 = make_file('b.py', f'api_key = "{_AWS_KEY}"\n')
        answers = iter(['y', KeyboardInterrupt])

        def fake_input(*a):
            v = next(answers)
            if v is KeyboardInterrupt:
                raise KeyboardInterrupt
            return v

        monkeypatch.setattr('builtins.input', fake_input)
        interactive_review(
            [_mk_finding(p1, _AWS_KEY), _mk_finding(p2, _AWS_KEY)],
            os.path.dirname(p1),
            Config(no_backup=False, secure_delete=True),
        )
        captured = capsys.readouterr()
        assert 'Interrupted' in captured.err
        assert '.bak backups exist' not in captured.out + captured.err
        assert not os.path.exists(p1 + '.bak')


class TestFixAllSummary:
    """#8: fix_all must report write/lookup FAILURES as 'failed', not 'skipped'."""

    def test_failures_reported_as_failed_not_skipped(self, make_file, capsys):
        # full_value is absent from the line, so batch_replace counts it failed.
        path = make_file('a.py', f'api_key = "{_AWS_KEY}"\n')
        bogus = _mk_finding(path, 'VALUE_NOT_ON_THIS_LINE')
        unresolved = fix_all([bogus], os.path.dirname(path), Config(no_backup=True))
        out = capsys.readouterr().out
        assert unresolved == 1
        assert '1 failed' in out
        assert 'skipped' not in out


class TestInteractiveReview:
    """S32: the default no-flags mode — per-finding y/N prompts driving real
    file rewrites — was previously the tool's only completely untested core
    path."""

    def _cfg(self):
        return Config(no_backup=True, no_color=True)

    def test_yes_replaces_and_returns_zero_unresolved(self, make_file, monkeypatch):
        path = make_file('app.py', f'api_key = "{_AWS_KEY}"\n')
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        unresolved = interactive_review(
            [_mk_finding(path, _AWS_KEY)], os.path.dirname(path), self._cfg()
        )
        assert unresolved == 0
        with open(path) as f:
            content = f.read()
        assert _AWS_KEY not in content
        assert 'REDACTED_BY_CREDACTOR' in content

    def test_no_and_enter_skip_file_untouched(self, make_file, monkeypatch):
        path = make_file('app.py', f'api_key = "{_AWS_KEY}"\ndb_password = "{_PASSWORD}"\n')
        with open(path, 'rb') as f:
            before = f.read()
        answers = iter(['n', ''])  # explicit no, then bare Enter
        monkeypatch.setattr('builtins.input', lambda *a: next(answers))
        findings = [_mk_finding(path, _AWS_KEY), _mk_finding(path, _PASSWORD, line=2)]
        unresolved = interactive_review(findings, os.path.dirname(path), self._cfg())
        assert unresolved == 2
        with open(path, 'rb') as f:
            assert f.read() == before  # byte-identical: nothing written

    def test_interrupt_stops_cleanly_and_reports(self, make_file, monkeypatch, capsys):
        # A skip BEFORE the interrupt pins the accounting: unresolved must be
        # total - replaced (the 'n' answer stays unresolved, not dropped).
        p1 = make_file('a.py', f'api_key = "{_AWS_KEY}"\n')
        p2 = make_file('b.py', f'api_key = "{_AWS_KEY}"\n')
        p3 = make_file('c.py', f'api_key = "{_AWS_KEY}"\n')
        answers = iter(['n', 'y', KeyboardInterrupt])

        def fake_input(*a):
            v = next(answers)
            if v is KeyboardInterrupt:
                raise KeyboardInterrupt
            return v

        monkeypatch.setattr('builtins.input', fake_input)
        unresolved = interactive_review(
            [_mk_finding(p1, _AWS_KEY), _mk_finding(p2, _AWS_KEY), _mk_finding(p3, _AWS_KEY)],
            os.path.dirname(p1),
            self._cfg(),
        )
        assert unresolved == 2  # 3 total - 1 replaced
        with open(p1) as f:
            assert _AWS_KEY in f.read()  # 'n': skipped, untouched
        with open(p2) as f:
            assert _AWS_KEY not in f.read()  # 'y': applied before ^C
        with open(p3) as f:
            assert _AWS_KEY in f.read()  # interrupted finding untouched
        err = capsys.readouterr().err
        assert 'Interrupted' in err
        assert 'replacement(s) already applied' in err

    def test_invalid_answer_reprompts(self, make_file, monkeypatch, capsys):
        path = make_file('app.py', f'api_key = "{_AWS_KEY}"\n')
        answers = iter(['x', 'y'])
        monkeypatch.setattr('builtins.input', lambda *a: next(answers))
        unresolved = interactive_review(
            [_mk_finding(path, _AWS_KEY)], os.path.dirname(path), self._cfg()
        )
        assert unresolved == 0
        assert "Please enter 'y' or 'n'." in capsys.readouterr().err

    def test_failed_replacement_counts_as_unresolved(self, make_file, monkeypatch, capsys):
        # full_value not on the line -> replace_single fails -> stays unresolved.
        path = make_file('app.py', f'api_key = "{_AWS_KEY}"\n')
        stale = _mk_finding(path, 'VALUE_NOT_ON_THIS_LINE')
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        unresolved = interactive_review([stale], os.path.dirname(path), self._cfg())
        assert unresolved == 1
        assert 'Replacement failed' in capsys.readouterr().err


class TestWritePathSafety:
    """Symlinked targets are refused,
    atomic-write and backup failures fail closed, and --secure-backup-dir never
    writes a plaintext .bak inside the repo."""

    def _finding(self, path, line=1):
        return {
            'file': path,
            'line': line,
            'type': 'variable:api_key',
            'severity': 'high',
            'full_value': _AWS_KEY,
            'value_preview': '',
            'raw': '',
        }

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks need admin on Windows')
    def test_symlinked_file_skipped_not_clobbered(self, make_file, credactor_caplog):
        # S1: os.replace would rewrite the LINK, not its target — leaving the
        # live secret in the target file while reporting success. Must refuse.
        real = make_file('real.py', f'api_key = "{_AWS_KEY}"\n')
        link = os.path.join(os.path.dirname(real), 'link.py')
        os.symlink(real, link)
        config = Config(no_backup=True, replace_mode='sentinel')
        replaced, failed = batch_replace_in_file(link, [self._finding(link)], config)
        assert (replaced, failed) == (0, 1)  # refused -> unresolved, exit 1
        assert os.path.islink(link)  # link not clobbered
        with open(real) as f:
            assert _AWS_KEY in f.read()  # target keeps the secret
        assert any('symlink' in r.getMessage().lower() for r in credactor_caplog.records)

    def test_write_atomic_failure_leaves_original_intact(self, make_file, monkeypatch):
        # S14: a publish that fails must leave the original byte-identical and
        # no .credactor.tmp orphaned. The backup made for it is removed, since
        # the file it would restore was never changed.
        path = make_file('w.py', f'api_key = "{_AWS_KEY}"\n')
        with open(path) as f:
            before = f.read()
        real_replace = os.replace

        def boom(src, dst, *a, **k):
            if os.path.abspath(dst) == os.path.abspath(path):
                raise OSError('disk full')
            return real_replace(src, dst, *a, **k)

        monkeypatch.setattr('os.replace', boom)
        config = Config(no_backup=False, replace_mode='sentinel')
        replaced, _ = batch_replace_in_file(path, [self._finding(path)], config)
        assert replaced == 0
        with open(path) as f:
            assert f.read() == before  # original intact
        assert not os.path.exists(path + '.bak')  # nothing to undo
        d = os.path.dirname(path)
        assert not [f for f in os.listdir(d) if f.endswith('.credactor.tmp')]

    def test_backup_creation_failure_skips_file(self, make_file, monkeypatch, credactor_caplog):
        # S15: if the backup cannot be created, the file is not touched.
        def boom(*a, **k):
            raise OSError('no space')

        path = make_file('b.py', f'api_key = "{_AWS_KEY}"\n')
        monkeypatch.setattr('tempfile.mkstemp', boom)
        config = Config(no_backup=False, replace_mode='sentinel')
        replaced, _ = batch_replace_in_file(path, [self._finding(path)], config)
        assert replaced == 0
        with open(path) as f:
            assert _AWS_KEY in f.read()  # untouched
        assert any('backup' in r.getMessage().lower() for r in credactor_caplog.records)

    def test_secure_backup_dir_never_writes_in_repo(self, make_file, tmp_dir):
        # S2: the plaintext .bak must be created in the secure dir, never beside
        # the original (the crash-window leak the flag exists to prevent).
        backup = os.path.join(tmp_dir, 'outside')
        config = Config(secure_backup_dir=backup, replace_mode='sentinel')
        path = make_file('src.py', f'api_key = "{_AWS_KEY}"\n')
        replaced, _ = batch_replace_in_file(path, [self._finding(path)], config)
        assert replaced == 1
        assert not os.path.exists(path + '.bak')  # nothing beside the file
        assert os.listdir(backup)  # backup is in the secure dir

    def test_invalid_replacement_rejected_at_sink(self, make_file):
        # S6: a library caller building a Config directly (bypassing the CLI
        # guard) must not get an unvalidated replacement written into a file.
        path = make_file('s.py', f'api_key = "{_AWS_KEY}"\n')
        config = Config(replace_mode='custom', custom_replacement='bad;rm -rf')
        with pytest.raises(ValueError):
            batch_replace_in_file(path, [self._finding(path)], config)
        with open(path) as f:
            assert _AWS_KEY in f.read()  # untouched — raised pre-write


class TestFixAllStaleReportWarning:
    """K-5 attribution: the stale-report pointer counts failures in files
    containing ingested findings — failures confined to purely-native files
    must not blame a report that applied cleanly (the advice 'regenerate the
    report and re-run' would be actively wrong there)."""

    def test_native_only_failure_does_not_blame_report(self, make_file, credactor_caplog):
        native_path = make_file('native.py', f'api_key = "{_AWS_KEY}"\n')
        ext_path = make_file('ext.py', f'token = "{_PASSWORD}"\n')
        failing_native = _mk_finding(native_path, 'VALUE_NOT_ON_THIS_LINE')
        ok_external = _mk_finding(ext_path, _PASSWORD, ftype='external:gitleaks:generic')
        unresolved = fix_all(
            [failing_native, ok_external], os.path.dirname(native_path), Config(no_backup=True)
        )
        assert unresolved == 1
        assert not any('stale' in r.getMessage() for r in credactor_caplog.records)

    def test_failure_in_file_with_ingested_finding_warns(self, make_file, credactor_caplog):
        ext_path = make_file('ext.py', 'nothing_secret_here = 1\n')
        failing_external = _mk_finding(
            ext_path, 'VALUE_NOT_ON_THIS_LINE', ftype='external:trufflehog:AWS'
        )
        unresolved = fix_all([failing_external], os.path.dirname(ext_path), Config(no_backup=True))
        assert unresolved == 1
        assert any(
            'in file(s) with ingested findings' in r.getMessage() and 'stale' in r.getMessage()
            for r in credactor_caplog.records
        )


class TestPrivateKeyBlockRefusal:
    """A PEM finding's value is only its BEGIN header line: a line-based
    replacement would rewrite the header, leave the key material in place, and
    make the next scan report the file clean — a certified-clean file still
    holding a complete private key. Fail closed instead."""

    _PEM = (
        '-----BEGIN RSA PRIVATE KEY-----\n'
        'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF0qFCzXY1CVHwPGVJP2XBpX3XY1p\n'
        'q8K1Gm2LPeZ4XhZi0hL6WD1Wq6Zx8mYQr0P7ncy3ZJ0Zj1P0YQ7c2S0Vt1p2b3cX\n'
        '-----END RSA PRIVATE KEY-----\n'
    )

    def _pem_finding(self, path):
        return {
            'file': path,
            'line': 1,
            'type': 'pattern:private key block',
            'severity': 'critical',
            'full_value': '-----BEGIN RSA PRIVATE KEY-----',
            'value_preview': '',
            'raw': '-----BEGIN RSA PRIVATE KEY-----',
        }

    def test_pem_block_refused_file_untouched(self, make_file, credactor_caplog):
        path = make_file('key.pem', self._PEM)
        with open(path, 'rb') as f:
            before = f.read()
        replaced, failed = batch_replace_in_file(
            path, [self._pem_finding(path)], Config(no_backup=True)
        )
        assert (replaced, failed) == (0, 1)
        with open(path, 'rb') as f:
            assert f.read() == before  # byte-identical: header NOT rewritten
        assert any(
            'refusing to redact a multi-line private key block' in r.getMessage()
            for r in credactor_caplog.records
        )

    def test_mixed_file_redacts_rest_and_counts_refusal(self, make_file):
        path = make_file('mixed.py', f'api_key = "{_AWS_KEY}"\n{self._PEM}')
        pem = self._pem_finding(path)
        pem['line'] = 2
        replaced, failed = batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY), pem], Config(no_backup=True)
        )
        assert (replaced, failed) == (1, 1)
        with open(path) as f:
            content = f.read()
        assert _AWS_KEY not in content
        assert 'BEGIN RSA PRIVATE KEY' in content  # block intact, not half-eaten

    def test_fix_all_exits_unresolved_not_false_success(self, make_file):
        path = make_file('key.pem', self._PEM)
        unresolved = fix_all(
            [self._pem_finding(path)], os.path.dirname(path), Config(no_backup=True)
        )
        assert unresolved == 1


class TestPrivateKeyRefusalByValueAndLine:
    """SR-17: the key refusal keys on the value and the line, not on the type
    label. An ingested finding typed by a report's rule id, whose value is the
    BEGIN line, must be refused like the native block finding."""

    _BODY = 'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF0qFCzXY1CVHwPGVJP2XBpX3XY1p\n'

    def _block(self, kind='RSA '):
        return f'-----BEGIN {kind}PRIVATE KEY-----\n{self._BODY}-----END {kind}PRIVATE KEY-----\n'

    def _finding(self, path, value, line=1, ftype='external:gitleaks:private-key'):
        return {
            'file': path,
            'line': line,
            'type': ftype,
            'severity': 'critical',
            'full_value': value,
            'value_preview': '',
            'raw': value,
        }

    @pytest.mark.parametrize(
        'header',
        [
            '-----BEGIN RSA PRIVATE KEY-----',
            '-----BEGIN ENCRYPTED PRIVATE KEY-----',
            '-----BEGIN PGP PRIVATE KEY BLOCK-----',
            '-----begin private key-----',
        ],
    )
    def test_header_value_refused_whatever_the_type(self, make_file, credactor_caplog, header):
        end = header.replace('BEGIN', 'END').replace('begin', 'end')
        path = make_file('README.md', f'{header}\n{self._BODY}{end}\n')
        with open(path, 'rb') as f:
            before = f.read()
        result = batch_replace_in_file(path, [self._finding(path, header)], Config(no_backup=True))
        assert result == (0, 1)
        with open(path, 'rb') as f:
            assert f.read() == before
        assert any('private key' in r.getMessage() for r in credactor_caplog.records)

    def test_end_marker_value_refused(self, make_file):
        path = make_file('README.md', self._block(''))
        finding = self._finding(path, '-----END PRIVATE KEY-----', line=3)
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (0, 1)
        assert 'END PRIVATE KEY' in Path(path).read_text()

    def test_value_on_a_marker_line_refused(self, make_file):
        # The value holds no marker, but replacing it would break the header.
        path = make_file(
            'README.md',
            self._block(),
        )
        with open(path, 'rb') as f:
            before = f.read()
        finding = self._finding(path, 'RSA PRIVATE', ftype='external:gitleaks:generic-api-key')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (0, 1)
        with open(path, 'rb') as f:
            assert f.read() == before

    def test_sweep_leaves_marker_lines_alone(self, make_file, credactor_caplog):
        path = make_file(
            'notes.txt',
            'level = RSA PRIVATE KEY\n' + self._block(),
        )
        finding = self._finding(path, 'RSA PRIVATE KEY', ftype='external:gitleaks:generic-api-key')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        lines = Path(path).read_text().splitlines()
        assert lines[0] == 'level = REDACTED_BY_CREDACTOR'
        assert lines[1] == '-----BEGIN RSA PRIVATE KEY-----'
        assert lines[3] == '-----END RSA PRIVATE KEY-----'
        assert any('private key marker' in r.getMessage() for r in credactor_caplog.records)

    def test_final_sweep_leaves_marker_lines_alone(self, make_file):
        from credactor.redactor import _final_file_sweep

        path = make_file(
            'notes.txt',
            self._block(),
        )
        with open(path, 'rb') as f:
            before = f.read()
        finding = self._finding(path, 'PRIVATE', line=9, ftype='external:gitleaks:generic-api-key')
        _final_file_sweep(path, [finding], set(), Config(no_backup=True))
        with open(path, 'rb') as f:
            assert f.read() == before

    def test_other_lines_still_redact(self, make_file):
        path = make_file(
            'mixed.py',
            f'api_key = "{_AWS_KEY}"\n' + self._block(''),
        )
        header = self._finding(path, '-----BEGIN PRIVATE KEY-----', line=2)
        assert batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY), header], Config(no_backup=True)
        ) == (1, 1)
        content = Path(path).read_text()
        assert _AWS_KEY not in content
        assert '-----BEGIN PRIVATE KEY-----' in content


_GH_TOKEN = 'ghp_' + 'Zq8Lm2Xv7Rt4Ky9Wn3Hp6Jd1Fs5Gb0Ac2UeQ'
_JSON_KEY = (
    '-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'
    '\\n-----END PRIVATE KEY-----\\n'
)


def _external(path, value, line=1, rule='generic-api-key'):
    return _mk_finding(path, value, ftype=f'external:gitleaks:{rule}', line=line)


class TestSinkTokenMatching:
    """SR-15: an ingested value is found in linear time, with the ASCII word
    boundary the reporting scanners use, and a value refused on its own line
    drives no sweep."""

    def test_token_next_to_cjk_text_is_replaced(self, make_file):
        path = make_file('README.ja.md', f'トークンは{_GH_TOKEN}です。\n')
        assert batch_replace_in_file(
            path, [_external(path, _GH_TOKEN)], Config(no_backup=True)
        ) == (1, 0)
        assert Path(path).read_text(encoding='utf-8') == 'トークンはREDACTED_BY_CREDACTORです。\n'

    def test_sweep_clears_a_copy_next_to_cjk_text(self, make_file):
        path = make_file('notes.md', f'token {_GH_TOKEN}\nトークンは{_GH_TOKEN}です。\n')
        assert batch_replace_in_file(
            path, [_external(path, _GH_TOKEN)], Config(no_backup=True)
        ) == (1, 0)
        assert _GH_TOKEN not in Path(path).read_text(encoding='utf-8')

    def test_position_is_linear_on_a_long_line(self):
        from credactor.redactor import _value_position

        line = '0,' * 1_000_000
        value = '0,' * 5000 + '1'
        stale = _external('x', _GH_TOKEN)
        start = time.perf_counter()
        for _ in range(200):
            assert _value_position(line, _external('x', value)) is None
            assert _value_position(line, stale) is None
        assert time.perf_counter() - start < 2.0

    def test_value_refused_on_its_line_drives_no_sweep(self, make_file):
        path = make_file(
            'app.py',
            f'aws_key = "{_AWS_KEY}"\npassword = load()\nif x:\n    pass\nelse:\n    pass\n',
        )
        findings = [_mk_finding(path, _AWS_KEY), _external(path, 'pass', line=2)]
        assert batch_replace_in_file(path, findings, Config(no_backup=True)) == (1, 1)
        content = Path(path).read_text(encoding='utf-8')
        assert _AWS_KEY not in content
        assert content.count('    pass\n') == 2
        assert 'password = load()' in content

    def test_value_replaced_elsewhere_is_still_swept(self, make_file):
        path = make_file('app.py', f'k = "{_GH_TOKEN}"\nx{_GH_TOKEN} = 1\n# copy: {_GH_TOKEN}\n')
        findings = [_external(path, _GH_TOKEN, line=1), _external(path, _GH_TOKEN, line=2)]
        assert batch_replace_in_file(path, findings, Config(no_backup=True)) == (1, 1)
        lines = Path(path).read_text(encoding='utf-8').splitlines()
        assert lines[1] == f'x{_GH_TOKEN} = 1'
        assert lines[2] == '# copy: REDACTED_BY_CREDACTOR'


class TestWholeKeyOnOneLine:
    """SR-17: a value holding a whole private key (BEGIN to END on one line,
    as a service-account JSON file keeps it) is replaced, since that removes
    the key and both markers. Any value that would leave a marker is not."""

    def test_service_account_key_is_replaced(self, make_file):
        path = make_file(
            'sa.json', f'{{"type": "service_account", "private_key": "{_JSON_KEY}"}}\n'
        )
        finding = _external(path, _JSON_KEY, rule='private-key')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        content = Path(path).read_text(encoding='utf-8')
        assert 'PRIVATE KEY' not in content
        assert '"private_key": "REDACTED_BY_CREDACTOR"' in content

    def test_pretty_printed_service_account_key_is_replaced(self, make_file):
        path = make_file(
            'sa.json', f'{{\n  "type": "service_account",\n  "private_key": "{_JSON_KEY}"\n}}\n'
        )
        finding = _external(path, _JSON_KEY, line=3, rule='private-key')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        assert 'PRIVATE KEY' not in Path(path).read_text(encoding='utf-8')

    def test_second_key_on_the_line_keeps_it_refused(self, make_file):
        path = make_file('keys.json', f'["{_JSON_KEY}", "{_JSON_KEY.replace("7", "8")}"]\n')
        with open(path, 'rb') as f:
            before = f.read()
        finding = _external(path, _JSON_KEY, rule='private-key')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (0, 1)
        with open(path, 'rb') as f:
            assert f.read() == before

    def test_header_only_value_still_refused(self, make_file):
        path = make_file('sa.json', f'{{"private_key": "{_JSON_KEY}"}}\n')
        finding = _external(path, '-----BEGIN PRIVATE KEY-----', rule='private-key')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (0, 1)

    def test_native_block_finding_still_refused(self, make_file):
        path = make_file('key.py', f'KEY = "{_JSON_KEY}"\n')
        finding = _mk_finding(path, f'KEY = "{_JSON_KEY}"', ftype='pattern:private key block')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (0, 1)


class TestDeliberateRefusalsAreNotStale:
    """SR-15, SR-17: a refusal made on purpose at the sink does not count
    toward the stale-report hint; a value missing from its line does."""

    def _stale_hint(self, caplog):
        return [r for r in caplog.records if 'the report is stale' in r.getMessage()]

    def test_marker_line_refusal_is_not_stale(self, make_file, credactor_caplog):
        path = make_file('app.env', f'PRIVATE_KEY="{_JSON_KEY}"\n')
        body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'
        assert fix_all([_external(path, body)], os.path.dirname(path), Config(no_backup=True)) == 1
        assert self._stale_hint(credactor_caplog) == []

    def test_inside_a_word_refusal_is_not_stale(self, make_file, credactor_caplog):
        path = make_file('app.py', 'password = load()\n')
        assert (
            fix_all([_external(path, 'pass')], os.path.dirname(path), Config(no_backup=True)) == 1
        )
        assert self._stale_hint(credactor_caplog) == []

    def test_missing_value_is_stale(self, make_file, credactor_caplog):
        path = make_file('app.py', 'x = 1\n')
        assert (
            fix_all([_external(path, _GH_TOKEN)], os.path.dirname(path), Config(no_backup=True))
            == 1
        )
        assert len(self._stale_hint(credactor_caplog)) == 1


class TestLineBreakValueAtTheSink:
    """SR-15: a value holding a line break is never replaced. Lines keep their
    terminator, so a value ending in one would join the line with the next."""

    def test_value_ending_in_a_line_break_rewrites_nothing(self, make_file):
        path = make_file('app.env', 'A=abcd1234\nB=keep_me\nC=abcd1234\nD=also_keep\n')
        with open(path, 'rb') as f:
            before = f.read()
        finding = _mk_finding(path, 'abcd1234\n', ftype='external:gitleaks:generic-api-key')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (0, 1)
        with open(path, 'rb') as f:
            assert f.read() == before


class TestGitAtTheSink:
    """SR-16: the sink refuses a path under .git as given or as resolved, so a
    linked directory into .git is refused too."""

    def test_linked_directory_into_git(self, tmp_path):
        (tmp_path / '.git').mkdir()
        config = tmp_path / '.git' / 'config'
        config.write_text(f'k = "{_AWS_KEY}"\n', encoding='utf-8')
        try:
            os.symlink('.git', tmp_path / 'meta', target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip('symlinks not supported')
        path = str(tmp_path / 'meta' / 'config')
        before = config.read_bytes()
        assert batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        ) == (0, 1)
        assert config.read_bytes() == before


class TestOneWritePath:
    """PA-14: the end-of-review sweep writes through the same path as every
    other rewrite, so it gets the same lock, and it still makes no backup of
    its own and leaves an unchanged file alone."""

    @pytest.mark.skipif(sys.platform == 'win32', reason='fcntl is POSIX only')
    def test_final_sweep_takes_the_lock(self, make_file, monkeypatch):
        import fcntl

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        taken = []
        real_flock = fcntl.flock
        monkeypatch.setattr(fcntl, 'flock', lambda fd, op: taken.append(op) or real_flock(fd, op))
        _final_file_sweep(path, [_mk_finding(path, _AWS_KEY)], set(), Config(no_backup=True))
        assert taken
        assert _AWS_KEY not in Path(path).read_text(encoding='utf-8')

    def test_final_sweep_keeps_the_sessions_backup(self, make_file):
        # The first approval backed the file up; the sweep must not replace
        # that backup with the already-redacted file.
        path = make_file('a.py', f'k = "{_AWS_KEY}"\n# {_AWS_KEY}\n')
        Path(path + '.bak').write_text('original\n', encoding='utf-8')
        _final_file_sweep(path, [_mk_finding(path, _AWS_KEY)], {1}, Config())
        assert Path(path + '.bak').read_text(encoding='utf-8') == 'original\n'
        assert Path(path).read_text(encoding='utf-8').endswith('# REDACTED_BY_CREDACTOR\n')

    def test_final_sweep_leaves_an_unchanged_file_alone(self, make_file, monkeypatch):
        path = make_file('a.py', 'x = 1\n')
        calls = []
        monkeypatch.setattr(os, 'replace', lambda *a, **k: calls.append(a))
        _final_file_sweep(path, [_mk_finding(path, _AWS_KEY)], set(), Config(no_backup=True))
        assert calls == []


class TestReadOncePlanFirst:
    """SR-24: the file is read once, every edit is planned in memory, and a
    file with nothing to change is neither backed up nor rewritten. The
    backup holds the bytes read, and a file changed on disk during the run is
    left as the other writer left it."""

    def test_nothing_to_change_writes_nothing(self, make_file):
        path = make_file('a.py', 'x = 1\n')
        before = os.stat(path)
        link = path + '.link'
        try:
            os.link(path, link)
        except (OSError, NotImplementedError):
            link = None
        stale = _mk_finding(path, _AWS_KEY, ftype='external:gitleaks:aws')
        assert batch_replace_in_file(path, [stale], Config()) == (0, 1)
        assert not os.path.exists(path + '.bak')
        assert os.stat(path).st_ino == before.st_ino
        if link:
            assert os.path.samefile(path, link)

    def test_mixed_file_is_backed_up_once_and_redacted(self, make_file):
        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        with open(path, 'rb') as fh:
            original = fh.read()
        findings = [_mk_finding(path, _AWS_KEY), _mk_finding(path, _PASSWORD, line=1)]
        assert batch_replace_in_file(path, findings, Config()) == (1, 1)
        with open(path + '.bak', 'rb') as fh:
            assert fh.read() == original
        assert _AWS_KEY not in Path(path).read_text(encoding='utf-8')

    def test_file_changed_during_the_run_is_left_alone(
        self, make_file, monkeypatch, credactor_caplog
    ):
        # Another writer changes the file after the read: the change is seen
        # before the backup, so nothing is written, not even a .bak.
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        real_apply = redactor._apply_findings

        def apply_then_edit(*args, **kwargs):
            result = real_apply(*args, **kwargs)
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write('edited by someone else = True\n')
            return result

        monkeypatch.setattr(redactor, '_apply_findings', apply_then_edit)
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], Config()) == (0, 1)
        assert Path(path).read_text(encoding='utf-8') == 'edited by someone else = True\n'
        assert not os.path.exists(path + '.bak')
        assert any('changed on disk' in r.getMessage() for r in credactor_caplog.records)

    def test_backup_holds_the_bytes_read(self, make_file, monkeypatch):
        # A change the stat cannot see (same size, mtime put back) still does
        # not reach the backup: it is written from the bytes that were read,
        # not copied from the file again.
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        with open(path, 'rb') as fh:
            original = fh.read()
        real_apply = redactor._apply_findings

        def apply_then_rewrite_unseen(*args, **kwargs):
            result = real_apply(*args, **kwargs)
            st = os.stat(path)
            with open(path, 'r+b') as fh:
                fh.write(b'K')
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
            return result

        monkeypatch.setattr(redactor, '_apply_findings', apply_then_rewrite_unseen)
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], Config()) == (1, 0)
        with open(path + '.bak', 'rb') as fh:
            assert fh.read() == original

    def test_same_size_edit_in_place_is_seen(self, tmp_path, monkeypatch):
        # One byte changed in place: size and inode stay, only mtime moves.
        import credactor.redactor as redactor

        # Written as bytes, so the offsets below hold on Windows too.
        path = str(tmp_path / 'a.py')
        Path(path).write_bytes(f'k = "{_AWS_KEY}"\n# note\n'.encode())
        real_apply = redactor._apply_findings

        def apply_then_touch(*args, **kwargs):
            result = real_apply(*args, **kwargs)
            st = os.stat(path)
            with open(path, 'r+b') as fh:
                fh.seek(-2, os.SEEK_END)
                fh.write(b'N')
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
            return result

        monkeypatch.setattr(redactor, '_apply_findings', apply_then_touch)
        assert batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        ) == (0, 1)
        assert Path(path).read_bytes().endswith(b'# notN\n')

    def test_same_size_replacement_with_the_old_mtime_is_seen(self, tmp_path, monkeypatch):
        # The path now names another file of the same size and mtime (cp -p,
        # rsync -a): only the inode tells.
        import credactor.redactor as redactor

        path = str(tmp_path / 'a.py')
        Path(path).write_bytes(f'k = "{_AWS_KEY}"\n'.encode())
        real_apply = redactor._apply_findings

        def apply_then_replace(*args, **kwargs):
            result = real_apply(*args, **kwargs)
            st = os.stat(path)
            other = path + '.other'
            with open(other, 'wb') as fh:
                fh.write(b'x' * st.st_size)
            os.utime(other, ns=(st.st_atime_ns, st.st_mtime_ns))
            os.replace(other, path)
            return result

        monkeypatch.setattr(redactor, '_apply_findings', apply_then_replace)
        assert batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        ) == (0, 1)
        assert Path(path).read_bytes() == b'x' * len(f'k = "{_AWS_KEY}"\n')

    def test_change_after_the_temp_file_is_written_is_seen(self, make_file, monkeypatch):
        # The publish check runs once the temp file is complete, just before
        # the rename, not only before the temp file is made.
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        real_mkstemp = redactor.tempfile.mkstemp

        def mkstemp_then_edit(*args, **kwargs):
            result = real_mkstemp(*args, **kwargs)
            if kwargs.get('suffix') == '.credactor.tmp':
                with open(path, 'a', encoding='utf-8') as fh:
                    fh.write('# appended\n')
            return result

        monkeypatch.setattr(redactor.tempfile, 'mkstemp', mkstemp_then_edit)
        assert batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        ) == (0, 1)
        assert _AWS_KEY in Path(path).read_text(encoding='utf-8')
        assert not [p for p in os.listdir(os.path.dirname(path)) if p.endswith('.credactor.tmp')]

    def test_file_changed_after_the_backup_is_left_alone(self, make_file, monkeypatch):
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        real_backup = redactor._create_backup

        def backup_then_edit(*args, **kwargs):
            bak = real_backup(*args, **kwargs)
            with open(path, 'a', encoding='utf-8') as fh:
                fh.write('# appended\n')
            return bak

        monkeypatch.setattr(redactor, '_create_backup', backup_then_edit)
        unresolved = fix_all([_mk_finding(path, _AWS_KEY)], os.path.dirname(path), Config())
        assert unresolved == 1
        content = Path(path).read_text(encoding='utf-8')
        assert _AWS_KEY in content and content.endswith('# appended\n')

    def test_file_deleted_during_the_run_stays_deleted(self, make_file, monkeypatch):
        # Publishing by rename would bring the file back; a vanished file is a
        # change on disk like any other.
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        real_apply = redactor._apply_findings

        def apply_then_delete(*args, **kwargs):
            result = real_apply(*args, **kwargs)
            os.unlink(path)
            return result

        monkeypatch.setattr(redactor, '_apply_findings', apply_then_delete)
        config = Config(no_backup=True)
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (0, 1)
        assert not os.path.exists(path)

    def test_final_sweep_leaves_a_changed_file_alone(self, make_file, monkeypatch):
        import credactor.redactor as redactor

        path = make_file('a.py', f'# {_AWS_KEY}\n')
        real_sweep = redactor._sweep_stray_copies

        def sweep_then_edit(*args, **kwargs):
            real_sweep(*args, **kwargs)
            with open(path, 'a', encoding='utf-8') as fh:
                fh.write('# appended\n')

        monkeypatch.setattr(redactor, '_sweep_stray_copies', sweep_then_edit)
        _final_file_sweep(path, [_mk_finding(path, _AWS_KEY)], set(), Config(no_backup=True))
        assert _AWS_KEY in Path(path).read_text(encoding='utf-8')


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX permission bits')
class TestBackupModes:
    """SR-23: a backup is written from the bytes read into a 0600 temp file,
    never copied with the source's mode, and a new secure backup directory is
    private."""

    @pytest.mark.parametrize('mode', [0o644, 0o4755])
    def test_backup_is_0600_and_the_file_keeps_its_mode(self, make_file, mode):
        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        os.chmod(path, mode)
        if stat.S_IMODE(os.stat(path).st_mode) != mode:
            pytest.skip('this filesystem does not keep the mode')
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], Config()) == (1, 0)
        assert stat.S_IMODE(os.stat(path + '.bak').st_mode) == 0o600
        assert stat.S_IMODE(os.stat(path).st_mode) == mode

    def test_secure_backup_is_0600_in_a_new_private_directory(self, make_file, tmp_path):
        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        os.chmod(path, 0o644)
        backups = tmp_path / 'backups'
        config = Config(secure_backup_dir=str(backups))
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        assert stat.S_IMODE(os.stat(backups).st_mode) == 0o700
        (bak,) = list(backups.iterdir())
        assert stat.S_IMODE(os.stat(bak).st_mode) == 0o600

    def test_new_secure_directory_is_usable_under_a_strict_umask(self, make_file, tmp_path):
        # mkdir applies the umask, so the mode is set again after it.
        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        backups = tmp_path / 'backups'
        old = os.umask(0o277)
        try:
            result = batch_replace_in_file(
                path, [_mk_finding(path, _AWS_KEY)], Config(secure_backup_dir=str(backups))
            )
        finally:
            os.umask(old)
        assert result == (1, 0)
        assert stat.S_IMODE(os.stat(backups).st_mode) == 0o700

    @pytest.mark.parametrize('mode', [0o755, 0o750, 0o705])
    def test_open_secure_directory_is_warned_once(
        self, make_file, tmp_path, credactor_caplog, mode
    ):
        backups = tmp_path / 'backups'
        backups.mkdir()
        os.chmod(backups, mode)
        config = Config(secure_backup_dir=str(backups))
        for name in ('a.py', 'b.py'):
            path = make_file(name, f'k = "{_AWS_KEY}"\n')
            assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        warned = [r for r in credactor_caplog.records if 'other users' in r.getMessage()]
        assert len(warned) == 1

    def test_new_secure_directory_is_made_private_by_mkdir(self, make_file, tmp_path, monkeypatch):
        # Under umask 0 the mkdir mode alone decides, so a wider mode there
        # shows even with the chmod after it disabled.
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        backups = tmp_path / 'backups'
        real_chmod = os.chmod
        monkeypatch.setattr(
            redactor.os,
            'chmod',
            lambda p, m, *a, **k: None if str(p) == str(backups) else real_chmod(p, m, *a, **k),
        )
        old = os.umask(0)
        try:
            config = Config(secure_backup_dir=str(backups))
            assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        finally:
            os.umask(old)
        assert stat.S_IMODE(os.stat(backups).st_mode) == 0o700


def _link_dir_or_skip(link, target):
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip('symlinks not supported')


class TestParentSwap:
    """SR-20: a directory on the path swapped for a symlink, before the
    rewrite or while it runs, must not redirect the write outside the scan
    root. The outside file is left byte-identical, and no backup is written
    outside the root."""

    def _tree(self, tmp_path):
        root = tmp_path / 'root'
        (root / 'sub').mkdir(parents=True)
        inside = root / 'sub' / 'a.py'
        inside.write_text(f'k = "{_AWS_KEY}"\n', encoding='utf-8')
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / 'a.py').write_text(f'k = "{_AWS_KEY}"  # outside\n', encoding='utf-8')
        return root, inside, outside

    def _swap(self, root, outside):
        os.rename(root / 'sub', root / 'sub_moved')
        _link_dir_or_skip(root / 'sub', outside)

    def test_swap_before_the_rewrite(self, tmp_path, monkeypatch):
        import credactor.redactor as redactor

        root, inside, outside = self._tree(tmp_path)
        before = (outside / 'a.py').read_bytes()
        finding = _mk_finding(str(inside), _AWS_KEY)
        self._swap(root, outside)
        # The check runs before the backup, so none is ever written outside
        # the root, not even one removed again after the publish is refused.
        backups = []
        real_backup = redactor._create_backup

        def recording_backup(*args, **kwargs):
            backups.append(args[0])
            return real_backup(*args, **kwargs)

        monkeypatch.setattr(redactor, '_create_backup', recording_backup)
        result = batch_replace_in_file(str(inside), [finding], Config(), root=str(root))
        assert result == (0, 1)
        assert (outside / 'a.py').read_bytes() == before
        assert not (outside / 'a.py.bak').exists()
        assert backups == []

    def test_directory_moved_out_after_the_backup(self, tmp_path, monkeypatch):
        # The file keeps its inode, size and mtime, so only the root check
        # before publishing can tell.
        import credactor.redactor as redactor

        root, inside, _ = self._tree(tmp_path)
        away = tmp_path / 'away'
        real_backup = redactor._create_backup

        def backup_then_move(*args, **kwargs):
            bak = real_backup(*args, **kwargs)
            os.rename(root / 'sub', away)
            _link_dir_or_skip(root / 'sub', away)
            return bak

        monkeypatch.setattr(redactor, '_create_backup', backup_then_move)
        before = inside.read_bytes()
        finding = _mk_finding(str(inside), _AWS_KEY)
        result = batch_replace_in_file(str(inside), [finding], Config(), root=str(root))
        assert result == (0, 1)
        assert (away / 'a.py').read_bytes() == before
        assert not [p for p in away.iterdir() if p.name.endswith('.credactor.tmp')]

    def test_fix_all_passes_the_root(self, tmp_path, credactor_caplog):
        root, inside, outside = self._tree(tmp_path)
        before = (outside / 'a.py').read_bytes()
        finding = _mk_finding(str(inside), _AWS_KEY)
        self._swap(root, outside)
        assert fix_all([finding], str(root), Config()) == 1
        assert (outside / 'a.py').read_bytes() == before
        assert any('scan root' in r.getMessage() for r in credactor_caplog.records)

    def test_interactive_approval_passes_the_root(self, tmp_path, monkeypatch):
        root, inside, outside = self._tree(tmp_path)
        before = (outside / 'a.py').read_bytes()
        finding = _mk_finding(str(inside), _AWS_KEY)
        self._swap(root, outside)
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        assert interactive_review([finding], str(root), Config()) == 1
        assert (outside / 'a.py').read_bytes() == before

    def test_swap_to_a_directory_inside_the_root(self, tmp_path):
        # The path still resolves inside the root, but through a link: the
        # file written would not be the one that was scanned.
        root, inside, _ = self._tree(tmp_path)
        other = root / 'other'
        other.mkdir()
        (other / 'a.py').write_text(f'k = "{_AWS_KEY}"  # other\n', encoding='utf-8')
        before = (other / 'a.py').read_bytes()
        finding = _mk_finding(str(inside), _AWS_KEY)
        os.rename(root / 'sub', root / 'sub_moved')
        _link_dir_or_skip(root / 'sub', other)
        assert batch_replace_in_file(str(inside), [finding], Config(), root=str(root)) == (0, 1)
        assert (other / 'a.py').read_bytes() == before

    def test_interactive_final_sweep_passes_the_root(self, tmp_path, monkeypatch):
        # Both findings are approved, then the directory is swapped before the
        # end-of-review sweep, which would clear the copy of the first value
        # left on the second finding's line.
        import credactor.redactor as redactor

        root, inside, outside = self._tree(tmp_path)
        inside.write_text(f'k = "{_AWS_KEY}"\np = "{_PASSWORD}"  # {_AWS_KEY}\n', encoding='utf-8')
        (outside / 'a.py').write_text(f'# {_AWS_KEY}\n', encoding='utf-8')
        before = (outside / 'a.py').read_bytes()
        first = _mk_finding(str(inside), _AWS_KEY, line=1)
        second = _mk_finding(str(inside), _PASSWORD, line=2)
        real_single = redactor.replace_single
        calls = []

        def single_then_swap(*args, **kwargs):
            ok = real_single(*args, **kwargs)
            calls.append(ok)
            if len(calls) == 2:
                self._swap(root, outside)
            return ok

        monkeypatch.setattr(redactor, 'replace_single', single_then_swap)
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        interactive_review([first, second], str(root), Config())
        assert calls == [True, True]
        assert (outside / 'a.py').read_bytes() == before

    def test_final_sweep_checks_the_root(self, tmp_path):
        root, inside, outside = self._tree(tmp_path)
        before = (outside / 'a.py').read_bytes()
        self._swap(root, outside)
        finding = _mk_finding(str(inside), _AWS_KEY)
        _final_file_sweep(str(inside), [finding], set(), Config(no_backup=True), root=str(root))
        assert (outside / 'a.py').read_bytes() == before

    def test_single_file_target_is_its_own_root(self, tmp_path):
        path = tmp_path / 'a.py'
        path.write_text(f'k = "{_AWS_KEY}"\n', encoding='utf-8')
        finding = _mk_finding(str(path), _AWS_KEY)
        assert batch_replace_in_file(str(path), [finding], Config(), root=str(path)) == (1, 0)

    def test_root_reached_through_a_link_above_it(self, tmp_path):
        # A link above the root (macOS /tmp, say) is not a swap below it.
        real = tmp_path / 'real'
        (real / 'root').mkdir(parents=True)
        _link_dir_or_skip(tmp_path / 'alias', real)
        path = tmp_path / 'alias' / 'root' / 'a.py'
        path.write_text(f'k = "{_AWS_KEY}"\n', encoding='utf-8')
        finding = _mk_finding(str(path), _AWS_KEY)
        root = str(tmp_path / 'alias' / 'root')
        assert batch_replace_in_file(str(path), [finding], Config(), root=root) == (1, 0)


class TestSweepSparesHashFields:
    """SR-21: the copy sweep keeps a copy of a redacted value that sits in a
    hash, commit or revision field, as the scanner does, unless a credential
    keyword in the key vetoes that."""

    _HEX = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0'

    def test_revision_and_commit_pins_are_kept(self, make_file, credactor_caplog):
        path = make_file(
            'deps.py',
            f'token = "{self._HEX}"\nrevision = "{self._HEX}"\ncommit: {self._HEX}\n',
        )
        finding = _mk_finding(path, self._HEX, ftype='variable:token')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        lines = Path(path).read_text(encoding='utf-8').splitlines()
        assert lines[0] == 'token = "REDACTED_BY_CREDACTOR"'
        assert lines[1] == f'revision = "{self._HEX}"'
        assert lines[2] == f'commit: {self._HEX}'
        assert any('keyed as a hash' in r.getMessage() for r in credactor_caplog.records)

    def test_credential_keyword_vetoes_the_exemption(self, make_file):
        path = make_file('deps.py', f'token = "{self._HEX}"\napi_key_rev = "{self._HEX}"\n')
        finding = _mk_finding(path, self._HEX, ftype='variable:token')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        assert self._HEX not in Path(path).read_text(encoding='utf-8')

    def test_single_quoted_pin_is_kept(self, make_file):
        path = make_file('deps.py', f"token = '{self._HEX}'\nrevision = '{self._HEX}'\n")
        finding = _mk_finding(path, self._HEX, ftype='variable:token')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        assert Path(path).read_text(encoding='utf-8').splitlines()[1] == f"revision = '{self._HEX}'"

    def test_known_format_token_under_a_hash_key_is_still_cleared(self, make_file):
        # The scanner reports a known-format token under any key, so the
        # exemption does not apply to it: only hex or Base64 values qualify.
        path = make_file('app.py', f'cfg = {{"token": "{_GH_TOKEN}", "commit": "{_GH_TOKEN}"}}\n')
        finding = _external(path, _GH_TOKEN, rule='github-pat')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        assert _GH_TOKEN not in Path(path).read_text(encoding='utf-8')

    def test_interactive_clears_a_known_format_copy_under_a_hash_key(self, make_file, monkeypatch):
        path = make_file('app.py', f'cfg = {{"token": "{_GH_TOKEN}", "commit": "{_GH_TOKEN}"}}\n')
        findings = [_mk_finding(path, _GH_TOKEN, ftype='pattern:GitHub token')] * 2
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        assert interactive_review(findings, os.path.dirname(path), Config(no_backup=True)) == 0
        assert _GH_TOKEN not in Path(path).read_text(encoding='utf-8')

    def test_sweep_is_linear_on_a_long_line(self, make_file):
        # The key check looks back a bounded window, not the whole line.
        filler = ('abcdefghij' * 100_000) + ''.join(f';var t{i}="{self._HEX}"' for i in range(20))
        path = make_file('bundle.js', f'const token = "{self._HEX}";\n{filler}\n')
        finding = _mk_finding(path, self._HEX, ftype='variable:token')
        start = time.perf_counter()
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        assert time.perf_counter() - start < 5.0
        assert self._HEX not in Path(path).read_text(encoding='utf-8')

    def test_final_sweep_keeps_them_too(self, make_file):
        path = make_file('deps.py', f'# {self._HEX}\nrevision = "{self._HEX}"\n')
        finding = _mk_finding(path, self._HEX, ftype='variable:token')
        _final_file_sweep(path, [finding], set(), Config(no_backup=True))
        lines = Path(path).read_text(encoding='utf-8').splitlines()
        assert lines == ['# REDACTED_BY_CREDACTOR', f'revision = "{self._HEX}"']


class TestEnvModeLiteralShapes:
    """SR-25: env mode inlines os.environ[...] only for a plain quoted
    literal. A triple-quoted or prefixed literal (b, r, f, u, rb) falls back
    to the sentinel, so the result parses and names nothing new but os."""

    @staticmethod
    def _names(source):
        import ast

        return {n.id for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Name)}

    @pytest.mark.parametrize(
        'template',
        [
            'api_key = """{v}"""\n',
            "api_key = '''{v}'''\n",
            'api_key = b"{v}"\n',
            'api_key = r"{v}"\n',
            'api_key = f"{v}"\n',
            'api_key = rb"{v}"\n',
            'api_key = u"{v}"\n',
            "api_key = Rb'{v}'\n",
        ],
    )
    def test_literal_shape_falls_back_to_the_sentinel(self, make_file, template):
        source = template.format(v=_AWS_KEY)
        path = make_file('app.py', source)
        config = Config(no_backup=True, replace_mode='env')
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        after = Path(path).read_text(encoding='utf-8')
        assert _AWS_KEY not in after
        assert 'REDACTED_BY_CREDACTOR' in after
        assert self._names(after) <= self._names(source) | {'os'}

    @pytest.mark.parametrize(
        'template',
        [
            'api_key = "{v}""x"\n',
            'api_key = "{v}" "x"\n',
            'api_key = \'{{"token": "{v}"}}\'\n',
        ],
    )
    def test_token_that_is_part_of_a_larger_literal(self, make_file, template):
        # Implicit concatenation, and a JSON document held in a single-quoted
        # string: an inlined expression would parse and then be wrong.
        source = template.format(v=_AWS_KEY)
        path = make_file('app.py', source)
        config = Config(no_backup=True, replace_mode='env')
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        after = Path(path).read_text(encoding='utf-8')
        assert 'REDACTED_BY_CREDACTOR' in after
        assert 'os.environ' not in after
        self._names(after)  # still parses

    def test_json_in_a_single_quoted_js_string(self, make_file):
        path = make_file('app.js', f'const body = \'{{"token": "{_AWS_KEY}"}}\';\n')
        config = Config(no_backup=True, replace_mode='env')
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        after = Path(path).read_text(encoding='utf-8')
        assert after == 'const body = \'{"token": "REDACTED_BY_CREDACTOR"}\';\n'

    def test_literal_after_a_closed_string_is_still_inlined(self, make_file):
        path = make_file('app.py', f"d = {{'a': 'x', 'api_key': \"{_AWS_KEY}\"}}\n")
        config = Config(no_backup=True, replace_mode='env')
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        after = Path(path).read_text(encoding='utf-8')
        assert after == "d = {'a': 'x', 'api_key': os.environ[\"API_KEY\"]}\n"

    def test_escaped_quote_earlier_on_the_line(self, make_file):
        path = make_file('app.py', f'x = "a\\"b"; api_key = "{_AWS_KEY}"\n')
        config = Config(no_backup=True, replace_mode='env')
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        after = Path(path).read_text(encoding='utf-8')
        assert after == 'x = "a\\"b"; api_key = os.environ["API_KEY"]\n'

    def test_plain_literal_is_still_inlined(self, make_file):
        path = make_file('app.py', f'api_key = "{_AWS_KEY}"\n')
        config = Config(no_backup=True, replace_mode='env')
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (1, 0)
        assert Path(path).read_text(encoding='utf-8') == 'api_key = os.environ["API_KEY"]\n'


class TestOwnLineOfAnIgnoredFinding:
    """SR-22: a line marked credactor:ignore is skipped by the sweep only when
    no finding was replaced on it. An ingested finding there is redacted
    (documented), and the sweep then clears its other copies on that line."""

    def test_second_copy_on_the_findings_own_line_is_cleared(self, make_file):
        path = make_file(
            'run.sh',
            f'git clone https://{_GH_TOKEN}@github.com/o/r'
            f' && echo {_GH_TOKEN} > .tok  # credactor:ignore\n',
        )
        finding = _external(path, _GH_TOKEN, rule='github-pat')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        assert _GH_TOKEN not in Path(path).read_text(encoding='utf-8')

    def test_other_ignored_lines_are_still_skipped(self, make_file):
        path = make_file('run.sh', f'a={_GH_TOKEN}\nb={_GH_TOKEN}  # credactor:ignore\n')
        finding = _external(path, _GH_TOKEN, rule='github-pat')
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (1, 0)
        lines = Path(path).read_text(encoding='utf-8').splitlines()
        assert lines == ['a=REDACTED_BY_CREDACTOR', f'b={_GH_TOKEN}  # credactor:ignore']

    def test_final_sweep_clears_an_approved_ignored_line(self, make_file):
        path = make_file('run.sh', f'x=REDACTED_BY_CREDACTOR y={_GH_TOKEN}  # credactor:ignore\n')
        finding = _external(path, _GH_TOKEN, rule='github-pat')
        _final_file_sweep(path, [finding], set(), Config(no_backup=True))
        assert _GH_TOKEN not in Path(path).read_text(encoding='utf-8')


class TestSweepReportsWhatWasWritten:
    """The sweep's counts are logged only once the file is written, a kept
    copy is reported once per run, and an end-of-review sweep that cannot be
    written leaves the run unresolved."""

    _HEX = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0'

    def test_no_cleared_message_when_the_backup_fails(
        self, make_file, monkeypatch, credactor_caplog
    ):
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n# {_AWS_KEY}\n')
        monkeypatch.setattr(redactor, '_create_backup', lambda *a, **k: None)
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], Config()) == (0, 1)
        messages = [r.getMessage() for r in credactor_caplog.records]
        assert not any('also cleared' in m for m in messages)
        assert any('Backup failed' in m for m in messages)

    def test_kept_copy_is_reported_once_in_interactive_review(
        self, make_file, monkeypatch, credactor_caplog
    ):
        path = make_file(
            'deploy.py',
            f'password = "{self._HEX}"\nsecret = "{self._HEX}"\nrevision = "{self._HEX}"\n',
        )
        findings = [
            _mk_finding(path, self._HEX, ftype='variable:password', line=1),
            _mk_finding(path, self._HEX, ftype='variable:secret', line=2),
        ]
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        kept = [r for r in credactor_caplog.records if 'keyed as a hash' in r.getMessage()]
        assert len(kept) == 1

    def test_refused_final_sweep_leaves_the_run_unresolved(
        self, make_file, monkeypatch, credactor_caplog
    ):
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\np = "{_PASSWORD}"  # {_AWS_KEY}\n')
        findings = [
            _mk_finding(path, _AWS_KEY, line=1),
            _mk_finding(path, _PASSWORD, line=2),
        ]
        real_sweep = redactor._final_file_sweep

        def sweep_with_a_change_on_disk(*args, **kwargs):
            real_sweep_stray = redactor._sweep_stray_copies

            def sweep_then_edit(*a, **k):
                result = real_sweep_stray(*a, **k)
                with open(path, 'a', encoding='utf-8') as fh:
                    fh.write('# appended\n')
                return result

            monkeypatch.setattr(redactor, '_sweep_stray_copies', sweep_then_edit)
            return real_sweep(*args, **kwargs)

        monkeypatch.setattr(redactor, '_final_file_sweep', sweep_with_a_change_on_disk)
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        unresolved = interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        assert unresolved == 1
        assert _AWS_KEY in Path(path).read_text(encoding='utf-8')
        messages = [r.getMessage() for r in credactor_caplog.records]
        assert not any('also cleared' in m for m in messages)

    def test_failed_file_does_not_count_its_refusals(self, make_file, monkeypatch):
        # A file that fails for another reason counts every finding as
        # failed; a refusal inside it is not taken off the stale-report hint.
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\npassword = load()\n')
        monkeypatch.setattr(redactor, '_create_backup', lambda *a, **k: None)
        tally = {'refused': 0}
        findings = [
            _mk_finding(path, _AWS_KEY),
            _mk_finding(path, 'pass', ftype='external:gitleaks:generic', line=2),
        ]
        assert batch_replace_in_file(path, findings, Config(), tally=tally) == (0, 2)
        assert tally == {'refused': 0}


class TestWritePathFailures:
    """A file that cannot be written fails on its own, leaves no stray backup,
    and never ends the run."""

    def test_unencodable_content_fails_the_file_not_the_run(self, tmp_path):
        # An odd trailing byte decodes to a lone surrogate that UTF-16 cannot
        # encode back. The file is failed before any backup is made.
        bad = tmp_path / 'u16.py'
        bad.write_bytes(f'api_token = "{_GH_TOKEN}"\n'.encode('utf-16-le') + b'\xe9')
        good = tmp_path / 'ok.py'
        good.write_text(f'api_key = "{_AWS_KEY}"\n', encoding='utf-8')
        before = bad.read_bytes()
        findings = [
            _mk_finding(str(bad), _GH_TOKEN, ftype='variable:api_token'),
            _mk_finding(str(good), _AWS_KEY),
        ]
        import credactor.redactor as redactor

        with mock.patch.object(
            redactor, 'detect_encoding', lambda p: 'utf-16-le' if p.endswith('u16.py') else 'utf-8'
        ):
            unresolved = fix_all(findings, str(tmp_path), Config())
        assert unresolved == 1
        assert bad.read_bytes() == before
        assert not (tmp_path / 'u16.py.bak').exists()
        assert _AWS_KEY not in good.read_text(encoding='utf-8')

    @pytest.mark.parametrize('secure_delete', [False, True])
    def test_backup_is_removed_when_nothing_is_published(
        self, make_file, monkeypatch, secure_delete
    ):
        # The original was not changed, so a backup made for it has nothing
        # to undo, and under --secure-delete it must not be left in plaintext.
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        real_backup = redactor._create_backup

        def backup_then_edit(*args, **kwargs):
            bak = real_backup(*args, **kwargs)
            with open(path, 'a', encoding='utf-8') as fh:
                fh.write('# appended\n')
            return bak

        monkeypatch.setattr(redactor, '_create_backup', backup_then_edit)
        config = Config(secure_delete=secure_delete)
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], config) == (0, 1)
        assert not os.path.exists(path + '.bak')

    def test_session_backup_survives_a_later_failed_approval(self, make_file, monkeypatch):
        # Only a backup made by this call is removed; the one the first
        # approval made stays as the file's undo.
        import credactor.redactor as redactor

        path = make_file('a.py', f'k = "{_AWS_KEY}"\np = "{_PASSWORD}"\n')
        assert batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], Config()) == (1, 0)
        with open(path + '.bak', 'rb') as fh:
            first = fh.read()
        monkeypatch.setattr(redactor, '_write_atomic', lambda *a, **k: False)
        second = _mk_finding(path, _PASSWORD, line=2)
        assert batch_replace_in_file(path, [second], Config(), skip_backup=True) == (0, 1)
        with open(path + '.bak', 'rb') as fh:
            assert fh.read() == first

    def test_root_that_ends_in_a_separator(self, tmp_path):
        path = tmp_path / 'a.py'
        path.write_text(f'k = "{_AWS_KEY}"\n', encoding='utf-8')
        # The root of the drive the file is on: os.path.abspath(os.sep) gives
        # the current directory's drive, which on Windows may be another one.
        root = tmp_path.anchor
        finding = _mk_finding(str(path), _AWS_KEY)
        assert batch_replace_in_file(str(path), [finding], Config(), root=root) == (1, 0)


class TestLineZeroAtTheSink:
    """PA-05: line 0 means the line is unknown. The sink refuses it itself, so
    a caller that passes it cannot reach the last line through index -1."""

    def test_line_zero_rewrites_nothing(self, make_file):
        path = make_file('app.py', f'first = 1\napi_key = "{_AWS_KEY}"\n')
        with open(path, 'rb') as f:
            before = f.read()
        finding = _mk_finding(path, _AWS_KEY, line=0)
        assert batch_replace_in_file(path, [finding], Config(no_backup=True)) == (0, 1)
        with open(path, 'rb') as f:
            assert f.read() == before


class TestGuardPins:
    """SR-01 and PA-02: each test pins one write-path guard that could once be
    deleted, or quietly weakened, with the whole suite still green (found by
    guard mutation). A test here must fail when its guard is broken, not merely
    run through it."""

    @pytest.mark.skipif(sys.platform == 'win32', reason='fcntl is POSIX only')
    def test_advisory_lock_held_across_read_and_write(self, make_file, monkeypatch):
        # SEC-15: the rewrite takes a non-blocking exclusive flock on the very
        # file it rewrites, and still holds it while reading and while writing.
        # A probe on a second descriptor must find the file locked at both
        # points. This spies on the read by its binary open in the redactor
        # (SR-24 reads the file once, as bytes), so a change to how the file
        # is read must update the spy, not drop the check.
        import fcntl

        import credactor.redactor as redactor

        path = make_file('lock.py', f'api_key = "{_AWS_KEY}"\n')
        target_ino = os.stat(path).st_ino
        real_flock = fcntl.flock
        real_open = open
        real_write = redactor._write_atomic
        calls = []
        held = {}

        def recorder(fd, op):
            calls.append((os.fstat(fd).st_ino, op))
            return real_flock(fd, op)

        def locked_elsewhere():
            with real_open(path, 'rb') as probe:
                try:
                    real_flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return True
                real_flock(probe.fileno(), fcntl.LOCK_UN)
                return False

        def spy_open(file, *args, **kwargs):
            if file == path and (args[:1] == ('rb',) or kwargs.get('mode') == 'rb'):
                held['read'] = locked_elsewhere()
            return real_open(file, *args, **kwargs)

        def spy_write(filepath, data, **kwargs):
            held['write'] = locked_elsewhere()
            return real_write(filepath, data, **kwargs)

        monkeypatch.setattr(fcntl, 'flock', recorder)
        monkeypatch.setattr(redactor, 'open', spy_open, raising=False)
        monkeypatch.setattr(redactor, '_write_atomic', spy_write)
        replaced, failed = batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        )
        assert (replaced, failed) == (1, 0)
        assert calls == [(target_ino, fcntl.LOCK_EX | fcntl.LOCK_NB)]
        assert held == {'read': True, 'write': True}

    @pytest.mark.skipif(sys.platform == 'win32', reason='fcntl is POSIX only')
    def test_lock_contention_proceeds_and_is_logged(self, make_file, monkeypatch, credactor_caplog):
        # SEC-15 is best effort: a held lock does not block the rewrite, but the
        # failure to lock is recorded so it shows under --verbose.
        import fcntl

        def busy(fd, op):
            raise BlockingIOError(errno.EAGAIN, 'Resource temporarily unavailable')

        monkeypatch.setattr(fcntl, 'flock', busy)
        path = make_file('busy.py', f'api_key = "{_AWS_KEY}"\n')
        replaced, failed = batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        )
        assert (replaced, failed) == (1, 0)
        assert any('proceeding unlocked' in r.getMessage() for r in credactor_caplog.records)

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks need admin on Windows')
    def test_final_sweep_refuses_symlink(self, tmp_path, credactor_caplog):
        # The end-of-session sweep publishes with os.replace, which would swap
        # the link node for a regular file. It must refuse and leave the link.
        outside = tmp_path / 'outside'
        outside.mkdir()
        target = outside / 'real.py'
        original = f'token = "{_AWS_KEY}"\n'
        target.write_text(original)
        repo = tmp_path / 'repo'
        repo.mkdir()
        link = repo / 'link.py'
        link.symlink_to(target)
        _final_file_sweep(
            str(link), [_mk_finding(str(link), _AWS_KEY)], set(), Config(no_backup=True)
        )
        assert link.is_symlink()  # the link node was not replaced
        assert target.read_text() == original
        assert any(
            'refusing to sweep symlink' in r.getMessage().lower() for r in credactor_caplog.records
        )

    @pytest.mark.skipif(
        sys.platform == 'win32', reason='Windows does not support Unix-style permission bits'
    )
    @pytest.mark.parametrize('mode', [0o640, 0o4750])
    def test_final_sweep_restores_exact_mode(self, make_file, monkeypatch, mode):
        # The final sweep publishes through mkstemp, which creates files 0600,
        # so it must put the file's own mode back exactly. 0o640 is neither
        # mkstemp's 0600 nor the umask default 0644, so restoring "a sensible
        # default" fails; 0o4750 covers the special bits on this path too.
        content = f'password = "{_AWS_KEY}"\ntoken = "{_PASSWORD}"  # legacy {_AWS_KEY}\n'
        path = make_file('mode.py', content)
        try:
            os.chmod(path, mode)
        except OSError:
            pytest.skip('platform refused the mode')
        if stat.S_IMODE(os.stat(path).st_mode) != mode:
            pytest.skip('filesystem dropped part of the mode')
        findings = [
            _mk_finding(path, _AWS_KEY, 'variable:password', line=1),
            _mk_finding(path, _PASSWORD, 'variable:token', line=2),
        ]
        answers = iter(['y', 'y'])
        monkeypatch.setattr('builtins.input', lambda *a: next(answers))
        unresolved = interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        assert unresolved == 0
        with open(path) as fh:
            # The legacy copy on line 2 is only cleared by the final sweep, so
            # this proves the sweep actually rewrote the file.
            assert _AWS_KEY not in fh.read()
        assert stat.S_IMODE(os.stat(path).st_mode) == mode

    @pytest.mark.skipif(
        sys.platform == 'win32', reason='Windows does not support Unix-style permission bits'
    )
    @pytest.mark.parametrize('mode', [0o4755, 0o2755, 0o1755])
    def test_special_mode_bits_preserved(self, make_file, mode):
        # SEC-22: the rewrite restores the full mode (& 0o7777), not only rwx.
        # One special bit per case, so a platform that refuses one bit (macOS
        # clears setgid when the directory's group is not the user's, and
        # refuses sticky on regular files) skips only that case.
        path = make_file('suid.py', f'api_key = "{_AWS_KEY}"\n')
        try:
            os.chmod(path, mode)
        except OSError:
            pytest.skip('platform refused the bit')
        if stat.S_IMODE(os.stat(path).st_mode) != mode:
            pytest.skip('filesystem dropped the bit')
        replaced, _ = batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        )
        assert replaced == 1
        assert stat.S_IMODE(os.stat(path).st_mode) == mode

    def _bak_fixture(self, tmp_path):
        repo = tmp_path / 'repo'
        repo.mkdir()
        src = repo / 'a.py'
        original = f'api_key = "{_AWS_KEY}"\n'
        src.write_text(original)
        return src, original

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks need admin on Windows')
    def test_planted_bak_symlink_not_followed(self, tmp_path):
        # SEC-09: the backup goes to a fresh temp file that is renamed over
        # <file>.bak, so a pre-planted .bak symlink is replaced, never written
        # through to its target.
        canary = tmp_path / 'canary.txt'
        canary.write_bytes(b'CANARY-DO-NOT-TOUCH\n')
        src, original = self._bak_fixture(tmp_path)
        bak = src.with_name('a.py.bak')
        bak.symlink_to(canary)
        replaced, _ = batch_replace_in_file(str(src), [_mk_finding(str(src), _AWS_KEY)], Config())
        assert replaced == 1
        assert canary.read_bytes() == b'CANARY-DO-NOT-TOUCH\n'
        assert not bak.is_symlink()
        assert bak.read_text() == original

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks need admin on Windows')
    def test_bak_symlink_planted_during_backup_not_followed(self, tmp_path, monkeypatch):
        # SEC-09 exists to close a check-then-copy race: the symlink may appear
        # after any check and just before the copy. Plant it at that moment.
        # A return to islink() plus copy2() onto the .bak fails here.
        canary = tmp_path / 'canary.txt'
        canary.write_bytes(b'CANARY-DO-NOT-TOUCH\n')
        src, original = self._bak_fixture(tmp_path)
        bak = src.with_name('a.py.bak')
        real_copy2 = shutil.copy2

        def racing_copy2(source, dest, *args, **kwargs):
            if not os.path.lexists(bak):
                os.symlink(canary, bak)
            return real_copy2(source, dest, *args, **kwargs)

        monkeypatch.setattr(shutil, 'copy2', racing_copy2)
        replaced, _ = batch_replace_in_file(str(src), [_mk_finding(str(src), _AWS_KEY)], Config())
        assert replaced == 1
        assert canary.read_bytes() == b'CANARY-DO-NOT-TOUCH\n'
        assert not bak.is_symlink()
        assert bak.read_text() == original

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks need admin on Windows')
    def test_bak_symlink_to_directory_not_followed(self, tmp_path):
        # A .bak symlink to a directory must be replaced as a node. shutil.move
        # would instead drop the plaintext backup inside the outside directory.
        outside = tmp_path / 'outside'
        outside.mkdir()
        src, original = self._bak_fixture(tmp_path)
        bak = src.with_name('a.py.bak')
        bak.symlink_to(outside, target_is_directory=True)
        replaced, _ = batch_replace_in_file(str(src), [_mk_finding(str(src), _AWS_KEY)], Config())
        assert replaced == 1
        assert os.listdir(outside) == []
        assert not bak.is_symlink()
        assert bak.read_text() == original

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks need admin on Windows')
    @pytest.mark.parametrize('target_kind', ['file', 'directory'])
    def test_secure_dir_planted_dest_symlink_not_followed(self, tmp_path, target_kind):
        # SEC-09 in the --secure-backup-dir branch. The destination name is
        # predictable (basename plus a hash of the absolute path), and the
        # manual's own example puts the directory under /tmp, so a symlink can
        # be planted there in advance. It must be replaced, never followed.
        src, original = self._bak_fixture(tmp_path)
        backup = tmp_path / 'securebak'
        backup.mkdir()
        digest = hashlib.sha256(os.path.abspath(str(src)).encode('utf-8')).hexdigest()[:12]
        dest = backup / f'a.py.{digest}.bak'
        if target_kind == 'file':
            target = tmp_path / 'canary.txt'
            target.write_bytes(b'CANARY-DO-NOT-TOUCH\n')
            dest.symlink_to(target)
        else:
            target = tmp_path / 'outside'
            target.mkdir()
            dest.symlink_to(target, target_is_directory=True)
        replaced, _ = batch_replace_in_file(
            str(src), [_mk_finding(str(src), _AWS_KEY)], Config(secure_backup_dir=str(backup))
        )
        assert replaced == 1
        if target_kind == 'file':
            assert target.read_bytes() == b'CANARY-DO-NOT-TOUCH\n'
        else:
            assert os.listdir(target) == []
        assert not dest.is_symlink()
        assert dest.read_text() == original

    def test_backup_failure_aborts_before_any_write(self, make_file, monkeypatch, credactor_caplog):
        # S15, narrowed: only the backup step fails. The mkstemp-wide test in
        # TestWritePathSafety also breaks the later write, so it cannot tell
        # whether the abort itself ran.
        path = make_file('abort.py', f'api_key = "{_AWS_KEY}"\n')
        with open(path, 'rb') as fh:
            before = fh.read()
        monkeypatch.setattr('credactor.redactor._create_backup', lambda *a, **k: None)
        replaced, failed = batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=False)
        )
        assert (replaced, failed) == (0, 1)
        with open(path, 'rb') as fh:
            assert fh.read() == before
        assert any('backup failed' in r.getMessage().lower() for r in credactor_caplog.records)

    def test_real_backup_failure_aborts_before_any_write(self, make_file):
        # A real backup failure with no monkeypatching, and one that leaves the
        # write path working: <file>.bak is a non-empty directory, so publishing
        # the backup fails while the rewrite itself would succeed. The backup
        # step must report the failure and the file must be left alone.
        path = make_file('abort2.py', f'api_key = "{_AWS_KEY}"\n')
        with open(path, 'rb') as fh:
            before = fh.read()
        os.mkdir(path + '.bak')
        with open(os.path.join(path + '.bak', 'keep'), 'w') as fh:
            fh.write('x')
        replaced, failed = batch_replace_in_file(path, [_mk_finding(path, _AWS_KEY)], Config())
        assert (replaced, failed) == (0, 1)
        with open(path, 'rb') as fh:
            assert fh.read() == before
        leftovers = [f for f in os.listdir(os.path.dirname(path)) if f.endswith('.credactor.bak')]
        assert leftovers == []

    def test_interactive_backup_failure_not_skipped_later(self, make_file, monkeypatch):
        # Interactive mode backs a file up once, on the first approval that
        # succeeds. If that first backup fails, a later approval to the same
        # file must try the backup again, not rewrite with no backup at all.
        path = make_file('two.py', f'api_key = "{_AWS_KEY}"\npassword = "{_PASSWORD}"\n')
        with open(path, 'rb') as fh:
            before = fh.read()
        findings = [
            _mk_finding(path, _AWS_KEY, line=1),
            _mk_finding(path, _PASSWORD, 'variable:password', line=2),
        ]
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        monkeypatch.setattr('credactor.redactor._create_backup', lambda *a, **k: None)
        unresolved = interactive_review(findings, os.path.dirname(path), Config(no_backup=False))
        assert unresolved == 2
        with open(path, 'rb') as fh:
            assert fh.read() == before

    @pytest.mark.parametrize('publisher', ['batch', 'final_sweep'])
    def test_publication_is_an_atomic_rename(self, make_file, monkeypatch, publisher):
        # PA-02: both write paths publish by renaming a complete temp file, made
        # in the target's own directory, over the target. At that moment the
        # target still holds its original bytes and the temp file the whole new
        # content, so a run that dies at any point leaves the old file or the
        # new one, never a partial mix. (That is process death, not power loss:
        # nothing is fsynced.) A copy-based or in-place publish never makes this
        # rename.
        path = make_file('pub.py', f'api_key = "{_AWS_KEY}"\n')
        with open(path, 'rb') as fh:
            original = fh.read()
        real_replace = os.replace
        seen = []

        def spy(src, dst, *args, **kwargs):
            if os.path.abspath(dst) == os.path.abspath(path):
                with open(dst, 'rb') as fh:
                    target_now = fh.read()
                with open(src, 'rb') as fh:
                    temp_now = fh.read()
                seen.append((os.path.dirname(os.path.abspath(src)), target_now, temp_now))
            return real_replace(src, dst, *args, **kwargs)

        monkeypatch.setattr(os, 'replace', spy)
        finding = _mk_finding(path, _AWS_KEY)
        if publisher == 'batch':
            replaced, failed = batch_replace_in_file(path, [finding], Config(no_backup=True))
            assert (replaced, failed) == (1, 0)
        else:
            _final_file_sweep(path, [finding], set(), Config(no_backup=True))
        with open(path, 'rb') as fh:
            final = fh.read()
        assert _AWS_KEY.encode() not in final
        assert len(seen) == 1
        temp_dir, target_at_publish, temp_at_publish = seen[0]
        assert temp_dir == os.path.dirname(os.path.abspath(path))  # same filesystem
        assert target_at_publish == original
        assert temp_at_publish == final

    def test_failed_publication_leaves_original_intact(self, make_file, monkeypatch):
        # PA-02: if the final rename fails, the original stays byte-identical,
        # the temp file is cleaned up, and the finding counts as unresolved.
        path = make_file('pubfail.py', f'api_key = "{_AWS_KEY}"\n')
        with open(path, 'rb') as fh:
            original = fh.read()
        real_replace = os.replace

        def failing(src, dst, *args, **kwargs):
            if os.path.abspath(dst) == os.path.abspath(path):
                raise OSError('simulated publish failure')
            return real_replace(src, dst, *args, **kwargs)

        monkeypatch.setattr(os, 'replace', failing)
        replaced, failed = batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        )
        assert (replaced, failed) == (0, 1)
        with open(path, 'rb') as fh:
            assert fh.read() == original
        leftovers = [f for f in os.listdir(os.path.dirname(path)) if f.endswith('.credactor.tmp')]
        assert leftovers == []

    def test_temp_creation_failure_does_not_write_in_place(self, make_file, monkeypatch):
        # PA-02: when the temp file cannot be created (for example a writable
        # file in a read-only directory), the rewrite must fail closed rather
        # than fall back to rewriting the target in place. With no_backup, the
        # publish step is the only caller of mkstemp, so this injection is
        # precise.
        path = make_file('notemp.py', f'api_key = "{_AWS_KEY}"\n')
        with open(path, 'rb') as fh:
            original = fh.read()

        def no_temp(*args, **kwargs):
            raise OSError(errno.EACCES, 'simulated read-only directory')

        monkeypatch.setattr(tempfile, 'mkstemp', no_temp)
        replaced, failed = batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(no_backup=True)
        )
        assert (replaced, failed) == (0, 1)
        with open(path, 'rb') as fh:
            assert fh.read() == original

    @pytest.mark.parametrize(
        'stdout_is_tty', [True, False], ids=['stdout_tty', 'stdout_redirected']
    )
    def test_interactive_prompt_masks_every_value(
        self, make_file, monkeypatch, capsys, stdout_is_tty
    ):
        # PA-02: every prompt shows only the masked value, never the secret, on
        # either stream. The findings carry realistic raw and value_preview
        # fields (both hold the plaintext), and the fake input echoes its prompt
        # the way the real input() does, so a leak through any of them fails.
        text = f'api_key = "{_AWS_KEY}"\npassword = "{_PASSWORD}"\n'
        path = make_file('prompt.py', text)
        findings = []
        for line, (value, ftype) in enumerate(
            [(_AWS_KEY, 'variable:api_key'), (_PASSWORD, 'variable:password')], start=1
        ):
            f = _mk_finding(path, value, ftype, line=line)
            f['raw'] = text.splitlines()[line - 1]
            f['value_preview'] = preview(value)
            findings.append(f)

        def fake_input(prompt=''):
            print(prompt, end='')
            return 'n'

        monkeypatch.setattr('builtins.input', fake_input)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: stdout_is_tty)
        interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        captured = capsys.readouterr()
        both = captured.out + captured.err
        prompt_stream = captured.out if stdout_is_tty else captured.err
        assert '\x1b' not in both
        assert not [ln for ln in both.split('\n') if ln.lstrip().startswith('::') or '##[' in ln]
        for value in (_AWS_KEY, _PASSWORD):
            assert value not in both
            assert f'  Value    : {value[:4]}[REDACTED]\n' in prompt_stream

    @pytest.mark.parametrize(
        'stdout_is_tty', [True, False], ids=['stdout_tty', 'stdout_redirected']
    )
    def test_interactive_prompt_masks_a_secret_in_the_type(
        self, make_file, monkeypatch, capsys, stdout_is_tty
    ):
        # PA-04: an ingested type carries a report-controlled label, which can
        # hold a secret, this finding's or another one's.
        path = make_file('labels.py', f'api_key = "{_AWS_KEY}"\npassword = "{_PASSWORD}"\n')
        findings = [
            _mk_finding(path, _AWS_KEY, f'external:gitleaks:{_PASSWORD}', line=1),
            _mk_finding(path, _PASSWORD, f'external:gitleaks:rule-{_AWS_KEY}', line=2),
        ]
        monkeypatch.setattr('builtins.input', lambda *a: 'n')
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: stdout_is_tty)
        interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        captured = capsys.readouterr()
        both = captured.out + captured.err
        prompt_stream = captured.out if stdout_is_tty else captured.err
        assert '\x1b' not in both
        assert not [ln for ln in both.split('\n') if ln.lstrip().startswith('::') or '##[' in ln]
        for value in (_AWS_KEY, _PASSWORD):
            assert value not in both
        assert f'  Type     : external:gitleaks:{_PASSWORD[:4]}[REDACTED]\n' in prompt_stream
        assert f'  Type     : external:gitleaks:rule-{_AWS_KEY[:4]}[REDACTED]\n' in prompt_stream

    @pytest.mark.skipif(sys.platform == 'win32', reason='Windows file names cannot hold these')
    @pytest.mark.parametrize(
        'stdout_is_tty', [True, False], ids=['stdout_tty', 'stdout_redirected']
    )
    def test_interactive_prompt_sanitizes_paths(self, tmp_path, monkeypatch, capsys, stdout_is_tty):
        # SR-06: the prompt prints the path; a name can carry a line break and
        # a CI workflow command.
        path = tmp_path / 'x\n::error::y ##[warning]z.py'
        path.write_text(f'api_key = "{_AWS_KEY}"\n', encoding='utf-8')
        monkeypatch.setattr('builtins.input', lambda *a: 'n')
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: stdout_is_tty)
        interactive_review(
            [_mk_finding(str(path), _AWS_KEY)], str(tmp_path), Config(no_backup=True)
        )
        captured = capsys.readouterr()
        both = captured.out + captured.err
        prompt_stream = captured.out if stdout_is_tty else captured.err
        assert _AWS_KEY not in both
        assert '\x1b' not in both
        assert not [ln for ln in both.split('\n') if ln.lstrip().startswith('::') or '##[' in ln]
        assert '  [1/1]  x?::error::y #?[warning]z.py  --  line 1\n' in prompt_stream

    @pytest.mark.parametrize(
        'stdout_is_tty', [True, False], ids=['stdout_tty', 'stdout_redirected']
    )
    def test_interactive_prompt_masks_a_secret_in_the_path(
        self, tmp_path, monkeypatch, capsys, stdout_is_tty
    ):
        # SR-07: a secret in a file or directory name is masked in the prompt.
        path = tmp_path / _AWS_KEY / 'app.py'
        path.parent.mkdir()
        path.write_text(f'password = "{_PASSWORD}"\n', encoding='utf-8')
        findings = [
            _mk_finding(str(path), _PASSWORD, 'variable:password'),
            _mk_finding(str(tmp_path / 'other.py'), _AWS_KEY),
        ]
        monkeypatch.setattr('builtins.input', lambda *a: 'n')
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: stdout_is_tty)
        interactive_review(findings, str(tmp_path), Config(no_backup=True))
        captured = capsys.readouterr()
        both = captured.out + captured.err
        prompt_stream = captured.out if stdout_is_tty else captured.err
        assert _AWS_KEY not in both
        assert _PASSWORD not in both
        assert '\x1b' not in both
        assert not [ln for ln in both.split('\n') if ln.lstrip().startswith('::') or '##[' in ln]
        assert f'  [1/2]  {os.path.join("AKIA[REDACTED]", "app.py")}  --  line 1\n' in prompt_stream

    @pytest.mark.skipif(sys.platform == 'win32', reason='Windows file names cannot hold ESC')
    @pytest.mark.parametrize(
        'stdout_is_tty', [True, False], ids=['stdout_tty', 'stdout_redirected']
    )
    def test_interactive_prompt_masks_a_value_split_by_an_escape(
        self, tmp_path, monkeypatch, capsys, stdout_is_tty
    ):
        # The escape is removed for display, which joins the two halves.
        path = tmp_path / (_AWS_KEY[:8] + '\x1b[0m' + _AWS_KEY[8:] + '.py')
        path.write_text(f'password = "{_PASSWORD}"\n', encoding='utf-8')
        findings = [
            _mk_finding(str(path), _PASSWORD, 'variable:password'),
            _mk_finding(str(tmp_path / 'other.py'), _AWS_KEY),
        ]
        monkeypatch.setattr('builtins.input', lambda *a: 'n')
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: stdout_is_tty)
        interactive_review(findings, str(tmp_path), Config(no_backup=True))
        captured = capsys.readouterr()
        both = captured.out + captured.err
        prompt_stream = captured.out if stdout_is_tty else captured.err
        assert _AWS_KEY not in both
        assert _PASSWORD not in both
        assert '\x1b' not in both
        assert not [ln for ln in both.split('\n') if ln.lstrip().startswith('::') or '##[' in ln]
        assert '  [1/2]  AKIA[REDACTED].py  --  line 1\n' in prompt_stream

    def test_nothing_under_git_is_rewritten_even_unmarked(self, tmp_path):
        # SR-16, for library callers that pass a finding in without the ingest
        # step's mark.
        path = tmp_path / '.git' / 'config'
        path.parent.mkdir()
        path.write_text(f'k = "{_AWS_KEY}"\n', encoding='utf-8')
        before = path.read_bytes()
        finding = _mk_finding(str(path), _AWS_KEY)
        assert fix_all([finding], str(tmp_path), Config(no_backup=True)) == 1
        assert path.read_bytes() == before
        replaced, failed = batch_replace_in_file(str(path), [finding], Config(no_backup=True))
        assert (replaced, failed) == (0, 1)
        assert path.read_bytes() == before

    def test_refused_finding_is_not_written_by_fix_all(self, make_file):
        path = make_file('b.py', f'k = "{_AWS_KEY}"\n')
        finding = _mk_finding(path, _AWS_KEY)
        finding['refuse_reason'] = 'the path is inside .git'
        assert fix_all([finding], os.path.dirname(path), Config(no_backup=True)) == 1
        with open(path, encoding='utf-8') as f:
            assert _AWS_KEY in f.read()

    def test_refused_finding_is_shown_but_not_prompted(self, make_file, monkeypatch, capsys):
        path = make_file('a.py', f'k = "{_AWS_KEY}"\n')
        finding = _mk_finding(path, _AWS_KEY)
        finding['refuse_reason'] = 'the path is inside .git'
        monkeypatch.setattr('builtins.input', lambda *a: pytest.fail('prompted'))
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        assert interactive_review([finding], os.path.dirname(path), Config(no_backup=True)) == 1
        out = capsys.readouterr().out
        assert '-- Not rewritten: the path is inside .git.' in out
        assert '1 skipped' in out
        with open(path, encoding='utf-8') as f:
            assert _AWS_KEY in f.read()

    def test_interactive_prompt_strips_terminal_escapes(self, make_file, monkeypatch, capsys):
        # The prompt sanitizes what it prints. The visible prefix of a masked
        # value is four characters, which is enough for a complete escape
        # sequence such as ESC[2J (clear screen), and the type can carry
        # report-controlled text.
        value = '\x1b[2J' + 'Zq8vN3pL6tR1'
        path = make_file('esc.xml', f'<add key="Password" value="{value}" />\n')
        finding = _mk_finding(path, value, 'xml-attr:\x1b[31mPassword')
        monkeypatch.setattr('builtins.input', lambda *a: 'n')
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        interactive_review([finding], os.path.dirname(path), Config(no_backup=True))
        assert '\x1b' not in capsys.readouterr().out


class TestMaskModeRedactor:
    @staticmethod
    def _h(text: str) -> str:
        return hashlib.sha256(text.encode('utf-8')).hexdigest()[:16]

    def _gh_token(self) -> tuple[str, str, str]:
        head = 'ghp_'
        tail = 'Ue4Io'
        val = head + 'x9Kq2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2' + tail
        return val, head, tail[-4:]

    def test_quoted_assignment_keeps_quotes_w1(self, make_file):
        val, _, _ = self._gh_token()
        expected_mask, _ = partial_mask(val, 4, 4)
        assert expected_mask is not None
        path = make_file('app.py', f'token = "{val}"\n')
        cfg = Config(replace_mode='mask', no_backup=True)
        replaced, failed = batch_replace_in_file(path, scan_file(path, config=cfg), cfg)
        assert (replaced, failed) == (1, 0)
        line = Path(path).read_text(encoding='utf-8')
        has_prefix = line.startswith('token = "')
        has_suffix = line.endswith('"\n')
        assert has_prefix and has_suffix, 'quotes not preserved'
        written = line.split('"', 2)[1]
        assert self._h(written) == self._h(expected_mask)

    @pytest.mark.parametrize(
        'filename,line_fmt',
        [
            ('app.env', 'TOKEN={v}\n'),
            ('cfg.yaml', 'token: {v}\n'),
            ('run.sh', 'TOKEN={v}\n'),
            ('cfg.properties', 'token={v}\n'),
        ],
        ids=['env', 'yaml', 'sh', 'properties'],
    )
    def test_unquoted_values_w2(self, make_file, filename, line_fmt):
        val, _, _ = self._gh_token()
        expected_mask, _ = partial_mask(val, 4, 4)
        assert expected_mask is not None
        path = make_file(filename, line_fmt.format(v=val))
        cfg = Config(replace_mode='mask', no_backup=True)
        replaced, failed = batch_replace_in_file(path, scan_file(path, config=cfg), cfg)
        assert (replaced, failed) == (1, 0)
        actual = Path(path).read_text(encoding='utf-8')
        expected_line = line_fmt.format(v=expected_mask)
        assert len(actual) == len(expected_line)
        assert self._h(actual) == self._h(expected_line)

    def test_embedded_and_prefixed_literals_w4(self, make_file):
        val, _, _ = self._gh_token()
        expected_mask, _ = partial_mask(val, 4, 4)
        assert expected_mask is not None
        content = (
            f'auth = "Bearer {val}"\ndoc = """{val}"""\nraw_b = b\'{val}\'\nfmt_s = f"{val}"\n'
        )
        path = make_file('forms.py', content)
        cfg = Config(replace_mode='mask', no_backup=True)
        findings = scan_file(path, config=cfg)
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert replaced >= 1 and failed == 0
        out = Path(path).read_text(encoding='utf-8')
        has_val = val in out
        assert not has_val, 'secret survived redaction'
        expected_out = (
            f'auth = "Bearer {expected_mask}"\n'
            f'doc = """{expected_mask}"""\n'
            f"raw_b = b'{expected_mask}'\n"
            f'fmt_s = f"{expected_mask}"\n'
        )
        assert self._h(out) == self._h(expected_out)

    def test_sweep_writes_same_mask_for_copy_w5(self, make_file):
        val, _, _ = self._gh_token()
        expected_mask, _ = partial_mask(val, 4, 4)
        assert expected_mask is not None
        path = make_file('dup.py', f'first = "{val}"\n# copy: {val}\n')
        cfg = Config(replace_mode='mask', no_backup=True)
        replaced, failed = batch_replace_in_file(path, [_mk_finding(path, val, line=1)], cfg)
        assert (replaced, failed) == (1, 0)
        out_lines = Path(path).read_text(encoding='utf-8').splitlines()
        assert self._h(out_lines[0]) == self._h(f'first = "{expected_mask}"')
        assert self._h(out_lines[1]) == self._h(f'# copy: {expected_mask}')

    def test_sweep_does_not_cut_into_a_mask(self, make_file):
        # A finding of 4 characters equal to the tail of another value's mask:
        # the dots count as a word boundary, so the sweep would replace the
        # mask tail with the sentinel and the next run would rewrite it again.
        val = 'Zq8Wm3Nx7Kp2' + 'Lr5Tv1Yb4HjK'
        short = val[-4:]
        expected_mask, _ = partial_mask(val, 4, 4)
        assert expected_mask is not None and expected_mask.endswith(short)
        path = make_file('clash.py', f'a = "{val}"\nb = "{short}"\n')
        cfg = Config(replace_mode='mask', no_backup=True, min_value_length=4)
        findings = [_mk_finding(path, val, line=1), _mk_finding(path, short, line=2)]
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (2, 0)
        out = Path(path).read_text(encoding='utf-8')
        expected = f'a = "{expected_mask}"\nb = "REDACTED_BY_CREDACTOR"\n'
        assert self._h(out) == self._h(expected)
        again, _ = batch_replace_in_file(path, scan_file(path, config=cfg), cfg)
        assert again == 0
        assert self._h(Path(path).read_text(encoding='utf-8')) == self._h(expected)

    def test_sweep_still_clears_a_long_copy_next_to_dots(self, make_file):
        # The mask-span skip must not spare a real copy that happens to sit
        # next to four dots in the original text.
        val, _, _ = self._gh_token()
        expected_mask, _ = partial_mask(val, 4, 4)
        assert expected_mask is not None
        path = make_file('dots.py', f'first = "{val}"\n# log: {val}....\n')
        cfg = Config(replace_mode='mask', no_backup=True)
        replaced, failed = batch_replace_in_file(path, [_mk_finding(path, val, line=1)], cfg)
        assert (replaced, failed) == (1, 0)
        out = Path(path).read_text(encoding='utf-8')
        assert val not in out, 'copy next to dots survived the sweep'
        assert self._h(out.splitlines()[1]) == self._h(f'# log: {expected_mask}....')

    def test_unmaskable_and_copy_both_get_sentinel_w6(self, make_file):
        short_pw = 'x9K#p!'
        path = make_file('pw.py', f'password = "{short_pw}"\n# copy: {short_pw}\n')
        cfg = Config(replace_mode='mask', no_backup=True)
        replaced, failed = batch_replace_in_file(
            path, [_mk_finding(path, short_pw, 'variable:password', line=1)], cfg
        )
        assert (replaced, failed) == (1, 0)
        out_text = Path(path).read_text(encoding='utf-8')
        expected_text = 'password = "REDACTED_BY_CREDACTOR"\n# copy: REDACTED_BY_CREDACTOR\n'
        assert len(out_text) == len(expected_text)
        assert self._h(out_text) == self._h(expected_text)
        assert (cfg.mask_masked, cfg.mask_fallback) == (0, 1)

    def test_interactive_approve_and_skip_and_no_leak_w11_l9(
        self, make_file, monkeypatch, capsys, credactor_caplog
    ):
        val1, _, tail1 = self._gh_token()
        tail2 = 'Kl12'
        val2 = 'sk_' + 'live_' + 'Ab12Cd34Ef56Gh78Ij90' + tail2
        expected_mask1, _ = partial_mask(val1, 2, 3)
        assert expected_mask1 is not None
        path = make_file('rev.py', f'a = "{val1}"\nb = "{val2}"\n')
        findings = [_mk_finding(path, val1, line=1), _mk_finding(path, val2, line=2)]
        cfg = Config(replace_mode='mask', mask_keep_start=2, mask_keep_end=3, no_backup=True)
        answers = iter(['y', 'n'])
        monkeypatch.setattr('builtins.input', lambda *_a: next(answers))
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        unresolved = interactive_review(findings, os.path.dirname(path), cfg)
        assert unresolved == 1
        out = capsys.readouterr()
        assert ('a partial mask (up to 2 leading and 3 trailing characters kept)') in out.out
        assert 'Mask mode: 1 masked, 0 replaced with REDACTED_BY_CREDACTOR' in out.out
        assert 'Masked values still show part of each secret.' in out.out
        # L9: neither kept tail nor mask ever appears in terminal output or logs.
        log_text = '\n'.join(r.getMessage() for r in credactor_caplog.records)
        for text in (out.out, out.err, log_text):
            leaked_t1 = tail1 in text
            leaked_t2 = tail2 in text
            leaked_fill = MASK_FILL in text
            assert not leaked_t1, 'kept tail 1 leaked'
            assert not leaked_t2, 'kept tail 2 leaked'
            assert not leaked_fill, 'mask filler leaked'
        lines = Path(path).read_text(encoding='utf-8').splitlines()
        assert self._h(lines[0]) == self._h(f'a = "{expected_mask1}"')
        assert self._h(lines[1]) == self._h(f'b = "{val2}"')

    def test_utf16_and_crlf_preserved_w12(self, tmp_path):
        val, _, _ = self._gh_token()
        expected_mask, _ = partial_mask(val, 4, 4)
        assert expected_mask is not None
        p = tmp_path / 'u16.py'
        raw_in = b'\xff\xfe' + f'# note\r\ntoken = "{val}"\r\nafter = 1\r\n'.encode('utf-16-le')
        p.write_bytes(raw_in)
        cfg = Config(replace_mode='mask', no_backup=True)
        findings = scan_file(str(p), config=cfg)
        assert len(findings) == 1
        replaced, failed = batch_replace_in_file(str(p), findings, cfg)
        assert (replaced, failed) == (1, 0)
        raw_out = p.read_bytes()
        expected_bytes = b'\xff\xfe' + (
            f'# note\r\ntoken = "{expected_mask}"\r\nafter = 1\r\n'.encode('utf-16-le')
        )
        assert len(raw_out) == len(expected_bytes)
        assert hashlib.sha256(raw_out).hexdigest() == hashlib.sha256(expected_bytes).hexdigest()

    def test_summary_counters_and_verbose_debug_l4_l9_w15_x3(
        self, make_file, capsys, credactor_caplog
    ):
        val, _, tail = self._gh_token()
        conn = 'postgres' + '://admin:' + 'S3cr3tPa55' + '@db.example.com:5432/app'
        id_secret = 'client987654' + ':' + 's3cr3t112233445566'
        missing_val = 'x9Kq2Lm8' + 'Rt4Wv6Yb1Nc3Pd5F'
        refused_val = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = make_file(
            'mix.py',
            f'a = "{val}"\n'
            f'# copy of a: {val}\n'
            f'dsn = "{conn}"\n'
            f'pair = "{id_secret}"\n'
            'other = 1\n'
            f'ref = "{refused_val}"\n',
        )
        refused_finding = _mk_finding(path, refused_val, line=6)
        refused_finding['refuse_reason'] = 'blocked for test'
        findings = [
            _mk_finding(path, val, line=1),
            _mk_finding(path, conn, 'pattern:connection string', line=3),
            _mk_finding(path, id_secret, 'external:gitleaks:pair', line=4),
            _mk_finding(path, missing_val, line=5),
            refused_finding,
        ]
        cfg = Config(replace_mode='mask', no_backup=True, verbose=True)
        unresolved = fix_all(findings, os.path.dirname(path), cfg)
        assert unresolved == 2
        assert (cfg.mask_masked, cfg.mask_fallback) == (1, 2)
        out = capsys.readouterr()
        assert (
            'Mask mode: 1 masked, 2 replaced with REDACTED_BY_CREDACTOR '
            '(not maskable; see --verbose).'
        ) in out.out
        log_text = '\n'.join(r.getMessage() for r in credactor_caplog.records)
        assert 'mask not applied (not a plain token); sentinel used' in log_text
        leaked_out = tail in out.out
        leaked_log = tail in log_text
        leaked_conn = conn in log_text
        leaked_pair = id_secret in log_text
        assert not leaked_out, 'kept tail leaked to stdout'
        assert not leaked_log, 'kept tail leaked to log'
        assert not leaked_conn, 'connection string leaked to log'
        assert not leaked_pair, 'id:secret leaked to log'
        # X3 / L4: compound values got sentinel.
        lines = Path(path).read_text(encoding='utf-8').splitlines()
        assert lines[2] == 'dsn = "REDACTED_BY_CREDACTOR"'
        assert lines[3] == 'pair = "REDACTED_BY_CREDACTOR"'

    def test_failed_write_does_not_count_toward_mask_summary_w15(self, make_file, monkeypatch):
        import credactor.redactor as redactor

        val, _, _ = self._gh_token()
        path = make_file('fail.py', f'a = "{val}"\n')
        cfg = Config(replace_mode='mask', no_backup=True)
        monkeypatch.setattr(redactor, '_write_atomic', lambda *_a, **_kw: False)
        replaced, failed = batch_replace_in_file(path, [_mk_finding(path, val, line=1)], cfg)
        assert (replaced, failed) == (0, 1)
        assert (cfg.mask_masked, cfg.mask_fallback) == (0, 0)

    def test_lowered_config_thresholds_do_not_bypass_mask_rules_l7(self, make_file):
        short_5 = 'q9W2x'
        path = make_file('low.py', f'password = "{short_5}"\n')
        cfg = Config(
            replace_mode='mask',
            entropy_threshold=0.0,
            min_value_length=4,
            no_backup=True,
        )
        findings = scan_file(path, config=cfg)
        assert len(findings) == 1
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)
        actual_text = Path(path).read_text(encoding='utf-8')
        expected_text = 'password = "REDACTED_BY_CREDACTOR"\n'
        assert len(actual_text) == len(expected_text)
        assert self._h(actual_text) == self._h(expected_text)
        assert (cfg.mask_masked, cfg.mask_fallback) == (0, 1)

    def test_mask_summary_points_to_verbose_for_fallback_reasons(self, make_file, capsys):
        val, _, _ = self._gh_token()
        pw = 'S3cr3t' + 'P4ssW0rd'
        conn = f'postgres://admin:{pw}@db.internal:5432/prod'
        path = make_file('summary.py', f'a = "{val}"\ndsn = "{conn}"\n')
        findings = [
            _mk_finding(path, val, line=1),
            _mk_finding(path, conn, 'pattern:connection string', line=2),
        ]
        cfg = Config(replace_mode='mask', no_backup=True)
        unresolved = fix_all(findings, os.path.dirname(path), cfg)
        assert unresolved == 0
        out = capsys.readouterr()
        assert (
            'Mask mode: 1 masked, 1 replaced with REDACTED_BY_CREDACTOR '
            '(not maskable; see --verbose).'
        ) in out.out
        assert '(short or not a plain token)' not in out.out

    @pytest.mark.parametrize(
        'case_id,url',
        [
            (
                'slack_services',
                'hooks.slack.com/services/' + 'T0A1B2C3D/B4E5F6G7H/' + 'kL8mN9pQ0rS1tU2vW3xY4zZ9',
            ),
            (
                'slack_workflows',
                'hooks.slack.com/workflows/'
                + 'T0A1B2C3D/A9B8C7D6E/'
                + '123456789012345678/'
                + 'mN2pQ4rS6tU8vW0xY2zA7kJ3',
            ),
            (
                'slack_triggers',
                'hooks.slack.com/triggers/' + 'T0A1B2C3D/9876543210/' + 'qR3sT5uV7wX9yZ1aB3cD8mP6',
            ),
            (
                'discord_default',
                'discord.com/api/webhooks/'
                + '123456789012345678/'
                + 'aB1cD2eF3gH4iJ5kL6mN' * 3
                + '7qW9',
            ),
            (
                'discord_v10',
                'discord.com/api/v10/webhooks/'
                + '123456789012345678/'
                + 'cD2eF3gH4iJ5kL6mN7pQ' * 3
                + '8xR2',
            ),
            (
                'discordapp',
                'discordapp.com/api/webhooks/'
                + '123456789012345678/'
                + 'eF3gH4iJ5kL6mN7pQ8rS' * 3
                + '9vK4',
            ),
            (
                'discord_ptb',
                'ptb.discord.com/api/webhooks/'
                + '123456789012345678/'
                + 'gH4iJ5kL6mN7pQ8rS9tU' * 3
                + '5nM6',
            ),
            (
                'discord_canary',
                'canary.discord.com/api/webhooks/'
                + '123456789012345678/'
                + 'iJ5kL6mN7pQ8rS9tU0vW' * 3
                + '3bH8',
            ),
        ],
        ids=[
            'slack_services',
            'slack_workflows',
            'slack_triggers',
            'discord_default',
            'discord_v10',
            'discordapp',
            'discord_ptb',
            'discord_canary',
        ],
    )
    def test_schemeless_webhook_urls_use_sentinel_and_sweep_clean(self, make_file, case_id, url):
        tail = url[-4:]
        path = make_file('hooks.py', f'hook = "{url}"\n# copy: {url}\n')
        cfg = Config(replace_mode='mask', no_backup=True)
        findings = scan_file(path, config=cfg)
        line_one = [f for f in findings if f['line'] == 1]
        assert len(line_one) == 1, f'{case_id}: expected 1 finding on line 1'
        assert line_one[0]['full_value'] == url
        # Passing only line 1 exercises both primary replacement and stray-copy sweep.
        replaced, failed = batch_replace_in_file(path, line_one, cfg)
        assert (replaced, failed) == (1, 0)
        assert (cfg.mask_masked, cfg.mask_fallback) == (0, 1)
        out = Path(path).read_text(encoding='utf-8')
        assert out == 'hook = "REDACTED_BY_CREDACTOR"\n# copy: REDACTED_BY_CREDACTOR\n'
        assert tail not in out, f'{case_id}: webhook tail leaked'
        assert MASK_FILL not in out, f'{case_id}: partial mask written for webhook'
        assert scan_file(path, config=cfg) == [], f'{case_id}: redacted file did not re-scan clean'

    @pytest.mark.parametrize(
        'case_id,filename,line_fmt,token',
        [
            (
                'base64_slash_plus_eq',
                'b64.py',
                'secret_token = "{v}"\n',
                'Qm9z' + '+7Kp/2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2U' + 'Iw8aBbC==',
            ),
            (
                'azure_storage_key',
                'azure.env',
                'AZURE_CONN=DefaultEndpointsProtocol=https;AccountKey={v}\n',
                'Ab12'
                + '+Cd3/Ef45Gh67+Ij89/Kl01Mn23+Op45/Qr67St89'
                + '+Uv01/Wx23Yz45+Ab67/Cd89Ef01+Gh23/Ij4'
                + 'Lm8N'
                + '==',
            ),
            (
                'sendgrid',
                'sg.py',
                'key = "{v}"\n',
                'SG.'
                + 'aB1cD2eF3gH4iJ5kL6mN7o'
                + '.'
                + 'pQ8rS9tU0vW1xY2zA3bC4dE5fG6hI7jK8lM9nO0qR1s',
            ),
            (
                'vault',
                'vault.py',
                'token = "{v}"\n',
                'hvs.' + 'aB1cD2eF3gH4iJ5kL6' * 5,
            ),
            (
                'terraform_cloud',
                'tf.py',
                'token = "{v}"\n',
                'AbCd1234EfGh56' + '.atlasv1.' + 'aB1cD2eF3g' * 6,
            ),
            (
                'stripe_webhook_secret',
                'stripe.py',
                'secret = "{v}"\n',
                'whsec_' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV',
            ),
        ],
        ids=[
            'base64_slash_plus_eq',
            'azure_storage_key',
            'sendgrid',
            'vault',
            'terraform_cloud',
            'stripe_webhook_secret',
        ],
    )
    def test_maskable_tokens_still_mask_normally(
        self, make_file, case_id, filename, line_fmt, token
    ):
        expected_mask, reason = partial_mask(token, 4, 4)
        assert reason == '' and expected_mask is not None
        path = make_file(filename, line_fmt.format(v=token))
        cfg = Config(replace_mode='mask', no_backup=True)
        findings = scan_file(path, config=cfg)
        assert len(findings) == 1, f'{case_id}: expected 1 finding'
        assert findings[0]['full_value'] == token
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)
        assert (cfg.mask_masked, cfg.mask_fallback) == (1, 0)
        out = Path(path).read_text(encoding='utf-8')
        expected_out = line_fmt.format(v=expected_mask)
        assert self._h(out) == self._h(expected_out), f'{case_id}: unexpected masked output'
        assert 'REDACTED_BY_CREDACTOR' not in out
        assert scan_file(path, config=cfg) == [], f'{case_id}: masked file did not re-scan clean'


_VENDOR_ENV_CASES: dict[str, tuple[str, str]] = {
    'openai': ('OPENAI_API_KEY', 'sk-proj-' + 'aB1cD2eF3gH4iJ5kL6mN_' * 2 + 'xy'),
    'anthropic': ('ANTHROPIC_API_KEY', 'sk-ant-api03-' + 'aB1c_' * 18 + 'xyzAA'),
    'huggingface': ('HF_TOKEN', 'hf_' + 'AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh'),
    'groq': ('GROQ_API_KEY', 'gsk_' + 'aB1c' * 13),
    'atlassian': ('ATLASSIAN_API_TOKEN', 'ATATT3' + 'aB1c_=' * 31),
    'dockerhub': ('DOCKERHUB_TOKEN', 'dckr_pat_' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9'),
    'digitalocean': ('DIGITALOCEAN_TOKEN', 'dop_v1_' + 'a1b2c3d4' * 8),
    'azure_ad': ('AZURE_CLIENT_SECRET', 'abc8Q~' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456'),
    'vercel': ('VERCEL_TOKEN', 'vcp_' + 'aB1cD2eF' * 7),
    'cloudflare': ('CLOUDFLARE_API_TOKEN', 'cfut_' + 'Ab12' * 10 + 'a1b2c3d4'),
    'databricks': ('DATABRICKS_TOKEN', 'dapi' + '0123456789abcdef' * 2),
    'vault': ('VAULT_TOKEN', 'hvs.' + 'aB1cD2eF3gH4iJ5kL6' * 5),
    'terraform': ('TFE_TOKEN', 'AbCd1234EfGh56.atlasv1.' + 'aB1cD2eF3g' * 6),
    'slack_webhook': (
        'SLACK_WEBHOOK_URL',
        'hooks.slack.com/services/' + 'T12345678/B12345678/' + 'AbCdEfGhIjKlMnOpQrStUvWx',
    ),
    'discord_webhook': (
        'DISCORD_WEBHOOK_URL',
        'discord.com/api/v10/webhooks/' + '123456789012345678/' + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
    ),
    'telegram': ('TELEGRAM_BOT_TOKEN', '123456789:AA' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVw'),
    'sendgrid': (
        'SENDGRID_API_KEY',
        'SG.' + 'aB1cD2eF3gH4iJ5kL6mN7o' + '.' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ1234567',
    ),
    'twilio': ('TWILIO_API_KEY', 'SK' + '0123456789abcdef' * 2),
    'stripe_webhook': ('STRIPE_WEBHOOK_SECRET', 'whsec_' + 'aB1cD2eF' * 4),
    'square': ('SQUARE_ACCESS_TOKEN', 'sq0atp-' + 'aB1cD2eF3gH4iJ5kL6mN7o'),
    'shopify': ('SHOPIFY_ACCESS_TOKEN', 'shpat_' + 'a1b2c3d4' * 4),
    'sentry': ('SENTRY_AUTH_TOKEN', 'sntryu_' + 'a1b2c3d4' * 8),
    'newrelic': ('NEW_RELIC_API_KEY', 'NRAK-' + 'A1b2C3d4E' * 3),
    'grafana': ('GRAFANA_TOKEN', 'glsa_' + 'aB1cD2eF' * 4 + '_1234abcd'),
    'postman': ('POSTMAN_API_KEY', 'PMAK-' + 'a1b2c3d4' * 3 + '-' + '0123456789abcdef' * 2 + '01'),
    'notion': ('NOTION_TOKEN', 'ntn_' + '12345678901' + 'aB1cD' * 7),
    'google_oauth': ('GOOGLE_CLIENT_SECRET', 'GOCSPX-' + 'aB1cD2eF3gH4iJ5kL6mN7oP8'),
}


class TestVendorEnvNames:
    @pytest.mark.parametrize('case_id', list(_VENDOR_ENV_CASES), ids=list(_VENDOR_ENV_CASES))
    def test_vendor_env_mode_writes_vendor_var_name(self, make_file, case_id):
        env_name, token = _VENDOR_ENV_CASES[case_id]
        path = make_file('app.py', f'x = "{token}"\n')
        cfg = Config(replace_mode='env', no_backup=True)
        findings = scan_file(path, config=cfg)
        assert len(findings) == 1, f'{case_id}: expected 1 finding'
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)
        actual = Path(path).read_text(encoding='utf-8')
        assert actual == f'x = os.environ["{env_name}"]\n', f'{case_id}: unexpected env output'

    def test_azure_storage_key_env_mode_preserves_account_key_prefix(self, make_file):
        key = 'AbCd12+/' * 10 + 'AbCd12' + '=='
        path = make_file('app.env', f'AZURE_CONN=DefaultEndpointsProtocol=https;AccountKey={key}\n')
        cfg = Config(replace_mode='env', no_backup=True)
        findings = scan_file(path, config=cfg)
        assert len(findings) == 1
        assert findings[0]['type'] == 'pattern:Azure storage key'
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)
        actual = Path(path).read_text(encoding='utf-8')
        assert (
            actual == 'AZURE_CONN=DefaultEndpointsProtocol=https;AccountKey=${AZURE_STORAGE_KEY}\n'
        )

    @pytest.mark.parametrize(
        'url',
        [
            'https://hooks.slack.com/services/'
            + 'T12345678/B12345678/'
            + 'AbCdEfGhIjKlMnOpQrStUvWx',
            'https://discord.com/api/webhooks/'
            + '123456789012345678/'
            + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
            'http://ptb.discord.com/api/webhooks/'
            + '123456789012345678/'
            + 'aB1cD2eF3gH4iJ5kL6mN' * 3,
        ],
        ids=['slack', 'discord', 'discord-ptb'],
    )
    @pytest.mark.parametrize('name', ['app.py', '.env'])
    def test_webhook_env_mode_replaces_the_scheme_too(self, make_file, url, name):
        # The variable holds the whole URL, so the scheme must not be left in
        # front of the reference (https://${SLACK_WEBHOOK_URL} would break it).
        line = f'x = "{url}"\n' if name == 'app.py' else f'HOOK={url}\n'
        path = make_file(name, line)
        cfg = Config(replace_mode='env', no_backup=True)
        findings = scan_file(path, config=cfg)
        assert [f['full_value'] for f in findings] == [url]
        assert batch_replace_in_file(path, findings, cfg) == (1, 0)
        actual = Path(path).read_text(encoding='utf-8')
        assert '://' not in actual
        assert 'WEBHOOK_URL' in actual


def _rand(rng, alphabet, n):
    return ''.join(rng.choice(alphabet) for _ in range(n))


class TestNestedVendorTokenDoesNotShadowWiderSecret:
    """A vendor token inside a wider credential (a user:password@ URL, a longer
    api_key value) must not win dedup on severity and leave the rest unredacted."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    def _tokens(self):
        import random

        rng = random.Random(41)
        pw = 'Pw' + _rand(rng, self._ALNUM, 14)
        openai = 'sk-' + 'proj-' + _rand(rng, self._ALNUM, 60)
        sid = 'S' + 'K' + _rand(rng, '0123456789abcdef', 32)
        tw_secret = _rand(rng, self._ALNUM, 32)
        return pw, openai, sid, tw_secret

    @pytest.mark.parametrize(
        'name,template',
        [
            ('a.py', 'PROXY = "https://admin:{pw}@gw.internal/v1?key={tok}"\n'),
            ('.env', 'DATABASE_URL=postgresql://app:{pw}@db.internal:5432/x?k={tok}\n'),
            ('c.yaml', 'url: https://admin:{pw}@gw.internal/v1?token={tok}\n'),
            ('d.yaml', 'smtp_password_url: smtps://mail:{pw}@smtp.internal/?k={tok}\n'),
            ('e.py', 'PROXY = "https://{tok}:{pw}@gw.internal/"\n'),
        ],
    )
    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    def test_password_next_to_a_vendor_token_is_redacted(self, make_file, name, template, mode):
        pw, openai, _sid, _sec = self._tokens()
        path = make_file(name, template.format(pw=pw, tok=openai))
        cfg = Config(replace_mode=mode, no_backup=True)
        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([pw, openai])
        assert batch_replace_in_file(path, findings, cfg) == (2, 0)
        text = Path(path).read_text(encoding='utf-8')
        assert pw not in text and openai[8:] not in text
        # Only the two secrets change: the URL around them stays.
        assert '://' in text and '.internal' in text

    def test_username_equal_to_password_takes_the_whole_userinfo(self, make_file):
        pw, openai, _sid, _sec = self._tokens()
        path = make_file('a.py', f'PROXY = "https://{pw}:{pw}@gw.internal/?key={openai}"\n')
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([f'{pw}:{pw}', openai])
        assert batch_replace_in_file(path, findings, cfg) == (2, 0)
        assert pw not in Path(path).read_text(encoding='utf-8')

    @pytest.mark.parametrize(
        'template',
        [
            'HEADS=$(git ls-remote https://ci:{tok}@github.com/org/repo.git)\n',
            'fetch(`https://oauth2:{tok}@gitlab.com/api/v4/projects`).then(r => r);\n',
            'git clone https://x-access-token:{tok}@github.com/acme/w.git /src/w\n',
        ],
    )
    def test_token_used_as_url_password_redacts_only_the_token(self, make_file, template):
        _pw, openai, _sid, _sec = self._tokens()
        path = make_file('a.sh', template.format(tok=openai))
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert [f['full_value'] for f in findings] == [openai]
        assert batch_replace_in_file(path, findings, cfg) == (1, 0)
        assert Path(path).read_text(encoding='utf-8') == template.format(
            tok='REDACTED_BY_CREDACTOR'
        )

    def test_same_token_twice_on_a_line_is_redacted_twice(self, make_file):
        _pw, openai, _sid, _sec = self._tokens()
        line = (
            f'curl -d "token={openai}&channel=C123" -H "X-Token: {openai}" https://api.x/y\n'
            f'git clone https://x:{openai}@github.com/a/b.git'
            f' && curl -H "Authorization: {openai}"\n'
        )
        path = make_file('a.sh', line)
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert failed == 0
        assert openai[8:] not in Path(path).read_text(encoding='utf-8')

    @pytest.mark.parametrize(
        'name,template',
        [
            ('a.py', 'BASE = "https://{sid}:{sec}@api.twilio.com/2010-04-01/Accounts"\n'),
            ('b.sh', 'curl -u {sid}:{sec} https://api.twilio.com/2010-04-01/Accounts\n'),
            ('c.env', 'TWILIO_CREDS={sid}:{sec}\n'),
            ('d.py', 'api_key = "{sid}:{sec}"\n'),
        ],
    )
    def test_twilio_secret_after_sid_is_masked_and_redacted(
        self, make_file, capsys, name, template
    ):
        from credactor.cli import main

        _pw, _tok, sid, sec = self._tokens()
        path = make_file(name, template.format(sid=sid, sec=sec))
        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--no-color', os.path.dirname(path)])
        assert exc.value.code == 1
        out = capsys.readouterr()
        assert sec not in out.out + out.err
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert batch_replace_in_file(path, findings, cfg)[1] == 0
        assert sec not in Path(path).read_text(encoding='utf-8')


class TestLongWebhookUrlsAreRedactedWhole:
    def _workflow_url(self):
        import random

        rng = random.Random(7)
        up = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        secret = _rand(rng, TestNestedVendorTokenDoesNotShadowWiderSecret._ALNUM, 24)
        return (
            'https://hooks.slack.com/workflows/'
            + 'T'
            + _rand(rng, up, 10)
            + '/A'
            + _rand(rng, up, 10)
            + '/'
            + _rand(rng, '0123456789', 18)
            + '/'
            + secret
        ), secret

    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    @pytest.mark.parametrize('name', ['a.py', '.env'])
    def test_workflow_url_leaves_no_tail(self, make_file, mode, name):
        url, secret = self._workflow_url()
        line = f'SLACK_URL = "{url}"\n' if name == 'a.py' else f'SLACK_URL={url}\n'
        path = make_file(name, line)
        cfg = Config(replace_mode=mode, no_backup=True)
        findings = scan_file(path, config=cfg)
        assert [f['full_value'] for f in findings] == [url]
        assert batch_replace_in_file(path, findings, cfg) == (1, 0)
        text = Path(path).read_text(encoding='utf-8')
        assert secret[-6:] not in text and '://' not in text

    def test_overlong_path_is_not_partly_matched(self, make_file):
        url = 'https://hooks.slack.com/services/' + 'T12345678/B12345678/' + 'Ab1' * 40
        path = make_file('a.py', f'x = "{url}"\n')
        findings = scan_file(path, config=Config())
        assert not any(f['type'] == 'pattern:Slack webhook URL' for f in findings)

    def _discord_url(self, body_len):
        body = ('aB1cD2eF3g' * 11)[:body_len]
        return 'https://discord.com/api/webhooks/' + '123456789012345678/' + body

    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    def test_long_discord_url_leaves_no_tail(self, make_file, mode):
        url = self._discord_url(85)
        path = make_file('a.py', f'HOOK = "{url}"\n')
        cfg = Config(replace_mode=mode, no_backup=True)
        findings = scan_file(path, config=cfg)
        assert [f['full_value'] for f in findings] == [url]
        assert batch_replace_in_file(path, findings, cfg) == (1, 0)
        assert url[-15:] not in Path(path).read_text(encoding='utf-8')

    def test_overlong_discord_body_is_not_partly_matched(self, make_file):
        path = make_file('a.py', f'x = "{self._discord_url(101)}"\n')
        findings = scan_file(path, config=Config())
        assert not any(f['type'] == 'pattern:Discord webhook URL' for f in findings)


class TestConnectionStringPartsAreGated:
    """Parts cut out of a connection string (when a token in the URL wins dedup)
    get the same checks as an assignment and are never swept file-wide."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    def _tok(self):
        import random

        rng = random.Random(5)
        return 'ghp_' + _rand(rng, self._ALNUM, 36), 'Pw' + _rand(rng, self._ALNUM, 14)

    @pytest.mark.parametrize(
        'password',
        [
            '%s',
            '%-10s',
            '%(pw)s',
            '{pw}',
            '{}',
            '<password>',
            '[password]',
            '${GIT_PASSWORD}',
            '****',
            'xxxx',
        ],
    )
    def test_placeholder_password_is_not_a_finding(self, make_file, password):
        tok, _pw = self._tok()
        path = make_file(
            'a.py', f'URL = f"https://ci:{password}@git.example.com/r.git?token={tok}"\n'
        )
        findings = scan_file(path, config=Config())
        assert [f['full_value'] for f in findings] == [tok]

    def test_common_word_password_does_not_rewrite_the_file(self, make_file):
        tok, _pw = self._tok()
        text = (
            f'DATABASE_URL = "postgres://app:secret@db.example:5432/app?stripe={tok}"\n'
            '\n'
            'def rows(items, secret):\n'
            '    for x in items:\n'
            '        yield x, secret\n'
        )
        path = make_file('settings.py', text)
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        fix_all(findings, os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        # The weak password goes with the scheme and user name on its own
        # line; the parameter named secret elsewhere is not touched.
        expected = text.replace(tok, 'REDACTED_BY_CREDACTOR').replace(
            'postgres://app:secret', 'REDACTED_BY_CREDACTOR'
        )
        assert after == expected

    def test_template_reference_in_url_is_kept(self, make_file):
        tok, _pw = self._tok()
        text = (
            'git:\n'
            '  password: ${GIT_PASSWORD}\n'
            f'  remote: https://ci:${{GIT_PASSWORD}}@git.example.com/o/r.git?token={tok}\n'
            '  login: echo ${GIT_PASSWORD} | docker login -u ci --password-stdin\n'
        )
        path = make_file('ci.yaml', text)
        cfg = Config(no_backup=True)
        fix_all(scan_file(path, config=cfg), os.path.dirname(path), cfg)
        assert Path(path).read_text(encoding='utf-8') == text.replace(tok, 'REDACTED_BY_CREDACTOR')

    def test_real_password_part_is_not_swept_elsewhere(self, make_file):
        tok, pw = self._tok()
        text = f'URL = "https://ci:{pw}@git.example.com/r.git?token={tok}"\n{pw} = 1\n'
        path = make_file('a.py', text)
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([pw, tok])
        fix_all(findings, os.path.dirname(path), cfg)
        lines = Path(path).read_text(encoding='utf-8').splitlines()
        assert pw not in lines[0] and lines[1] == f'{pw} = 1'

    def test_allowlisted_password_value_stays_suppressed(self, make_file, tmp_dir):
        from credactor.suppressions import AllowList

        tok, pw = self._tok()
        path = make_file('a.py', f'URL = "https://ci:{pw}@git.example.com/r.git?token={tok}"\n')
        ignore = os.path.join(tmp_dir, '.credactorignore')
        with open(ignore, 'w', encoding='utf-8') as fh:
            fh.write(f'value:{pw}\n')
        allow = AllowList(tmp_dir)
        findings = scan_file(path, config=Config(), allowlist=allow)
        assert [f['full_value'] for f in findings] == [tok]

    def test_credential_query_value_next_to_a_token_is_redacted(self, make_file):
        import random

        rng = random.Random(9)
        hf = 'hf_' + _rand(rng, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ', 34)
        cs = _rand(rng, self._ALNUM, 32)
        pw = 'Vt' + _rand(rng, self._ALNUM, 12)
        line = (
            f'ENDPOINT = "https://svc:{pw}@inference.example.com/v1'
            f'?hf_token={hf}&client_secret={cs}"\n'
        )
        path = make_file('a.py', line)
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([pw, hf, cs])
        assert batch_replace_in_file(path, findings, cfg) == (3, 0)
        after = Path(path).read_text(encoding='utf-8')
        assert cs not in after and pw not in after and '&client_secret=' in after

    def test_unquoted_assignment_takes_back_a_narrowed_part(self, make_file):
        import random

        rng = random.Random(11)
        pw = 'Wq' + _rand(rng, self._ALNUM, 12)
        ssl = _rand(rng, self._ALNUM, 28)
        tok, _pw = self._tok()
        line = (
            f'DATABASE_URL: postgres://app:{pw}@db.example.com/app?sslpassword={ssl},token={tok}\n'
        )
        path = make_file('db.yaml', line)
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        batch_replace_in_file(path, findings, cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert pw not in after and ssl not in after and tok not in after

    def test_same_url_twice_on_a_line_loses_both_passwords(self, make_file):
        tok, pw = self._tok()
        url = f'https://svc:{pw}@host.example:5432/db?a=1&key={tok}'
        path = make_file('a.py', f'x = f("{url}", "{url}")\n')
        cfg = Config(no_backup=True)
        fix_all(scan_file(path, config=cfg), os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert pw not in after and tok not in after
        assert after.count('@host.example:5432/db?a=1&key=') == 2

    def test_interactive_review_sweeps_password_also_assigned_on_the_line(
        self, make_file, monkeypatch
    ):
        tok, pw = self._tok()
        content = (
            f'db = connect("https://ci:{pw}@git.example.com/r.git?token={tok}", password="{pw}")\n'
            f'# rotated from {pw} last week\n'
            f'NOTES = "login with {pw}"\n'
        )
        path = make_file('a.py', content)
        findings = scan_file(path, config=Config())
        assert sum(f['full_value'] == pw for f in findings) == 2
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        interactive_review(findings, os.path.dirname(path), Config(no_backup=True))
        assert pw not in Path(path).read_text(encoding='utf-8')

    def test_env_mode_part_takes_sentinel_and_assignment_keeps_its_name(self, make_file):
        tok, pw = self._tok()
        key = 'W3x9KsQuKf0ElTELYCRP'
        content = (
            f'client.get("https://bot:{pw}@api.example.com/{tok}?api_key={key}", api_key="{key}")\n'
        )
        path = make_file('a.py', content)
        cfg = Config(replace_mode='env', no_backup=True)
        fix_all(scan_file(path, config=cfg), os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert pw not in after and key not in after and tok not in after
        assert 'api_key=os.environ["API_KEY"])' in after
        assert 'CONNECTION_STRING' not in after
        compile(after, 'a.py', 'exec')

    def test_env_mode_yaml_parts_are_not_named_connection_string(self, make_file):
        tok, pw = self._tok()
        key = 'mMDd7Qx2LwPz8VnKe3Rt'
        path = make_file(
            'docker-compose.yaml',
            f'UPSTREAM: https://bot:{pw}@api.example.com/{tok}?api_key={key}\n',
        )
        cfg = Config(replace_mode='env', no_backup=True)
        fix_all(scan_file(path, config=cfg), os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert pw not in after and key not in after and tok not in after
        assert 'CONNECTION_STRING' not in after

    @pytest.mark.parametrize(
        ('name', 'template'),
        [
            ('a.py', 'body = "{{\\"url\\": \\"{url}\\"}}"\n'),
            ('cfg.yaml', 'cfg: {{url: {url}}}\n'),
            ('list.yaml', 'urls: [{url}]\n'),
            ('README.md', 'Call {url}, then retry.\n'),
        ],
    )
    def test_query_value_stops_before_delimiters(self, make_file, name, template):
        tok, pw = self._tok()
        key = 'UEiJQbhg6jS5ldruoNbM'
        url = f'https://bot:{pw}@api.example.com/{tok}?access_token={key}'
        path = make_file(name, template.format(url=url))
        cfg = Config(no_backup=True)
        fix_all(scan_file(path, config=cfg), os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert key not in after and tok not in after
        expected = template.format(url=url).replace(pw, 'REDACTED_BY_CREDACTOR')
        expected = expected.replace(tok, 'REDACTED_BY_CREDACTOR').replace(
            key, 'REDACTED_BY_CREDACTOR'
        )
        assert after == expected
        if name.endswith('.py'):
            compile(after, name, 'exec')

    @pytest.mark.parametrize('route', ['interactive', 'ingest'])
    def test_env_mode_password_assigned_next_to_url_keeps_its_name(
        self, make_file, monkeypatch, route
    ):
        from credactor.ingest import deduplicate_findings

        tok, pw = self._tok()
        content = (
            f'db = connect("https://bot:{pw}@api.example.com/x?gh={tok}", password="{pw}")\n'
            f'# old: {pw}\n'
        )
        path = make_file('a.py', content)
        cfg = Config(replace_mode='env', no_backup=True)
        findings = scan_file(path, config=cfg)
        if route == 'interactive':
            monkeypatch.setattr('builtins.input', lambda *a: 'y')
            interactive_review(findings, os.path.dirname(path), cfg)
        else:
            fix_all(deduplicate_findings(findings), os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert pw not in after and tok not in after
        assert 'password=os.environ["PASSWORD"])' in after
        assert 'CONNECTION_STRING' not in after
        compile(after, 'a.py', 'exec')

    @pytest.mark.parametrize('key', ['private_token', 'signature', 'sig', 'X-Amz-Signature'])
    def test_any_high_entropy_query_value_is_redacted(self, make_file, key):
        tok, pw = self._tok()
        val = 'QmPNENDjflTh2aGF49peQI6DeMRf'
        path = make_file(
            'a.py',
            f'DATABASE_URL = "postgres://app:{pw}@db.internal/app?{key}={val}&k={tok}&sslmode=require"\n',
        )
        cfg = Config(no_backup=True)
        fix_all(scan_file(path, config=cfg), os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert pw not in after and val not in after and tok not in after
        assert f'@db.internal/app?{key}=REDACTED_BY_CREDACTOR&k=' in after
        assert 'sslmode=require' in after

    def test_sweep_stays_linear_with_many_url_parts(self, make_file, monkeypatch):
        import random
        import re

        rng = random.Random(3)
        rows = []
        for i in range(2000):
            pw = 'Pw' + _rand(rng, self._ALNUM, 14)
            tok = 'ghp_' + _rand(rng, self._ALNUM, 36)
            rows.append(f'url{i} = "postgres://admin:{pw}@db{i}.example.com/app?k={tok}"\n')
        content = ''.join(rows)
        path = make_file('many.py', content)
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert len(findings) == 4000
        # The sweep compiles the file-wide alternation once, not once per line
        # with a URL part. Count the pattern text compiled rather than timing
        # it, so a slow CI runner cannot fail the test.
        compiled = []
        real_compile = re.compile

        def counting_compile(pattern, flags=0):
            if isinstance(pattern, str):
                compiled.append(len(pattern))
            return real_compile(pattern, flags)

        monkeypatch.setattr(re, 'compile', counting_compile)
        batch_replace_in_file(path, findings, cfg)
        monkeypatch.undo()
        assert sum(compiled) < 2 * len(content)
        after = Path(path).read_text(encoding='utf-8')
        assert after.count('REDACTED_BY_CREDACTOR') == 4000


class TestContextRuleInHashField:
    """A value only a context-gated rule (Square EAAA) recognises is a known
    format on a line with that context only, as the scanner sees it."""

    _B64URL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-'

    def _value(self):
        import random

        return 'EA' + 'AA' + _rand(random.Random(9), self._B64URL, 60)

    def test_hash_copy_without_context_is_kept(self, make_file):
        v = self._value()
        path = make_file('a.py', f'token = "{v}"\nsha256 = "{v}"\n')
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert [f['line'] for f in findings] == [1]
        fix_all(findings, os.path.dirname(path), cfg)
        assert Path(path).read_text(encoding='utf-8').splitlines() == [
            'token = "REDACTED_BY_CREDACTOR"',
            f'sha256 = "{v}"',
        ]

    def test_hash_copy_with_context_is_swept(self, make_file):
        v = self._value()
        path = make_file('a.py', f'token = "{v}"\nx = 1\n')
        findings = scan_file(path, config=Config())
        Path(path).write_text(f'token = "{v}"\nsha256 = "{v}"  # Bearer\n', encoding='utf-8')
        cfg = Config(no_backup=True)
        fix_all(findings, os.path.dirname(path), cfg)
        assert v not in Path(path).read_text(encoding='utf-8')


class TestWeakUrlPasswordNextToToken:
    """A short or low-entropy URL password next to a provider token is removed
    with the scheme and user name, so no report shows the start of it."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    @pytest.mark.parametrize('password', ['password', 'secret', 'a', 'admin1', 'Pw9x', 'root'])
    def test_weak_password_is_removed_with_scheme_and_user(self, make_file, password):
        import json

        from credactor.report import json_report, sarif_report

        key = 'sk-' + 'proj-' + _rand(__import__('random').Random(8), self._ALNUM, 60)
        line = f'DB = "postgres://admin:{password}@db.example.com/app?key={key}"\n'
        path = make_file('a.py', line)
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted(
            [key, f'postgres://admin:{password}']
        )
        out = json_report(findings, os.path.dirname(path)) + sarif_report(
            findings, os.path.dirname(path)
        )
        assert f':{password}' not in out
        assert all(
            f['value'] != f'postgres://admin:{password}'
            for f in json.loads(json_report(findings, os.path.dirname(path)))['findings']
        )
        fix_all(findings, os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert after == (
            'DB = "REDACTED_BY_CREDACTOR@db.example.com/app?key=REDACTED_BY_CREDACTOR"\n'
        )

    @pytest.mark.parametrize(
        'password',
        [
            '{Tr0ub4dor&3-horse}',
            '<9fK2#xLq!7Zp>',
            '[a8Gk2Lp9Qz]',
            '%(Kq9vT2mZ8pLw)s',
            '%4083619274051x',
        ],
    )
    def test_strong_password_in_brackets_is_not_a_placeholder(self, make_file, password):
        key = 'gsk_' + _rand(random.Random(8), self._ALNUM, 52)
        path = make_file('a.py', f'DB = "postgres://app:{password}@db.local:5432/x?token={key}"\n')
        cfg = Config(no_backup=True)
        fix_all(scan_file(path, config=cfg), os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert password not in after and key not in after

    @pytest.mark.parametrize('password', ['Vh7qLp2xR9tK', 'admin1'])
    def test_same_credentials_in_two_urls_on_a_line(self, make_file, password):
        from credactor.report import json_report

        key = 'gsk_' + _rand(random.Random(8), self._ALNUM, 52)
        line = (
            f'DBS = {{"primary": "postgres://app:{password}@db1.local/x", '
            f'"replica": "postgres://app:{password}@db2.local/x?token={key}"}}\n'
        )
        path = make_file('a.py', line)
        cfg = Config(no_backup=True)
        findings = scan_file(path, config=cfg)
        assert f':{password}' not in json_report(findings, os.path.dirname(path))
        fix_all(findings, os.path.dirname(path), cfg)
        after = Path(path).read_text(encoding='utf-8')
        assert password not in after and key not in after
        compile(after, 'a.py', 'exec')


class TestTokenAsUrlUserName:
    """A provider token used as the URL's user name: the password after it is
    still removed, and no report shows any character of it."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    def _token(self, kind):
        rng = random.Random(21)
        return {
            'github': 'gh' + 'p_' + _rand(rng, self._ALNUM, 36),
            'openai': 'sk-' + 'proj-' + _rand(rng, self._ALNUM, 60),
        }[kind]

    @pytest.mark.parametrize('password', ['weak1', 'a', 'pw', 'admin', 'Vh7qLp2xR9tK'])
    @pytest.mark.parametrize('kind', ['github', 'openai'])
    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    def test_password_after_token_is_removed(self, make_file, password, kind, mode):
        tok = self._token(kind)
        path = make_file('a.py', f'DB = "postgres://{tok}:{password}@db.example.com/app"\n')
        cfg = Config(no_backup=True, replace_mode=mode)
        findings = scan_file(path, config=cfg)
        assert fix_all(findings, os.path.dirname(path), cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        assert tok not in after and f':{password}@' not in after
        compile(after, 'a.py', 'exec')

    @pytest.mark.parametrize('password', ['weak1', 'a', 'pw', 'admin', 'Vh7qLp2xR9tK'])
    def test_reports_show_no_character_of_the_password(self, make_file, password):
        from credactor.report import json_report, print_report, sarif_report

        tok = self._token('github')
        path = make_file('a.py', f'DB = "postgres://{tok}:{password}@db.example.com/app"\n')
        findings = scan_file(path, config=Config())
        assert any(password in f['full_value'] and tok not in f['full_value'] for f in findings)
        root = os.path.dirname(path)
        buf = io.StringIO()
        print_report(findings, root, no_color=True, stream=buf)
        outputs = [json_report(findings, root), sarif_report(findings, root), buf.getvalue()]
        for out in outputs:
            assert f':{password[:1]}' not in out
            assert f'{password[:1]}[REDACTED]' not in out

    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    def test_short_password_does_not_rewrite_other_words(self, make_file, mode):
        tok = self._token('github')
        path = make_file(
            'a.py', f'db = connect("postgres://{tok}:a@db/orders", pool=a, b=a, name="orders")\n'
        )
        cfg = Config(no_backup=True, replace_mode=mode)
        assert fix_all(scan_file(path, config=cfg), os.path.dirname(path), cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        assert tok not in after and ':a@' not in after
        assert after.endswith('/orders", pool=a, b=a, name="orders")\n')

    @pytest.mark.parametrize('mode', ['sentinel', 'mask', 'custom', 'env'])
    def test_short_password_preserves_colon_and_at_across_modes(self, make_file, mode):
        from credactor.report import json_report, print_report, sarif_report

        tok = self._token('github')
        path = make_file('a.py', f'B = "https://{tok}:xy@github.com/o/r.git"\n')
        kwargs = {'no_backup': True, 'replace_mode': mode}
        if mode == 'custom':
            kwargs['custom_replacement'] = 'MYREPL'
        cfg = Config(**kwargs)

        findings = scan_file(path, config=cfg)
        root = os.path.dirname(path)
        buf = io.StringIO()
        print_report(findings, root, no_color=True, stream=buf)
        for out in (json_report(findings, root), sarif_report(findings, root), buf.getvalue()):
            assert 'xy' not in out
            assert ':x' not in out
            assert 'x[REDACTED]' not in out
            assert 'y[REDACTED]' not in out

        assert fix_all(findings, root, cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        assert tok not in after and 'xy' not in after
        compile(after, 'a.py', 'exec')

        if mode == 'sentinel':
            assert (
                after
                == 'B = "https://REDACTED_BY_CREDACTOR:REDACTED_BY_CREDACTOR@github.com/o/r.git"\n'
            )
        elif mode == 'mask':
            assert (
                after
                == f'B = "https://ghp_....{tok[-4:]}:REDACTED_BY_CREDACTOR@github.com/o/r.git"\n'
            )
        elif mode == 'custom':
            assert after == 'B = "https://MYREPL:MYREPL@github.com/o/r.git"\n'
        elif mode == 'env':
            assert ':REDACTED_BY_CREDACTOR@github.com/o/r.git' in after

        rescan_cfg = Config(custom_replacement='MYREPL') if mode == 'custom' else Config()
        assert scan_file(path, config=rescan_cfg) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'mask', 'custom'])
    def test_short_password_sweep_on_same_line_preserves_delimiters(self, make_file, mode):
        tok = self._token('github')
        path = make_file('a.py', f'B = "https://{tok}:xy@github.com/o/r.git"  # :xy@\n')
        kwargs = {'no_backup': True, 'replace_mode': mode}
        if mode == 'custom':
            kwargs['custom_replacement'] = 'MYREPL'
        cfg = Config(**kwargs)
        findings = scan_file(path, config=cfg)
        assert fix_all(findings, os.path.dirname(path), cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        expected_pw = ':MYREPL@' if mode == 'custom' else ':REDACTED_BY_CREDACTOR@'
        assert after.endswith(f'# {expected_pw}\n')
        rescan_cfg = Config(custom_replacement='MYREPL') if mode == 'custom' else Config()
        assert scan_file(path, config=rescan_cfg) == []


class TestHiddenSpan:
    """The hidden-value check in report masking."""

    @pytest.mark.parametrize(
        ('text', 'hidden', 'expected'),
        [
            ('weak1', ['weak1'], '[REDACTED]'),
            (':weak1@', [':weak1@'], '[REDACTED]'),
            ('xyweak1rest', ['weak1'], '[REDACTED]'),
            ('xyzwweak1', ['weak1'], 'xyzw[REDACTED]'),
            ('xyzpw', ['pw'], '[REDACTED]'),
            ('abcdefgh', ['zz'], 'abcd[REDACTED]'),
            ('abwe', ['weak1'], '[REDACTED]'),
            ('abcdefgh', ['abcdefghij'], '[REDACTED]'),
        ],
    )
    def test_mask_span(self, text, hidden, expected):
        from credactor.utils import _Hidden, _mask_span

        assert _mask_span(text, _Hidden(hidden)) == expected
        assert _mask_span(text, None) == (
            '[REDACTED]' if len(text) <= 4 else text[:4] + '[REDACTED]'
        )


def _vendor_end_guard_cases() -> dict[str, tuple[str, str, str]]:
    """Return case_id -> (rule_label, public_prefix, synthetic_token)."""
    rng = random.Random(2026)
    alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    hex_lower = '0123456789abcdef'
    b64 = alnum + '+/'
    return {
        'atlassian_overlong': (
            'Atlassian API token',
            'ATATT3',
            'ATATT3' + _rand(rng, alnum + '_=-', 210),
        ),
        'atlassian_eq_hex': (
            'Atlassian API token',
            'ATATT3',
            'ATATT3' + _rand(rng, alnum + '_=-', 186) + '===' + _rand(rng, hex_lower, 16),
        ),
        'atlassian_dot_tail': (
            'Atlassian API token',
            'ATATT3',
            'ATATT3' + _rand(rng, alnum + '_=-', 186) + '.' + _rand(rng, alnum + '_-', 16),
        ),
        'terraform_overlong': (
            'Terraform Cloud token',
            '.atlasv1.',
            _rand(rng, alnum, 14) + '.atlasv1.' + _rand(rng, alnum + '_=-', 90),
        ),
        'terraform_eq_tail': (
            'Terraform Cloud token',
            '.atlasv1.',
            _rand(rng, alnum, 14)
            + '.atlasv1.'
            + _rand(rng, alnum + '_=-', 64)
            + '=='
            + _rand(rng, alnum, 12),
        ),
        'terraform_dot_tail': (
            'Terraform Cloud token',
            '.atlasv1.',
            _rand(rng, alnum, 14)
            + '.atlasv1.'
            + _rand(rng, alnum + '_=-', 64)
            + '.'
            + _rand(rng, alnum + '_-', 12),
        ),
        'grafana_overlong': (
            'Grafana token',
            'glc_',
            'glc_' + _rand(rng, b64, 424) + '==',
        ),
        'grafana_dash_tail': (
            'Grafana token',
            'glc_',
            'glc_' + _rand(rng, b64, 48) + '-' + _rand(rng, alnum, 12),
        ),
        'grafana_dot_tail': (
            'Grafana token',
            'glc_',
            'glc_' + _rand(rng, b64, 48) + '.' + _rand(rng, alnum, 12),
        ),
        'sentry_overlong': (
            'Sentry auth token',
            'sntrys_eyJ',
            'sntrys_eyJ' + _rand(rng, alnum + '+/=_-', 525),
        ),
        'sentry_dot_tail': (
            'Sentry auth token',
            'sntrys_eyJ',
            'sntrys_eyJ' + _rand(rng, alnum + '+/=_-', 80) + '.' + _rand(rng, alnum + '_-', 20),
        ),
        'pypi_overlong_dot_tail': (
            'PyPI token',
            'pypi-AgEIcHlwaS5vcmc',
            'pypi-AgEIcHlwaS5vcmc'
            + _rand(rng, alnum + '_-', 80)
            + '.'
            + _rand(rng, alnum + '_-', 16),
        ),
        'pypi_dash_dot_tail': (
            'PyPI token',
            'pypi-AgENdGVzdC5weXBpLm9yZw',
            'pypi-AgENdGVzdC5weXBpLm9yZw'
            + _rand(rng, alnum + '_-', 24)
            + '-'
            + _rand(rng, alnum, 8)
            + '.'
            + _rand(rng, alnum + '_-', 14),
        ),
    }


_VENDOR_END_GUARD_CASES = _vendor_end_guard_cases()
_MASK_OR_SENTINEL_RE = re.compile(
    r'(?:[A-Za-z0-9_-]{0,4}\.{4}[A-Za-z0-9_-]{0,4}|REDACTED_BY_CREDACTOR)'
)


class TestVendorEndGuardRedaction:
    """Overlong and tailed vendor tokens redact whole across all 4 replace modes."""

    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'custom', 'mask'])
    @pytest.mark.parametrize(
        'case_id',
        list(_VENDOR_END_GUARD_CASES),
        ids=list(_VENDOR_END_GUARD_CASES),
    )
    def test_overlong_and_tailed_tokens_redacted_whole(self, make_file, case_id, mode):
        label, public_prefix, token = _VENDOR_END_GUARD_CASES[case_id]
        path = make_file('app.py', f'API_TOKEN = "{token}"\n')
        cfg = (
            Config(replace_mode='custom', custom_replacement='CUSTOM_REDACTED', no_backup=True)
            if mode == 'custom'
            else Config(replace_mode=mode, no_backup=True)
        )
        findings = scan_file(path, config=cfg)
        assert len(findings) == 1, f'{case_id} ({mode}): expected 1 finding, got {findings}'
        assert findings[0]['type'] == f'pattern:{label}'
        assert findings[0]['full_value'] == token
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)
        after = Path(path).read_text(encoding='utf-8')
        secret_body = token.split(public_prefix, 1)[1]
        for idx in range(len(secret_body) - 4):
            assert secret_body[idx : idx + 5] not in after, (
                f'{case_id} ({mode}): 5-char run survived in {after!r}'
            )
        assert scan_file(path, config=cfg) == []
        if mode == 'mask':
            assert after.startswith('API_TOKEN = "') and after.endswith('"\n')
            written = after.split('"', 2)[1]
            assert _MASK_OR_SENTINEL_RE.fullmatch(written) is not None, (
                f'{case_id}: unexpected mask output {written!r}'
            )


class TestTwilioPairsAndAuthTokenRedaction:
    _HEX = '0123456789abcdef'
    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    @classmethod
    def _build_values(cls):
        import random

        rng = random.Random(20261216)
        ac_sid = 'A' + 'C' + _rand(rng, cls._HEX, 32)
        sk_sid = 'S' + 'K' + _rand(rng, cls._HEX, 32)
        hex_secret = _rand(rng, cls._HEX, 32)
        alnum_31 = _rand(rng, cls._ALNUM, 31)
        alnum_32 = _rand(rng, cls._ALNUM, 32)
        alnum_33 = _rand(rng, cls._ALNUM, 33)
        dashed = _rand(rng, cls._ALNUM, 16) + '-' + _rand(rng, cls._ALNUM, 15)
        pairs = [
            f'{ac_sid}:{hex_secret}',
            f'{sk_sid}:{alnum_31}',
            f'{sk_sid}:{alnum_32}',
            f'{sk_sid}:{alnum_33}',
            f'{sk_sid}:{dashed}',
        ]
        return pairs, hex_secret

    @staticmethod
    def _config_for_mode(mode: str) -> Config:
        if mode == 'custom':
            return Config(
                replace_mode='custom', custom_replacement='CUSTOM_REDACTED', no_backup=True
            )
        return Config(replace_mode=mode, no_backup=True)

    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'custom', 'mask'])
    @pytest.mark.parametrize(
        'case_idx',
        [0, 1, 2, 3, 4],
        ids=['ac_hex32', 'sk_alnum31', 'sk_alnum32', 'sk_alnum33', 'sk_dashed'],
    )
    def test_twilio_pairs_redacted_cleanly_across_modes(self, make_file, case_idx, mode):
        pairs, _ = self._build_values()
        pair = pairs[case_idx]
        sid, secret = pair.split(':', 1)
        path = make_file('a.py', f'creds = "{pair}"\n')
        cfg = self._config_for_mode(mode)
        findings = scan_file(path, config=cfg)
        assert [f['full_value'] for f in findings] == [pair]
        assert batch_replace_in_file(path, findings, cfg) == (1, 0)
        text = Path(path).read_text(encoding='utf-8')
        assert sid not in text
        assert secret not in text
        assert secret[:8] not in text and secret[-8:] not in text
        expected_by_mode = {
            'sentinel': 'creds = "REDACTED_BY_CREDACTOR"\n',
            'mask': 'creds = "REDACTED_BY_CREDACTOR"\n',
            'custom': 'creds = "CUSTOM_REDACTED"\n',
            'env': 'creds = os.environ["TWILIO_API_KEY"]\n',
        }
        assert text == expected_by_mode[mode]
        assert scan_file(path, config=cfg) == []

    @pytest.mark.parametrize(
        ('filename', 'var_name', 'template', 'expected_env_line'),
        [
            (
                '.env',
                'TWILIO_AUTH_TOKEN',
                'TWILIO_AUTH_TOKEN={tok}\n',
                'TWILIO_AUTH_TOKEN=${TWILIO_AUTH_TOKEN}\n',
            ),
            (
                'config.yaml',
                'twilio_auth_token',
                'twilio_auth_token: {tok}\n',
                'twilio_auth_token: ${TWILIO_AUTH_TOKEN}\n',
            ),
            (
                'settings.py',
                'TWILIO_AUTH_TOKEN',
                'TWILIO_AUTH_TOKEN = "{tok}"\n',
                'TWILIO_AUTH_TOKEN = os.environ["TWILIO_AUTH_TOKEN"]\n',
            ),
        ],
        ids=['dotenv', 'yaml', 'python'],
    )
    def test_twilio_auth_token_reported_and_redacted_across_formats(
        self, make_file, filename, var_name, template, expected_env_line
    ):
        _, auth_token = self._build_values()
        path = make_file(filename, template.format(tok=auth_token))
        cfg = Config(replace_mode='env', no_backup=True)
        findings = scan_file(path, config=cfg)
        assert len(findings) == 1
        assert findings[0]['type'] == f'variable:{var_name}'
        assert findings[0]['full_value'] == auth_token
        assert batch_replace_in_file(path, findings, cfg) == (1, 0)
        text = Path(path).read_text(encoding='utf-8')
        assert auth_token not in text
        assert text == expected_env_line
        assert scan_file(path, config=cfg) == []


class TestUrlPasswordRescanClean:
    """A URL holding a password and a token re-scans clean after a fix, in every scheme and mode."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    @staticmethod
    def _token() -> str:
        rng = random.Random(42)
        return 'gh' + 'p_' + _rand(rng, TestUrlPasswordRescanClean._ALNUM, 36)

    @pytest.mark.parametrize(
        'scheme',
        ['postgres', 'mysql', 'redis', 'amqp', 'mongodb+srv', 'https'],
    )
    @pytest.mark.parametrize('var_name', ['U', 'DATABASE_URL', 'REDIS_URL'])
    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'custom', 'mask'])
    def test_all_schemes_vars_and_modes_rescan_clean(self, make_file, scheme, var_name, mode):
        tok = self._token()
        pw = 'xK9mL2vQ7nR5pT8w'
        url = f'{scheme}://app:{pw}@db.example.com/app?token={tok}'
        path = make_file('a.py', f'{var_name} = "{url}"\n')

        kwargs = {'no_backup': True, 'replace_mode': mode}
        if mode == 'custom':
            kwargs['custom_replacement'] = 'MYREPL'
        cfg = Config(**kwargs)

        findings = scan_file(path, config=cfg)
        assert findings
        assert fix_all(findings, os.path.dirname(path), cfg) == 0

        after = Path(path).read_text(encoding='utf-8')
        assert tok not in after
        assert pw not in after
        assert 'db.example.com' in after
        if mode == 'mask':
            assert pw[:4] not in after
            assert pw[-4:] not in after
            assert cfg.mask_fallback >= 1

        rescan_cfg = Config(custom_replacement='MYREPL') if mode == 'custom' else Config()
        assert scan_file(path, config=rescan_cfg) == []

        # Second fix pass must be a byte-for-byte no-op.
        findings2 = scan_file(path, config=cfg)
        assert findings2 == []
        assert fix_all(findings2, os.path.dirname(path), cfg) == 0
        assert Path(path).read_text(encoding='utf-8') == after

    def test_mask_mode_sweeps_stray_copy_on_same_line_with_sentinel(self, make_file):
        tok = self._token()
        pw = 'xK9mL2vQ7nR5pT8w'
        line = f'DB = "postgres://app:{pw}@db1.example.com/app?token={tok}"  # {pw}\n'
        path = make_file('a.py', line)
        cfg = Config(no_backup=True, replace_mode='mask')
        findings = scan_file(path, config=cfg)
        assert fix_all(findings, os.path.dirname(path), cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        assert pw not in after
        assert pw[:4] not in after
        assert pw[-4:] not in after
        assert 'db1.example.com' in after
        assert after.endswith('# REDACTED_BY_CREDACTOR\n')
        assert scan_file(path, config=Config()) == []

    @pytest.mark.parametrize('var_name', ['U', 'DATABASE_URL'])
    def test_allowlisted_url_password_next_to_token_rescans_clean(self, tmp_path, var_name):
        from credactor.suppressions import AllowList

        tok = self._token()
        pw = 'allowlistedPw99'
        (tmp_path / '.credactorignore').write_text(f'value:{pw}\n', encoding='utf-8')
        path = tmp_path / 'a.py'
        path.write_text(
            f'{var_name} = "postgres://app:{pw}@db.example.com/app?token={tok}"\n',
            encoding='utf-8',
        )
        allow = AllowList(str(tmp_path))
        cfg = Config(no_backup=True)
        findings = scan_file(str(path), config=cfg, allowlist=allow)
        assert len(findings) == 1
        assert findings[0]['full_value'] == tok
        assert fix_all(findings, str(tmp_path), cfg) == 0
        after = path.read_text(encoding='utf-8')
        assert tok not in after
        assert pw in after
        assert scan_file(str(path), config=Config(), allowlist=allow) == []


class TestHiddenUrlPartRedactorRegression:
    """interactive_review and redactor warnings mask a hidden password."""

    @staticmethod
    def _pw() -> str:
        return 'X9kL' + 'm2PqR7vT'

    @staticmethod
    def _runs3(text: str) -> list[str]:
        return [text[i : i + 3] for i in range(len(text) - 2)]

    def test_interactive_review_hides_prefix_and_near_start(self, tmp_path, monkeypatch, capsys):
        pw = self._pw()
        app = str(tmp_path / 'app.py')
        findings = [
            {
                'file': app,
                'line': 1,
                'type': 'pattern:connection string',
                'severity': 'high',
                'full_value': pw,
                'value_preview': pw,
                'raw': f'url = "postgres://u:{pw}@db/app"',
                'no_sweep': True,
            },
            {
                'file': app,
                'line': 2,
                'type': 'variable:token',
                'severity': 'high',
                'full_value': f'{pw}_suffix1',
                'value_preview': f'{pw}_suffix1',
                'raw': f'token = "{pw}_suffix1"',
            },
            {
                'file': app,
                'line': 3,
                'type': 'variable:other',
                'severity': 'high',
                'full_value': f'zz{pw}_suffix2',
                'value_preview': f'zz{pw}_suffix2',
                'raw': f'other = "zz{pw}_suffix2"',
            },
        ]
        monkeypatch.setattr('builtins.input', lambda *_a: 'n')
        interactive_review(findings, str(tmp_path), Config(no_backup=True))
        captured = capsys.readouterr()
        assert '[REDACTED]' in captured.err
        combined = captured.out + captured.err
        for run in self._runs3(pw):
            assert run not in combined
        assert f'zz{pw[:2]}' not in combined

    def test_interactive_review_dedup_preserves_hidden(self, tmp_path, monkeypatch, capsys):
        pw = self._pw()
        app = str(tmp_path / 'app.py')
        part = _mk_finding(app, pw, ftype='pattern:connection string', line=1)
        part['no_sweep'] = True
        dup = _mk_finding(app, pw, ftype='variable:DB_PASS', line=1)
        monkeypatch.setattr('builtins.input', lambda *_a: 'n')
        interactive_review([part, dup], str(tmp_path), Config(no_backup=True))
        captured = capsys.readouterr()
        assert '[REDACTED]' in captured.err
        combined = captured.out + captured.err
        for run in self._runs3(pw):
            assert run not in combined

    def test_fix_all_stderr_warnings_mask_hidden_dir(self, tmp_path, capsys):
        from credactor._log import configure as _configure_log

        pw = self._pw()
        tok = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'
        subdir = tmp_path / pw
        subdir.mkdir()
        extra = 'Hx7K' + 'q2Lm9Pz4Wr5'
        app = subdir / 'app.py'
        app.write_text(
            f'DSN = "postgres://{tok}:{pw}@db.example.com/prod"\n'
            f'api_key = "{extra}"\n'
            f'print("{extra}")\n',
            encoding='utf-8',
        )
        # 1) Stray-copy sweep warning
        cfg = Config(no_backup=True)
        findings = scan_file(str(app), config=cfg)
        assert fix_all(findings, str(tmp_path), cfg) == 0
        err1 = capsys.readouterr().err
        assert 'of the same secret(s) in this file' in err1
        assert '[REDACTED]/app.py' in err1 or f'[REDACTED]{os.sep}app.py' in err1
        for run in self._runs3(pw):
            assert run not in err1

        # 2) --verbose mask fallback warning (a non-plain token gets the sentinel and a debug line)
        _configure_log(verbose=True)
        app2 = subdir / 'mask_fallback.py'
        non_plain = 'a!b@c#d$e1'
        app2.write_text(f'pw = "{pw}"\nkey = "{non_plain}"\n', encoding='utf-8')
        f_mask = [
            {
                'file': str(app2),
                'line': 1,
                'type': 'pattern:connection string',
                'severity': 'high',
                'full_value': pw,
                'value_preview': pw,
                'raw': f'pw = "{pw}"',
                'no_sweep': True,
            },
            {
                'file': str(app2),
                'line': 2,
                'type': 'variable:key',
                'severity': 'high',
                'full_value': non_plain,
                'value_preview': non_plain,
                'raw': f'key = "{non_plain}"',
            },
        ]
        cfg_mask = Config(no_backup=True, replace_mode='mask')
        fix_all(f_mask, str(tmp_path), cfg_mask)
        err2 = capsys.readouterr().err
        assert 'mask not applied' in err2
        assert '[REDACTED]' in err2
        for run in self._runs3(pw):
            assert run not in err2

        # 3) Value no longer found warning
        _configure_log(verbose=False)
        fix_all(f_mask[:1], str(tmp_path), Config(no_backup=True))
        err3 = capsys.readouterr().err
        assert 'Value no longer found' in err3
        assert '[REDACTED]' in err3
        for run in self._runs3(pw):
            assert run not in err3

        # 4) Unreadable file warning during fix_all
        ghost = subdir / 'missing.py'
        f_ghost = [
            {
                'file': str(ghost),
                'line': 1,
                'type': 'pattern:connection string',
                'severity': 'high',
                'full_value': pw,
                'value_preview': pw,
                'raw': f'key = "{pw}"',
                'no_sweep': True,
            }
        ]
        fix_all(f_ghost, str(tmp_path), Config(no_backup=True))
        err4 = capsys.readouterr().err
        assert 'Cannot read' in err4
        assert '[REDACTED]' in err4
        for run in self._runs3(pw):
            assert run not in err4


class TestShellAndEnvSingleQuoteEnvMode:
    """Env-mode replacements inside single quotes in shell and dotenv files."""

    @staticmethod
    def _build_tokens() -> dict[str, str]:
        rng = random.Random(202604)
        alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        hexchars = '0123456789abcdef'
        return {
            'vault': 'hv' + 's.' + ''.join(rng.choices(alnum, k=96)),
            'groq_sq': 'gs' + 'k_' + ''.join(rng.choices(alnum, k=52)),
            'groq_dq': 'gs' + 'k_' + ''.join(rng.choices(alnum, k=52)),
            'databricks': 'da' + 'pi' + ''.join(rng.choices(hexchars, k=32)),
            'vercel': 'vc' + 'p_' + ''.join(rng.choices(alnum, k=56)),
            'github': 'gh' + 'p_' + ''.join(rng.choices(alnum, k=36)),
        }

    @staticmethod
    def _fixture_text(tokens: dict[str, str]) -> str:
        return (
            f"export SETTING='{tokens['vault']}'\n"
            f"TOKEN='{tokens['groq_sq']}'\n"
            f'SETTING2="{tokens["groq_dq"]}"\n'
            f'SETTING3={tokens["databricks"]}\n'
            f"SETTING4='{tokens['vercel']}'\n"
            f"HEADER='Bearer {tokens['github']}'\n"
        )

    @staticmethod
    def _expected_text() -> str:
        return (
            'export SETTING="${VAULT_TOKEN}"\n'
            'TOKEN="${GROQ_API_KEY}"\n'
            'SETTING2="${GROQ_API_KEY}"\n'
            'SETTING3=${DATABRICKS_TOKEN}\n'
            'SETTING4="${VERCEL_TOKEN}"\n'
            "HEADER='Bearer REDACTED_BY_CREDACTOR'\n"
        )

    @pytest.mark.parametrize('filename', ['deploy.sh', 'setup.bash', '.env', '.env.local'])
    def test_single_quoted_env_replacements_and_rescan(self, tmp_path, filename):
        tokens = self._build_tokens()
        path = tmp_path / filename
        path.write_text(self._fixture_text(tokens), encoding='utf-8')

        cfg = Config(no_backup=True, replace_mode='env')
        findings = scan_file(str(path), config=cfg)
        assert len(findings) == 6
        assert fix_all(findings, str(tmp_path), cfg) == 0

        after = path.read_text(encoding='utf-8')
        assert after == self._expected_text()
        assert "'${" not in after
        for secret in tokens.values():
            assert secret not in after
            for i in range(0, len(secret) - 7, 4):
                assert secret[i : i + 8] not in after
        assert scan_file(str(path), config=Config()) == []

    # On Windows, bash can be the WSL launcher with no Linux installed.
    @pytest.mark.skipif(
        sys.platform == 'win32' or shutil.which('bash') is None, reason='bash not available'
    )
    def test_rewritten_shell_and_env_parse_and_expand_in_bash(self, tmp_path):
        tokens = self._build_tokens()
        sh_path = tmp_path / 'deploy.sh'
        env_path = tmp_path / '.env'
        sh_path.write_text(self._fixture_text(tokens), encoding='utf-8')
        env_path.write_text(self._fixture_text(tokens), encoding='utf-8')

        cfg = Config(no_backup=True, replace_mode='env')
        for path in (sh_path, env_path):
            findings = scan_file(str(path), config=cfg)
            assert len(findings) == 6
            assert fix_all(findings, str(tmp_path), cfg) == 0

        for path in (sh_path, env_path):
            syntax = subprocess.run(
                ['bash', '-n', str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert syntax.returncode == 0, syntax.stderr

        expanded = subprocess.run(
            [
                'bash',
                '-c',
                'VAULT_TOKEN=expanded_ok; source "$1"; printf "%s" "$SETTING"',
                '_',
                str(sh_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert expanded.returncode == 0, expanded.stderr
        assert expanded.stdout == 'expanded_ok'

    def test_quote_edge_cases_in_shell_env_mode(self, tmp_path):
        tokens = self._build_tokens()
        path = tmp_path / 'edge.sh'
        path.write_text(
            f"echo \\' ; SETTING='{tokens['vault']}'\n"
            f"MSG=\"don't\" ; SETTING4='{tokens['vercel']}'\n"
            f"NOTE='literal\\' ; TOKEN='{tokens['groq_sq']}'\n"
            f'HDR="Bearer \'{tokens["github"]}\'"\n',
            encoding='utf-8',
        )

        cfg = Config(no_backup=True, replace_mode='env')
        findings = scan_file(str(path), config=cfg)
        assert len(findings) == 4
        assert fix_all(findings, str(tmp_path), cfg) == 0

        after = path.read_text(encoding='utf-8')
        assert after == (
            'echo \\\' ; SETTING="${VAULT_TOKEN}"\n'
            'MSG="don\'t" ; SETTING4="${VERCEL_TOKEN}"\n'
            'NOTE=\'literal\\\' ; TOKEN="${GROQ_API_KEY}"\n'
            'HDR="Bearer \'${GITHUB_TOKEN}\'"\n'
        )
        assert scan_file(str(path), config=Config()) == []

    def test_shell_and_env_file_matcher(self):
        from credactor.redactor import _is_shell_or_env_file

        for matched in (
            'deploy.sh',
            'DEPLOY.SH',
            'init.bash',
            'app.env',
            '.env',
            'env',
            '.env.local',
            '.env-production',
            'config/.ENV.staging',
        ):
            assert _is_shell_or_env_file(matched)
        for unmatched in ('config.yaml', 'app.py', 'settings.ini', 'dotenv.txt'):
            assert not _is_shell_or_env_file(unmatched)

    def test_non_shell_file_keeps_single_quoted_placeholder(self, tmp_path):
        tokens = self._build_tokens()
        path = tmp_path / 'config.yaml'
        path.write_text(f"token: '{tokens['vault']}'\n", encoding='utf-8')

        cfg = Config(no_backup=True, replace_mode='env')
        findings = scan_file(str(path), config=cfg)
        assert len(findings) == 1
        assert fix_all(findings, str(tmp_path), cfg) == 0
        assert path.read_text(encoding='utf-8') == "token: '${VAULT_TOKEN}'\n"


class TestUserlessAndLongUrlRedaction:
    """Userless connection strings and long URLs with query secrets redact cleanly
    across all replace modes and re-scan empty."""

    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    @staticmethod
    def _token() -> str:
        rng = random.Random(73)
        return 'gh' + 'p_' + _rand(rng, TestUserlessAndLongUrlRedaction._ALNUM, 36)

    @staticmethod
    def _password() -> str:
        return 'xK9mL2' + 'vQ7nR5pT8w'

    @staticmethod
    def _client_secret() -> str:
        return 'Zt4Yw7' + 'Vu1Ts8Rq5Po2Nm9Lk6Jh3Gf0'

    @staticmethod
    def _cfg(mode: str) -> tuple[Config, Config]:
        kwargs: dict[str, object] = {'no_backup': True, 'replace_mode': mode}
        if mode == 'custom':
            kwargs['custom_replacement'] = 'MYREPL'
        cfg = Config(**kwargs)  # type: ignore[arg-type]
        rescan_cfg = Config(custom_replacement='MYREPL') if mode == 'custom' else Config()
        return cfg, rescan_cfg

    @pytest.mark.parametrize(
        'scheme',
        ['postgres', 'mysql', 'redis', 'amqp', 'mongodb+srv', 'https'],
    )
    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'custom', 'mask'])
    def test_userless_url_all_schemes_and_modes_rescan_clean(self, make_file, scheme, mode):
        tok = self._token()
        pw = self._password()
        path = make_file(
            'a.py',
            f'U = "{scheme}://:{pw}@host.example.com:6379/app?key={tok}"\n',
        )
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([pw, tok])
        assert fix_all(findings, os.path.dirname(path), cfg) == 0

        after = Path(path).read_text(encoding='utf-8')
        assert tok not in after
        assert pw not in after
        assert 'host.example.com' in after
        expected_pw = 'MYREPL' if mode == 'custom' else 'REDACTED_BY_CREDACTOR'
        assert f'{scheme}://:{expected_pw}@host.example.com:6379/app?key=' in after
        for i in range(len(pw) - 2):
            assert pw[i : i + 3] not in after
        assert scan_file(path, config=rescan_cfg) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'custom', 'mask'])
    def test_userless_url_password_repeated_earlier_keeps_colon_and_at(self, make_file, mode):
        tok = self._token()
        pw = self._password()
        path = make_file(
            'a.py',
            f'note = "{pw}"; U = "redis://:{pw}@cache.example.com:6379/0?key={tok}"\n',
        )
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([f':{pw}@', tok])
        assert fix_all(findings, os.path.dirname(path), cfg) == 0

        after = Path(path).read_text(encoding='utf-8')
        expected_pw = ':MYREPL@' if mode == 'custom' else ':REDACTED_BY_CREDACTOR@'
        assert f'redis://{expected_pw}cache.example.com:6379/0?key=' in after
        assert tok not in after
        assert scan_file(path, config=rescan_cfg) == []

    @pytest.mark.parametrize('weak_pw', ['secret', 'xy', 'admin1'])
    @pytest.mark.parametrize('var_name', ['U', 'REDIS_URL'])
    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'custom', 'mask'])
    def test_userless_url_weak_password_with_token_rescans_clean(
        self, make_file, weak_pw, var_name, mode
    ):
        tok = self._token()
        path = make_file(
            'a.py',
            f'{var_name} = "redis://:{weak_pw}@cache.example.com:6379/0?key={tok}"\n',
        )
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([f':{weak_pw}@', tok])
        assert fix_all(findings, os.path.dirname(path), cfg) == 0

        after = Path(path).read_text(encoding='utf-8')
        expected_pw = ':MYREPL@' if mode == 'custom' else ':REDACTED_BY_CREDACTOR@'
        assert f'redis://{expected_pw}cache.example.com:6379/0?key=' in after
        assert f':{weak_pw}@' not in after
        assert tok not in after
        assert scan_file(path, config=rescan_cfg) == []

    @pytest.mark.parametrize('position', ['past_256', 'straddles_256'])
    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'custom', 'mask'])
    def test_long_token_url_client_secret_replaced_across_all_modes(
        self, make_file, position, mode
    ):
        tok = self._token()
        pw = self._password()
        cs = self._client_secret()
        prefix = f'https://svc:{pw}@api.example.com/v1?token={tok}&pad='
        at_pos = prefix.index('@')
        used_after_at = len(prefix) - (at_pos + 1)
        if position == 'past_256':
            pad_len = max(1, 270 - used_after_at)
        else:
            pad_len = max(1, 250 - used_after_at - len('&client_secret='))
        url = f'{prefix}{"a" * pad_len}&client_secret={cs}'
        val_offset = url.index(cs) - (at_pos + 1)
        if position == 'past_256':
            assert url.index('client_secret=') - (at_pos + 1) > 256
        else:
            assert val_offset < 256 < val_offset + len(cs)

        path = make_file('a.py', f'ENDPOINT = "{url}"\n')
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([pw, tok, cs])
        assert fix_all(findings, os.path.dirname(path), cfg) == 0

        after = Path(path).read_text(encoding='utf-8')
        expected_part = 'MYREPL' if mode == 'custom' else 'REDACTED_BY_CREDACTOR'
        assert tok not in after
        assert pw not in after
        assert cs not in after
        assert f'&client_secret={expected_part}"' in after
        for i in range(len(cs) - 2):
            assert cs[i : i + 3] not in after
        assert scan_file(path, config=rescan_cfg) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'env', 'mask'])
    def test_digits_slash_postgres_password_redacted_all_modes_ci_clean(self, make_file, mode):
        from credactor.cli import main

        pw = '2024/' + 'aB3cD6eF' + '9gH2jK5m'
        path = make_file('a.py', f'DB = "postgres://admin:{pw}@db.example.com/app"\n')
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert len(findings) == 1
        assert pw in findings[0]['full_value']
        assert fix_all(findings, os.path.dirname(path), cfg) == 0

        after = Path(path).read_text(encoding='utf-8')
        if mode == 'env':
            assert after == 'DB = os.environ["CONNECTION_STRING"]\n'
        elif mode == 'custom':
            assert after == 'DB = "MYREPL"\n'
        else:
            assert after == 'DB = "REDACTED_BY_CREDACTOR"\n'
        assert pw not in after
        assert '2024/' not in after
        assert scan_file(path, config=rescan_cfg) == []

        ci_args = ['--ci', '--no-color']
        if mode == 'custom':
            ci_args.extend(['--replacement', 'MYREPL'])
        ci_args.append(os.path.dirname(path))
        with pytest.raises(SystemExit) as exc:
            main(ci_args)
        assert exc.value.code == 0

    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'env', 'mask'])
    def test_digits_slash_userless_redis_redacted_all_modes_ci_clean(self, make_file, mode):
        from credactor.cli import main

        pw = '7/' + 'xK9mL2vQ' + '7nR5pT8w'
        tok = self._token()
        path = make_file('a.py', f'U = "redis://:{pw}@host:6379/0?key={tok}"\n')
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert sorted(f['full_value'] for f in findings) == sorted([pw, tok])
        assert fix_all(findings, os.path.dirname(path), cfg) == 0

        after = Path(path).read_text(encoding='utf-8')
        expected_pw = 'MYREPL' if mode == 'custom' else 'REDACTED_BY_CREDACTOR'
        assert f'redis://:{expected_pw}@host:6379/0?key=' in after
        assert pw not in after
        assert '7/' not in after
        assert tok not in after
        for i in range(len(pw) - 2):
            assert pw[i : i + 3] not in after
        assert scan_file(path, config=rescan_cfg) == []

        ci_args = ['--ci', '--no-color']
        if mode == 'custom':
            ci_args.extend(['--replacement', 'MYREPL'])
        ci_args.append(os.path.dirname(path))
        with pytest.raises(SystemExit) as exc:
            main(ci_args)
        assert exc.value.code == 0

    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'env', 'mask'])
    def test_userless_dollar_prefixed_redis_password_redacted_all_modes(self, make_file, mode):
        from credactor.cli import main

        pw = '$' + 'Xk9mL2vQ' + '7nR5pT8w'
        path = make_file('a.py', f'U = "redis://:{pw}@host:6379/0"\n')
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert len(findings) == 1
        assert pw in findings[0]['full_value']
        assert fix_all(findings, os.path.dirname(path), cfg) == 0

        after = Path(path).read_text(encoding='utf-8')
        assert pw not in after
        for i in range(len(pw) - 2):
            assert pw[i : i + 3] not in after
        assert scan_file(path, config=rescan_cfg) == []

        ci_args = ['--ci', '--no-color']
        if mode == 'custom':
            ci_args.extend(['--replacement', 'MYREPL'])
        ci_args.append(os.path.dirname(path))
        with pytest.raises(SystemExit) as exc:
            main(ci_args)
        assert exc.value.code == 0


def _assert_no_secret_tail(after: str, token: str, start_col: int, mode: str) -> None:
    """Verify the token and its straddling tail were completely removed."""
    from credactor.scanner import _MAX_LINE_LENGTH

    assert token not in after
    tail = token[_MAX_LINE_LENGTH - start_col :]
    if mode == 'mask':
        core = token.rstrip('=')
        mid = core[4:-4]
        assert mid not in after
        assert mid[len(mid) // 2 :] not in after
        if len(tail) > 8:
            assert tail[:-4] not in after
    else:
        assert tail not in after
        assert token[len(token) // 2 :] not in after


class TestLineCapStraddlingRedaction:
    """Tokens straddling column 4096 replace cleanly across all replace modes."""

    @staticmethod
    def _cfg(mode: str) -> tuple[Config, Config]:
        kwargs: dict[str, object] = {'no_backup': True, 'replace_mode': mode}
        if mode == 'custom':
            kwargs['custom_replacement'] = 'MYREPL'
        cfg = Config(**kwargs)  # type: ignore[arg-type]
        rescan_cfg = Config(custom_replacement='MYREPL') if mode == 'custom' else Config()
        return cfg, rescan_cfg

    @pytest.mark.parametrize(
        ('label', 'inline_prefix', 'token'),
        DETERMINISTIC_STRADDLE_SAMPLES,
        ids=[row[0] for row in DETERMINISTIC_STRADDLE_SAMPLES],
    )
    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'env', 'mask'])
    def test_every_deterministic_vendor_rule_straddling_cap_redacts_all_modes(
        self, make_file, label, inline_prefix, token, mode
    ):
        from credactor.scanner import _MAX_LINE_LENGTH

        start_col = _MAX_LINE_LENGTH - max(1, len(token) // 2)
        assert start_col < _MAX_LINE_LENGTH < start_col + len(token)
        path = make_file('straddle.py', place_at_column(start_col, inline_prefix, token))
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert len(findings) == 1, (label, mode, findings)
        assert findings[0]['full_value'] == token

        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)

        after = Path(path).read_text(encoding='utf-8')
        _assert_no_secret_tail(after, token, start_col, mode)
        assert scan_file(path, config=rescan_cfg) == []

    @pytest.mark.parametrize(
        ('case_id', 'token', 'chars_before_cap'),
        SPECIFIC_STRADDLE_CASES,
        ids=[row[0] for row in SPECIFIC_STRADDLE_CASES],
    )
    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'env', 'mask'])
    def test_specific_long_shapes_straddling_cap_redact_all_modes(
        self, make_file, case_id, token, chars_before_cap, mode
    ):
        from credactor.scanner import _MAX_LINE_LENGTH

        start_col = _MAX_LINE_LENGTH - chars_before_cap
        assert start_col < _MAX_LINE_LENGTH < start_col + len(token)
        path = make_file('long_shape.py', place_at_column(start_col, '', token))
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert len(findings) == 1, (case_id, mode, findings)
        assert findings[0]['full_value'] == token

        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)

        after = Path(path).read_text(encoding='utf-8')
        _assert_no_secret_tail(after, token, start_col, mode)
        assert scan_file(path, config=rescan_cfg) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'env', 'mask'])
    def test_straddling_openai_in_triple_quoted_string_redacts_clean(self, make_file, mode):
        from credactor.scanner import _MAX_LINE_LENGTH

        rng = random.Random(2026121713)
        token = 'sk-' + 'proj-' + cap_rand(rng, CAP_ALNUM, 100)
        start_col = _MAX_LINE_LENGTH - 60
        body_line = ' ' * start_col + token + '\n'
        path = make_file('doc.py', f'DOC = """\n{body_line}"""\n')
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert len(findings) == 1
        assert findings[0]['full_value'] == token

        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)

        after = Path(path).read_text(encoding='utf-8')
        _assert_no_secret_tail(after, token, start_col, mode)
        assert scan_file(path, config=rescan_cfg) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'env', 'mask'])
    def test_long_quoted_json_assignment_crossing_overlap_redacts_all_modes(self, make_file, mode):
        from credactor.cli import main

        rng = random.Random(2026121720)
        secret = cap_rand(rng, CAP_B64, 1200)
        line = '{"pad":"' + 'x' * 3990 + '","client_secret":"' + secret + '"}\n'
        path = make_file('payload.json', line)
        cfg, rescan_cfg = self._cfg(mode)
        cfg.scan_json = True
        rescan_cfg.scan_json = True

        findings = scan_file(path, config=cfg)
        assert len(findings) == 1
        assert findings[0]['type'] == 'variable:client_secret'
        assert findings[0]['full_value'] == secret

        assert fix_all(findings, os.path.dirname(path), cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        for i in range(0, len(secret) - 11, 12):
            assert secret[i : i + 12] not in after
        assert scan_file(path, config=rescan_cfg) == []

        ci_args = ['--ci', '--no-color', '--scan-json']
        if mode == 'custom':
            ci_args.extend(['--replacement', 'MYREPL'])
        ci_args.append(os.path.dirname(path))
        with pytest.raises(SystemExit) as exc:
            main(ci_args)
        assert exc.value.code == 0

    def test_long_quoted_json_assignment_cli_fix_all_and_ci(self, make_file):
        from credactor.cli import main

        rng = random.Random(2026121722)
        secret = cap_rand(rng, CAP_B64, 1200)
        line = '{"pad":"' + 'x' * 3990 + '","client_secret":"' + secret + '"}\n'
        path = make_file('payload.json', line)
        root = os.path.dirname(path)

        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', '--yes', '--no-backup', '--no-color', '--scan-json', root])
        assert exc.value.code == 0

        after = Path(path).read_text(encoding='utf-8')
        for i in range(0, len(secret) - 11, 12):
            assert secret[i : i + 12] not in after

        with pytest.raises(SystemExit) as ci_exc:
            main(['--ci', '--no-color', '--scan-json', root])
        assert ci_exc.value.code == 0

    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'env', 'mask'])
    def test_long_jwt_with_second_dot_past_overlap_redacts_all_modes(self, make_file, mode):
        from credactor.cli import main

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
        path = make_file('auth.py', place_at_column(start_col, '', jwt))
        cfg, rescan_cfg = self._cfg(mode)

        findings = scan_file(path, config=cfg)
        assert len(findings) == 1
        assert findings[0]['type'] == 'pattern:JWT token'
        assert findings[0]['full_value'] == jwt

        assert fix_all(findings, os.path.dirname(path), cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        _assert_no_secret_tail(after, jwt, start_col, mode)
        for i in range(0, len(jwt) - 11, 12):
            assert jwt[i : i + 12] not in after
        assert scan_file(path, config=rescan_cfg) == []

        ci_args = ['--ci', '--no-color']
        if mode == 'custom':
            ci_args.extend(['--replacement', 'MYREPL'])
        ci_args.append(os.path.dirname(path))
        with pytest.raises(SystemExit) as exc:
            main(ci_args)
        assert exc.value.code == 0


class TestIngestedSubspanResolution:
    """Ingested findings whose span sits inside a replaced native match on the
    same line resolve without false stale-report warnings or leftover secrets."""

    _HEX = '0123456789abcdef'
    _ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    @classmethod
    def _twilio_pair(cls, seed: int = 101) -> tuple[str, str, str]:
        rng = random.Random(seed)
        sid = 'S' + 'K' + _rand(rng, cls._HEX, 32)
        secret = _rand(rng, cls._ALNUM, 32)
        return sid, secret, f'{sid}:{secret}'

    @staticmethod
    def _not_found_warnings(caplog) -> list[str]:
        return [
            r.getMessage() for r in caplog.records if 'Reported value not found' in r.getMessage()
        ]

    @pytest.mark.parametrize('order', ['native_first', 'external_first'])
    @pytest.mark.parametrize('mode', ['sentinel', 'mask'])
    def test_native_pair_and_ingested_sid_same_line(self, make_file, credactor_caplog, order, mode):
        sid, secret, pair = self._twilio_pair(101)
        path = make_file('twilio.py', f'TWILIO_CRED = "{pair}"\n')
        native = _mk_finding(path, pair, ftype='pattern:Twilio API key', line=1)
        external = _mk_finding(path, sid, ftype='external:gitleaks:twilio-api-key', line=1)
        findings = [native, external] if order == 'native_first' else [external, native]

        cfg = Config(no_backup=True, replace_mode=mode)
        unresolved = fix_all(findings, os.path.dirname(path), cfg)

        assert unresolved == 0
        assert self._not_found_warnings(credactor_caplog) == []
        after = Path(path).read_text(encoding='utf-8')
        assert sid not in after
        assert secret not in after
        for i in range(len(secret) - 2):
            assert secret[i : i + 3] not in after
        assert after == 'TWILIO_CRED = "REDACTED_BY_CREDACTOR"\n'
        if mode == 'mask':
            assert cfg.mask_masked == 0
            assert cfg.mask_fallback == 1
        assert scan_file(path, config=Config()) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'mask'])
    def test_cli_gitleaks_twilio_subspan_exits_zero(
        self, tmp_path, monkeypatch, credactor_caplog, capsys, mode
    ):
        from credactor.cli import main

        sid, secret, pair = self._twilio_pair(102)
        repo = tmp_path / 'repo'
        repo.mkdir()
        src = repo / 'app.py'
        src.write_text(f'TWILIO_CRED = "{pair}"\n', encoding='utf-8')

        report = tmp_path / 'gitleaks.json'
        report.write_text(
            json.dumps(
                [
                    {
                        'RuleID': 'twilio-api-key',
                        'File': 'app.py',
                        'StartLine': 1,
                        'Secret': sid,
                        'Match': sid,
                    }
                ]
            ),
            encoding='utf-8',
        )

        argv = ['--fix-all', '--yes', '--no-backup', '--from-gitleaks', str(report)]
        if mode == 'mask':
            argv += ['--replace-with', 'mask']
            monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
            monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
            monkeypatch.setattr('builtins.input', lambda *_a: 'y')
        argv.append(str(repo))

        with pytest.raises(SystemExit) as exc_info:
            main(argv)

        assert exc_info.value.code == 0
        err = capsys.readouterr().err
        assert 'Reported value not found' not in err
        assert self._not_found_warnings(credactor_caplog) == []
        after = src.read_text(encoding='utf-8')
        assert sid not in after
        assert secret not in after
        for i in range(len(secret) - 2):
            assert secret[i : i + 3] not in after
        assert scan_file(str(src), config=Config()) == []

    @pytest.mark.parametrize('layout', ['pair_first', 'sid_first'])
    @pytest.mark.parametrize('order', ['native_first', 'external_first'])
    @pytest.mark.parametrize('mode', ['sentinel', 'mask'])
    def test_same_line_with_pair_and_standalone_sid_removes_both(
        self, make_file, credactor_caplog, layout, order, mode
    ):
        sid, secret, pair = self._twilio_pair(103)
        if layout == 'pair_first':
            line = f'pair = "{pair}"; backup = "{sid}"\n'
        else:
            line = f'backup = "{sid}"; pair = "{pair}"\n'
        path = make_file('both.py', line)
        native = _mk_finding(path, pair, ftype='pattern:Twilio API key', line=1)
        external = _mk_finding(path, sid, ftype='external:gitleaks:twilio-api-key', line=1)
        findings = [native, external] if order == 'native_first' else [external, native]

        cfg = Config(no_backup=True, replace_mode=mode)
        replaced, failed = batch_replace_in_file(path, findings, cfg)

        assert replaced == 2
        assert failed == 0
        assert self._not_found_warnings(credactor_caplog) == []
        after = Path(path).read_text(encoding='utf-8')
        assert sid not in after
        assert secret not in after
        for i in range(len(secret) - 2):
            assert secret[i : i + 3] not in after
        if mode == 'sentinel':
            for i in range(len(sid) - 2):
                assert sid[i : i + 3] not in after
        assert scan_file(path, config=Config()) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'mask'])
    def test_stray_copy_of_ingested_subspan_on_other_line_is_swept(
        self, make_file, credactor_caplog, mode
    ):
        sid, secret, pair = self._twilio_pair(104)
        path = make_file(
            'stray.py',
            f'TWILIO_CRED = "{pair}"\nBACKUP_SID = "{sid}"\n',
        )
        findings = [
            _mk_finding(path, pair, ftype='pattern:Twilio API key', line=1),
            _mk_finding(path, sid, ftype='external:gitleaks:twilio-api-key', line=1),
        ]

        cfg = Config(no_backup=True, replace_mode=mode)
        unresolved = fix_all(findings, os.path.dirname(path), cfg)

        assert unresolved == 0
        assert self._not_found_warnings(credactor_caplog) == []
        after = Path(path).read_text(encoding='utf-8')
        assert sid not in after
        assert secret not in after
        assert scan_file(path, config=Config()) == []

    def test_stale_ingested_finding_not_in_line_still_warns_and_fails(
        self, make_file, credactor_caplog
    ):
        _, _, pair = self._twilio_pair(105)
        stale_sid, _, _ = self._twilio_pair(205)
        path = make_file('stale.py', f'TWILIO_CRED = "{pair}"\n')
        findings = [
            _mk_finding(path, pair, ftype='pattern:Twilio API key', line=1),
            _mk_finding(path, stale_sid, ftype='external:gitleaks:twilio-api-key', line=1),
        ]

        cfg = Config(no_backup=True)
        replaced, failed = batch_replace_in_file(path, findings, cfg)

        assert replaced == 1
        assert failed == 1
        assert len(self._not_found_warnings(credactor_caplog)) == 1

    def test_stale_ingested_finding_outside_replaced_native_span_still_warns_and_fails(
        self, make_file, credactor_caplog
    ):
        _, _, pair = self._twilio_pair(106)
        other_sid, _, _ = self._twilio_pair(206)
        path = make_file('outside.py', f'TWILIO_CRED = "{pair}"; OTHER = "{other_sid}"\n')
        findings = [
            _mk_finding(path, pair, ftype='pattern:Twilio API key', line=1),
            _mk_finding(path, other_sid, ftype='external:gitleaks:twilio-api-key', line=1),
            _mk_finding(path, other_sid, ftype='external:gitleaks:twilio-api-key', line=1),
        ]

        cfg = Config(no_backup=True)
        replaced, failed = batch_replace_in_file(path, findings, cfg)

        assert replaced == 2
        assert failed == 1
        assert len(self._not_found_warnings(credactor_caplog)) == 1

    @pytest.mark.parametrize('mode', ['sentinel', 'mask'])
    def test_word_embedded_copy_after_native_replacement_is_refused(
        self, make_file, credactor_caplog, mode
    ):
        sid, secret, pair = self._twilio_pair(107)
        path = make_file('embedded.py', f'TW = "{pair}"  # see x{sid}\n')
        findings = [
            _mk_finding(path, pair, ftype='pattern:Twilio API key', line=1),
            _mk_finding(path, sid, ftype='external:gitleaks:twilio-api-key', line=1),
        ]

        cfg = Config(no_backup=True, replace_mode=mode)
        replaced, failed = batch_replace_in_file(path, findings, cfg)

        assert (replaced, failed) == (1, 1)
        warnings = [r.getMessage() for r in credactor_caplog.records]
        assert any('appears only inside a longer word' in msg for msg in warnings)
        after = Path(path).read_text(encoding='utf-8')
        assert secret not in after
        assert f'# see x{sid}\n' in after

    @pytest.mark.parametrize('mode', ['sentinel', 'mask'])
    def test_cli_word_embedded_copy_after_native_replacement_exits_one(
        self, tmp_path, monkeypatch, credactor_caplog, capsys, mode
    ):
        from credactor.cli import main

        sid, secret, pair = self._twilio_pair(108)
        repo = tmp_path / 'repo'
        repo.mkdir()
        src = repo / 'app.py'
        src.write_text(f'TW = "{pair}"  # see x{sid}\n', encoding='utf-8')

        report = tmp_path / 'gitleaks.json'
        report.write_text(
            json.dumps(
                [
                    {
                        'RuleID': 'twilio-api-key',
                        'File': 'app.py',
                        'StartLine': 1,
                        'Secret': sid,
                        'Match': sid,
                    }
                ]
            ),
            encoding='utf-8',
        )

        argv = ['--fix-all', '--yes', '--no-backup', '--from-gitleaks', str(report)]
        if mode == 'mask':
            argv += ['--replace-with', 'mask']
            monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
            monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
            monkeypatch.setattr(sys.stderr, 'isatty', lambda: True)
            monkeypatch.setattr('builtins.input', lambda *_a: 'y')
        argv.append(str(repo))

        with pytest.raises(SystemExit) as exc_info:
            main(argv)

        assert exc_info.value.code == 1
        err = capsys.readouterr().err
        warnings = [r.getMessage() for r in credactor_caplog.records]
        assert 'appears only inside a longer word' in err or any(
            'appears only inside a longer word' in msg for msg in warnings
        )
        after = src.read_text(encoding='utf-8')
        assert secret not in after
        assert f'# see x{sid}\n' in after

    @pytest.mark.parametrize('order', ['native_first', 'external_first'])
    @pytest.mark.parametrize('mode', ['sentinel', 'mask'])
    def test_wider_external_covering_narrower_native_resolves_cleanly(
        self, make_file, credactor_caplog, order, mode
    ):
        rng = random.Random(109)
        gh_tok = 'gh' + 'p_' + _rand(rng, self._ALNUM, 36)
        wider = f'prefix_{gh_tok}_suffix'
        path = make_file('wider.py', f'TOKEN = "{wider}"\n')
        native = _mk_finding(path, gh_tok, ftype='pattern:GitHub token', line=1)
        external = _mk_finding(path, wider, ftype='external:gitleaks:generic-api-key', line=1)
        findings = [native, external] if order == 'native_first' else [external, native]

        cfg = Config(no_backup=True, replace_mode=mode)
        unresolved = fix_all(findings, os.path.dirname(path), cfg)

        assert unresolved == 0
        warnings = [r.getMessage() for r in credactor_caplog.records]
        assert not any('Value no longer found' in msg for msg in warnings)
        assert self._not_found_warnings(credactor_caplog) == []
        after = Path(path).read_text(encoding='utf-8')
        assert gh_tok not in after
        assert wider not in after
        assert scan_file(path, config=Config()) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'mask'])
    def test_cli_wider_external_covering_narrower_native_exits_zero(
        self, tmp_path, monkeypatch, credactor_caplog, capsys, mode
    ):
        from credactor.cli import main

        rng = random.Random(110)
        gh_tok = 'gh' + 'p_' + _rand(rng, self._ALNUM, 36)
        wider = f'prefix:{gh_tok}:suffix'
        repo = tmp_path / 'repo'
        repo.mkdir()
        src = repo / 'app.py'
        src.write_text(f'TOKEN = "{wider}"\n', encoding='utf-8')

        report = tmp_path / 'gitleaks.json'
        report.write_text(
            json.dumps(
                [
                    {
                        'RuleID': 'generic-api-key',
                        'File': 'app.py',
                        'StartLine': 1,
                        'Secret': wider,
                        'Match': wider,
                    }
                ]
            ),
            encoding='utf-8',
        )

        argv = ['--fix-all', '--yes', '--no-backup', '--from-gitleaks', str(report)]
        if mode == 'mask':
            argv += ['--replace-with', 'mask']
            monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
            monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
            monkeypatch.setattr(sys.stderr, 'isatty', lambda: True)
            monkeypatch.setattr('builtins.input', lambda *_a: 'y')
        argv.append(str(repo))

        with pytest.raises(SystemExit) as exc_info:
            main(argv)

        assert exc_info.value.code == 0
        err = capsys.readouterr().err
        warnings = [r.getMessage() for r in credactor_caplog.records]
        assert 'Value no longer found' not in err
        assert 'Reported value not found' not in err
        assert not any('Value no longer found' in msg for msg in warnings)
        assert self._not_found_warnings(credactor_caplog) == []
        after = src.read_text(encoding='utf-8')
        assert gh_tok not in after
        assert wider not in after
        assert scan_file(str(src), config=Config()) == []


class TestBacktickQuotedRedaction:
    """Backtick-quoted literals in Go and JS keep their backticks after redaction."""

    @staticmethod
    def _synthetic_tokens(seed: int) -> tuple[str, str]:
        rng = random.Random(seed)
        alphabet = string.ascii_letters + string.digits
        plain = ''.join(rng.choice(alphabet) for _ in range(30))
        ghp = 'gh' + 'p_' + ''.join(rng.choice(alphabet) for _ in range(36))
        return plain, ghp

    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'mask', 'env'])
    def test_go_and_js_backtick_assignments_keep_backticks_and_valid_syntax(
        self, make_file, credactor_caplog, mode
    ):
        plain, ghp = self._synthetic_tokens(2026121803)
        go_path = make_file(
            'main.go',
            f'package main\n\nvar apiToken = `{plain}`\nvar ghKey = `{ghp}`\n',
        )
        js_path = make_file(
            'app.js',
            f'const apiToken = `{plain}`;\nconst ghKey = `{ghp}`;\n',
        )
        root = os.path.dirname(go_path)

        findings = scan_file(go_path, config=Config(no_color=True)) + scan_file(
            js_path, config=Config(no_color=True)
        )
        assert len(findings) == 4
        assert all('`' not in f['full_value'] for f in findings)

        if mode == 'custom':
            cfg = Config(
                no_backup=True,
                replace_mode='custom',
                custom_replacement='REPLACE_CUSTOM',
            )
        else:
            cfg = Config(no_backup=True, replace_mode=mode)

        unresolved = fix_all(findings, root, cfg)
        assert unresolved == 0

        go_after = Path(go_path).read_text(encoding='utf-8')
        js_after = Path(js_path).read_text(encoding='utf-8')
        assert plain not in go_after and ghp not in go_after
        assert plain not in js_after and ghp not in js_after

        if mode in ('sentinel', 'env'):
            expected_plain = 'REDACTED_BY_CREDACTOR'
            expected_ghp = 'REDACTED_BY_CREDACTOR'
        elif mode == 'custom':
            expected_plain = 'REPLACE_CUSTOM'
            expected_ghp = 'REPLACE_CUSTOM'
        else:
            assert (cfg.mask_masked, cfg.mask_fallback) == (4, 0)
            assert not any('mask not applied' in r.getMessage() for r in credactor_caplog.records)
            plain_mask, _ = partial_mask(plain)
            ghp_mask, _ = partial_mask(ghp)
            assert plain_mask == f'{plain[:4]}{MASK_FILL}{plain[-4:]}'
            assert ghp_mask == f'{ghp[:4]}{MASK_FILL}{ghp[-4:]}'
            expected_plain = plain_mask
            expected_ghp = ghp_mask

        assert go_after == (
            f'package main\n\nvar apiToken = `{expected_plain}`\nvar ghKey = `{expected_ghp}`\n'
        )
        assert js_after == (
            f'const apiToken = `{expected_plain}`;\nconst ghKey = `{expected_ghp}`;\n'
        )

        rescan_cfg = (
            Config(no_color=True, custom_replacement='REPLACE_CUSTOM')
            if mode == 'custom'
            else Config(no_color=True)
        )
        assert scan_file(go_path, config=rescan_cfg) == []
        assert scan_file(js_path, config=rescan_cfg) == []

        if shutil.which('gofmt'):
            go_proc = subprocess.run(
                ['gofmt', '-e', go_path], capture_output=True, text=True, check=False
            )
            assert go_proc.returncode == 0, go_proc.stderr
            assert go_proc.stderr == ''
        if shutil.which('node'):
            js_proc = subprocess.run(
                ['node', '--check', js_path], capture_output=True, text=True, check=False
            )
            assert js_proc.returncode == 0, js_proc.stderr
            assert js_proc.stderr == ''

    @pytest.mark.parametrize('quote', ['"', "'"])
    def test_quoted_secret_containing_backtick_redacted_whole(self, make_file, quote):
        val = 'abc' + '`' + 'def123456'
        path = make_file('cfg.py', f'password = {quote}{val}{quote}\n')
        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [val]

        cfg = Config(no_backup=True, replace_mode='sentinel')
        assert fix_all(findings, os.path.dirname(path), cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        assert after == f'password = {quote}REDACTED_BY_CREDACTOR{quote}\n'
        assert scan_file(path, config=Config(no_color=True)) == []

    @pytest.mark.parametrize('mode', ['sentinel', 'custom', 'mask', 'env'])
    def test_multiline_backtick_literal_keeps_both_backticks_and_ci_clean(self, make_file, mode):
        from credactor.cli import main

        plain, _ = self._synthetic_tokens(2026121807)
        go_path = make_file('multi.go', f'package main\n\nvar apiToken = `{plain}\nmore text\n`\n')
        js_path = make_file('multi.js', f'const apiToken = `{plain}\nmore text\n`;\n')
        root = os.path.dirname(go_path)

        findings = scan_file(go_path, config=Config(no_color=True)) + scan_file(
            js_path, config=Config(no_color=True)
        )
        assert [f['full_value'] for f in findings] == [plain, plain]
        assert all('`' not in f['full_value'] for f in findings)

        if mode == 'custom':
            cfg = Config(
                no_backup=True,
                replace_mode='custom',
                custom_replacement='REPLACE_CUSTOM',
            )
        else:
            cfg = Config(no_backup=True, replace_mode=mode)

        assert fix_all(findings, root, cfg) == 0

        if mode in ('sentinel', 'env'):
            expected = 'REDACTED_BY_CREDACTOR'
        elif mode == 'custom':
            expected = 'REPLACE_CUSTOM'
        else:
            expected, _ = partial_mask(plain)
            assert expected == f'{plain[:4]}{MASK_FILL}{plain[-4:]}'

        go_after = Path(go_path).read_text(encoding='utf-8')
        js_after = Path(js_path).read_text(encoding='utf-8')
        assert go_after == f'package main\n\nvar apiToken = `{expected}\nmore text\n`\n'
        assert js_after == f'const apiToken = `{expected}\nmore text\n`;\n'
        assert go_after.count('`') == 2
        assert js_after.count('`') == 2

        if shutil.which('gofmt'):
            go_proc = subprocess.run(
                ['gofmt', '-e', go_path], capture_output=True, text=True, check=False
            )
            assert go_proc.returncode == 0, go_proc.stderr
            assert go_proc.stderr == ''
        if shutil.which('node'):
            js_proc = subprocess.run(
                ['node', '--check', js_path], capture_output=True, text=True, check=False
            )
            assert js_proc.returncode == 0, js_proc.stderr
            assert js_proc.stderr == ''

        ci_args = ['--ci', '--no-color']
        if mode == 'custom':
            ci_args.extend(['--replacement', 'REPLACE_CUSTOM'])
        ci_args.append(root)
        with pytest.raises(SystemExit) as exc:
            main(ci_args)
        assert exc.value.code == 0

    def test_unquoted_env_value_with_internal_backtick_redacted_whole(self, make_file):
        val = 'abc' + '`' + 'def1234567890'
        path = make_file('.env', f'API_KEY={val}\n')
        findings = scan_file(path, config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [val]

        cfg = Config(no_backup=True, replace_mode='sentinel')
        assert fix_all(findings, os.path.dirname(path), cfg) == 0
        after = Path(path).read_text(encoding='utf-8')
        assert after == 'API_KEY=REDACTED_BY_CREDACTOR\n'
        assert scan_file(path, config=Config(no_color=True)) == []


def _multiline_vendor_redaction_samples() -> list[tuple[str, str, str]]:
    """Build synthetic (case_id, expected_label, token) for block redaction tests."""
    rng = random.Random(2026121911)
    return [
        (
            'vault_hvs',
            'Vault token',
            'hv' + 's.' + cap_rand(rng, CAP_ALNUM_DASH, 100),
        ),
        (
            'vault_hvb',
            'Vault token',
            'hv' + 'b.' + cap_rand(rng, CAP_ALNUM_DASH, 100),
        ),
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


_MULTILINE_VENDOR_REDACT_SAMPLES = _multiline_vendor_redaction_samples()


def _wrap_block_text(style: str, body: str) -> tuple[str, str]:
    if style == 'py_triple':
        return 'doc.py', f'DOC = """\n{body}"""\n'
    return 'doc.js', f'const DOC = `\n{body}`;\n'


class TestMultilineVendorSpanRedaction:
    """Multiline vendor tokens redact cleanly without duplicate heuristic failures."""

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize(
        ('case_id', 'expected_label', 'token'),
        _MULTILINE_VENDOR_REDACT_SAMPLES,
        ids=[row[0] for row in _MULTILINE_VENDOR_REDACT_SAMPLES],
    )
    def test_long_line_vendor_token_redacts_cleanly(
        self, make_file, style, case_id, expected_label, token
    ):
        from credactor.scanner import _MAX_LINE_LENGTH

        pad = ' ' * (_MAX_LINE_LENGTH + 50)
        filename, content = _wrap_block_text(style, f'{pad}{token}\n')
        path = make_file(filename, content)

        findings = scan_file(path, config=Config(no_color=True))
        assert len(findings) == 1, (case_id, style, findings)
        assert findings[0]['type'] == f'multiline:{expected_label}'
        assert findings[0]['full_value'] == token

        cfg = Config(no_backup=True, replace_mode='sentinel')
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)

        after = Path(path).read_text(encoding='utf-8')
        assert token not in after
        assert token[-16:] not in after
        assert scan_file(path, config=Config(no_color=True)) == []

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    def test_duplicate_long_line_vault_tokens_swept_with_zero_failures(self, make_file, style):
        from credactor.scanner import _MAX_LINE_LENGTH

        rng = random.Random(2026121912)
        token = 'hv' + 's.' + cap_rand(rng, CAP_ALNUM_DASH, 100)
        pad = ' ' * (_MAX_LINE_LENGTH + 50)
        filename, content = _wrap_block_text(style, f'{pad}{token} {token}\n')
        path = make_file(filename, content)

        findings = scan_file(path, config=Config(no_color=True))
        assert len(findings) == 1
        assert findings[0]['type'] == 'multiline:Vault token'
        assert findings[0]['full_value'] == token

        cfg = Config(no_backup=True, replace_mode='sentinel')
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (1, 0)

        after = Path(path).read_text(encoding='utf-8')
        assert token not in after
        assert token[-16:] not in after
        assert after.count('REDACTED_BY_CREDACTOR') == 2
        assert scan_file(path, config=Config(no_color=True)) == []

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize(
        ('case_id', 'expected_label', 'token'),
        _MULTILINE_VENDOR_REDACT_SAMPLES,
        ids=[row[0] for row in _MULTILINE_VENDOR_REDACT_SAMPLES],
    )
    def test_short_line_vendor_block_fix_all_exits_zero(
        self, tmp_path, style, case_id, expected_label, token
    ):
        from credactor.cli import main

        repo = tmp_path / f'{style}_{case_id}'
        repo.mkdir()
        filename, content = _wrap_block_text(style, f'  {token}\n')
        src = repo / filename
        src.write_text(content, encoding='utf-8')

        findings = scan_file(str(src), config=Config(no_color=True))
        assert len(findings) == 1, (case_id, style, findings)
        assert findings[0]['type'].endswith(f':{expected_label}')
        assert findings[0]['full_value'] == token

        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', '--no-backup', str(repo)])

        assert exc_info.value.code == 0
        after = src.read_text(encoding='utf-8')
        assert token not in after
        assert token[-16:] not in after
        assert scan_file(str(src), config=Config(no_color=True)) == []

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize('layout', ['other_line', 'same_long_line'])
    @pytest.mark.parametrize('vendor_kind', ['vault', 'slack', 'postman'])
    @pytest.mark.parametrize('heuristic_kind', ['hex40', 'b64_64'])
    def test_separate_heuristic_secret_in_same_block_still_replaced(
        self, make_file, style, layout, vendor_kind, heuristic_kind
    ):
        from credactor.scanner import _MAX_LINE_LENGTH

        rng = random.Random(2026121913)
        if vendor_kind == 'vault':
            vendor_tok = 'hv' + 's.' + cap_rand(rng, CAP_ALNUM_DASH, 100)
        elif vendor_kind == 'slack':
            vendor_tok = (
                'https://'
                + 'hooks.slack.com/workflows/'
                + 'T'
                + cap_rand(rng, CAP_UPPER_DIGITS, 8)
                + '/A'
                + cap_rand(rng, CAP_UPPER_DIGITS, 8)
                + '/'
                + cap_rand(rng, CAP_DIGITS, 10)
                + '/'
                + cap_rand(rng, CAP_ALNUM, 36)
            )
        else:
            vendor_tok = (
                'PM'
                + 'AK-'
                + cap_rand(rng, CAP_HEX_LOWER, 24)
                + '-'
                + cap_rand(rng, CAP_HEX_LOWER, 34)
            )
        extra = (
            cap_rand(rng, CAP_HEX_LOWER, 40)
            if heuristic_kind == 'hex40'
            else cap_rand(rng, CAP_ALNUM, 64)
        )
        pad = ' ' * (_MAX_LINE_LENGTH + 50)
        if layout == 'other_line':
            body = f'{pad}{vendor_tok}\n{extra}\n'
        else:
            body = f'{pad}{vendor_tok} {extra}\n'
        filename, content = _wrap_block_text(style, body)
        path = make_file(filename, content)

        findings = scan_file(path, config=Config(no_color=True))
        assert sorted(f['full_value'] for f in findings) == sorted([vendor_tok, extra])

        cfg = Config(no_backup=True, replace_mode='sentinel')
        replaced, failed = batch_replace_in_file(path, findings, cfg)
        assert (replaced, failed) == (2, 0)

        after = Path(path).read_text(encoding='utf-8')
        assert vendor_tok not in after
        assert extra not in after
        assert scan_file(path, config=Config(no_color=True)) == []

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize('line_kind', ['short', 'long'])
    @pytest.mark.parametrize(
        'case_kind',
        ['discord_slack', 'vault_slash_path', 'terraform_plus_extra'],
    )
    def test_overlapping_heuristic_suffix_fix_all_replaces_once(
        self, tmp_path, capsys, style, line_kind, case_kind
    ):
        from credactor.cli import main
        from credactor.scanner import _MAX_LINE_LENGTH

        rng = random.Random(2026121914)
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

        repo = tmp_path / f'{style}_{line_kind}_{case_kind}'
        repo.mkdir()
        pad = '  ' if line_kind == 'short' else ' ' * (_MAX_LINE_LENGTH + 50)
        filename, content = _wrap_block_text(style, f'{pad}{line_text}\n')
        src = repo / filename
        src.write_text(content, encoding='utf-8')

        findings = scan_file(str(src), config=Config(no_color=True))
        assert len(findings) == 1, (style, line_kind, case_kind, findings)
        assert findings[0]['type'].endswith(f':{expected_label}')
        assert findings[0]['full_value'] == token

        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', '--no-backup', '--no-color', str(repo)])

        assert exc_info.value.code == 0
        out = capsys.readouterr().out
        assert '1 replaced' in out and '0 failed' in out
        after = src.read_text(encoding='utf-8')
        assert token not in after
        assert token[-16:] not in after
        assert scan_file(str(src), config=Config(no_color=True)) == []

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize('line_kind', ['short', 'long'])
    def test_residual_secret_adjacent_to_vendor_span_fix_all_replaces_both(
        self, tmp_path, capsys, style, line_kind
    ):
        from credactor.cli import main
        from credactor.scanner import _MAX_LINE_LENGTH

        rng = random.Random(2026121915)
        vault_tok = 'hv' + 's.' + cap_rand(rng, CAP_ALNUM, 95)
        residual = cap_rand(rng, CAP_ALNUM, 64)
        repo = tmp_path / f'{style}_{line_kind}_residual'
        repo.mkdir()
        pad = '  ' if line_kind == 'short' else ' ' * (_MAX_LINE_LENGTH + 50)
        filename, content = _wrap_block_text(style, f'{pad}{vault_tok}/{residual}\n')
        src = repo / filename
        src.write_text(content, encoding='utf-8')

        findings = scan_file(str(src), config=Config(no_color=True))
        assert len(findings) == 2, (style, line_kind, findings)

        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', '--no-backup', '--no-color', str(repo)])

        assert exc_info.value.code == 0
        out = capsys.readouterr().out
        assert '2 replaced' in out and '0 failed' in out
        after = src.read_text(encoding='utf-8')
        assert vault_tok not in after
        assert vault_tok[4:] not in after
        assert residual not in after
        assert scan_file(str(src), config=Config(no_color=True)) == []

    @pytest.mark.parametrize('style', ['py_triple', 'js_template'])
    @pytest.mark.parametrize('line_kind', ['short', 'long'])
    def test_standalone_copy_of_vendor_body_fix_all_replaces_both_lines(
        self, tmp_path, capsys, style, line_kind
    ):
        from credactor.cli import main
        from credactor.scanner import _MAX_LINE_LENGTH

        rng = random.Random(2026121916)
        body_part = cap_rand(rng, CAP_ALNUM, 95)
        vault_tok = 'hv' + 's.' + body_part
        repo = tmp_path / f'{style}_{line_kind}_standalone'
        repo.mkdir()
        if line_kind == 'short':
            body = f'  {vault_tok}\n  {body_part}\n'
        else:
            pad = ' ' * (_MAX_LINE_LENGTH + 50)
            comment = '# ' if style == 'py_triple' else '// '
            body = f'{pad}{vault_tok}\n{comment}{body_part}\n'
        filename, content = _wrap_block_text(style, body)
        src = repo / filename
        src.write_text(content, encoding='utf-8')

        findings = scan_file(str(src), config=Config(no_color=True))
        assert len(findings) == 2, (style, line_kind, findings)
        assert {f['full_value']: f['line'] for f in findings} == {vault_tok: 2, body_part: 3}

        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', '--no-backup', '--no-color', str(repo)])

        assert exc_info.value.code == 0
        out = capsys.readouterr().out
        assert '2 replaced' in out and '0 failed' in out
        after = src.read_text(encoding='utf-8')
        assert vault_tok not in after
        assert body_part not in after
        assert scan_file(str(src), config=Config(no_color=True)) == []


def _backtick_hex_secret(seed: int) -> str:
    rng = random.Random(seed)
    return ''.join(rng.choice('0123456789abcdef') for _ in range(64))


class TestBacktickTemplateLiteralRedaction:
    """Template literals following stray backticks are detected and redacted."""

    @pytest.mark.parametrize(
        ('case_id', 'seed', 'filename', 'template'),
        [
            (
                'line_comment_lone_backtick',
                2026122101,
                'app.js',
                '// a lone ` in a comment\nconst cfg = `\n{secret}\n`;\n',
            ),
            (
                'double_quote_triple_backtick',
                2026122102,
                'app.js',
                'const help = "use ``` to fence code";\nconst cfg = `\n{secret}\n`;\n',
            ),
            (
                'block_comment_lone_backtick',
                2026122103,
                'app.js',
                '/* lone ` inside block comment */\nconst cfg = `\n{secret}\n`;\n',
            ),
            (
                'single_quote_backtick_char',
                2026122104,
                'app.js',
                "const ch = '`';\nconst cfg = `\n{secret}\n`;\n",
            ),
            (
                'escaped_backtick_in_template',
                2026122105,
                'app.js',
                'const tpl = `prefix \\` still inside\n{secret}\n`;\n',
            ),
            (
                'matched_backticks_in_comment_control',
                2026122106,
                'app.js',
                '// the `name` field\nconst cfg = `\n{secret}\n`;\n',
            ),
            (
                'js_private_class_field',
                2026122107,
                'client.js',
                'class Client {{\n'
                '  #secret;\n'
                '  init() {{\n'
                '    this.#secret = `\n{secret}\n`;\n'
                '  }}\n'
                '}}\n',
            ),
            (
                'js_regex_with_single_quote',
                2026122108,
                'regex.js',
                "const re = /'/; const tpl = `\n{secret}\n`;\n",
            ),
            (
                'go_raw_string_trailing_backslash',
                2026122109,
                'main.go',
                'package main\nvar a = `foo\\`\nvar b = `\n{secret}\n`\n',
            ),
            (
                'jsx_apostrophe_same_line_template',
                2026122110,
                'app.jsx',
                "<p>don't say `it's\n{secret}\n`</p>\n",
            ),
            (
                'jsx_apostrophe_braced_template_with_quote',
                2026122111,
                'app.jsx',
                "<p>don't</p> {{`prefix 'tag'\n{secret}\n`}}\n",
            ),
            (
                'jsx_apostrophe_multiline_template',
                2026122112,
                'app.jsx',
                "<p>don't panic</p>\nconst cfg = `\n{secret}\n`;\n",
            ),
            (
                'js_regex_quote_replace_same_line_template',
                2026122113,
                'app.js',
                "const s = raw.replace(/'/g, '') + `prefix 'tag'\n{secret}\n`;\n",
            ),
            (
                'js_regex_quote_replace_next_line_template',
                2026122114,
                'app.js',
                "const s = raw.replace(/'/g, '');\nconst cfg = `\n{secret}\n`;\n",
            ),
            (
                'js_regex_backtick_test_before_template',
                2026122115,
                'app.js',
                'if (/`/.test(s)) {{}}\nconst cfg = `\n{secret}\n`;\n',
            ),
            (
                'js_regex_backtick_bracketing_template',
                2026122116,
                'app.js',
                'if (/`/.test(a)) {{}}\nconst cfg = `\n{secret}\n`;\nif (/`/.test(b)) {{}}\n',
            ),
            (
                'markdown_fence_in_string_before_template',
                2026122117,
                'app.js',
                'const fence = "```";\nconst cfg = `\n{secret}\n`;\n',
            ),
            (
                'markdown_fence_lang_in_string_before_template',
                2026122118,
                'app.js',
                'const fence = "```js";\nconst cfg = `\n{secret}\n`;\n',
            ),
        ],
        ids=[
            'line_comment_lone_backtick',
            'double_quote_triple_backtick',
            'block_comment_lone_backtick',
            'single_quote_backtick_char',
            'escaped_backtick_in_template',
            'matched_backticks_in_comment_control',
            'js_private_class_field',
            'js_regex_with_single_quote',
            'go_raw_string_trailing_backslash',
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
    def test_fix_all_and_ci_clean_template_secret(
        self, tmp_path, capsys, case_id, seed, filename, template
    ):
        from credactor.cli import main

        secret = _backtick_hex_secret(seed)
        repo = tmp_path / case_id
        repo.mkdir()
        src = repo / filename
        src.write_text(template.format(secret=secret), encoding='utf-8')

        findings = scan_file(str(src), config=Config(no_color=True))
        assert [f['full_value'] for f in findings] == [secret]

        with pytest.raises(SystemExit) as ci_before:
            main(['--ci', str(repo)])
        assert ci_before.value.code == 1
        capsys.readouterr()

        with pytest.raises(SystemExit) as fix_exc:
            main(['--fix-all', '--yes', '--no-backup', str(repo)])
        assert fix_exc.value.code == 0
        out = capsys.readouterr().out
        assert '0 failed' in out

        after = src.read_text(encoding='utf-8')
        assert secret not in after
        assert secret[:16] not in after
        assert secret[-16:] not in after

        with pytest.raises(SystemExit) as ci_after:
            main(['--ci', str(repo)])
        assert ci_after.value.code == 0


class TestSecondCopyOfUrlPassword:
    """The parts of a URL are replaced in every copy of it on the line."""

    TOKENS = (
        'gh' + 'p_' + 'aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3bC6',
        'shp' + 'at_' + '0123456789abcdef' * 2,
    )

    @pytest.mark.parametrize('token', TOKENS, ids=['github', 'shopify'])
    @pytest.mark.parametrize('password', ['z', 'abc12', 'Vq7mRz4kTn9Lw'])
    @pytest.mark.parametrize('copies', [2, 3])
    def test_same_url_more_than_once(self, make_file, token, password, copies):
        url = f'https://{token}:{password}@git.example.com/r'
        path = make_file('a.sh', ' || '.join([f'git clone {url}'] * copies) + '\n')
        config = Config(no_backup=True)
        batch_replace_in_file(path, scan_file(path, config=config), config)
        text = Path(path).read_text()
        assert token not in text
        assert f':{password}@' not in text
        assert text.count('git clone https://') == copies
        assert text.count('@git.example.com/r') == copies


class TestCodeAroundBackticksStays:
    """--fix-all replaces the value and not the backtick or call around it."""

    @pytest.mark.parametrize(
        ('name', 'text'),
        [
            ('a.js', 'await run(`pg_dump --password={}`);\n'),
            ('a.go', 'db, err := sql.Open("postgres", `host=h password={}`)\n'),
            ('a.sh', 'DUMP=$(ssh h `pg_dump --password={}`)\n'),
            ('a.txt', 'use `password: {}` to log in\n'),
            ('a.txt', 'password: ``{}`` and ```x```\n'),
        ],
    )
    @pytest.mark.parametrize('password', ['Kq7vR2mZx9LtHn4W', 'Ab1cd9x', 'Ab1cd9'])
    def test_only_the_value_changes(self, make_file, name, text, password):
        path = make_file(name, text.format(password))
        config = Config(no_backup=True)
        findings = scan_file(path, config=config)
        after = text.format(password)
        # A password under eight characters counts only with the code after it,
        # as in "Ab1cd9`)".
        if len(password) >= 8 or findings:
            after = text.format('REDACTED_BY_CREDACTOR')
        if name == 'a.js':
            assert findings
        batch_replace_in_file(path, findings, config)
        assert Path(path).read_text() == after
        assert scan_file(path, config=config) == []

    def test_backtick_inside_an_env_value_goes_with_it(self, make_file):
        path = make_file('.env', 'DB_PASSWORD=Kq7`vR2mZx9LtHn4W\n')
        config = Config(no_backup=True)
        batch_replace_in_file(path, scan_file(path, config=config), config)
        assert Path(path).read_text() == 'DB_PASSWORD=REDACTED_BY_CREDACTOR\n'


class TestWholeWebhookSecret:
    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    @pytest.mark.parametrize('size', [24, 32, 48, 64])
    def test_no_tail_stays(self, make_file, size, mode):
        rng = random.Random(size)
        secrets = [
            'whsec_' + base64.b64encode(rng.randbytes(size)).decode('ascii') for _ in range(40)
        ]
        assert any('/' in s[38:] or '+' in s[38:] for s in secrets) or size == 24
        path = make_file('a.py', ''.join(f'webhook_secret = "{s}"\n' for s in secrets))
        config = Config(no_backup=True, replace_mode=mode)
        batch_replace_in_file(path, scan_file(path, config=config), config)
        lines = set(Path(path).read_text().splitlines())
        value = '"REDACTED_BY_CREDACTOR"'
        if mode == 'env':
            value = 'os.environ["STRIPE_WEBHOOK_SECRET"]'
        assert lines == {f'webhook_secret = {value}'}


_MARK = 'REDACTED_BY_CREDACTOR'
_PW = 'Vq7mRz4k' + 'Tn9LwXs2'
_WEAK = 'Falcon' + '2291'
_SHOPIFY = 'shp' + 'at_' + '3165abe410739f074bf1430a1b401443'
_GITHUB = 'gh' + 'p_' + 'aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3bC6'
_GITLAB = 'gl' + 'pat-' + 'dR7tY2uI9oP4aS6dF1gH'


def _fixed(make_file, name, text, **options):
    """*text* after --fix-all, which must leave nothing that is found again."""
    path = make_file(name, text)
    config = Config(no_backup=True, **options)
    batch_replace_in_file(path, scan_file(path, config=config), config)
    return Path(path).read_text(encoding='utf-8')


class TestTextAroundUrlStays:
    """Replacing a URL must not take the code or markup after it."""

    @pytest.mark.parametrize('user', ['svc', ''])
    @pytest.mark.parametrize(
        ('name', 'text'),
        [
            ('a.js', 'const u = `{}`; start(u, 1);\n'),
            ('a.go', 'u := `{}`; run(u)\n'),
            ('a.xml', '<c><url>{}</url><name>keep</name></c>\n'),
            ('a.html', '<p>{}<br>keep</p>\n'),
            ('a.sh', 'X=$(curl {}); echo done\n'),
            ('a.sh', 'export X={}; npm start\n'),
            ('a.txt', 'see [link]({}) and more\n'),
            ('a.yaml', 'urls: [{}, other]\n'),
            ('a.json', '{{"u": "{}", "n": "keep"}}\n'),
        ],
    )
    @pytest.mark.parametrize('tail', ['', '/db', '/db?sslmode=require'])
    def test_text_after_the_url(self, make_file, user, name, text, tail):
        url = f'postgres://{user}:{_PW}@db.example.com{tail}'
        assert _fixed(make_file, name, text.format(url)) == text.format(_MARK)

    def test_minified_xml_line(self, make_file):
        rest = '</url>' + '<item id="1">text</item>' * 2000 + '</c>\n'
        text = f'<c><url>https://svc:{_PW}@h.example.com/x'
        assert _fixed(make_file, 'a.xml', text + rest) == f'<c><url>{_MARK}{rest}'

    @pytest.mark.parametrize(
        'host',
        [
            '<host>:5432',
            '<host>/db',
            'db;',
            '`hostname`/db',
            '{host}',
            '${host}:5432/db',
            'h1,h2/db',
        ],
    )
    def test_placeholder_host_is_still_reported(self, make_file, host):
        assert _PW not in _fixed(make_file, 'a.sh', f'U=postgres://svc:{_PW}@{host}\n')

    @pytest.mark.parametrize('tail', ['/{name}', '/{name}?a={b}', '{port}/x', '/a(b)c', '/[a]'])
    def test_f_string_still_parses(self, make_file, tail):
        after = _fixed(make_file, 'a.py', f'u = f"https://svc:{_PW}@h.example.com{tail}" + x\n')
        assert _PW not in after
        ast.parse(after)

    @pytest.mark.parametrize('bracket', [')', ']', '}'])
    def test_query_value_with_a_bracket_is_replaced_whole(self, make_file, bracket):
        value = f'aB3dE6gH{bracket}kLm9pQ2rS'
        text = f'U=https://svc:{_PW}@h.example.com/x?password={value}\n'
        after = _fixed(make_file, '.env', text)
        assert 'aB3dE6gH' not in after
        assert 'kLm9pQ2rS' not in after

    def test_value_that_runs_into_a_closing_tag(self, make_file):
        text = f'<u>https://svc:{_PW}@h.example.com/x?password={{}}</u><n>keep</n>\n'
        after = _fixed(make_file, 'a.xml', text.format(_SHOPIFY))
        assert after == text.replace(_PW, _MARK).format(_MARK)


class TestNothingOfTheUrlStays:
    """Every secret of a URL and of the value around it goes, in one run."""

    @pytest.mark.parametrize('token', [_SHOPIFY, _GITHUB, _GITLAB], ids=['shop', 'gh', 'gl'])
    @pytest.mark.parametrize('value', [_WEAK, 'k3Jd82hsQp', 'uT5wX8yZ1bC4dF7gH0jK'])
    def test_query_secret_next_to_a_token(self, make_file, token, value):
        url = f'https://svc:{_PW}@h.example.com/x?access_token={token}&client_secret={value}'
        after = _fixed(make_file, 'a.py', f'u = "{url}&page={_WEAK[:6]}"\n')
        assert after == (
            f'u = "https://svc:{_MARK}@h.example.com/x?access_token={_MARK}'
            f'&client_secret={_MARK}&page={_WEAK[:6]}"\n'
        )

    @pytest.mark.parametrize('password', ['${DB_PW}', 'xxxx', '%s', _MARK])
    @pytest.mark.parametrize('key', ['client_secret', 'api_key', 'token'])
    @pytest.mark.parametrize('value', [_WEAK, 'k3Jd82hsQp'])
    def test_query_secret_next_to_a_placeholder(self, make_file, password, key, value):
        url = f'https://svc:{password}@h.example.com/x?page=2&{key}='
        after = _fixed(make_file, 'a.sh', f'curl "{url}{value}"\n')
        assert after == f'curl "https://svc:{password}@h.example.com/x?page=2&{_MARK}"\n'

    @pytest.mark.parametrize(
        'query',
        [
            'client_secret=%s',
            'client_secret=TOKEN',
            'client_secret=YOUR_KEY',
            'client_secret=my-secret',
            'client_secret=********',
            'client_id=k3Jd82hsQp',
            'token=:token',
            'token=xxxxxxxx',
            'token={{token}}',
            'page=2',
        ],
    )
    def test_query_without_a_secret(self, query):
        line = f'curl "https://svc:${{DB_PW}}@h.example.com/x?{query}"\n'
        assert scan_line(1, line, 'a.sh', config=Config()) == []

    def test_query_secret_that_stands_earlier_on_the_line(self, make_file):
        secret = 'aB3dE6gH9jK2mN5pQ8rS1tU4'
        text = f'f("{secret}", "https://u:xxxx@h.example.com/?token={secret}")\n'
        after = _fixed(make_file, 'a.py', text)
        assert after == text.replace(secret, _MARK)

    def test_query_secret_equal_to_the_password(self, make_file):
        text = f'u = "https://svc:{_PW}@h.example.com/x?key={_GITHUB}&client_secret={_PW}"\n'
        after = _fixed(make_file, 'a.py', text)
        assert _PW not in after
        assert _GITHUB not in after

    @pytest.mark.parametrize('first', ['xxxx', '${PW}', '<password>'])
    def test_second_host_with_a_real_password(self, make_file, first):
        text = f'U=mongodb://u:{first}@h1,u2:{_PW}@h2/db\n'
        assert _PW not in _fixed(make_file, '.env', text)

    def test_hosts_with_placeholders_only(self):
        line = 'U=mongodb://u:xxxx@h1,u2:${PW}@h2/db\n'
        assert scan_line(1, line, '.env', config=Config()) == []

    @pytest.mark.parametrize('token', [_SHOPIFY, _GITHUB, _GITLAB], ids=['shop', 'gh', 'gl'])
    @pytest.mark.parametrize('other', [_PW, _WEAK])
    @pytest.mark.parametrize('form', ['{0}:{1}', '{1}:{0}', '{0},{1}', '{0}|{1}'])
    def test_value_that_holds_a_token_and_a_password(self, make_file, token, other, form):
        text = f'client_secret = "{form}"\n'
        after = _fixed(make_file, 'a.py', text.format(other, token))
        assert after == text.format(_MARK, _MARK)

    @pytest.mark.parametrize('name', ['.env', 'a.py', 'a.sh'])
    @pytest.mark.parametrize('key', ['DB_URL', 'API_KEY'])
    def test_commented_url_under_a_credential_name(self, make_file, name, key):
        text = f'# {key}=https://svc:{_PW}@h.example.com/x?key={_GITHUB}\n'
        after = _fixed(make_file, name, text)
        assert after == text.replace(_PW, _MARK).replace(_GITHUB, _MARK)

    def test_key_after_a_token_in_a_form_body_stays(self, make_file):
        text = f'secret = "{_SHOPIFY}&email=alice42@example.com&page=12345678"\n'
        assert _fixed(make_file, 'a.py', text) == text.replace(_SHOPIFY, _MARK)

    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'mask'])
    @pytest.mark.parametrize('token', [_GITHUB, _GITLAB], ids=['gh', 'gl'])
    def test_token_in_two_urls_with_the_same_login(self, make_file, token, mode):
        line = ', '.join(f'"https://svc:{_PW}@{h}.example.com/x?t={token}"' for h in 'ab')
        after = _fixed(make_file, 'a.js', f'const u = [{line}];\n', replace_mode=mode)
        assert token not in after
        assert _PW not in after


class TestUrlFixesStayQuick:
    """Time must grow with the length of a line, not with its square."""

    LOGIN = f'https://svc:{_PW}@h.example.com/'

    @pytest.mark.parametrize(
        'line',
        [
            lambda n: ',' * n + '1' + TestUrlFixesStayQuick.LOGIN,
            lambda n: 'x://:1/' * (n // 7),
            lambda n: ''.join(f',http://h{i}:8080/p' for i in range(n // 18)),
            lambda n: 'pass=' * (n // 5),
            lambda n: '?' + '&token=ab12cd34' * (n // 15),
            lambda n: '(' * (n // 2) + ')' * (n // 2),
            lambda n: '&&' * (n // 2),
            lambda n: '${' * (n // 2),
            lambda n: '`' + '${a password=b9 ' * (n // 16),
        ],
        ids=[
            'commas',
            'schemes',
            'hosts',
            'keys',
            'query',
            'brackets',
            'ands',
            'variables',
            'open_variables',
        ],
    )
    @pytest.mark.parametrize('name', ['a.py', 'a.js', 'a.sh'])
    def test_scan(self, line, name):
        def seconds(size):
            text = self.LOGIN + line(size) + '\n'
            started = time.perf_counter()
            scan_line(1, text, name, config=Config())
            return time.perf_counter() - started

        # Eight times the length takes eight times as long, not 64 times. Below half a
        # second the difference is noise.
        assert seconds(160_000) < max(0.5, 25 * seconds(20_000))

    def test_long_list_of_urls_is_reported_in_full(self):
        urls = [f'https://u{i}:Vq7mRz4k{i:05}@h.example.com/x' for i in range(1_500)]
        findings = scan_line(1, ','.join(urls) + '\n', 'a.py', config=Config())
        assert len(findings) == 1_500

    def test_fix_and_report_of_many_urls_on_one_line(self, make_file):
        text = 'URLS=' + ','.join(f'redis://:p{i:03}@h/{i}' for i in range(900)) + '\n'
        path = make_file('.env', text)
        config = Config(no_backup=True, no_color=True, replace_mode='env')
        findings = scan_file(path, config=config)
        started = time.perf_counter()
        print_report(findings, os.path.dirname(path), stream=io.StringIO(), no_color=True)
        batch_replace_in_file(path, findings, config)
        assert time.perf_counter() - started < 10


class TestManyBlocksOnOneLine:
    """Every block that opens on a line used to copy the line up to that place."""

    @pytest.mark.parametrize('name', ['a.py', 'a.js'])
    @pytest.mark.parametrize('part', ['`', 'a`', '"` " ', "'''", '"""'])
    def test_time_grows_with_the_length(self, make_file, name, part):
        path = make_file(name, part * (320_000 // len(part)) + '\n')
        started = time.perf_counter()
        assert scan_file(path, config=Config()) == []
        # 0.1 to 0.5 seconds, and 2 to 15 before.
        assert time.perf_counter() - started < 3

    @pytest.mark.parametrize('key', ['commit=', 'api_key='])
    def test_key_of_a_value_far_along_the_line(self, key):
        value = random.Random(8).randbytes(20).hex()
        line = '`a` ' * 2_000 + f'`{key}{value}`\n'
        found = scan_lines('a.js', ['x\n', line], config=Config())
        assert [(f['line'], f['full_value']) for f in found] == (
            [] if key == 'commit=' else [(2, value)]
        )


def _pem(kind, size, seed=3):
    body = base64.b64encode(random.Random(seed).randbytes(size)).decode('ascii')
    rows = [body[i : i + 64] for i in range(0, len(body), 64)]
    return '\n'.join([f'-----BEGIN {kind}-----', *rows, f'-----END {kind}-----'])


def _ssh_key(size, prefix, seed=4):
    body = base64.b64encode(random.Random(seed).randbytes(size)).decode('ascii')
    return f'{prefix}{body} me@example.com'


_IMAGE = '\n'.join(
    base64.b64encode(random.Random(i).randbytes(57)).decode('ascii') for i in range(20)
)


_HEX = [random.Random(n).randbytes(32).hex() for n in range(3)]
_LONG_PATH = 'windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath-overview'
_BASE64_150 = base64.b64encode(random.Random(9).randbytes(150)).decode()
_BASE64_CERT = base64.b64encode(b'-----BEGIN CERTIFICATE-----\n' + _BASE64_150.encode()).decode()


class TestPublicDataInBlocks:
    """Certificates, public keys, images and names pass for secrets in a
    multi-line string. They are reported, but a rewrite would break them."""

    @pytest.mark.parametrize(
        'data',
        [
            _pem('CERTIFICATE', 900),
            _pem('PUBLIC KEY', 294),
            _pem('PUBLIC KEY', 91),
            _pem('PUBLIC KEY', 44),
            _pem('RSA PUBLIC KEY', 270),
            _ssh_key(33, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA'),
            _ssh_key(279, 'ssh-rsa AAAAB3NzaC1yc2E'),
            _IMAGE,
        ],
        ids=['cert', 'rsa', 'ec', 'ed25519', 'pkcs1', 'ssh_ed25519', 'ssh_rsa', 'image'],
    )
    @pytest.mark.parametrize(
        ('name', 'text'),
        [
            ('a.py', 'DATA = """\n{}\n"""\n'),
            ('a.py', 'DATA = """{}"""\n'),
            ('a.js', 'const data = `\n{}\n`;\n'),
            ('a.go', 'var data = `{}\n`\n'),
        ],
    )
    def test_reported_once_and_left_alone(self, make_file, credactor_caplog, data, name, text):
        path = make_file(name, text.format(data))
        config = Config(no_backup=True)
        findings = scan_file(path, config=config)
        # One for the block, and one if the line pass sees its opening line.
        assert len({f['type'] for f in findings}) == len(findings) <= 2
        assert batch_replace_in_file(path, findings, config) == (0, len(findings))
        assert Path(path).read_text() == text.format(data)
        assert any('not rewritten' in r.getMessage() for r in credactor_caplog.records)

    def test_name_in_code_is_left_alone(self, make_file):
        name = 'someVeryLongMemberNameThatGoesOnAndOnForEverAndEverAgainAndMore'
        text = f'// a stray ` here\nconst x = this.{name};\nrun(x.{name});\n// `\n'
        path = make_file('a.js', text)
        config = Config(no_backup=True)
        replaced, _failed = batch_replace_in_file(path, scan_file(path, config=config), config)
        assert replaced == 0
        assert Path(path).read_text() == text

    @pytest.mark.parametrize('count', [1, 2])
    def test_keys_on_one_or_two_lines_are_replaced(self, make_file, count):
        rows = [base64.b64encode(random.Random(i).randbytes(48)).decode() for i in range(count)]
        after = _fixed(make_file, 'a.py', 'KEYS = """\n' + '\n'.join(rows) + '\n"""\n')
        assert after == 'KEYS = """\n' + f'{_MARK}\n' * count + '"""\n'

    def test_token_and_private_key_next_to_a_certificate(self, make_file):
        cert, key = _pem('CERTIFICATE', 900), _pem('PRIVATE KEY', 121)
        path = make_file('a.py', f'D = """\ntoken: {_GITHUB}\n{cert}\n{key}\n"""\n')
        config = Config(no_backup=True)
        findings = scan_file(path, config=config)
        assert sorted(f['type'].partition(':')[2] for f in findings) == [
            'GitHub token',
            'high-entropy string',
            'private key block',
        ]
        batch_replace_in_file(path, findings, config)
        after = Path(path).read_text()
        assert _GITHUB not in after
        assert cert in after

    @pytest.mark.parametrize(
        'body',
        [
            f'{_HEX[0]}  pkg-1.0.tar.gz\n',
            f'{_HEX[0]} *pkg-1.0.zip\n',
            f'{_HEX[0]} Fix a typo\n{_HEX[1]} Add a test\n',
            f'{_HEX[0]}\n{_HEX[1]}\n{_HEX[2]}\n',
            f'Behaves as in\ncommit {_HEX[0]} of upstream.\n',
            f'commit {_HEX[0]}\nAuthor: A <a@example.com>\n',
            f'https://git.example.com/a/b/blob/{_HEX[0]}/lib/ssl.py#L10\n',
            f'https://docs.example.com/{_LONG_PATH}.html\n',
            f'https://docs.example.com/v2/r2024/{_LONG_PATH}\n',
            f'<img src="data:image/png;base64,{_BASE64_150}">\n',
            f'caBundle: {_BASE64_CERT}\n',
            f'icon: {_BASE64_150 * 3}\n',
            'f(allow_typed_dict_special_forms=allow_typed_dict_special_forms)\n',
        ],
    )
    @pytest.mark.parametrize(
        ('name', 'text'), [('a.py', 'D = """\n{}"""\n'), ('a.js', 'const d = `\n{}`;\n')]
    )
    def test_checksums_links_and_files_are_left_alone(self, make_file, body, name, text):
        path = make_file(name, text.format(body))
        config = Config(no_backup=True)
        findings = scan_file(path, config=config)
        assert findings
        assert batch_replace_in_file(path, findings, config) == (0, len(findings))
        assert Path(path).read_text() == text.format(body)

    @pytest.mark.parametrize(
        'body',
        [
            f'{_HEX[0]}\n',
            f'{_HEX[0]}\n{_HEX[1]}\n',
            f'token {_HEX[0]}\n',
            f'alpha {_HEX[0]}\nbeta {_HEX[1]}\n',
        ],
    )
    def test_hex_keys_are_replaced(self, make_file, body):
        after = _fixed(make_file, 'a.py', f'D = """\n{body}"""\n')
        assert not any(h in after for h in _HEX)

    def test_key_of_a_long_list_named_by_a_report_is_replaced(self, make_file):
        rows = [base64.b64encode(random.Random(n).randbytes(48)).decode() for n in range(4)]
        path = make_file('a.py', 'KEYS = """\n' + '\n'.join(rows) + '\n"""\n')
        config = Config(no_backup=True)
        found = scan_file(path, config=config)
        assert [f['line'] for f in found] == [2]
        for line in (2, 3):
            named = {**found[0], 'line': line, 'full_value': rows[line - 2], 'type': 'gitleaks:key'}
            del named['refuse_reason']
            found.append(named)
        assert batch_replace_in_file(path, deduplicate_findings(found), config) == (2, 1)
        assert Path(path).read_text().splitlines()[1:5] == [_MARK, _MARK, *rows[2:]]

    def test_name_after_a_stray_backtick_still_parses(self, make_file):
        name = 'allow_typed_dict_special_forms'
        text = f'# a stray ` here\nf({name}={name})\n# and ` one\n'
        path = make_file('a.py', text)
        config = Config(no_backup=True)
        batch_replace_in_file(path, scan_file(path, config=config), config)
        assert Path(path).read_text() == text

    def test_random_value_in_dotted_text_is_replaced(self, make_file):
        secret = base64.urlsafe_b64encode(random.Random(8).randbytes(48)).decode()
        after = _fixed(make_file, 'a.py', f'D = """\nid7.{secret}\n"""\n')
        assert secret not in after


class TestCommentedUrlInABlock:
    @pytest.mark.parametrize(
        ('name', 'text'),
        [
            ('a.py', '"""\n# url: {}\n"""\n'),
            ('a.js', 'const t = `\n  // {}\n`;\n'),
        ],
    )
    @pytest.mark.parametrize(
        'url',
        [
            f'https://svc:{_PW}@h.example.com/x?key={_GITHUB}',
            f'https://{_GITHUB}:{_PW}@h.example.com/x',
            f'https://svc:{_WEAK}@h.example.com/x?token={_SHOPIFY}',
        ],
        ids=['query', 'user', 'weak'],
    )
    def test_password_goes_with_the_token(self, make_file, name, text, url):
        after = _fixed(make_file, name, text.format(url))
        for secret in (_PW, _WEAK, _GITHUB, _SHOPIFY):
            url = url.replace(secret, _MARK)
        assert after == text.format(url)


class TestCodeAfterAnUnquotedValue:
    _CALL = 'Vq7(mRz)4kTn9LwXs2'  # without quotes this is a call in a script

    @pytest.mark.parametrize('pw', [_PW, 'Falcon' + '1', 'db_password', _CALL])
    @pytest.mark.parametrize(
        ('name', 'text', 'stay'),
        [
            ('a.sh', 'OUT=$(mysql --password={})\n', [_CALL]),
            ('a.sh', '(export DB_PASSWORD={})\n', [_CALL]),
            ('a.sh', 'OUT=$(curl $(cmd --password={}))\n', [_CALL, 'Falcon1']),
            ('a.py', 'c = connect(host, password={})\n', [_CALL]),
            ('a.py', 'login(password={}).start(1)\n', [_CALL]),
            ('a.html', '<p>password={}</p><b>keep</b>\n', []),
            ('a.xml', '<note>token: {}</note>\n', ['db_password']),
        ],
    )
    def test_code_stays(self, make_file, name, text, stay, pw):
        want = text.format(pw if pw in stay else _MARK)
        assert _fixed(make_file, name, text.format(pw)) == want

    @pytest.mark.parametrize('line', ['password=Vq7mRz4k)Tn9LwXs2', '(password=Vq7mRz4k)Tn9LwXs2'])
    def test_bracket_inside_a_password_goes_with_it(self, make_file, line):
        assert 'Tn9LwXs2' not in _fixed(make_file, 'a.txt', line + '\n')


class TestCommandBehindAnUnquotedValue:
    """In a shell file & | < and > end a word: the command behind them stays."""

    @pytest.mark.parametrize(
        'text',
        [
            'PASSWORD={}&&cmd',
            'PASSWORD={}||cmd',
            'PASSWORD={}|cmd',
            'PASSWORD={}&cmd',
            'PASSWORD={}&',
            'PASSWORD={}&& cmd',
            'PASSWORD={}|gzip -c',
            'PASSWORD={}|7z a x',
            'PASSWORD={}&$CMD',
            'PASSWORD={}&&"$cmd"',
            'mysqldump --password={}>out.sql',
            'mysqldump --password={}>&2',
            'mysqldump --password={}&>out.sql',
            'curl -d password={}&x=1 https://h.example.com',
            'echo "$(cmd --password={}|jq .x)"',
            'bash -c "PASSWORD={}&&cmd"',
            "su - pg -c 'PASSWORD={}|cmd'",
            'eval "PASSWORD={}&cmd"',
            '# PASSWORD={}&&cmd',
            'cat <<EOF\nPASSWORD={}&&cmd\nEOF',
            "cat <<'EOF'\na&b\nEOF\nPASSWORD={}|cmd",
        ],
    )
    @pytest.mark.parametrize('name', ['a.sh', 'a.bash'])
    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'mask'])
    def test_command_stays(self, make_file, name, text, mode):
        after = _fixed(make_file, name, text.format(_PW) + '\n', replace_mode=mode)
        head, tail = (text + '\n').split('{}')
        assert after.startswith(head)
        assert after.endswith(tail)
        assert _PW not in after
        assert len(after) < len(head) + len(tail) + 30
        assert _fixed(make_file, name, after, replace_mode=mode) == after

    @pytest.mark.parametrize(
        ('text', 'want'),
        [
            ('curl https://bob:{}@h.example.com/p&run_me', 'curl {}&run_me'),
            ('curl https://bob:{}@h.example.com/p?a=1&run_me', 'curl {}&run_me'),
            ('curl https://bob:{}@h.example.com/p&', 'curl {}&'),
            ('curl https://bob:{}@h.example.com/p?a=1&b=2', 'curl {}'),
            ('curl https://bob:{}@h.example.com/p&PID=$!', 'curl {}&PID=$!'),
            ('curl "https://bob:{}@h.example.com/p&run_me"', 'curl "{}"'),
            ('sh -c "curl https://bob:{}@h.example.com/p&run_me"', 'sh -c "curl {}&run_me"'),
        ],
    )
    def test_single_ampersand_behind_a_url(self, make_file, text, want):
        assert _fixed(make_file, 'a.sh', text.format(_PW)) == want.format(_MARK)

    @pytest.mark.parametrize(
        ('head', 'scheme'), [('curl ', 'https'), ('URL=', 'https'), ('DB_PASSWORD=', 'pg')]
    )
    @pytest.mark.parametrize('sign', ['&', '&run_me&', '&&'])
    def test_secret_behind_a_url_is_found(self, make_file, head, scheme, sign):
        text = f'{head}{scheme}://bob:{_PW}@h.example.com/p{sign}TOKEN={_PW[::-1]}\n'
        after = _fixed(make_file, 'a.sh', text)
        assert after == f'{head}{_MARK}{sign}TOKEN={_MARK}\n'
        assert _fixed(make_file, 'a.sh', after) == after

    @pytest.mark.parametrize('sign', ['&&', '|', '&', '>'])
    def test_password_with_dots_is_still_found(self, make_file, sign):
        # Without the command it reads like settings.token and is not reported.
        pw = 'dMy.n.ks' + 'SpRf9'
        after = _fixed(make_file, 'a.sh', f'PASSWORD={pw}{sign}run_me\n')
        assert after == f'PASSWORD={_MARK}{sign}run_me\n'

    @pytest.mark.parametrize(
        'pw', ['ab&Cd3xYz9kPq', 'P&ssw0rd2024', 'ab12cd34&x!9k', 'a@b|c@d3Xy9', 'x9\\&Kq7mRz4k']
    )
    def test_sign_in_a_password(self, make_file, pw):
        assert _fixed(make_file, 'a.sh', f'PASSWORD={pw}\n') == f'PASSWORD={_MARK}\n'

    @pytest.mark.parametrize(
        'text',
        [
            "curl -d 'password={}' https://h.example.com",
            'echo "PASSWORD={}"',
            "cat <<'EOF'\nPASSWORD={}\nEOF",
            'echo "a\nPASSWORD={}\n"',
        ],
    )
    @pytest.mark.parametrize('sign', ['&', '|'])
    def test_quoted_text_is_no_command(self, make_file, text, sign):
        after = _fixed(make_file, 'a.sh', text.format(f'{_PW}{sign}river'))
        assert after == text.format(_MARK)

    @pytest.mark.parametrize(
        'text',
        [
            # A quote inside the quotes of ssh, and a comment: no shell reads the value.
            'ssh bob@h "echo \'PASSWORD={}\' >> .env"',
            'ssh bob@h \'echo "PASSWORD={}" >> .env\'',
            'ssh bob@h "docker run -e \'PASSWORD={}\' img"',
            '# PASSWORD={}',
            "echo 'PASSWORD={}' >> .env",
            'cat <<EOF\nPASSWORD={}\nEOF',
        ],
    )
    @pytest.mark.parametrize('end', ['&river', '&&RtkLpvWz', '||RtkLpvWz', '&&Vt4wZ8nB'])
    def test_end_of_a_password_in_text_goes_with_it(self, make_file, text, end):
        after = _fixed(make_file, 'a.sh', text.format(_PW + end) + '\n')
        assert after == text.format(_MARK) + '\n'

    @pytest.mark.parametrize(
        'text', ['# PASSWORD=Example&&Rt2kLp9vWz', 'echo "PASSWORD=Test&&Rt2kLp9vWz" >> .env']
    )
    def test_first_part_that_is_a_placeholder(self, text):
        assert scan_line(1, text, 'a.sh', config=Config())

    @pytest.mark.parametrize(
        'text',
        [
            'PASSWORD=changeme&&./run',
            'PASSWORD=$VAR&&RunMe',
            'PASSWORD=changeme&&make',
            'PASSWORD=changeme&&Something',
            'PASSWORD=changeme&&[[ -f x ]]',
            'rows=$(mysql --password=changeme<db/dump.sql)',
            'echo DB_PASSWORD=changeme>>.env',
            'PASSWORD=changeme|Out-File',
            'PASSWORD=changeme&&bin/deploy2prod',
        ],
    )
    def test_placeholder_in_front_of_a_command(self, text):
        assert scan_line(1, text, 'a.sh', config=Config()) == []

    @pytest.mark.parametrize(
        'text',
        [
            'echo "+ mysql --password={}<dump.sql"\nmysql --password={}<dump.sql\n',
            '# echo PASSWORD={}|tee -a .env\necho PASSWORD={}|tee -a .env\n',
            'name=${{line%% #*}}; mysql --password={}<dump.sql\n',
        ],
    )
    def test_command_stays_when_text_shows_it_too(self, make_file, text):
        after = _fixed(
            make_file, 'a.sh', text.replace('{}', _PW).replace('{{', '{').replace('}}', '}')
        )
        last = text.splitlines()[-1].format(_MARK)
        assert after.splitlines()[-1] == last

    @pytest.mark.parametrize('name', ['.env', 'a.yaml', 'a.txt', 'a.properties'])
    @pytest.mark.parametrize('sign', ['&', '|', '&&'])
    def test_other_files_keep_the_sign_in_the_value(self, make_file, name, sign):
        text = 'PASSWORD: {}\n' if name == 'a.yaml' else 'PASSWORD={}\n'
        after = _fixed(make_file, name, text.format(f'{_PW}{sign}river'))
        assert after == text.format(_MARK)

    @pytest.mark.parametrize('pw', ['sunshine', 'password', 'hunter2'])
    def test_weak_password_is_still_found(self, make_file, pw):
        after = _fixed(make_file, 'a.sh', f'PASSWORD={pw}&&run_me\n')
        assert after == f'PASSWORD={_MARK}&&run_me\n'

    def test_plain_word_that_stands_twice_is_reported_only(self, make_file):
        text = 'USER=admin PASSWORD=admin&&deploy_all\n'
        (finding,) = scan_line(1, text, 'a.sh', config=Config())
        assert finding['full_value'] == 'admin'
        assert finding['refuse_reason']
        assert _fixed(make_file, 'a.sh', text) == text

    def test_secret_in_the_command_is_found(self, make_file):
        after = _fixed(make_file, 'a.sh', f'PASSWORD=$OTHER&&TOKEN={_PW}\n')
        assert after == f'PASSWORD=$OTHER&&TOKEN={_MARK}\n'

    @pytest.mark.parametrize('part', ['password=ab1&', 'PASSWORD=make&&', 'PASSWORD=${a|'])
    def test_long_line_stays_quick(self, part):
        def seconds(size):
            line = part * (size // len(part)) + '\n'
            started = time.perf_counter()
            scan_line(1, line, 'a.sh', config=Config())
            return time.perf_counter() - started

        assert seconds(160_000) < max(0.5, 25 * seconds(20_000))


class TestQuerySecretWithTheSamePasswordEarlier:
    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    @pytest.mark.parametrize('pw', ['Fa' + '229', _WEAK, _PW])
    def test_all_three_go(self, make_file, pw, mode):
        text = (
            f'urls = ["amqp://app:{pw}@mq/x", '
            f'"https://{_GITHUB}:{pw}@api.example.com/x?client_secret={_PW[::-1]}"]\n'
        )
        after = _fixed(make_file, 'a.py', text, replace_mode=mode)
        for secret in (pw, _GITHUB, _PW[::-1]):
            assert secret not in after


@pytest.mark.skipif(shutil.which('bash') is None or os.name == 'nt', reason='needs bash')
class TestEnvModeInShellScripts:
    """The rewritten script prints the variable where it printed the secret, or
    holds the sentinel where a variable would not expand."""

    _VALUE = 'a b$c"d'

    def _run(self, path, env):
        return subprocess.run(
            ['bash', path], capture_output=True, text=True, check=True, env={**os.environ, **env}
        ).stdout

    @pytest.mark.parametrize(
        'script',
        [
            "cat <<EOF\npassword = '{}'\nEOF\n",
            "cat <<-EOF\n\tpassword = '{}'\n\tEOF\necho done\n",
            "cat <<EOF | cat\npassword = '{}'\nEOF\n",
            "printf '%s\\n' \"line\npassword = '{}'\nend\"\n",
            "password='{}'\nprintf '%s\\n' \"$password\"\n",
            'password="{}"\nprintf \'%s\\n\' "$password"\n',
            "# don't stop\npassword='{}'\nprintf '%s\\n' \"$password\"\n",
            'OUT="$(\n  password=\'{}\'; printf \'%s\' "$password"\n)"\nprintf \'%s\\n\' "$OUT"\n',
            'X="a\nb"; password=\'{}\'; printf \'%s\\n\' "$X$password"\n',
            'cat <<< "x"\npassword=\'{}\'\nprintf \'%s\\n\' "$password"\n',
            "n=$((1 << 3))\npassword='{}'\nprintf '%s\\n' \"$n$password\"\n",
            "cat <<EOF\nx ' y\nEOF\npassword='{}'\nprintf '%s\\n' \"$password\"\n",
        ],
    )
    def test_variable_expands(self, make_file, script):
        path = make_file('a.sh', script.format(_PW))
        before = self._run(path, {})
        config = Config(no_backup=True, replace_mode='env')
        batch_replace_in_file(path, scan_file(path, config=config), config)
        assert '${PASSWORD}' in Path(path).read_text()
        assert self._run(path, {'PASSWORD': self._VALUE}) == before.replace(_PW, self._VALUE)

    @pytest.mark.parametrize(
        'script',
        [
            "cat <<'EOF'\npassword = '{}'\nEOF\n",
            "cat <<\\EOF\npassword = '{}'\nEOF\n",
            "printf '%s\\n' 'line\npassword = \"{}\"\nend'\n",
        ],
    )
    def test_text_that_does_not_expand_gets_the_sentinel(self, make_file, script):
        after = _fixed(make_file, 'a.sh', script.format(_PW), replace_mode='env')
        assert after == script.format(_MARK)

    def test_quote_that_never_closes_changes_nothing_below(self, make_file):
        script = "echo it's\npassword='{}'\n"
        after = _fixed(make_file, 'a.sh', script.format(_PW), replace_mode='env')
        assert after == 'echo it\'s\npassword="${PASSWORD}"\n'


class TestQueryValueWithBracketOrAngle:
    """A bracket or a '>' in a URL query value does not end the value."""

    @pytest.mark.parametrize('value', ['lLckq(f1IZsNszj', 'FFZJH)76KaUygem', 'Vq7m[z4k]Tn9LwXs2'])
    @pytest.mark.parametrize('key', ['access_token', 'client_secret', 'password'])
    @pytest.mark.parametrize('login', ['app:${PW}', f'{_GITHUB}:x', 'app:<password>'])
    def test_bracket_in_the_value(self, make_file, login, key, value):
        text = f'f("https://{login}@h.example.com/x?{key}={value}&page=2")\n'
        after = _fixed(make_file, 'a.py', text)
        assert value not in after
        assert after.startswith('f("https://') and after.endswith('&page=2")\n')

    def test_angle_before_another_parameter(self, make_file):
        text = (
            f'{{"u": "mysql://svc:{_PW}@h1/x?sig=O3Uhj>EtqBIMdql&password={_PW[::-1]}", "n": 1}}\n'
        )
        assert _fixed(make_file, 'a.py', text) == f'{{"u": "{_MARK}", "n": 1}}\n'

    @pytest.mark.parametrize(
        'text',
        [
            'curl https://svc:{}@h.example.com/x?q=1>out.txt\n',
            '<a href=https://svc:{}@h.example.com/x?q=1>click</a>\n',
            '<a href=https://svc:{}@h.example.com/x?q=1>a</a><a href=/y?b&c=1>d</a>\n',
        ],
    )
    def test_angle_that_is_code_stays(self, make_file, text):
        after = _fixed(make_file, 'a.html', text.format(_PW))
        head, tail = text.split('https://svc:{}@h.example.com/x?q=1')
        assert after == head + _MARK + tail

    @pytest.mark.parametrize(
        'value', ['${getToken(user)}', '{get_token(user)}', '%(token)s', '[token]']
    )
    def test_template_call_stays(self, make_file, value):
        text = f'u = "https://{_GITHUB}:x@h.example.com/x?token={value}&page=2"\n'
        assert _fixed(make_file, 'a.py', text) == text.replace(_GITHUB, _MARK)


class TestEnvModeReadsTheShell:
    """Where a script does not expand ${NAME}, env mode writes the sentinel."""

    @pytest.mark.parametrize(
        ('text', 'expands'),
        [
            ('R="$(curl -H \'Authorization: token {}\' $U)"\n', False),
            ('R="`curl -H \'Authorization: token {}\' $U`"\n', False),
            ('R="$(curl -H "Authorization: token {}" $U)"\n', True),
            ('echo "one\n$(curl -H \'Authorization: token {}\')\ntwo"\n', False),
            ("cat <<EOF\n$(curl -H 'Authorization: token {}')\nEOF\n", False),
            ("cat <<EOF\nheader: 'token {}'\nEOF\n", True),
            ("cat <<'EOF'\nheader: token {}\nEOF\n", False),
            ("cat <<'END CFG'\nheader: token {}\nEND CFG\n", False),
            ("X='first token {}\nsecond'\n", False),
            ("X=$'it\\'s token {}'\n", False),
        ],
    )
    def test_token_in_quotes(self, make_file, text, expands):
        after = _fixed(make_file, 'run.sh', text.format(_GITHUB), replace_mode='env')
        assert after == text.format('${GITHUB_TOKEN}' if expands else _MARK)

    @pytest.mark.parametrize(
        'before',
        [
            "echo $'it\\'s'\n",
            'n=3\n(( m = 1 << n ))\n',
            'm=$(( (1 << n) + 2 ))\n',
            'cat <<END-CFG\na "\nEND-CFG\n',
            "cat <<'cfg.end'\nit's\ncfg.end\n",
            'cat <<A - <<B\nit\'s\nA\n"\nB\n',
            'v="`echo "a b"`"\n',
            "# don't\n",
            "echo it\\'s\n",
        ],
    )
    def test_code_in_front_of_a_heredoc(self, make_file, before):
        text = f"{before}cat <<EOF\nheader: 'token {{}}'\nEOF\necho 'token {{}}'\n"
        after = _fixed(make_file, 'run.sh', text.format(_GITHUB, _GITHUB), replace_mode='env')
        assert after == text.format('${GITHUB_TOKEN}', _MARK)

    def test_apostrophe_in_a_dotenv_value(self, make_file):
        after = _fixed(make_file, '.env', f"NOTE=it's {_GITHUB}\n", replace_mode='env')
        assert after == "NOTE=it's ${GITHUB_TOKEN}\n"


class TestCopiesOfAReportedValue:
    def _sweep(self, make_file, value, text):
        path = make_file('compose.py', text)
        finding = {
            'file': path,
            'line': 1,
            'type': 'external:gitleaks:password',
            'severity': 'high',
            'full_value': value,
            'value_preview': '',
            'raw': '',
        }
        batch_replace_in_file(path, [finding], Config(no_backup=True))
        return Path(path).read_text()

    def test_value_with_a_dash_is_not_cut_out_of_a_word(self, make_file):
        after = self._sweep(make_file, '-prod1', 'a = "-prod1"\nb = "my-prod1"\nc = "-prod1"\n')
        assert after == f'a = "{_MARK}"\nb = "my-prod1"\nc = "{_MARK}"\n'

    def test_long_password_in_small_letters_is_no_word(self, make_file):
        value = 'qmzkvtrw' + 'plxhbnsd'
        after = self._sweep(make_file, value, f'a = "{value}"\nb = "{value}"\n# {value}\n')
        assert value not in after

    def test_word_on_many_lines_takes_linear_time(self, make_file):
        start = time.perf_counter()
        after = self._sweep(make_file, 'postgres', 'a = "postgres"\n' + 'x postgres y\n' * 50_000)
        assert time.perf_counter() - start < 10
        assert after.count('postgres') == 50_000


class TestBackupsAreNotRewritten:
    """A .env.bak matches the .env.* file type, so it is scanned. Its secrets are
    reported, but a rewrite would destroy the original that the backup is for."""

    def _files(self, root):
        return {p.name: p.read_bytes() for p in Path(root).rglob('*') if p.is_file()}

    @pytest.mark.parametrize('backup_dir', [None, 'backups'])
    def test_later_runs_change_nothing(self, tmp_path, credactor_caplog, backup_dir):
        for name in ('.env', '.env.production', '.env-local'):
            (tmp_path / name).write_text(f'DB_PASSWORD={_PW}\n', encoding='utf-8')
        config = Config(secure_backup_dir=backup_dir and str(tmp_path / backup_dir))

        def run():
            found, _, _, _ = walk_and_scan(str(tmp_path), config=config)
            return fix_all(found, str(tmp_path), config)

        assert run() == 0
        after = self._files(tmp_path)
        assert len(after) == 6
        assert not any('not rewritten' in r.getMessage() for r in credactor_caplog.records)
        for _ in range(2):
            assert run() == 3  # each backup is still reported, and stays unresolved
            assert self._files(tmp_path) == after
        assert any('it is a backup' in r.getMessage() for r in credactor_caplog.records)

    @pytest.mark.parametrize('no_backup', [False, True])
    @pytest.mark.parametrize(
        'name', ['.env.bak', '.ENV.Production.BAK', '.env.bak.bak', 'config.py.bak']
    )
    @pytest.mark.parametrize('ftype', ['variable:password', 'external:gitleaks:password'])
    def test_no_caller_can_rewrite_one(self, make_file, name, ftype, no_backup):
        path = make_file(name, f'DB_PASSWORD={_PW}\n')
        before = self._files(os.path.dirname(path))
        tally = {}
        result = batch_replace_in_file(
            path, [_mk_finding(path, _PW, ftype)], Config(no_backup=no_backup), tally=tally
        )
        assert result == (0, 1)
        assert tally == {'refused': 1}  # not a sign of a stale report
        assert self._files(os.path.dirname(path)) == before

    def test_interactive_review_does_not_ask(self, make_file, monkeypatch, capsys):
        path = make_file('.env.bak', f'DB_PASSWORD={_PW}\n')
        monkeypatch.setattr('builtins.input', lambda *a: pytest.fail('asked'))
        found = [_mk_finding(path, _PW, 'variable:DB_PASSWORD')]
        assert interactive_review(found, os.path.dirname(path), Config()) == 1
        out, err = capsys.readouterr()
        assert 'Not rewritten: it is a backup' in out + err

    def test_name_that_only_holds_bak_is_rewritten(self, make_file):
        path = make_file('.env.bakery', f'DB_PASSWORD={_PW}\n')
        assert batch_replace_in_file(path, [_mk_finding(path, _PW)], Config()) == (1, 0)


class TestOnlyOwnFilesAreRemoved:
    """A backup or temp file is found again by its device and inode, through a
    handle on its directory where the platform has one. A directory moved or
    swapped during the run must not leave the plaintext behind unnoticed, or
    make credactor remove another file of the same name."""

    _TEXT = f'k = "{_AWS_KEY}"\n'

    def _tree(self, tmp_path):
        sub = tmp_path / 'root' / 'sub'
        sub.mkdir(parents=True)
        (sub / 'a.py').write_text(self._TEXT, encoding='utf-8')
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / 'a.py').write_text('x = 1\n', encoding='utf-8')
        (outside / 'a.py.bak').write_text('not ours\n', encoding='utf-8')
        return sub, outside

    def _run(self, sub, **options):
        path = str(sub / 'a.py')
        return batch_replace_in_file(
            path, [_mk_finding(path, _AWS_KEY)], Config(**options), root=str(sub.parent)
        )

    def _after(self, monkeypatch, name, action):
        """Run *action* once redactor.*name* has returned."""
        import credactor.redactor as redactor

        real = getattr(redactor, name)

        def wrapper(*args, **kwargs):
            result = real(*args, **kwargs)
            action()
            return result

        monkeypatch.setattr(redactor, name, wrapper)

    def _outside_is_untouched(self, outside):
        assert {p.name: p.read_text(encoding='utf-8') for p in outside.iterdir()} == {
            'a.py': 'x = 1\n',
            'a.py.bak': 'not ours\n',
        }

    @pytest.mark.parametrize('handle', [True, False])
    @pytest.mark.parametrize('secure_delete', [False, True])
    @pytest.mark.parametrize('swap', [False, True])
    def test_directory_moved_after_the_backup(
        self, tmp_path, monkeypatch, credactor_caplog, handle, secure_delete, swap
    ):
        import credactor.redactor as redactor

        if handle and not redactor._HAS_DIR_FD:
            pytest.skip('no directory handles here')
        monkeypatch.setattr(redactor, '_HAS_DIR_FD', handle)
        credactor_caplog.set_level('INFO', logger='credactor')
        sub, outside = self._tree(tmp_path)
        away = tmp_path / 'away'

        def move():
            os.rename(sub, away)
            if swap:
                _link_dir_or_skip(sub, outside)

        self._after(monkeypatch, '_create_backup', move)
        assert self._run(sub, secure_delete=secure_delete) == (0, 1)
        self._outside_is_untouched(outside)
        assert (away / 'a.py').read_text(encoding='utf-8') == self._TEXT
        messages = [r.getMessage() for r in credactor_caplog.records if r.levelname != 'ERROR']
        claimed = any('a.py.bak: removed' in m for m in messages)
        warned = any('a.py.bak could not be removed' in m for m in messages)
        assert sorted(p.name for p in away.iterdir()) == ['a.py'] + ['a.py.bak'] * (not handle)
        assert (claimed, warned) == (handle, not handle)

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX permission bits')
    @pytest.mark.parametrize('secure_delete', [False, True])
    def test_directory_made_read_only_after_the_backup(
        self, tmp_path, monkeypatch, credactor_caplog, secure_delete
    ):
        if os.geteuid() == 0:
            pytest.skip('root ignores permission bits')
        credactor_caplog.set_level('INFO', logger='credactor')
        sub, _ = self._tree(tmp_path)
        self._after(monkeypatch, '_create_backup', lambda: os.chmod(sub, 0o500))
        try:
            assert self._run(sub, secure_delete=secure_delete) == (0, 1)
        finally:
            os.chmod(sub, 0o700)
        left = (sub / 'a.py.bak').read_bytes()
        assert (left == self._TEXT.encode()) == (not secure_delete)
        assert len(left) == len(self._TEXT)
        messages = [r.getMessage() for r in credactor_caplog.records]
        assert not any('bak: removed' in m for m in messages)
        said = 'overwritten with random bytes' if secure_delete else 'still hold secrets'
        assert any(said in m and 'could not be removed' in m for m in messages)

    @pytest.mark.parametrize('backup_dir', [None, 'backups'])
    @pytest.mark.parametrize('link', [False, True])
    def test_wipe_after_the_write_leaves_another_file_alone(
        self, tmp_path, monkeypatch, credactor_caplog, link, backup_dir
    ):
        sub, outside = self._tree(tmp_path)
        where = tmp_path / backup_dir if backup_dir else sub

        def replace_backup():
            (bak,) = where.glob('*.bak')
            os.rename(bak, tmp_path / 'taken')
            if link:
                try:
                    os.symlink(outside / 'a.py.bak', bak)
                except (OSError, NotImplementedError):
                    pytest.skip('symlinks not supported')
            else:
                bak.write_text('not ours\n', encoding='utf-8')

        self._after(monkeypatch, '_write_atomic', replace_backup)
        options = {'secure_backup_dir': str(where)} if backup_dir else {}
        assert self._run(sub, secure_delete=True, **options) == (1, 0)
        self._outside_is_untouched(outside)
        (bak,) = where.glob('*.bak')
        assert bak.read_text(encoding='utf-8') == 'not ours\n'
        assert any('could not be removed' in r.getMessage() for r in credactor_caplog.records)

    @pytest.mark.parametrize('suffix', ['.credactor.bak', '.credactor.tmp'])
    @pytest.mark.parametrize('before', [True, False])
    def test_directory_swapped_around_a_temp_file(self, tmp_path, monkeypatch, suffix, before):
        import credactor.redactor as redactor

        if not redactor._HAS_DIR_FD:
            pytest.skip('no directory handles here')
        sub, outside = self._tree(tmp_path)
        away = tmp_path / 'away'
        real_mkstemp = tempfile.mkstemp

        def swap():
            os.rename(sub, away)
            _link_dir_or_skip(sub, outside)

        def mkstemp_and_swap(*args, **kwargs):
            if kwargs['suffix'] == suffix and before:
                swap()
            result = real_mkstemp(*args, **kwargs)
            if kwargs['suffix'] == suffix and not before:
                swap()
            return result

        monkeypatch.setattr(redactor.tempfile, 'mkstemp', mkstemp_and_swap)
        assert self._run(sub) == (0, 1)
        self._outside_is_untouched(outside)
        assert [p.name for p in away.iterdir()] == ['a.py']
        assert (away / 'a.py').read_text(encoding='utf-8') == self._TEXT

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX permission bits')
    def test_mode_is_not_given_to_a_file_outside(self, tmp_path, monkeypatch):
        import credactor.redactor as redactor

        if not redactor._HAS_DIR_FD:
            pytest.skip('no directory handles here')
        sub, outside = self._tree(tmp_path)
        away = tmp_path / 'away'
        os.chmod(sub / 'a.py', 0o755)
        os.chmod(outside / 'a.py', 0o600)

        def swap():
            os.rename(sub, away)
            _link_dir_or_skip(sub, outside)

        self._after(monkeypatch, '_write_atomic', swap)
        assert self._run(sub) == (1, 0)
        assert (outside / 'a.py').stat().st_mode & 0o777 == 0o600
        assert (away / 'a.py').stat().st_mode & 0o777 == 0o755

    def test_no_handle_is_left_open(self, tmp_path):
        if not os.path.isdir('/dev/fd'):
            pytest.skip('no /dev/fd')
        sub, _ = self._tree(tmp_path)
        before = len(os.listdir('/dev/fd'))
        assert self._run(sub) == (1, 0)
        assert len(os.listdir('/dev/fd')) == before


class TestScanAlsoReportsTheReplacedKey:
    """The scan reports a private key by its header line. When a report names
    the whole key on that line and it is replaced, both findings are resolved."""

    def _found(self, path, line=1, value=_JSON_KEY):
        native = scan_file(path, config=Config())
        assert [f['type'] for f in native] == ['pattern:private key block']
        return deduplicate_findings([*native, _external(path, value, line, rule='private-key')])

    @pytest.mark.parametrize('mode', ['sentinel', 'env', 'mask'])
    @pytest.mark.parametrize('name', ['sa.json', 'k.py', 'k.yml', '.env'])
    def test_fix_all_counts_both_as_replaced(self, make_file, credactor_caplog, name, mode):
        path = make_file(name, f'{{"private_key": "{_JSON_KEY}"}}\n')
        config = Config(no_backup=True, replace_mode=mode)
        assert fix_all(self._found(path), os.path.dirname(path), config) == 0
        assert not any('private key' in r.getMessage() for r in credactor_caplog.records)
        assert scan_file(path, config=config) == []

    @pytest.mark.parametrize(('answer', 'unresolved'), [('y', 0), ('n', 1)])
    def test_interactive_review_asks_once(self, make_file, monkeypatch, answer, unresolved):
        path = make_file('k.py', f'KEY = "{_JSON_KEY}"\n')
        asked = []
        monkeypatch.setattr('builtins.input', lambda *a: asked.append(1) or answer)
        config = Config(no_backup=True)
        found = self._found(path)
        assert interactive_review(found, os.path.dirname(path), config) == unresolved
        assert len(asked) == 1
        assert ('PRIVATE KEY' in Path(path).read_text(encoding='utf-8')) == bool(unresolved)

    @pytest.mark.parametrize('interactive', [False, True])
    def test_other_secret_on_the_line_is_not_passed_over(
        self, make_file, monkeypatch, capsys, credactor_caplog, interactive
    ):
        # The scan reports only the key on this line, so exit 0 would hide the password.
        path = make_file('k.py', f'KEY = "{_JSON_KEY}"; password = "{_PW}"\n')
        root = os.path.dirname(path)
        config = Config(no_backup=True)
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        run = interactive_review if interactive else fix_all
        assert run(self._found(path), root, config) == 1
        text = Path(path).read_text(encoding='utf-8')
        assert text == f'KEY = "{_MARK}"; password = "{_PW}"\n'
        out, err = capsys.readouterr()
        said = out + err + ''.join(r.getMessage() for r in credactor_caplog.records)
        assert 'another secret stands on this line' in said
        assert run(scan_file(path, config=config), root, config) == 0
        assert _PW not in Path(path).read_text(encoding='utf-8')

    @pytest.mark.parametrize('named', [False, True])
    def test_other_secret_that_is_named_or_allowed_does_not_count(self, make_file, named):
        path = make_file('k.py', f'KEY = "{_JSON_KEY}"; password = "{_PW}"\n')
        root = os.path.dirname(path)
        found = self._found(path)
        allowlist = None
        if named:
            found.append(_external(path, _PW))
        else:
            make_file('.credactorignore', f'value:{_PW}\n')
            allowlist = AllowList(root)
        assert fix_all(found, root, Config(no_backup=True), allowlist) == 0
        assert (_PW in Path(path).read_text(encoding='utf-8')) == (not named)

    def test_second_key_on_the_line_leaves_both_unresolved(self, make_file, credactor_caplog):
        text = f'KEYS = ["{_JSON_KEY}", "{_JSON_KEY.replace("7", "8")}"]\n'
        path = make_file('k.py', text)
        tally = {}
        result = batch_replace_in_file(path, self._found(path), Config(no_backup=True), tally=tally)
        assert result == (0, 2)
        assert tally == {'refused': 2}
        assert Path(path).read_text(encoding='utf-8') == text
        assert any('refusing to redact' in r.getMessage() for r in credactor_caplog.records)

    @pytest.mark.parametrize('native_too', [False, True])
    def test_key_with_the_scanners_own_type_stays_unresolved(
        self, make_file, monkeypatch, native_too
    ):
        # Refused by its type, so it cannot stand in for the header's finding.
        text = f'KEY = "{_JSON_KEY}"\n'
        path = make_file('k.py', text)
        found = [_external(path, _JSON_KEY, rule='private key block')]
        if native_too:
            found += scan_file(path, config=Config())
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        root = os.path.dirname(path)
        assert interactive_review(found, root, Config(no_backup=True)) == len(found)
        assert fix_all(found, root, Config(no_backup=True)) == len(found)
        assert Path(path).read_text(encoding='utf-8') == text

    def test_key_the_report_puts_on_another_line_is_still_refused(self, make_file):
        path = make_file('k.py', f'\nKEY = "{_JSON_KEY}"\n')
        result = batch_replace_in_file(path, self._found(path), Config(no_backup=True))
        assert result == (0, 2)

    def test_multi_line_key_in_the_same_file_is_still_refused(self, make_file, credactor_caplog):
        block = _JSON_KEY.replace('\\n', '\n')
        path = make_file('k.py', f'KEY = "{_JSON_KEY}"\nOTHER = """{block}"""\n')
        native = scan_file(path, config=Config())
        assert [f['line'] for f in native] == [1, 2]
        found = [*native, _external(path, _JSON_KEY, rule='private-key')]
        assert batch_replace_in_file(path, found, Config(no_backup=True)) == (2, 1)
        assert Path(path).read_text(encoding='utf-8') == f'KEY = "{_MARK}"\nOTHER = """{block}"""\n'
        assert any(':2: refusing' in r.getMessage() for r in credactor_caplog.records)

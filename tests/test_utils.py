"""Tests for the shared utility helpers consolidated in Phase 1."""

from pathlib import Path

import pytest

from credactor.utils import (
    _Hidden,
    group_by_file,
    hidden_values,
    in_git_dir,
    mask_value,
    preview,
    relativize,
    resolve_path,
)


class TestInGitDir:
    """SR-16: a .git component is found whatever its case, and with the
    trailing dots and spaces Windows drops when it opens the path."""

    @pytest.mark.parametrize(
        'path',
        ['.git/config', '.GIT/config', '.git./config', '.git /config', '.git. ./x', 'a/.Git/b'],
    )
    def test_git_component(self, tmp_path, path):
        assert in_git_dir(str(tmp_path / path), str(tmp_path))

    @pytest.mark.parametrize(
        'path', ['.gitignore', '.github/workflows/ci.yml', 'git/config', 'a.git/b']
    )
    def test_not_git(self, tmp_path, path):
        assert not in_git_dir(str(tmp_path / path), str(tmp_path))


class TestResolvePath:
    """T29f: a symlink loop resolves to its parent's real path plus its own
    name, the path Python 3.13 returns, where 3.11 and 3.12 raise."""

    def _raise_for(self, monkeypatch, name):
        real = Path.resolve

        def resolve(self, strict=False):
            if self.name == name:
                raise RuntimeError('Symlink loop')
            return real(self, strict=strict)

        monkeypatch.setattr(Path, 'resolve', resolve)

    def test_loop_keeps_its_name_under_the_real_parent(self, tmp_path, monkeypatch):
        (tmp_path / 'real').mkdir()
        self._raise_for(monkeypatch, 'loop.py')
        got = resolve_path(tmp_path / 'real' / 'loop.py')
        assert got == (tmp_path / 'real').resolve() / 'loop.py'

    def test_plain_path_is_resolved(self, tmp_path):
        (tmp_path / 'a.py').write_text('x')
        assert resolve_path(str(tmp_path / 'a.py')) == (tmp_path / 'a.py').resolve()

    def test_os_error_is_not_caught(self, tmp_path, monkeypatch):
        def resolve(self, strict=False):
            raise OSError('denied')

        monkeypatch.setattr(Path, 'resolve', resolve)
        with pytest.raises(OSError):
            resolve_path(tmp_path / 'a.py')


class TestPreview:
    def test_short_value_unchanged(self):
        assert preview('short') == 'short'

    def test_exactly_n_chars_unchanged(self):
        assert preview('a' * 60) == 'a' * 60

    def test_long_value_gets_ellipsis(self):
        # The Phase-1 unification: ingest previews of >60-char values now match
        # the native scanner and gain the ellipsis.
        assert preview('a' * 61) == 'a' * 60 + '...'


class TestRelativize:
    def test_inside_root(self):
        assert relativize('/tmp/repo/src/a.py', Path('/tmp/repo')) == str(Path('src/a.py'))

    def test_outside_root_returns_original(self):
        assert relativize('/etc/passwd', Path('/tmp/repo')) == '/etc/passwd'


class TestGroupByFile:
    def test_groups_and_preserves_insertion_order(self):
        findings = [
            {'file': 'a', 'line': 1},
            {'file': 'b', 'line': 1},
            {'file': 'a', 'line': 2},
        ]
        grouped = group_by_file(findings)
        assert list(grouped.keys()) == ['a', 'b']
        assert [x['line'] for x in grouped['a']] == [1, 2]


class TestHiddenMasking:
    """hidden_values and mask_value hide no_sweep and hidden values, prefixes included."""

    def test_hidden_values_includes_no_sweep_and_hidden(self):
        findings = [
            {'full_value': 'pw1', 'no_sweep': True},
            {'full_value': 'pw2', 'hidden': True},
            {'full_value': 'normal_secret'},
            {'full_value': '', 'hidden': True},
        ]
        assert hidden_values(findings) == frozenset({'pw1', 'pw2'})

    def test_hidden_values_includes_an_external_piece_of_a_part_in_the_same_file(self):
        pw = 'X9kL' + 'm2PqR7vT'
        part = {'file': 'a', 'line': 1, 'type': 'pattern:connection string', 'full_value': pw}
        part['no_sweep'] = True

        def external(value, line=1, file='a'):
            return {'file': file, 'line': line, 'type': 'external:gitleaks:x', 'full_value': value}

        inner, tail = pw[2:], pw[-5:] + '@db.example.com'
        assert hidden_values([external(inner), part, external(tail)]) == {pw, inner, tail}
        # A report can give an old line number, or none.
        assert hidden_values([part, external(inner, line=0)]) == {pw, inner}
        assert hidden_values([part, external(inner, file='b')]) == {pw}
        coded = {**part, 'full_value': 'X9kL%40' + 'm2PqR7vT'}
        assert external('L@m2')['full_value'] in hidden_values([coded, external('L@m2')])
        # One shared character is chance, not a piece of the password.
        assert hidden_values([part, external(pw[-1] + 'zzQ8wN4e')]) == {pw}

    def test_hidden_values_reads_explicit_url_password_field(self):
        findings = [
            {
                'type': 'pattern:connection string',
                'full_value': ':Ab9@',
                'no_sweep': True,
                'url_password': 'Ab9',
            },
            {
                'type': 'pattern:connection string',
                'full_value': 'https://admin:S4cr3t',
                'hidden': True,
                'url_password': 'S4cr3t',
            },
            {
                'type': 'pattern:connection string',
                'full_value': 'foo:bar9xK2m',
                'no_sweep': True,
            },
            {'type': 'variable:secret', 'full_value': 'foo:bar', 'no_sweep': True},
        ]
        assert hidden_values(findings) == frozenset(
            {
                ':Ab9@',
                'Ab9',
                'https://admin:S4cr3t',
                'S4cr3t',
                'foo:bar9xK2m',
                'foo:bar',
            }
        )

    def test_conn_string_passwords_extracts_from_token_free_urls_only(self):
        from credactor.utils import conn_string_passwords

        findings = [
            {
                'type': 'pattern:connection string',
                'full_value': 'https://user:Ab9@db.example.com/app',
            },
            {
                'type': 'multiline:connection string',
                'full_value': 'redis://:S4cr3t@redis.internal/0',
            },
            {
                'type': 'pattern:connection string',
                'full_value': 'https://user:SkipMe@db.example.com/app',
                'no_sweep': True,
            },
            {
                'type': 'pattern:connection string',
                'full_value': 'https://user:HiddenMe@db.example.com/app',
                'hidden': True,
            },
            {
                'type': 'variable:url',
                'full_value': 'https://user:NotConn@db.example.com/app',
            },
        ]
        assert conn_string_passwords(findings) == frozenset({'Ab9', 'S4cr3t'})

    def test_mask_value_hides_prefix_and_near_start(self):
        pw = 'X9kL' + 'm2PqR7vT'
        assert mask_value(f'{pw}_suffix', [pw]) == '[REDACTED]'
        assert mask_value(f'zz{pw}_suffix', [pw]) == '[REDACTED]'
        assert mask_value(pw[:4], [pw]) == '[REDACTED]'
        assert mask_value(pw[:6], [pw]) == '[REDACTED]'
        assert mask_value(f'{pw}_suffix', _Hidden([pw])) == '[REDACTED]'
        assert mask_value('AKIA' + 'IOSFODNN7EXAMPLE', []) == 'AKIA[REDACTED]'

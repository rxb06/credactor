"""Tests for directory walking and file scanning."""

import logging
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

from credactor.config import Config
from credactor.suppressions import AllowList
from credactor.walker import (
    GitUnavailableError,
    _git_env,
    _git_program,
    _is_safe_relpath,
    _parse_diff_plus_path,
    _utf16_error,
    scan_git_history,
    scan_staged_files,
    walk_and_scan,
)


class TestWalkAndScan:
    def test_empty_directory(self, tmp_dir):
        config = Config(no_color=True)
        findings, skipped, json_files, errored = walk_and_scan(tmp_dir, config=config)
        assert findings == []
        assert json_files == []
        assert errored == []

    def test_clean_files(self, tmp_dir):
        py_file = os.path.join(tmp_dir, 'clean.py')
        with open(py_file, 'w') as f:
            f.write('x = 1\nprint("hello")\n')
        config = Config(no_color=True)
        findings, skipped, json_files, errored = walk_and_scan(tmp_dir, config=config)
        assert findings == []
        assert errored == []

    def test_detects_credential(self, tmp_dir):
        py_file = os.path.join(tmp_dir, 'secret.py')
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(py_file, 'w') as f:
            f.write(f'aws_key = "{key}"\n')
        config = Config(no_color=True)
        findings, skipped, json_files, errored = walk_and_scan(tmp_dir, config=config)
        assert len(findings) >= 1

    def test_skips_skip_dirs(self, tmp_dir):
        node_dir = os.path.join(tmp_dir, 'node_modules')
        os.makedirs(node_dir)
        py_file = os.path.join(node_dir, 'secret.py')
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(py_file, 'w') as f:
            f.write(f'aws_key = "{key}"\n')
        config = Config(no_color=True)
        findings, _, _, _ = walk_and_scan(tmp_dir, config=config)
        assert findings == []

    def test_collects_json_files(self, tmp_dir):
        json_file = os.path.join(tmp_dir, 'data.json')
        with open(json_file, 'w') as f:
            f.write('{"key": "value"}\n')
        config = Config(no_color=True)
        _, _, json_files, _ = walk_and_scan(tmp_dir, config=config)
        assert len(json_files) == 1
        assert json_files[0].endswith('data.json')

    def test_custom_skip_dirs(self, tmp_dir):
        custom_dir = os.path.join(tmp_dir, 'vendor')
        os.makedirs(custom_dir)
        py_file = os.path.join(custom_dir, 'secret.py')
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(py_file, 'w') as f:
            f.write(f'aws_key = "{key}"\n')
        config = Config(no_color=True, skip_dirs={'vendor'})
        findings, _, _, _ = walk_and_scan(tmp_dir, config=config)
        assert findings == []

    def test_custom_skip_files(self, tmp_dir):
        py_file = os.path.join(tmp_dir, 'generated.py')
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(py_file, 'w') as f:
            f.write(f'aws_key = "{key}"\n')
        config = Config(no_color=True, skip_files={'generated.py'})
        findings, _, _, _ = walk_and_scan(tmp_dir, config=config)
        assert findings == []

    def test_multiple_files(self, tmp_dir):
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        for i in range(5):
            path = os.path.join(tmp_dir, f'file{i}.py')
            with open(path, 'w') as f:
                f.write(f'key{i} = "{key}"\n')
        config = Config(no_color=True)
        findings, _, _, errored = walk_and_scan(tmp_dir, config=config)
        assert len(findings) >= 5
        assert errored == []

    def test_permission_denied_handled_gracefully(self, tmp_dir):
        """A directory with no scannable files produces no errors."""
        config = Config(no_color=True)
        findings, _, _, errored = walk_and_scan(tmp_dir, config=config)
        assert errored == []

    def test_file_level_suppression_logs_clean_message(self, tmp_dir, credactor_caplog):
        """File-level allowlist suppression logs a clean message; the [SKIP]
        prefix is supplied by the log formatter, not hard-coded in the message.

        Regression guard: suppression messages go to logger.debug and
        _BracketFormatter prepends '  [SKIP] ' for DEBUG records, so a literal
        prefix in the message string would render twice.
        """
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(tmp_dir, 'secret.py'), 'w') as f:
            f.write(f'aws_key = "{key}"\n')
        with open(os.path.join(tmp_dir, '.credactorignore'), 'w') as f:
            f.write('secret.py\n')

        config = Config(no_color=True)
        allowlist = AllowList(tmp_dir)
        walk_and_scan(tmp_dir, config=config, allowlist=allowlist)

        skip_records = [
            r
            for r in credactor_caplog.records
            if 'suppressed by allowlist (file-level)' in r.message
        ]
        assert skip_records, 'expected a file-level suppression log record'
        assert all('[SKIP]' not in r.message for r in skip_records)

    def test_scan_error_populates_errored(self, tmp_dir):
        """scan_file raising an unexpected error populates the errored list."""
        py_file = os.path.join(tmp_dir, 'target.py')
        with open(py_file, 'w') as f:
            f.write('x = 1\n')
        config = Config(no_color=True)
        with mock.patch('credactor.walker.scan_file', side_effect=RuntimeError('injected')):
            _, _, _, errored = walk_and_scan(tmp_dir, config=config)
        resolved = os.path.realpath(py_file)
        assert any(os.path.realpath(e) == resolved for e in errored)

    @pytest.mark.skipif(os.name == 'nt', reason='symlinks')
    def test_symlink_loop_is_errored_not_fatal(self, tmp_dir, monkeypatch):
        # T29f: Python 3.11 and 3.12 raise RuntimeError for a symlink loop
        # where 3.13 returns the path; both must end the same way, with the
        # ignore files that send the path through two more resolves.
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(tmp_dir, 'a.py'), 'w') as f:
            f.write(f'aws = "{key}"\n')
        with open(os.path.join(tmp_dir, '.gitignore'), 'w') as f:
            f.write('*.log\n')
        with open(os.path.join(tmp_dir, '.credactorignore'), 'w') as f:
            f.write('docs/*.md\n')
        os.symlink('loop.py', os.path.join(tmp_dir, 'loop.py'))
        _raise_on_loop(monkeypatch, 'loop.py')
        findings, _, _, errored = walk_and_scan(
            tmp_dir, config=Config(no_color=True), allowlist=AllowList(tmp_dir)
        )
        assert [f['full_value'] for f in findings] == [key]
        assert [os.path.basename(e) for e in errored] == ['loop.py']

    @pytest.mark.skipif(os.name == 'nt', reason='symlinks')
    def test_symlink_loop_still_matches_its_ignore_entry(self, tmp_dir, monkeypatch):
        with open(os.path.join(tmp_dir, '.credactorignore'), 'w') as f:
            f.write('loop.py\n')
        os.symlink('loop.py', os.path.join(tmp_dir, 'loop.py'))
        _raise_on_loop(monkeypatch, 'loop.py')
        _, _, _, errored = walk_and_scan(
            tmp_dir, config=Config(no_color=True), allowlist=AllowList(tmp_dir)
        )
        assert errored == []

    @pytest.mark.skipif(
        not hasattr(os, 'getuid') or os.getuid() == 0,
        reason='chmod 000 is not honoured as root / on Windows',
    )
    def test_unreadable_file_populates_errored(self, tmp_dir):
        """H4: a file that raises OSError on read lands in errored_files (so
        --fail-on-error can exit 2 on it)."""
        py_file = os.path.join(tmp_dir, 'target.py')
        with open(py_file, 'w') as f:
            f.write('api_key = "x"\n')
        os.chmod(py_file, 0o000)
        try:
            _, _, _, errored = walk_and_scan(tmp_dir, config=Config(no_color=True))
            resolved = os.path.realpath(py_file)
            assert any(os.path.realpath(e) == resolved for e in errored)
        finally:
            os.chmod(py_file, 0o644)


def _raise_on_loop(monkeypatch, *names):
    """Make Path.resolve on the named paths raise as 3.11 and 3.12 do."""
    real = Path.resolve

    def resolve(self, strict=False):
        if self.name in names:
            raise RuntimeError(f'Symlink loop from {str(self)!r}')
        return real(self, strict=strict)

    monkeypatch.setattr(Path, 'resolve', resolve)


@pytest.mark.skipif(shutil.which('git') is None, reason='git not installed')
class TestStagedScanning:
    """H3: --staged must scan the staged index blob, not the working tree."""

    def _init_repo(self, tmp_dir):
        subprocess.run(['git', 'init', '-q'], cwd=tmp_dir, check=True, capture_output=True)
        return tmp_dir

    def test_scans_staged_blob_not_worktree(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = os.path.join(repo, 'app.py')
        with open(path, 'w') as f:
            f.write(f'aws = "{key}"\n')
        subprocess.run(['git', 'add', 'app.py'], cwd=repo, check=True, capture_output=True)
        # working tree is now clean; the INDEX still holds the secret
        with open(path, 'w') as f:
            f.write('aws = "clean"\n')
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert len(findings) >= 1
        assert errored == []

    @pytest.mark.skipif(os.name == 'nt', reason='symlinks')
    def test_staged_symlink_loop_is_scanned(self, tmp_dir, monkeypatch):
        # T29f: the staged blob of a link is its target text, read from the
        # index, so a loop is scanned like any other staged file. Here the
        # text holds a key, so the finding goes through the allowlist too.
        repo = self._init_repo(tmp_dir)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(repo, '.credactorignore'), 'w') as f:
            f.write('docs/*.md\n')
        os.symlink(f'{key}.py', os.path.join(repo, 'loop.py'))
        os.symlink('loop.py', os.path.join(repo, f'{key}.py'))
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        _raise_on_loop(monkeypatch, 'loop.py', f'{key}.py')
        findings, errored = scan_staged_files(
            repo, config=Config(no_color=True), allowlist=AllowList(repo)
        )
        assert [(os.path.basename(f['file']), f['full_value']) for f in findings] == [
            ('loop.py', key)
        ]
        assert errored == []

    def test_raises_when_toplevel_unresolvable(self, tmp_dir):
        # L4: if rev-parse fails the dir isn't a usable git repo — this is a hard
        # GitUnavailableError (CLI exit 2), not a false-clean empty return.
        fake = mock.Mock(returncode=128, stdout='', stderr='fatal: not a git repo')
        with (
            mock.patch('credactor.walker.subprocess.run', return_value=fake),
            pytest.raises(GitUnavailableError),
        ):
            scan_staged_files(tmp_dir, config=Config(no_color=True))

    # SR-14: a git failure after a good rev-parse is an error, not a clean scan.
    @pytest.mark.parametrize(
        'failure',
        [
            mock.Mock(returncode=128, stdout='', stderr='fatal: index file corrupt'),
            FileNotFoundError('git'),
            subprocess.TimeoutExpired('git', 30),
        ],
        ids=['exit', 'missing', 'timeout'],
    )
    def test_diff_failure_after_rev_parse_raises(self, tmp_dir, failure):
        ok = mock.Mock(returncode=0, stdout=tmp_dir + '\n', stderr='')

        def run(args, **kwargs):
            if 'rev-parse' in args:
                return ok
            if isinstance(failure, BaseException):
                raise failure
            return failure

        with (
            mock.patch('credactor.walker.subprocess.run', side_effect=run),
            pytest.raises(GitUnavailableError, match='git diff --cached failed'),
        ):
            scan_staged_files(tmp_dir, config=Config(no_color=True))

    def test_corrupt_index_raises(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        subprocess.run(['git', 'config', 'user.email', 't@t'], cwd=repo, check=True)
        subprocess.run(['git', 'config', 'user.name', 't'], cwd=repo, check=True)
        with open(os.path.join(repo, 'app.py'), 'w') as f:
            f.write('x = 1\n')
        subprocess.run(['git', 'add', 'app.py'], cwd=repo, check=True, capture_output=True)
        subprocess.run(['git', 'commit', '-qm', 'x'], cwd=repo, check=True, capture_output=True)
        with open(os.path.join(repo, '.git', 'index'), 'wb') as f:
            f.write(b'DIRC\0\0\0\2\0\0\0\5garbage')
        with pytest.raises(GitUnavailableError):
            scan_staged_files(repo, config=Config(no_color=True))

    def test_history_log_failure_with_commits_raises(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        self._commit_n_times(repo, 1)
        real_run = subprocess.run

        def run(args, **kwargs):
            if 'log' in args:
                return mock.Mock(returncode=128, stdout=b'', stderr=b'fatal: bad object')
            return real_run(args, **kwargs)

        with (
            mock.patch('credactor.walker.subprocess.run', side_effect=run),
            pytest.raises(GitUnavailableError, match='git log failed'),
        ):
            scan_git_history(repo, config=Config(no_color=True))

    def test_history_log_timeout_raises(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        self._commit_n_times(repo, 1)
        real_run = subprocess.run

        def run(args, **kwargs):
            if 'log' in args:
                raise subprocess.TimeoutExpired('git', 30)
            return real_run(args, **kwargs)

        with (
            mock.patch('credactor.walker.subprocess.run', side_effect=run),
            pytest.raises(GitUnavailableError),
        ):
            scan_git_history(repo, config=Config(no_color=True))

    def test_history_with_an_unborn_head_but_other_refs_raises(self, tmp_dir):
        # HEAD names a branch with no commits while another branch has some,
        # as in a bare repository whose default branch was never pushed.
        repo = self._init_repo(tmp_dir)
        self._commit_n_times(repo, 1)
        subprocess.run(['git', 'symbolic-ref', 'HEAD', 'refs/heads/nothere'], cwd=repo, check=True)
        with pytest.raises(GitUnavailableError):
            scan_git_history(repo, config=Config(no_color=True))

    def test_history_with_a_broken_branch_ref_raises(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        self._commit_n_times(repo, 1)
        branch = subprocess.run(
            ['git', 'symbolic-ref', '--short', 'HEAD'],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        with open(os.path.join(repo, '.git', 'refs', 'heads', branch), 'w') as f:
            f.write('')
        with pytest.raises(GitUnavailableError):
            scan_git_history(repo, config=Config(no_color=True))

    def test_history_probe_that_cannot_run_raises(self, tmp_dir):
        repo = self._init_repo(tmp_dir)

        def run(args, **kwargs):
            if 'rev-parse' in args:
                return mock.Mock(returncode=0, stdout='.git\n', stderr='')
            if 'log' in args:
                return mock.Mock(returncode=128, stdout=b'', stderr=b'fatal: no commits')
            raise subprocess.TimeoutExpired('git', 30)

        with (
            mock.patch('credactor.walker.subprocess.run', side_effect=run),
            pytest.raises(GitUnavailableError),
        ):
            scan_git_history(repo, config=Config(no_color=True))

    @pytest.mark.skipif(os.name == 'nt', reason='symlinks')
    def test_history_scans_a_symlink_replaced_by_a_file(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)
        with open(os.path.join(repo, 'x.py'), 'w') as f:
            f.write('x = 1\n')
        os.symlink('x.py', os.path.join(repo, 'cfg.py'))
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-qm', 'link'], **env)
        os.unlink(os.path.join(repo, 'cfg.py'))
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(repo, 'cfg.py'), 'w') as f:
            f.write(f'k = "{key}"\n')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-qm', 'file'], **env)
        findings = scan_git_history(repo, config=Config(no_color=True))
        assert any(f['full_value'] == key for f in findings)

    def test_staged_in_non_git_dir_raises(self, tmp_dir):
        # L4: a plain (non-git) directory is a hard error for --staged
        with pytest.raises(GitUnavailableError):
            scan_staged_files(tmp_dir, config=Config(no_color=True))

    def test_scan_history_in_non_git_dir_raises(self, tmp_dir):
        # L4: same for --scan-history
        with pytest.raises(GitUnavailableError):
            scan_git_history(tmp_dir, config=Config(no_color=True))

    def test_scan_history_empty_repo_is_clean(self, tmp_dir):
        # L4 carve-out: a valid repo with zero commits makes `git log` fail too,
        # but rev-parse succeeds -> NOT an error, just nothing to scan (exit 0).
        repo = os.path.join(tmp_dir, 'empty')
        os.makedirs(repo)
        subprocess.run(['git', 'init'], cwd=repo, check=True, capture_output=True)
        assert scan_git_history(repo, config=Config(no_color=True)) == []

    def test_scan_history_bare_repo_is_scannable(self, tmp_dir):
        # L4 regression: a valid BARE repo (no work tree) must NOT be rejected —
        # `git log` works there, but `git rev-parse --show-toplevel` fails, so the
        # discriminator must be --git-dir (rc 0 in bare repos).
        work = os.path.join(tmp_dir, 'work')
        os.makedirs(work)
        env = dict(check=True, capture_output=True, cwd=work)
        subprocess.run(['git', 'init'], **env)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(work, 'app.py'), 'w') as f:
            f.write(f'aws = "{key}"\n')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'x'], **env)
        bare = os.path.join(tmp_dir, 'bare.git')
        subprocess.run(['git', 'clone', '--bare', work, bare], check=True, capture_output=True)
        findings = scan_git_history(bare, config=Config(no_color=True))  # must NOT raise
        assert any(
            key in f.get('full_value', '') or 'AWS' in f.get('type', '') for f in findings
        ), findings

    def _commit_n_times(self, repo, n):
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)
        for i in range(n):
            with open(os.path.join(repo, 'f.txt'), 'w') as f:
                f.write(f'{i}\n')
            subprocess.run(['git', 'add', '-A'], **env)
            subprocess.run(['git', 'commit', '-m', f'c{i}'], **env)

    def test_scan_history_warns_when_window_truncates(self, tmp_dir, credactor_caplog):
        # A repo deeper than max_commits must say so: a truncated scan's
        # all-clear was previously byte-identical to a fully-scanned clean
        # repo, so secrets older than the window passed with silent exit 0.
        repo = self._init_repo(tmp_dir)
        self._commit_n_times(repo, 3)
        scan_git_history(repo, config=Config(no_color=True), max_commits=2)
        truncations = [r for r in credactor_caplog.records if 'most recent 2' in r.getMessage()]
        assert truncations and 'NOT scanned' in truncations[0].getMessage()

    def test_scan_history_no_warning_at_exact_window(self, tmp_dir, credactor_caplog):
        # Exactly-at-cap repos are fully scanned — no false truncation notice.
        repo = self._init_repo(tmp_dir)
        self._commit_n_times(repo, 3)
        scan_git_history(repo, config=Config(no_color=True), max_commits=3)
        assert not [r for r in credactor_caplog.records if 'NOT scanned' in r.getMessage()]

    def _history_warns(self, repo, caplog, max_commits):
        caplog.clear()
        scan_git_history(repo, config=Config(no_color=True), max_commits=max_commits)
        return any('NOT scanned' in r.getMessage() for r in caplog.records)

    @pytest.mark.parametrize('place', ['before', 'after'])
    def test_scan_history_empty_commits_do_not_use_the_window(
        self, tmp_dir, credactor_caplog, place
    ):
        # git counts only the commits it shows against the limit, and none of
        # these is shown: the scan covers everything, so it must not warn.
        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        self._commit_n_times(repo, 1)

        def add_unshown():
            for _ in range(3):
                subprocess.run(['git', 'commit', '--allow-empty', '-m', 'empty'], **env)

        if place == 'before':
            add_unshown()
        for name in ('a.py', 'b.py'):
            Path(repo, name).write_text('x = 1\n')
            subprocess.run(['git', 'add', '-A'], **env)
            subprocess.run(['git', 'commit', '-m', name], **env)
        subprocess.run(['git', 'rm', '-q', 'a.py'], **env)
        subprocess.run(['git', 'commit', '-m', 'only a deletion'], **env)
        if place == 'after':
            add_unshown()
        assert not self._history_warns(repo, credactor_caplog, 3)
        assert not self._history_warns(repo, credactor_caplog, 4)
        assert self._history_warns(repo, credactor_caplog, 2)

    def test_scan_history_merges_do_not_use_the_window(self, tmp_dir, credactor_caplog):
        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        self._commit_n_times(repo, 1)
        subprocess.run(['git', 'checkout', '-qb', 'side'], **env)
        Path(repo, 'side.py').write_text('x = 1\n')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'side'], **env)
        subprocess.run(['git', 'checkout', '-q', '-'], **env)
        subprocess.run(['git', 'merge', '--no-ff', '-m', 'merge', 'side'], **env)
        subprocess.run(['git', 'mv', 'side.py', 'moved.py'], **env)
        subprocess.run(['git', 'commit', '-m', 'only a rename'], **env)
        assert not self._history_warns(repo, credactor_caplog, 3)
        assert self._history_warns(repo, credactor_caplog, 2)

    def test_scan_history_warns_when_older_commits_cannot_be_read(self, tmp_dir, credactor_caplog):
        # The window is full and git fails on what comes next, so an older
        # commit is there and was not scanned.
        repo = self._init_repo(tmp_dir)
        self._commit_n_times(repo, 3)
        tree = subprocess.run(
            ['git', 'rev-parse', 'HEAD~2^{tree}'],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        blob_dir = Path(repo, '.git', 'objects', tree[:2])
        (blob_dir / tree[2:]).chmod(0o644)
        (blob_dir / tree[2:]).unlink()
        assert self._history_warns(repo, credactor_caplog, 1)

    def test_scan_history_warns_on_overlong_added_lines(self, tmp_dir, credactor_caplog):
        # Same silent-FN class as the working-tree line cap: an added line
        # longer than _MAX_LINE_LENGTH is truncated before matching, so the
        # history pass must say so rather than scan clean silently.
        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(repo, 'blob.py'), 'w') as f:
            f.write('# ' + 'x' * 5000 + f' aws = "{key}"\n')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'long'], **env)
        findings = scan_git_history(repo, config=Config(no_color=True))
        assert not [f for f in findings if f.get('full_value') == key]
        warns = [
            r
            for r in credactor_caplog.records
            if r.levelname == 'WARNING' and 'exceeded' in r.getMessage()
        ]
        assert len(warns) == 1
        assert '1 added line(s)' in warns[0].getMessage()

    def test_scan_history_line_and_commit_fields(self, tmp_dir):
        # The hand-parsed `git log -p` hunk headers must yield the real line
        # number, and each finding must carry the introducing commit's hash —
        # previously only "some finding exists" was asserted.
        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(repo, 'app.py'), 'w') as f:
            f.write(f'import os\nx = 1\naws = "{key}"\n')  # secret on line 3
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'x'], **env)
        head = subprocess.run(
            ['git', 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True, cwd=repo
        ).stdout.strip()
        findings = scan_git_history(repo, config=Config(no_color=True))
        hits = [f for f in findings if f['full_value'] == key]
        assert hits, findings
        assert hits[0]['line'] == 3
        assert hits[0]['commit'] == head[:12]

    def test_ignores_unstaged_worktree_secret(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        path = os.path.join(repo, 'app.py')
        with open(path, 'w') as f:
            f.write('aws = "clean"\n')
        subprocess.run(['git', 'add', 'app.py'], cwd=repo, check=True, capture_output=True)
        # secret exists only in the working tree, NOT staged
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(path, 'w') as f:
            f.write(f'aws = "{key}"\n')
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert findings == []

    def test_scans_staged_blob_from_subdirectory(self, tmp_dir):
        # Scan root is a SUBDIR of the repo: git lists repo-root-relative paths,
        # so the on-disk path must resolve against the repo toplevel, not the
        # subdir (else the path doubles and the reported/redacted path is wrong).
        repo = self._init_repo(tmp_dir)
        subdir = os.path.join(repo, 'sub')
        os.makedirs(subdir)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = os.path.join(subdir, 'app.py')
        with open(path, 'w') as f:
            f.write(f'aws = "{key}"\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(subdir, config=Config(no_color=True))
        assert len(findings) >= 1
        assert errored == []
        # the finding must name the real file, not a doubled .../sub/sub/app.py
        assert os.path.realpath(findings[0]['file']) == os.path.realpath(path)

    def test_scans_staged_unicode_filename(self, tmp_dir):
        # git octal-quotes non-ASCII names under the default core.quotePath;
        # the listing must use -z so the staged secret is not silently skipped.
        repo = self._init_repo(tmp_dir)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = os.path.join(repo, 'café_\U0001f3af.py')
        with open(path, 'w') as f:
            f.write(f'aws = "{key}"\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert len(findings) >= 1
        assert errored == []

    def _stage_json_secret(self, repo, name='credentials.json'):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(repo, name), 'w') as f:
            f.write(f'{{"aws_key": "{key}"}}\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        return key

    def test_staged_txt_scanned(self, tmp_dir):
        # .txt parity for the pre-commit gate: a staged notes file with a
        # secret previously passed silently (unlike .json, with no warning).
        repo = self._init_repo(tmp_dir)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = os.path.join(repo, 'notes.txt')
        with open(path, 'w') as f:
            f.write(f'prod key: aws_key = "{key}"\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert [f for f in findings if f.get('full_value') == key]

    def test_staged_utf16_blob_scanned(self, tmp_dir):
        # Staged/working-tree parity for UTF-16: the tree path detects
        # NUL-interleaved files via detect_encoding, so the staged blob
        # decode must too — or a UTF-16 secret sails through the pre-commit
        # gate that the tree scan flags.
        repo = self._init_repo(tmp_dir)
        path = os.path.join(repo, 'u16.py')
        with open(path, 'wb') as f:
            f.write('secret_key = "x9Kp2mQv8rT4wYbN7jHs3fLd"\n'.encode('utf-16-le'))
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert [f for f in findings if f['type'] == 'variable:secret_key']

    def test_staged_truncated_utf16_blob_no_crash(self, tmp_dir):
        # A truncated UTF-16 blob must never crash the pre-commit hook.
        repo = self._init_repo(tmp_dir)
        path = os.path.join(repo, 'trunc.py')
        with open(path, 'wb') as f:
            f.write('secret_key = "x9Kp2mQv8rT4wYbN7jHs3fLd"\n'.encode('utf-16-le')[:-1])
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        # No exception is the contract; finding presence is not promised.

    _U16_KEY = 'AKIA' + '4HJR6WPT3XLQ8NVB'

    def _scan_both(self, repo, raw):
        """The staged scan and the directory scan of one file that holds *raw*."""
        with open(os.path.join(repo, 'u16.py'), 'wb') as f:
            f.write(raw)
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        staged = scan_staged_files(repo, config=Config(no_color=True))
        walked = walk_and_scan(repo, config=Config(no_color=True))
        return staged, (walked[0], walked[3])

    @pytest.mark.parametrize('detector', [True, False])
    @pytest.mark.parametrize('bom', [True, False])
    @pytest.mark.parametrize('codec', ['utf-16-le', 'utf-16-be'])
    @pytest.mark.parametrize('lines', [0, 600])
    @pytest.mark.parametrize('damage', ['cut', 'extra', 'early', 'middle'])
    def test_staged_odd_utf16_is_errored(
        self, tmp_dir, monkeypatch, credactor_caplog, detector, bom, codec, lines, damage
    ):
        # The blob was read as UTF-8 instead, which no pattern matches, so the
        # hook passed with exit 0 while a directory scan counted it as errored.
        import credactor.utils as utils

        if not detector:
            monkeypatch.setattr(utils, 'charset_normalizer', None)
        filler = '# a comment line\n' * lines
        text = f'{filler}aws_key = "{self._U16_KEY}"\n{filler}'
        raw = ('\ufeff' * bom + text).encode(codec)
        half = len(raw) // 4 * 2
        raw = {
            'cut': raw[:-1],
            'extra': raw + b'\n',
            'early': raw[:400] + b'x' + raw[400:],
            'middle': raw[:half] + b'x' + raw[half:],
        }[damage]
        assert len(raw) % 2
        (findings, errored), (_, walk_errored) = self._scan_both(self._init_repo(tmp_dir), raw)
        assert findings == []
        warnings = [r.getMessage() for r in credactor_caplog.records if r.levelname == 'WARNING']
        assert [Path(e).name for e in errored] == ['u16.py']
        assert any('Cannot read staged u16.py: damaged UTF-16' in w for w in warnings)
        # A directory scan may only warn when the odd byte is not at the end.
        assert walk_errored or damage in ('early', 'middle')

    @pytest.mark.parametrize('codec', ['utf-16-le', 'utf-16-be'])
    @pytest.mark.parametrize(('lines', 'damage'), [(3, 'cut'), (400, 'cut'), (400, 'middle')])
    def test_staged_odd_utf16_with_little_ascii_is_errored(self, tmp_dir, codec, lines, damage):
        # Too few NULs for the signature check. charset_normalizer still knows
        # the file, so the directory scan counts the longer ones as errored.
        pytest.importorskip('charset_normalizer')
        comment = '# \u6f22\u5b57\u4e2d\u6587\u6587\u5b57\u8a2d\u5b9a\n' * lines
        raw = f'{comment}aws_key = "{self._U16_KEY}"\n{comment}'.encode(codec)
        half = len(raw) // 4 * 2
        raw = raw[:-1] if damage == 'cut' else raw[:half] + b'x' + raw[half:]
        (_, errored), (_, walk_errored) = self._scan_both(self._init_repo(tmp_dir), raw)
        assert [Path(e).name for e in errored] == ['u16.py']
        assert walk_errored or lines == 3

    @pytest.mark.parametrize('raw', [b'a\0bcd', b'x\0y\0z = 12\n'])
    def test_staged_short_file_with_stray_nul_is_not_errored(self, tmp_dir, raw):
        assert len(raw) % 2
        (_, errored), (_, walk_errored) = self._scan_both(self._init_repo(tmp_dir), raw)
        assert errored == walk_errored == []

    def test_staged_odd_utf16_exits_2(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        raw = f'aws_key = "{self._U16_KEY}"\n'.encode('utf-16-le')[:-1]
        self._scan_both(repo, raw)
        for flags in ([], ['--fail-on-error']):
            proc = subprocess.run(
                [sys.executable, '-m', 'credactor', '--staged', '--ci', *flags, repo],
                capture_output=True,
                text=True,
            )
            assert proc.returncode == 2, proc.stderr
            assert '1 staged file(s) could not be read' in proc.stderr
            assert self._U16_KEY not in proc.stdout + proc.stderr

    def test_staged_plain_line_behind_utf16_is_errored(self, tmp_dir):
        # An even number of bytes decodes, to a few Chinese characters.
        text = '\ufeffhost = "db1"\r\n'.encode('utf-16-le')
        raw = text + b'token = "%s"\r\n' % self._U16_KEY.encode()
        raw += b'#' * (len(raw) % 2)
        (_, errored), _ = self._scan_both(self._init_repo(tmp_dir), raw)
        assert [Path(e).name for e in errored] == ['u16.py']

    @pytest.mark.parametrize('codec', ['utf-16-le', 'utf-16-be'])
    @pytest.mark.parametrize('bom', ['', '\ufeff'])
    def test_staged_chinese_text_is_not_damaged(self, tmp_dir, codec, bom):
        # The bytes of these characters are printable ASCII and a line end.
        text = '# \u6570\u636e\u5b58\u5728\u7528\u6237\u672c\u5730\u4e3b\u673a\u4e0a\r\n'
        raw = (bom + text + 'host = "db1"\r\nport = 5432\r\n').encode(codec)
        (_, errored), _ = self._scan_both(self._init_repo(tmp_dir), raw)
        assert errored == []

    @pytest.mark.parametrize('line', [b'var a=1;' * 50_000, b'a b.c-' * 60_000, b'\na' * 90_000])
    def test_long_plain_line_in_utf16_stays_fast(self, line):
        raw = '\ufeffx = 1\r\n'.encode('utf-16-le') + line
        start = time.perf_counter()
        _utf16_error(raw, 'utf-16-le')
        assert time.perf_counter() - start < 2

    def test_staged_ignored_file_is_not_read(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        Path(repo, '.credactorignore').write_text('u16.py\n', encoding='utf-8')
        self._scan_both(repo, 'x = "db1"\n'.encode('utf-16-le')[:-1])
        found, errored = scan_staged_files(repo, config=Config(), allowlist=AllowList(repo))
        assert found == errored == []

    def test_staged_secrets_in_other_files_are_listed(self, tmp_dir):
        repo = self._init_repo(tmp_dir)
        Path(repo, 'app.py').write_text(f'k = "{self._U16_KEY}"\n', encoding='utf-8')
        subprocess.run(['git', 'add', 'app.py'], cwd=repo, check=True, capture_output=True)
        self._scan_both(repo, 'x = "db1"\n'.encode('utf-16-le')[:-1])
        proc = subprocess.run(
            [sys.executable, '-m', 'credactor', '--staged', '--ci', repo],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 2
        assert 'app.py' in proc.stdout
        assert self._U16_KEY not in proc.stdout + proc.stderr

    def test_staged_odd_utf16_keeps_findings_of_its_utf8_part(self, tmp_dir):
        # An ASCII line appended to a UTF-16 file is still searched.
        raw = '# a comment line\n'.encode('utf-16-le') * 9 + b'k = "%s"' % self._U16_KEY.encode()
        raw += b'\n' * (1 - len(raw) % 2)
        (findings, errored), _ = self._scan_both(self._init_repo(tmp_dir), raw)
        assert [f['full_value'] for f in findings] == [self._U16_KEY]
        assert [Path(e).name for e in errored] == ['u16.py']

    @pytest.mark.parametrize(
        ('head', 'tail', 'codec'),
        [
            ('\ufeff', '', 'utf-16-le'),
            ('\ufeff', '', 'utf-16-be'),
            ('', '# \u6f22\u5b57\n', 'utf-16-le'),
            ('', '# \u6f22\u5b57\n', 'utf-16-be'),
            ('', 'a\0b\n', 'utf-8'),
            ('\ufeff', '', 'utf-8'),
            ('# caf\xe9\n', '', 'latin-1'),
            (''.join(map(chr, range(256))), '\n', 'latin-1'),
        ],
    )
    def test_staged_readable_encodings_are_not_errored(self, tmp_dir, head, tail, codec):
        raw = f'{head}\naws_key = "{self._U16_KEY}"\n{tail}'.encode(codec)
        (findings, errored), _ = self._scan_both(self._init_repo(tmp_dir), raw)
        assert [f['full_value'] for f in findings] == [self._U16_KEY]
        assert errored == []

    def test_staged_secret_with_unicode_separator_in_value_found(self, tmp_dir):
        # B1: the staged line split must match the working-tree open().readlines()
        # universal-newline behaviour. A secret value embedding a form-feed
        # (\x0c, a legal source byte) is ONE line in the tree scan; str.splitlines()
        # would break it across two lines and slip it past the pre-commit gate.
        from credactor.scanner import scan_file
        from credactor.suppressions import AllowList

        repo = self._init_repo(tmp_dir)
        token = 'x9Kp2mQv8rT4wYbN\x0c7jHs3fLd5aQ9'  # form-feed inside the value
        path = os.path.join(repo, 'cfg.py')
        with open(path, 'w', newline='') as f:
            f.write(f'secret_key = "{token}"\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        staged, _ = scan_staged_files(repo, config=Config(no_color=True))
        # Working-tree scan of the same bytes is the parity reference.
        tree = scan_file(path, config=Config(no_color=True), allowlist=AllowList(repo))
        assert tree, 'control: the working-tree scan must flag it'
        assert len(staged) == len(tree)
        assert any(f['type'] == 'variable:secret_key' for f in staged)

    def test_staged_pnpm_lock_excluded(self, tmp_dir):
        # S2: lockfiles are SKIP_FILES on every path. pnpm-lock.yaml has a scanned
        # extension (.yaml), so the staged path was scanning it while the directory
        # walk skips it — it must be excluded on the staged path too.
        repo = self._init_repo(tmp_dir)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(repo, 'pnpm-lock.yaml'), 'w') as f:
            f.write(f'integrity: "{key}"\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, _ = scan_staged_files(repo, config=Config(no_color=True))
        assert findings == []  # lockfile skipped on the staged path

    def test_staged_config_skip_files_honored(self, tmp_dir):
        # S2 (second divergence): the staged path must honour config.skip_files
        # for scanned-extension files, exactly as the directory walk does.
        repo = self._init_repo(tmp_dir)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(repo, 'custom.yaml'), 'w') as f:
            f.write(f'token = "{key}"\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, _ = scan_staged_files(
            repo, config=Config(no_color=True, skip_files={'custom.yaml'})
        )
        assert findings == []

    def test_staged_oversized_blob_skipped(self, tmp_dir, monkeypatch, credactor_caplog):
        # Parity with scan_file's 50 MB ceiling: the staged path buffers the
        # whole index blob, so a too-large file must be skip-with-WARN (not
        # scanned, not OOM) exactly like the working-tree path. The cap is
        # monkeypatched down so the test stays small.
        import credactor.walker as walker

        repo = self._init_repo(tmp_dir)
        monkeypatch.setattr(walker, '_MAX_FILE_SIZE', 64)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = os.path.join(repo, 'big.py')
        with open(path, 'w') as f:
            f.write('# ' + 'x' * 200 + f'\naws = "{key}"\n')  # well over 64 bytes
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert findings == []  # skipped, not scanned
        assert errored == []  # too-large is a skip, not an error
        assert any(
            'file too large' in r.message and 'big.py' in r.message
            for r in credactor_caplog.records
        )

    def test_staged_nul_bearing_non_utf16_warns_encoding(self, tmp_dir, credactor_caplog):
        # NUL-bearing but NOT clean UTF-16 (here UTF-32-LE): the working-tree
        # path's detect_encoding falls back to latin-1 AND warns. The staged
        # path must emit the same encoding WARN so the pre-commit gate signals
        # the ambiguous-encoding miss instead of a quiet pass.
        repo = self._init_repo(tmp_dir)
        path = os.path.join(repo, 'u32.py')
        with open(path, 'wb') as f:
            f.write('secret_key = "x9Kp2mQv8rT4wYbN7jHs3fLd"\n'.encode('utf-32-le'))
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert errored == []
        assert any(
            'could not confirm encoding of staged' in r.message and 'u32.py' in r.message
            for r in credactor_caplog.records
            if r.levelname == 'WARNING'
        )

    def test_staged_json_dotfile_consistent_with_walk(self, tmp_dir):
        # A file literally named '.json' has suffix '' (not '.json'), so it is
        # NOT treated as JSON — matching the directory walk's suffix check, not
        # the old name.endswith() which classified it as JSON. With no
        # scannable extension it is simply skipped, never raising the .json
        # skip warning.
        repo = self._init_repo(tmp_dir)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(repo, '.json'), 'w') as f:
            f.write(f'aws = "{key}"\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert findings == []
        assert errored == []

    def test_staged_json_scanned_with_scan_json(self, tmp_dir):
        # A staged .json secret must be caught when --scan-json is set — the
        # staged path previously never consulted config.scan_json at all.
        repo = self._init_repo(tmp_dir)
        key = self._stage_json_secret(repo)
        findings, errored = scan_staged_files(repo, config=Config(scan_json=True, no_color=True))
        assert any(key == f['full_value'] for f in findings), findings
        assert errored == []

    def test_staged_json_skipped_with_warning_without_scan_json(self, tmp_dir, credactor_caplog):
        # Without --scan-json the .json file is skipped, but never silently:
        # the pre-commit gate must not give a false all-clear with no signal.
        repo = self._init_repo(tmp_dir)
        self._stage_json_secret(repo)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert findings == []
        assert errored == []
        # the warning must NAME the skipped file, not just announce a skip
        assert any(
            'Staged .json file skipped' in r.message and 'credentials.json' in r.message
            for r in credactor_caplog.records
        )

    def test_staged_crlf_blob_normalized(self, tmp_dir):
        # Staged content is universal-newline normalized like the file path.
        # The discriminating case is a MULTILINE finding: per-line raws were
        # always rstrip()ed, but the multiline pass's block preview leaked
        # literal \r from CRLF blobs before normalization.
        repo = self._init_repo(tmp_dir)
        subprocess.run(
            ['git', 'config', 'core.autocrlf', 'false'], cwd=repo, check=True, capture_output=True
        )
        secret = 'aB3dE5gH7jK9mN1pQ4sU6wX8zC2vF0yT5rL8nM3kP7qW1eR9tY4uI6oA2sD5fG8h'
        with open(os.path.join(repo, 'note.py'), 'wb') as f:
            f.write(f'doc = """\r\nembedded blob\r\n{secret}\r\n"""\r\n'.encode())
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        multiline = [f for f in findings if f['type'].startswith('multiline:')]
        assert any(f['full_value'] == secret for f in multiline), findings
        assert all('\r' not in f['raw'] for f in findings)
        assert errored == []

    def test_staged_multiline_secret_detected(self, tmp_dir):
        # The staged path reuses scan_lines(), so a secret inside a
        # triple-quoted block is caught. The old bare per-line loop missed it:
        # the high-entropy pass requires a preceding quote on the same line,
        # which a bare line inside a multi-line string never has.
        repo = self._init_repo(tmp_dir)
        secret = 'aB3dE5gH7jK9mN1pQ4sU6wX8zC2vF0yT5rL8nM3kP7qW1eR9tY4uI6oA2sD5fG8h'
        with open(os.path.join(repo, 'note.py'), 'w') as f:
            f.write(f'doc = """\nembedded config blob\n{secret}\n"""\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert any(
            f['type'].startswith('multiline:') and f['full_value'] == secret for f in findings
        ), findings
        assert errored == []

    def test_staged_pem_scanned_as_block(self, tmp_dir):
        # scan_lines() applies the PEM state machine to staged blobs: the key
        # is reported once as a block (header line) with the body skipped. The
        # old per-line loop labelled it 'private key header' instead.
        repo = self._init_repo(tmp_dir)
        with open(os.path.join(repo, 'server.pem'), 'w') as f:
            f.write(
                '-----BEGIN RSA PRIVATE KEY-----\n'
                'MIIEpAIBAAKCAQEA7examplebodyline1\n'
                'MIIEpAIBAAKCAQEA7examplebodyline2\n'
                '-----END RSA PRIVATE KEY-----\n'
            )
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)
        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert any(f['type'] == 'pattern:private key block' and f['line'] == 1 for f in findings), (
            findings
        )
        assert errored == []

    def test_staged_json_lockfile_stays_excluded(self, tmp_dir, credactor_caplog):
        # SKIP_FILES lockfiles are excluded with and without --scan-json, and
        # never trigger the skip warning (matching the directory walk).
        repo = self._init_repo(tmp_dir)
        self._stage_json_secret(repo, name='package-lock.json')
        for cfg in (Config(scan_json=True, no_color=True), Config(no_color=True)):
            findings, _errored = scan_staged_files(repo, config=cfg)
            assert findings == []
        assert not any('Staged .json file skipped' in r.message for r in credactor_caplog.records)

    def test_staged_opening_line_and_inner_hex_both_reported(self, tmp_dir):
        import random

        repo = self._init_repo(tmp_dir)
        alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        rng = random.Random(53)
        py_ghp = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        py_hex = ''.join(rng.choice('0123456789abcdef') for _ in range(40))
        js_ghp = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        js_hex = ''.join(rng.choice('0123456789abcdef') for _ in range(40))
        with open(os.path.join(repo, 'app.py'), 'w') as f:
            f.write(f'DOC = """{py_ghp}\n  {py_hex}\n"""\n')
        with open(os.path.join(repo, 'app.js'), 'w') as f:
            f.write(f'const doc = `{js_ghp}\n  {js_hex}\n`;\n')
        subprocess.run(['git', 'add', '-A'], cwd=repo, check=True, capture_output=True)

        findings, errored = scan_staged_files(repo, config=Config(no_color=True))
        assert errored == []
        py_hits = [(f['line'], f['full_value']) for f in findings if f['file'].endswith('app.py')]
        js_hits = [(f['line'], f['full_value']) for f in findings if f['file'].endswith('app.js')]
        assert py_hits == [(1, py_ghp), (2, py_hex)]
        assert js_hits == [(1, js_ghp), (2, js_hex)]

    def test_scan_history_multiline_blocks_and_context_lines(self, tmp_dir):
        import random

        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)

        rng = random.Random(61)
        py_hex = ''.join(rng.choice('0123456789abcdef') for _ in range(40))
        js_hex = ''.join(rng.choice('0123456789abcdef') for _ in range(40))

        py_path = os.path.join(repo, 'secrets.py')
        js_path = os.path.join(repo, 'secrets.js')
        with open(py_path, 'w') as f:
            f.write(f'DOC = """\n  {py_hex}\n"""\n')
        with open(js_path, 'w') as f:
            f.write(f'const doc = `\nheader line\n  {js_hex}\n`;\n')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'add blocks'], **env)
        c1 = subprocess.run(
            ['git', 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True, cwd=repo
        ).stdout.strip()[:12]

        # Modify only line 4 so all 3 lines of the triple-quoted block appear
        # as untouched context (' ') lines inside commit 2's diff hunk.
        with open(py_path, 'w') as f:
            f.write(f'DOC = """\n  {py_hex}\n"""\nextra = 1\n')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'edit after block'], **env)

        # Delete both files so the secrets only exist in committed history.
        subprocess.run(['git', 'rm', 'secrets.py', 'secrets.js'], **env)
        subprocess.run(['git', 'commit', '-m', 'remove files'], **env)

        findings = scan_git_history(repo, config=Config(no_color=True))
        py_hits = [f for f in findings if f['full_value'] == py_hex]
        js_hits = [f for f in findings if f['full_value'] == js_hex]
        assert len(py_hits) == 1, py_hits
        assert py_hits[0]['line'] == 2
        assert py_hits[0]['commit'] == c1
        assert len(js_hits) == 1, js_hits
        assert js_hits[0]['line'] == 3
        assert js_hits[0]['commit'] == c1

    def test_scan_history_opening_line_matches_staged_scan(self, tmp_dir):
        import random

        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)

        alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        rng = random.Random(67)
        py_ghp = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        py_hex = ''.join(rng.choice('0123456789abcdef') for _ in range(40))
        js_ghp = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        js_hex = ''.join(rng.choice('0123456789abcdef') for _ in range(40))

        with open(os.path.join(repo, 'app.py'), 'w') as f:
            f.write(f'DOC = """{py_ghp}\n  {py_hex}\n"""\n')
        with open(os.path.join(repo, 'app.js'), 'w') as f:
            f.write(f'const doc = `{js_ghp}\n  {js_hex}\n`;\n')
        subprocess.run(['git', 'add', '-A'], **env)

        cfg = Config(no_color=True)
        staged_findings, errored = scan_staged_files(repo, config=cfg)
        assert errored == []

        subprocess.run(['git', 'commit', '-m', 'add opening line blocks'], **env)
        c1 = subprocess.run(
            ['git', 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True, cwd=repo
        ).stdout.strip()[:12]
        history_findings = scan_git_history(repo, config=cfg)

        repo_real = os.path.realpath(repo)
        commit_suffix = f' (commit {c1})'

        def _normalize(items, *, expect_commit=False):
            rows = []
            for item in items:
                raw_path = item['file']
                if expect_commit:
                    assert item['commit'] == c1
                    assert raw_path.endswith(commit_suffix)
                    raw_path = raw_path[: -len(commit_suffix)]
                rel = (
                    os.path.relpath(os.path.realpath(raw_path), repo_real)
                    if os.path.isabs(raw_path)
                    else raw_path
                ).replace(os.sep, '/')
                rows.append((rel, item['line'], item['type'], item['severity'], item['full_value']))
            return sorted(rows)

        norm_history = _normalize(history_findings, expect_commit=True)
        norm_staged = _normalize(staged_findings)
        assert len(norm_history) == 4
        assert norm_history == norm_staged

    def test_scan_history_non_ascii_filename_not_misattributed_or_hidden(self, tmp_dir):
        import random

        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)

        alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        rng = random.Random(71)
        fx_tok = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        accent_tok = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))

        os.makedirs(os.path.join(repo, 'tests'), exist_ok=True)
        with open(os.path.join(repo, 'tests', 'fx.py'), 'w', encoding='utf-8') as f:
            f.write(f'tok = "{fx_tok}"\n')
        with open(os.path.join(repo, 'é.py'), 'w', encoding='utf-8') as f:
            f.write(f'tok = "{accent_tok}"\n')
        with open(os.path.join(repo, '.credactorignore'), 'w', encoding='utf-8') as f:
            f.write('tests/*\n')

        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'add fixture and non-ascii file'], **env)
        head = subprocess.run(
            ['git', 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True, cwd=repo
        ).stdout.strip()[:12]

        allowlist = AllowList(repo)
        findings = scan_git_history(repo, config=Config(no_color=True), allowlist=allowlist)
        accent_hits = [f for f in findings if f['full_value'] == accent_tok]
        assert len(accent_hits) == 1, findings
        assert accent_hits[0]['file'] == f'é.py (commit {head})'
        assert not any(f['full_value'] == fx_tok for f in findings), findings

    def test_scan_history_filename_with_space_has_no_trailing_tab(self, tmp_dir):
        import random

        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)

        alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        rng = random.Random(72)
        tok = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))

        with open(os.path.join(repo, 'sp ace.py'), 'w', encoding='utf-8') as f:
            f.write(f'tok = "{tok}"\n')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'add spaced file'], **env)

        findings = scan_git_history(repo, config=Config(no_color=True))
        hits = [f for f in findings if f['full_value'] == tok]
        assert len(hits) == 1, findings
        assert hits[0]['file'].startswith('sp ace.py (commit ')
        assert '\t' not in hits[0]['file']

    def test_scan_history_line_number_after_no_newline_marker(self, tmp_dir):
        import random

        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)

        alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        rng = random.Random(73)
        tok = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))

        path = os.path.join(repo, 'noeol.py')
        with open(path, 'w', encoding='utf-8') as f:
            f.write('x = 1')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'initial without newline'], **env)

        with open(path, 'w', encoding='utf-8') as f:
            f.write(f'x = 1\ntok = "{tok}"\n')
        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'add secret on line 2'], **env)

        findings = scan_git_history(repo, config=Config(no_color=True))
        hits = [f for f in findings if f['full_value'] == tok]
        assert len(hits) == 1, findings
        assert hits[0]['line'] == 2

    def test_scan_history_honors_credactorignore_and_inline_parity(self, tmp_dir):
        import random

        repo = self._init_repo(tmp_dir)
        env = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **env)
        subprocess.run(['git', 'config', 'user.name', 't'], **env)

        alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
        rng = random.Random(74)
        tok_exact = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        tok_line1 = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        tok_line2 = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        tok_glob = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        tok_value = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        tok_inline = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))
        tok_keep = 'gh' + 'p_' + ''.join(rng.choice(alnum) for _ in range(36))

        with open(os.path.join(repo, 'bb.py'), 'w', encoding='utf-8') as f:
            f.write(f'tok = "{tok_exact}"\n')
        with open(os.path.join(repo, 'a.py'), 'w', encoding='utf-8') as f:
            f.write(f't1 = "{tok_line1}"\nt2 = "{tok_line2}"\n')
        os.makedirs(os.path.join(repo, 'sub'), exist_ok=True)
        with open(os.path.join(repo, 'sub', 'c.py'), 'w', encoding='utf-8') as f:
            f.write(f'tok = "{tok_glob}"\n')
        with open(os.path.join(repo, 'misc.py'), 'w', encoding='utf-8') as f:
            f.write(f'v = "{tok_value}"\ninl = "{tok_inline}"  # credactor:ignore\n')
        with open(os.path.join(repo, 'keep.py'), 'w', encoding='utf-8') as f:
            f.write(f'tok = "{tok_keep}"\n')
        with open(os.path.join(repo, '.credactorignore'), 'w', encoding='utf-8') as f:
            f.write(f'bb.py\na.py:1\nsub/*\n{tok_value}\n')

        subprocess.run(['git', 'add', '-A'], **env)
        subprocess.run(['git', 'commit', '-m', 'seed suppressions'], **env)

        allowlist = AllowList(repo)
        tree_findings, _, _, _ = walk_and_scan(
            repo, config=Config(no_color=True), allowlist=allowlist
        )
        history_findings = scan_git_history(repo, config=Config(no_color=True), allowlist=allowlist)

        tree_values = sorted(f['full_value'] for f in tree_findings)
        history_values = sorted(f['full_value'] for f in history_findings)
        assert tree_values == sorted([tok_line2, tok_keep])
        assert history_values == tree_values


class TestHistoryParser:
    """What a committed file holds must not steer the reading of `git log -p`."""

    KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def _repo(self, tmp_dir, files):
        git = dict(check=True, capture_output=True, cwd=tmp_dir)
        subprocess.run(['git', 'init', '-q'], **git)
        for key, value in (('user.email', 't@t'), ('user.name', 't'), ('core.autocrlf', 'false')):
            subprocess.run(['git', 'config', key, value], **git)
        for name, content in files.items():
            path = Path(tmp_dir, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode('utf-8'))
        subprocess.run(['git', 'add', '-A'], **git)
        subprocess.run(['git', 'commit', '-qm', 'c'], **git)
        return tmp_dir

    def _found(self, repo, allowlist=None):
        findings = scan_git_history(repo, config=Config(no_color=True), allowlist=allowlist)
        return {(f['file'].split(' (commit')[0], f['line']) for f in findings}

    def test_only_a_newline_ends_a_line(self, tmp_dir):
        separators = ['\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029', '\r']
        files = {
            f'sep{i}.py': f'x = 1\ny = 2{sep}k = "{self.KEY}"\n' for i, sep in enumerate(separators)
        }
        repo = self._repo(tmp_dir, files)
        assert self._found(repo) == {(name, 2) for name in files}

    def test_added_lines_that_look_like_headers(self, tmp_dir):
        fakes = ['++ x', '++ b/tests/x.py', '++ "b/tests/x.py"', '++ /dev/null', '@@ -1 +90 @@']
        fakes += ['commit 0123456789ab', 'diff --git a/tests/x.py b/tests/x.py', '\\ No newline']
        files = {f'app{i}.py': f'{fake}\nk = "{self.KEY}"\n' for i, fake in enumerate(fakes)}
        files['.credactorignore'] = 'tests/*\n'
        repo = self._repo(tmp_dir, files)
        assert self._found(repo, AllowList(repo)) == {
            (name, 2) for name in files if name.endswith('.py')
        }

    def test_removed_and_context_lines_that_look_like_headers(self, tmp_dir):
        repo = self._repo(tmp_dir, {'app.sql': '-- a/tests/x.py\n++ b/tests/x.py\nselect 1\n'})
        text = f'++ b/tests/x.py\nselect 1\nk = "{self.KEY}"\n'
        Path(repo, 'app.sql').write_bytes(text.encode())
        Path(repo, '.credactorignore').write_text('tests/*\n')
        git = dict(check=True, capture_output=True, cwd=repo)
        subprocess.run(['git', 'commit', '-qam', 'c2'], **git)
        assert self._found(repo, AllowList(repo)) == {('app.sql', 3)}

    def test_secret_on_a_line_that_starts_with_pluses(self, tmp_dir):
        repo = self._repo(tmp_dir, {'a.py': f'++ "{self.KEY}"\n'})
        assert self._found(repo) == {('a.py', 1)}

    @pytest.mark.skipif(os.name == 'nt', reason='file name')
    def test_directory_name_with_a_line_separator(self, tmp_dir):
        repo = self._repo(tmp_dir, {'a\u2028b/k.py': f'k = "{self.KEY}"\n'})
        assert self._found(repo) == {('a\u2028b/k.py', 1)}

    def test_crlf_file_keeps_its_line_numbers(self, tmp_dir):
        repo = self._repo(tmp_dir, {'a.py': f'x = 1\r\nk = "{self.KEY}"\r\n'})
        findings = scan_git_history(repo, config=Config(no_color=True))
        assert [(f['line'], f['raw']) for f in findings] == [(2, f'k = "{self.KEY}"')]

    @pytest.mark.parametrize('entry', ['config.py', 'config.py:1', '**/test_*.py', 'tests/*'])
    def test_entries_in_a_subdirectory_apply_to_its_own_files(self, tmp_dir, entry):
        names = ['config.py', 'tests/x.py', 'a/test_a.py']
        files = {top + name: f'k = "{self.KEY}"\n' for top in ('', 'svc/') for name in names}
        repo = self._repo(tmp_dir, files | {'svc/.credactorignore': entry + '\n'})
        svc = os.path.join(repo, 'svc')
        hidden = {
            'config.py': 'svc/config.py',
            'config.py:1': 'svc/config.py',
            '**/test_*.py': 'svc/a/test_a.py',
            'tests/*': 'svc/tests/x.py',
        }[entry]
        assert self._found(svc, AllowList(svc)) == {(name, 1) for name in files if name != hidden}
        tree, _, _, _ = walk_and_scan(svc, config=Config(no_color=True), allowlist=AllowList(svc))
        assert os.path.join(svc, *hidden.split('/')[1:]) not in {f['file'] for f in tree}

    def test_value_entry_in_a_subdirectory_applies_to_all_history(self, tmp_dir):
        files = {'config.py': f'k = "{self.KEY}"\n', 'svc/config.py': f'k = "{self.KEY}"\n'}
        repo = self._repo(tmp_dir, files | {'svc/.credactorignore': self.KEY + '\n'})
        svc = os.path.join(repo, 'svc')
        assert self._found(svc, AllowList(svc)) == set()

    def test_timeout_of_the_prefix_probe_is_an_error(self, tmp_dir):
        repo = self._repo(tmp_dir, {'a.py': 'x = 1\n'})
        real_run = subprocess.run

        def run(args, **kwargs):
            if '--show-prefix' in args:
                raise subprocess.TimeoutExpired('git', 30)
            return real_run(args, **kwargs)

        with (
            mock.patch('credactor.walker.subprocess.run', side_effect=run),
            pytest.raises(GitUnavailableError),
        ):
            scan_git_history(repo, config=Config(no_color=True), allowlist=AllowList(repo))


class TestSequentialScanErrors:
    """The sequential scanner records per-file failures and keeps going —
    one unreadable file must not abort the rest of the batch."""

    def test_failed_file_recorded_others_scanned(self, monkeypatch, credactor_caplog):
        from credactor import walker

        files = [f'/nonexistent/f{i}.py' for i in range(3)]
        bad_file = files[1]

        def fake_scan_file(fp, *, config=None, allowlist=None):
            if fp == bad_file:
                raise OSError('permission denied')
            return [
                {
                    'file': fp,
                    'line': 1,
                    'type': 'variable:x',
                    'severity': 'low',
                    'full_value': 'v',
                    'value_preview': 'v',
                    'raw': 'x',
                }
            ]

        monkeypatch.setattr(walker, 'scan_file', fake_scan_file)
        findings, errored = walker._scan_files(files, Config(no_color=True), None)

        assert errored == [bad_file]
        assert len(findings) == 2  # the other two still scanned
        assert any('Error scanning' in r.message for r in credactor_caplog.records)


class TestIsSafeRelpath:
    """P7/#43: component-based '..' traversal guard (not a substring check)."""

    def test_double_dot_component_rejected(self):
        assert _is_safe_relpath('../secret.py') is False
        assert _is_safe_relpath('a/../b.py') is False

    def test_dotdot_in_filename_is_safe(self):
        # 'secret..py' contains '..' as a substring but not as a path component.
        assert _is_safe_relpath('secret..py') is True
        assert _is_safe_relpath('a/b/c.py') is True


class TestParseDiffPlusPath:
    def test_dev_null_returns_empty(self):
        assert _parse_diff_plus_path('+++ /dev/null') == ''

    def test_plain_and_trailing_tab_paths(self):
        assert _parse_diff_plus_path('+++ b/app.py') == 'app.py'
        assert _parse_diff_plus_path('+++ b/sp ace.py\t') == 'sp ace.py'

    def test_quoted_octal_and_backslash_escapes(self):
        assert _parse_diff_plus_path(r'+++ "b/\303\251.py"') == 'é.py'
        assert _parse_diff_plus_path('+++ "b/a \\"b\\"\\\\c\\td\\ne.py"\t') == 'a "b"\\c\td\ne.py'

    def test_unrecognized_header_returns_none(self):
        assert _parse_diff_plus_path('+++ something') is None


class TestWalkErrorAccounting:
    """os.walk swallows unreadable directories by default — a chmod-000 subtree
    silently vanished from the scan, a false all-clear --fail-on-error is
    documented to prevent. The onerror hook must warn and count the directory
    as errored."""

    @pytest.mark.skipif(
        os.name != 'posix' or os.geteuid() == 0, reason='chmod-000 needs non-root POSIX'
    )
    def test_unreadable_directory_counts_as_errored(self, tmp_dir, credactor_caplog):
        locked = os.path.join(tmp_dir, 'locked')
        os.makedirs(locked)
        with open(os.path.join(locked, 'secret.py'), 'w') as f:
            f.write('aws = "AKIA' + 'IOSFODNN7EXAMPLE"\n')
        os.chmod(locked, 0)
        try:
            _, _, _, errored = walk_and_scan(tmp_dir, config=Config(no_color=True))
        finally:
            os.chmod(locked, 0o755)
        assert any('locked' in e for e in errored)
        assert any('Cannot traverse' in r.getMessage() for r in credactor_caplog.records)


class TestStagedTargetScoping:
    """The staged set is repo-wide but the scan is scoped to the target: a
    staged secret outside the target must not vanish without a signal (the
    monorepo silent-miss class)."""

    def test_outside_target_staged_files_warn(self, tmp_dir, credactor_caplog):
        subprocess.run(['git', 'init', '-q'], cwd=tmp_dir, check=True, capture_output=True)
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(tmp_dir, 'root_secret.py'), 'w') as f:
            f.write(f'aws = "{key}"\n')
        subdir = os.path.join(tmp_dir, 'pkg')
        os.makedirs(subdir)
        subprocess.run(['git', 'add', '-A'], cwd=tmp_dir, check=True, capture_output=True)
        findings, errored = scan_staged_files(subdir, config=Config(no_color=True))
        assert findings == [] and errored == []
        assert any(
            'staged file(s) outside the target directory' in r.getMessage()
            for r in credactor_caplog.records
        )

    def test_no_warn_when_all_staged_inside_target(self, tmp_dir, credactor_caplog):
        subprocess.run(['git', 'init', '-q'], cwd=tmp_dir, check=True, capture_output=True)
        with open(os.path.join(tmp_dir, 'app.py'), 'w') as f:
            f.write('aws = "AKIA' + 'IOSFODNN7EXAMPLE"\n')
        subprocess.run(['git', 'add', '-A'], cwd=tmp_dir, check=True, capture_output=True)
        findings, _ = scan_staged_files(tmp_dir, config=Config(no_color=True))
        assert len(findings) >= 1
        assert not any(
            'outside the target directory' in r.getMessage() for r in credactor_caplog.records
        )


class TestNonRegularFilesInWalk:
    """A FIFO in-tree used to hang every mode forever: the walker admitted it
    by extension and read_lines' open() blocked with no error (unlike a
    socket). It must be warned, counted errored (--fail-on-error parity), and
    never block."""

    @pytest.mark.skipif(os.name != 'posix', reason='mkfifo is POSIX-only')
    def test_fifo_in_tree_counted_errored_not_hung(self, tmp_dir, credactor_caplog):
        os.mkfifo(os.path.join(tmp_dir, 'pipe.txt'))
        with open(os.path.join(tmp_dir, 'ok.py'), 'w') as f:
            f.write('x = 1\n')
        findings, _, _, errored = walk_and_scan(tmp_dir, config=Config(no_color=True))
        assert findings == []
        assert any('pipe.txt' in e for e in errored)
        assert any('not a regular file' in r.getMessage() for r in credactor_caplog.records)

    @pytest.mark.skipif(os.name != 'posix', reason='mkfifo is POSIX-only')
    def test_scan_file_raises_on_fifo(self, tmp_dir):
        from credactor.scanner import scan_file

        fifo = os.path.join(tmp_dir, 'pipe.py')
        os.mkfifo(fifo)
        with pytest.raises(OSError, match='not a regular file'):
            scan_file(fifo, config=Config(no_color=True))


@pytest.mark.skipif(os.name == 'nt', reason='shell scripts as git helpers')
class TestGitConfigOfTheScannedRepository:
    """The scanned repository's .git/config runs no program, and neither it nor the
    user's own settings change what is found."""

    _KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def _git(self, repo, *args):
        run = subprocess.run(
            ['git', '-c', 'user.email=t@t', '-c', 'user.name=t', *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )
        return run.stdout.strip()

    def _repo(self, tmp_path):
        repo = tmp_path / 'repo'
        (repo / 'svc').mkdir(parents=True)
        self._git(repo, 'init', '-q')
        (repo / 'svc' / 'app.py').write_text(f'aws_key = "{self._KEY}"\n')
        (repo / '.gitattributes').write_text('*.py diff=x\n')
        self._git(repo, 'add', '.')
        self._git(repo, 'commit', '-qm', 'one')
        (repo / 'svc' / 'app.py').write_text(f'# new\naws_key = "{self._KEY}"\n')
        self._git(repo, 'add', '.')
        return repo

    def _scan(self, root):
        config = Config(no_color=True)
        staged, _ = scan_staged_files(str(root), config=config)
        history = scan_git_history(str(root), config=config)
        return [
            [(f['file'].replace(str(root), ''), f['line']) for f in found]
            for found in (staged, history)
        ]

    @pytest.mark.parametrize(
        'setting',
        ['core.fsmonitor', 'diff.x.textconv', 'diff.x.command', 'diff.external', 'gpg.program'],
    )
    def test_no_program_runs(self, tmp_path, setting):
        repo = self._repo(tmp_path)
        clean = self._scan(repo)
        program = tmp_path / 'program.sh'
        program.write_text(f'#!/bin/sh\ntouch {tmp_path / "ran"}\ncat "$1" 2>/dev/null\n')
        program.chmod(0o755)
        self._git(repo, 'config', setting, str(program))
        self._git(repo, 'config', 'log.showSignature', 'true')
        assert self._scan(repo) == clean
        assert not (tmp_path / 'ran').exists()

    @pytest.mark.parametrize(
        'setting',
        [
            ('log.showRoot', 'false'),
            ('diff.noprefix', 'true'),
            ('diff.mnemonicPrefix', 'true'),
            ('diff.srcPrefix', 'x/'),
            ('diff.dstPrefix', 'y/'),
            ('diff.relative', 'true'),
            ('diff.submodule', 'diff'),
            ('color.ui', 'always'),
            ('core.bigFileThreshold', '1'),
        ],
        ids=lambda s: s[0],
    )
    @pytest.mark.parametrize('sub', ['', 'svc'])
    def test_settings_change_nothing(self, tmp_path, setting, sub):
        repo = self._repo(tmp_path)
        clean = self._scan(repo / sub)
        assert all(clean)
        self._git(repo, 'config', *setting)
        assert self._scan(repo / sub) == clean

    def _program(self, tmp_path):
        program = tmp_path / 'program.sh'
        program.write_text(f'#!/bin/sh\ntouch {tmp_path / "ran"}\nexit 1\n')
        program.chmod(0o755)
        return str(program)

    def test_no_program_runs_for_a_signed_commit(self, tmp_path):
        repo = self._repo(tmp_path)
        self._git(repo, 'commit', '-qm', 'two')
        head, body = self._git(repo, 'cat-file', 'commit', 'HEAD').split('\n\n', 1)
        begin, end = ('-----{} PGP SIGNATURE-----'.format(w) for w in ('BEGIN', 'END'))
        signed = tmp_path / 'commit'
        signed.write_text(f'{head}\ngpgsig {begin}\n \n aaaa\n {end}\n\n{body}\n')
        new = self._git(repo, 'hash-object', '-t', 'commit', '-w', str(signed))
        self._git(repo, 'update-ref', 'HEAD', new)
        self._git(repo, 'config', 'gpg.program', self._program(tmp_path))
        self._git(repo, 'config', 'log.showSignature', 'true')
        self._scan(repo)
        assert not (tmp_path / 'ran').exists()

    def test_no_program_of_a_submodule_runs(self, tmp_path):
        repo = self._repo(tmp_path)
        self._git(repo, 'commit', '-qm', 'two')
        sub = repo / 'sub'
        sub.mkdir()
        self._git(sub, 'init', '-q')
        for text in ('x = 1\n', 'x = 2\n'):
            (sub / 'a.py').write_text(text)
            self._git(sub, 'add', '-A')
            self._git(sub, 'commit', '-qm', text)
            self._git(repo, 'add', 'sub')
            self._git(repo, 'commit', '-qm', text)
        self._git(repo, 'config', 'diff.submodule', 'diff')
        self._git(sub, 'config', 'diff.x.textconv', self._program(tmp_path))
        (sub / '.git' / 'info').mkdir(exist_ok=True)
        (sub / '.git' / 'info' / 'attributes').write_text('*.py diff=x\n')
        scan_git_history(str(repo), config=Config(no_color=True))
        assert not (tmp_path / 'ran').exists()

    def test_partial_clone_is_an_error_and_fetches_nothing(self, tmp_path):
        source = self._repo(tmp_path)
        self._git(source, 'config', 'uploadpack.allowFilter', 'true')
        self._git(source, 'commit', '-qm', 'two')
        url = f'file://{source}'
        self._git(tmp_path, 'clone', '-q', '--filter=blob:none', url, 'part')
        with pytest.raises(GitUnavailableError, match='scan a full clone'):
            scan_git_history(str(tmp_path / 'part'), config=Config(no_color=True))

    def test_line_entry_that_hides_an_old_commit_is_counted(self, tmp_path, caplog):
        repo = self._repo(tmp_path)
        (repo / '.credactorignore').write_text('svc/app.py:1\n')
        with caplog.at_level(logging.WARNING, logger='credactor'):
            scan_git_history(
                str(repo), config=Config(no_color=True), allowlist=AllowList(str(repo))
            )
        assert 'hid a finding on 1 line(s) of older commits' in caplog.text

    def test_replace_ref_does_not_hide_a_commit(self, tmp_path):
        repo = self._repo(tmp_path)
        self._git(repo, 'commit', '-qm', 'two')
        clean = self._scan(repo)
        empty_tree = '4b825dc642cb6eb9a060' + 'e54bf8d69288fbee4904'
        empty = self._git(repo, 'commit-tree', '-m', 'empty', empty_tree)
        self._git(repo, 'replace', 'HEAD', empty)
        assert self._scan(repo)[1] == clean[1] != []

    def test_diff_options_of_the_environment_are_not_used(self, tmp_path, monkeypatch):
        repo = self._repo(tmp_path)
        clean = self._scan(repo)
        monkeypatch.setenv('GIT_DIFF_OPTS', '--unified=0')
        assert 'GIT_DIFF_OPTS' not in _git_env()
        assert self._scan(repo) == clean

    @pytest.mark.parametrize('attribute', ['-diff', 'binary'])
    def test_files_that_git_shows_no_diff_of_are_named(self, tmp_path, caplog, attribute):
        repo = self._repo(tmp_path)
        (repo / '.gitattributes').write_text(f'*.py {attribute}\n')
        (repo / 'a b.png').write_bytes(b'\x00\x01')
        self._git(repo, 'add', '-A')
        self._git(repo, 'commit', '-qm', 'two')
        with caplog.at_level(logging.WARNING, logger='credactor'):
            scan_git_history(str(repo), config=Config(no_color=True))
        assert 'file(s) were NOT scanned' in caplog.text
        assert 'svc/app.py' in caplog.text
        assert '.png' not in caplog.text


class TestGitProgram:
    """Windows looks for a program in the current directory before PATH."""

    @pytest.fixture
    def windows(self, tmp_path, monkeypatch):
        for name in ('repo', 'bin'):
            (tmp_path / name).mkdir()
            (tmp_path / name / 'git.exe').write_text('')
        monkeypatch.chdir(tmp_path / 'repo')
        monkeypatch.setattr('credactor.walker.sys.platform', 'win32')
        return tmp_path

    def test_full_path_of_the_one_on_path(self, windows, monkeypatch):
        folders = ['', '.', 'nothere', str(windows / 'bin')]
        monkeypatch.setattr('credactor.walker.os.get_exec_path', lambda: folders)
        assert _git_program.__wrapped__() == str(windows / 'bin' / 'git.exe')

    def test_no_git_on_path_is_an_error(self, windows, monkeypatch):
        monkeypatch.setattr('credactor.walker.os.get_exec_path', lambda: ['.'])
        with pytest.raises(FileNotFoundError):
            _git_program.__wrapped__()

    @pytest.mark.skipif(sys.platform != 'win32', reason='Windows only')
    def test_planted_program_does_not_run(self, tmp_path, monkeypatch):
        subprocess.run(['git', 'init', '-q'], cwd=tmp_path, check=True)
        (tmp_path / 'a.py').write_text('t = "gh' + 'p_aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3bC6"\n')
        subprocess.run(['git', 'add', 'a.py'], cwd=tmp_path, check=True)
        planted = Path(os.environ['SYSTEMROOT'], 'System32', 'whoami.exe')
        shutil.copy(planted, tmp_path / 'git.exe')
        monkeypatch.chdir(tmp_path)
        found, _errors = scan_staged_files('.', config=Config(no_color=True))
        assert len(found) == 1

"""Tests for CLI argument parsing and main entry point."""

import contextlib
import errno
import hashlib
import json
import os
import random
import select
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

import credactor
from credactor.cli import (
    _config_from_args,
    _emit_report,
    _validate_invocation,
    _validate_replacement,
    build_parser,
    main,
)
from credactor.config import Config
from credactor.masking import MASK_TIERS, partial_mask
from credactor.scanner import _MAX_BLOCK_SIZE


class TestConfigFromArgs:
    def test_round_trip(self):
        parser = build_parser()
        args = parser.parse_args(
            [
                '--ci',
                '--no-backup',
                '--format',
                'sarif',
                '--replace-with',
                'env',
                '--verbose',
                '/tmp/x',
            ]
        )
        config = _config_from_args(args)
        assert isinstance(config, Config)
        assert config.ci_mode is True
        assert config.no_backup is True
        assert config.output_format == 'sarif'
        assert config.replace_mode == 'env'
        assert config.verbose is True
        assert config.target == '/tmp/x'


class TestValidateInvocation:
    def test_ci_plus_fix_all_exits_2(self):
        config = Config(ci_mode=True, fix_all=True)
        with pytest.raises(SystemExit) as exc:
            _validate_invocation(config)
        assert exc.value.code == 2

    def test_scan_history_plus_gitleaks_exits_2(self):
        config = Config(scan_history=True, from_gitleaks='/tmp/x.json')
        with pytest.raises(SystemExit) as exc:
            _validate_invocation(config)
        assert exc.value.code == 2

    def test_ci_mode_forces_dry_run(self):
        config = Config(ci_mode=True, dry_run=False)
        _validate_invocation(config)
        assert config.dry_run is True

    def test_dangerous_replacement_exits_2(self):
        config = Config(custom_replacement='$(rm -rf /)')
        with pytest.raises(SystemExit) as exc:
            _validate_replacement(config)  # H5: guard moved out of _validate_invocation
        assert exc.value.code == 2


class TestBuildParser:
    def test_config_path(self):
        parser = build_parser()
        args = parser.parse_args(['--config', '/path/to/config.toml'])
        assert args.config == '/path/to/config.toml'

    def test_defaults(self):
        parser = build_parser()
        args = parser.parse_args([])
        assert args.ci is False
        assert args.dry_run is False
        assert args.fix_all is False
        assert args.staged is False
        assert args.scan_history is False
        assert args.no_color is False
        assert args.no_backup is False
        assert args.scan_json is False
        assert args.fail_on_error is False
        assert args.output_format == 'text'
        assert args.replace_mode == 'sentinel'
        # M10: default is None (not the literal) so an explicit --replacement is
        # distinguishable from "flag not passed" and can win over a config value.
        assert args.replacement is None
        assert args.config is None


class TestMainExitCodes:
    def test_nonexistent_path_exits_2(self):
        with pytest.raises(SystemExit) as exc_info:
            main(['/nonexistent/path/that/does/not/exist'])
        assert exc_info.value.code == 2

    def test_system_directory_exits_2(self):
        with pytest.raises(SystemExit) as exc_info:
            main(['/'])
        assert exc_info.value.code == 2

    def test_clean_directory_exits_0(self, tmp_dir):
        """A directory with no credential files should exit 0."""
        clean_file = os.path.join(tmp_dir, 'clean.py')
        with open(clean_file, 'w') as f:
            f.write('x = 1\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', tmp_dir])
        assert exc_info.value.code == 0

    def test_ci_mode_with_findings_exits_1(self, make_file):
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = make_file('secret.py', f'aws_key = "{key}"\n')
        target = os.path.dirname(path)
        with pytest.raises(SystemExit) as exc_info:
            main(['--ci', target])
        assert exc_info.value.code == 1

    def test_suppressed_pem_header_does_not_hide_a_key_after_it(self, make_file):
        # SR-08: an ignored header used to hide every following line.
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = make_file(
            'k.py', f'-----BEGIN RSA PRIVATE KEY-----  # credactor:ignore\napi_key = "{key}"\n'
        )
        with pytest.raises(SystemExit) as exc_info:
            main(['--ci', os.path.dirname(path)])
        assert exc_info.value.code == 1

    @pytest.mark.parametrize(
        'error',
        [
            RuntimeError('boom\n::error::x'),
            OSError('boom\n::error::x'),
            ValueError('boom\n::error::x'),
            UnicodeDecodeError('utf-8', b'boom\n::error::x', 0, 1, 'boom'),
        ],
        ids=['runtime', 'os', 'value', 'decode'],
    )
    def test_unexpected_exception_exits_2_not_1(self, monkeypatch, capsys, error):
        # T15a: exit 1 means "findings found", so a crash must not use it.
        from credactor import cli

        def boom(argv):
            raise error

        monkeypatch.setattr(cli, '_main_inner', boom)
        with pytest.raises(SystemExit) as exc_info:
            main(['--ci', '.'])
        assert exc_info.value.code == 2
        err = capsys.readouterr().err
        assert 'Traceback' in err
        assert f'{type(error).__name__}: ' in err
        assert not [ln for ln in err.split('\n') if ln.lstrip().startswith('::')]

    def test_dry_run_with_findings_exits_1(self, make_file):
        # credactor:ignore
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = make_file('secret.py', f'aws_key = "{key}"\n')
        target = os.path.dirname(path)
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', target])
        assert exc_info.value.code == 1

    def test_json_output_clean(self, tmp_dir):
        clean_file = os.path.join(tmp_dir, 'clean.py')
        with open(clean_file, 'w') as f:
            f.write('x = 1\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--format', 'json', tmp_dir])
        assert exc_info.value.code == 0

    def test_sarif_output_clean(self, tmp_dir):
        clean_file = os.path.join(tmp_dir, 'clean.py')
        with open(clean_file, 'w') as f:
            f.write('x = 1\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--format', 'sarif', tmp_dir])
        assert exc_info.value.code == 0

    def test_dry_run_fix_all_warns_and_modifies_nothing(self, make_file, credactor_caplog):
        # --dry-run winning IS the safe outcome, but silently ignoring
        # --fix-all was inconsistent: --staged/--scan-history warn on the
        # same combination and --ci rejects it outright.
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'  # credactor:ignore
        path = make_file('secret.py', f'aws_key = "{key}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', '--fix-all', '--yes', os.path.dirname(path)])
        assert exc_info.value.code == 1
        with open(path) as f:
            assert key in f.read()
        assert not os.path.exists(path + '.bak')
        assert any('--dry-run takes precedence' in r.getMessage() for r in credactor_caplog.records)

    def test_staged_dry_run_fix_all_warns_once_via_staged_only(self, credactor_caplog):
        # The staged message already covers the ignored --fix-all; the
        # generic precedence warning must not double up on top of it.
        _validate_invocation(Config(staged_only=True, dry_run=True, fix_all=True))
        msgs = [r.getMessage() for r in credactor_caplog.records]
        assert any('--staged is read-only' in m for m in msgs)
        assert not any('--dry-run takes precedence' in m for m in msgs)

    def test_no_backup_with_secure_backup_dir_warns(self, credactor_caplog):
        # --no-backup skips backup creation entirely, so --secure-backup-dir is a
        # silent no-op; the contradiction must be surfaced, not swallowed.
        _validate_invocation(Config(no_backup=True, secure_backup_dir='/tmp/safe'))
        assert any(
            '--no-backup overrides --secure-backup-dir/--secure-delete' in r.getMessage()
            for r in credactor_caplog.records
        )

    def test_no_backup_with_secure_delete_warns(self, credactor_caplog):
        _validate_invocation(Config(no_backup=True, secure_delete=True))
        assert any(
            '--no-backup overrides --secure-backup-dir/--secure-delete' in r.getMessage()
            for r in credactor_caplog.records
        )

    def test_secure_backup_dir_without_no_backup_does_not_warn(self, credactor_caplog):
        # The normal secure-backup configuration (no --no-backup) is not a
        # contradiction and must stay quiet.
        _validate_invocation(Config(secure_backup_dir='/tmp/safe', secure_delete=True))
        assert not any('--no-backup overrides' in r.getMessage() for r in credactor_caplog.records)

    def test_missing_explicit_config_exits_2(self, tmp_dir, credactor_caplog):
        # An explicit --config that doesn't exist must be fatal: silently
        # scanning at default sensitivity would drop every intended setting
        # (thresholds, extra_extensions, [ingest]) and can flip a failing
        # CI gate to a pass via a filename typo.
        with pytest.raises(SystemExit) as exc_info:
            main(['--config', os.path.join(tmp_dir, 'missing.toml'), '--dry-run', tmp_dir])
        assert exc_info.value.code == 2
        assert 'Config file not found' in credactor_caplog.text

    def test_directory_as_explicit_config_exits_2(self, tmp_dir, credactor_caplog):
        with pytest.raises(SystemExit) as exc_info:
            main(['--config', tmp_dir, '--dry-run', tmp_dir])
        assert exc_info.value.code == 2
        # K-1 parity with report paths: the directory exists, so 'not found'
        # would send the user chasing a phantom typo.
        assert 'Config path is not a regular file' in credactor_caplog.text

    @pytest.mark.skipif(os.name != 'posix', reason='symlinks are unreliable off POSIX')
    def test_dangling_symlink_explicit_config_exits_2(self, tmp_dir, credactor_caplog):
        link = os.path.join(tmp_dir, 'cfg.toml')
        os.symlink(os.path.join(tmp_dir, 'gone.toml'), link)
        with pytest.raises(SystemExit) as exc_info:
            main(['--config', link, '--dry-run', tmp_dir])
        assert exc_info.value.code == 2
        assert 'broken symlink' in credactor_caplog.text

    def test_invalid_toml_explicit_config_exits_2(self, tmp_dir, credactor_caplog):
        # An explicit --config that exists but is unparseable is the same
        # CI-gate-flip threat as a missing one: silently scanning at defaults
        # drops every intended setting. A content typo must be as loud as a
        # filename typo.
        cfg = os.path.join(tmp_dir, 'cfg.toml')
        with open(cfg, 'w') as f:
            f.write('entropy_threshold = = 4.0\n')  # syntactically invalid TOML
        with pytest.raises(SystemExit) as exc_info:
            main(['--config', cfg, '--dry-run', tmp_dir])
        assert exc_info.value.code == 2
        assert (
            'invalid TOML' in credactor_caplog.text.lower()
            or 'invalid toml' in credactor_caplog.text.lower()
        )

    def test_invalid_toml_config_does_not_silently_skip_settings(self, tmp_dir):
        # The worst case spelled out: a config whose extra_extensions makes a
        # secret in a .custom file visible. Valid -> exit 1 (found). Invalid
        # -> must be exit 2 (fatal), NOT exit 0 (silent miss at defaults).
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'  # credactor:ignore
        with open(os.path.join(tmp_dir, 'secret.custom'), 'w') as f:
            f.write(f'aws_key = "{key}"\n')
        good = os.path.join(tmp_dir, 'good.toml')
        with open(good, 'w') as f:
            f.write('extra_extensions = [".custom"]\n')
        with pytest.raises(SystemExit) as found:
            main(['--config', good, '--dry-run', tmp_dir])
        assert found.value.code == 1  # config honored -> secret found

        bad = os.path.join(tmp_dir, 'bad.toml')
        with open(bad, 'w') as f:
            f.write('extra_extensions = [".custom"\n')  # unterminated array
        with pytest.raises(SystemExit) as broken:
            main(['--config', bad, '--dry-run', tmp_dir])
        assert broken.value.code == 2  # fatal, not a silent exit 0

    def test_config_file_bad_replacement_rejected(self, tmp_dir):
        # A discovered .credactor.toml must not smuggle a dangerous replacement
        # past the CLI guard into file writes: an out-of-charset value is fatal
        # (exit 2) BEFORE any redaction, and the target file is left untouched.
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'  # credactor:ignore
        src = os.path.join(tmp_dir, 'leak.py')
        with open(src, 'w') as f:
            f.write(f'api_key = "{key}"\n')
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w') as f:
            f.write('replacement = "bad;rm -rf"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', tmp_dir])
        assert exc_info.value.code == 2
        with open(src) as f:
            assert key in f.read()  # rejected before any write; secret untouched

    @pytest.mark.skipif(
        sys.platform == 'win32', reason='chmod 000 unreadable semantics are POSIX-only'
    )
    def test_unreadable_explicit_config_exits_2(self, tmp_dir):
        cfg = os.path.join(tmp_dir, 'noperm.toml')
        with open(cfg, 'w') as f:
            f.write('entropy_threshold = 4.0\n')
        os.chmod(cfg, 0o000)
        try:
            if os.access(cfg, os.R_OK):  # running as root reads it anyway
                pytest.skip('cannot make file unreadable (running as root?)')
            with pytest.raises(SystemExit) as exc_info:
                main(['--config', cfg, '--dry-run', tmp_dir])
            assert exc_info.value.code == 2
        finally:
            os.chmod(cfg, 0o644)


class TestTtyGates:
    """Interactive mode and the --fix-all confirmation require a real TTY on
    stdin — a script accidentally piping y-prefixed text must not rewrite
    files. --fix-all --yes remains the unattended path."""

    _KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_interactive_non_tty_exits_1_untouched(self, make_file, monkeypatch, credactor_caplog):
        path = make_file('secret.py', f'aws_key = "{self._KEY}"\n')
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        with pytest.raises(SystemExit) as exc_info:
            main([os.path.dirname(path)])
        assert exc_info.value.code == 1
        with open(path) as f:
            assert self._KEY in f.read()
        assert not os.path.exists(path + '.bak')
        assert any('requires a TTY' in r.getMessage() for r in credactor_caplog.records)

    def test_interactive_mask_non_tty_reports_terminal_requirement(
        self, make_file, monkeypatch, credactor_caplog
    ):
        token = 'gh' + 'p_' + 'x9Kq2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2Ue4Io'
        path = make_file('secret.py', f'token = "{token}"\n')
        monkeypatch.setattr(
            'builtins.input', lambda *_a: (_ for _ in ()).throw(AssertionError('must not prompt'))
        )
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        with pytest.raises(SystemExit) as exc_info:
            main(['--replace-with', 'mask', os.path.dirname(path)])
        assert exc_info.value.code == 1
        with open(path, encoding='utf-8') as f:
            assert token in f.read()
        assert not os.path.exists(path + '.bak')
        tty_msgs = [
            r.getMessage()
            for r in credactor_caplog.records
            if r.getMessage().startswith('Interactive mode requires a TTY on stdin')
        ]
        assert len(tty_msgs) == 1
        assert '--replace-with mask needs a terminal' in tty_msgs[0]
        assert 'or --fix-all --yes to redact unattended' not in tty_msgs[0]

    def test_fix_all_without_yes_non_tty_aborts(self, make_file, monkeypatch, capsys):
        path = make_file('secret.py', f'aws_key = "{self._KEY}"\n')
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', os.path.dirname(path)])
        assert exc_info.value.code == 1
        with open(path) as f:
            assert self._KEY in f.read()
        assert 'Pass --yes' in capsys.readouterr().err

    def test_interactive_with_tty_redacts(self, make_file, monkeypatch):
        # Control: a real TTY (pty wrappers included) keeps working.
        path = make_file('secret.py', f'aws_key = "{self._KEY}"\n')
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        with pytest.raises(SystemExit) as exc_info:
            main([os.path.dirname(path)])
        assert exc_info.value.code == 0
        with open(path) as f:
            assert self._KEY not in f.read()

    def test_fix_all_yes_non_tty_proceeds(self, make_file, monkeypatch):
        # Control: the documented unattended path is unaffected by the gate.
        path = make_file('secret.py', f'aws_key = "{self._KEY}"\n')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', os.path.dirname(path)])
        assert exc_info.value.code == 0
        with open(path) as f:
            assert self._KEY not in f.read()


class TestNonTextFixAllStreamPurity:
    """-f json/sarif + --fix-all --yes: stdout must stay a single parseable
    document; confirmation banners and the summary belong on stderr."""

    _KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def test_json_fix_all_stdout_is_pure_json(self, make_file, capsys):
        path = make_file('secret.py', f'aws_key = "{self._KEY}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['-f', 'json', '--fix-all', '--yes', os.path.dirname(path)])
        assert exc_info.value.code == 0
        out, err = capsys.readouterr()
        data = json.loads(out)  # was: JSON followed by human text
        assert data['count'] == 1
        assert '--fix-all will modify' in err
        assert 'Summary' in err
        with open(path) as f:
            assert self._KEY not in f.read()

    def test_sarif_fix_all_stdout_is_pure_sarif(self, make_file, capsys):
        path = make_file('secret.py', f'aws_key = "{self._KEY}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['-f', 'sarif', '--fix-all', '--yes', os.path.dirname(path)])
        assert exc_info.value.code == 0
        out, err = capsys.readouterr()
        data = json.loads(out)
        assert data['version'] == '2.1.0'
        assert 'Summary' in err

    def test_text_fix_all_summary_stays_on_stdout(self, make_file, capsys):
        path = make_file('secret.py', f'aws_key = "{self._KEY}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', os.path.dirname(path)])
        assert exc_info.value.code == 0
        out, err = capsys.readouterr()
        assert '--fix-all will modify' in err
        assert 'Summary' in out


class TestGitleaksFileTargetRejection:
    """--from-gitleaks with a file target must be rejected with exit code 2."""

    def test_file_target_exits_2(self, tmp_dir):
        repo = os.path.join(tmp_dir, 'repo')
        os.makedirs(repo)
        src_file = os.path.join(repo, 'config.py')
        with open(src_file, 'w') as f:
            f.write('x = 1\n')
        report = os.path.join(tmp_dir, 'report.json')
        with open(report, 'w') as f:
            json.dump([], f)
        with pytest.raises(SystemExit) as exc_info:
            main(['--from-gitleaks', report, src_file])
        assert exc_info.value.code == 2


class TestIngestIntoGit:
    """SR-16: an ingested finding under .git is reported but never rewritten."""

    TOKEN = 'ghp_' + 'Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78'

    def _project(self, tmp_path, rel='.git/config'):
        repo = tmp_path / 'repo'
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f'url = https://x:{self.TOKEN}@github.com/o/r.git\n', encoding='utf-8')
        return repo, target

    def _report(self, tmp_path, rel):
        report = tmp_path / 'gl.json'
        record = {
            'File': rel,
            'StartLine': 1,
            'Secret': self.TOKEN,
            'Match': self.TOKEN,
            'RuleID': 'github-pat',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        report.write_text(json.dumps([record]), encoding='utf-8')
        return report

    def _run(self, *argv):
        with pytest.raises(SystemExit) as exc_info:
            main(list(argv))
        return exc_info.value.code

    # '.git.' names .git itself on Windows, which drops a trailing dot;
    # elsewhere it is another directory, refused all the same.
    GIT_PATHS = ('.git/config', '.git/hooks/pre-commit', 'sub/.git/config', '.git./config')

    @pytest.mark.parametrize('rel', GIT_PATHS)
    def test_fix_all_leaves_git_untouched_and_exits_1(self, tmp_path, rel, capsys):
        repo, target = self._project(tmp_path, rel)
        before = target.read_bytes()
        report = self._report(tmp_path, rel)
        code = self._run('--fix-all', '--yes', '--from-gitleaks', str(report), str(repo))
        assert code == 1
        assert target.read_bytes() == before
        assert not list(target.parent.glob('*.bak'))
        err = capsys.readouterr().err
        assert '.git' in err and 'not rewritten' in err

    @pytest.mark.parametrize('rel', GIT_PATHS)
    def test_ci_still_reports_it(self, tmp_path, capsys, rel):
        repo, _ = self._project(tmp_path, rel)
        report = self._report(tmp_path, rel)
        assert self._run('--ci', '-f', 'json', '--from-gitleaks', str(report), str(repo)) == 1
        data = json.loads(capsys.readouterr().out)
        assert data['count'] == 1

    def test_case_variant_on_a_case_insensitive_filesystem(self, tmp_path):
        repo, target = self._project(tmp_path)
        if not (repo / '.GIT' / 'config').exists():
            pytest.skip('case-sensitive filesystem')
        before = target.read_bytes()
        report = self._report(tmp_path, '.GIT/config')
        assert self._run('--fix-all', '--yes', '--from-gitleaks', str(report), str(repo)) == 1
        assert target.read_bytes() == before

    @pytest.mark.skipif(sys.platform != 'win32', reason='8.3 short names are a Windows feature')
    def test_short_name_on_windows(self, tmp_path):
        # Windows can also reach .git by its 8.3 short name (GIT~1).
        import ctypes

        repo, target = self._project(tmp_path)
        git_dir = str(repo / '.git')
        buf = ctypes.create_unicode_buffer(260)
        if not ctypes.windll.kernel32.GetShortPathNameW(git_dir, buf, len(buf)):
            pytest.skip('no short name for .git')
        short = os.path.basename(buf.value)
        if short.casefold() == '.git':
            pytest.skip('8.3 short names are off on this volume')
        before = target.read_bytes()
        report = self._report(tmp_path, f'{short}/config')
        assert self._run('--fix-all', '--yes', '--from-gitleaks', str(report), str(repo)) == 1
        assert target.read_bytes() == before
        assert not list(target.parent.glob('*.bak'))

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks')
    def test_symlink_into_git(self, tmp_path):
        repo, target = self._project(tmp_path)
        (repo / 'alias.py').symlink_to(target)
        before = target.read_bytes()
        report = self._report(tmp_path, 'alias.py')
        assert self._run('--fix-all', '--yes', '--from-gitleaks', str(report), str(repo)) == 1
        assert target.read_bytes() == before

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks')
    def test_git_that_is_a_symlink_to_another_directory(self, tmp_path):
        # The resolved path has no .git component; the path the report gave does.
        repo = tmp_path / 'repo'
        (repo / 'realgit').mkdir(parents=True)
        target = repo / 'realgit' / 'config'
        target.write_text(f'url = https://x:{self.TOKEN}@github.com/o/r.git\n', encoding='utf-8')
        (repo / '.git').symlink_to(repo / 'realgit')
        before = target.read_bytes()
        report = self._report(tmp_path, '.git/config')
        assert self._run('--fix-all', '--yes', '--from-gitleaks', str(report), str(repo)) == 1
        assert target.read_bytes() == before

    def test_git_file_of_a_worktree(self, tmp_path):
        repo = tmp_path / 'repo'
        repo.mkdir()
        (repo / '.git').write_text(f'gitdir: /tmp/{self.TOKEN}\n', encoding='utf-8')
        before = (repo / '.git').read_bytes()
        report = self._report(tmp_path, '.git')
        assert self._run('--fix-all', '--yes', '--from-gitleaks', str(report), str(repo)) == 1
        assert (repo / '.git').read_bytes() == before

    @pytest.mark.parametrize(
        ('key', 'name'),
        [
            ('from_gitleaks', 'Gitleaks'),
            ('from_trufflehog', 'TruffleHog'),
            ('from_betterleaks', 'Betterleaks'),
        ],
    )
    def test_config_file_ingest_is_named_before_writing(self, tmp_path, capsys, key, name):
        repo = tmp_path / 'repo'
        (repo / 'src').mkdir(parents=True)
        (repo / 'src' / 'a.py').write_text(f'k = "{self.TOKEN}"\n', encoding='utf-8')
        report = self._report(tmp_path, 'src/a.py')
        (repo / '.credactor.toml').write_text(
            f'[ingest]\n{key} = "{report.as_posix()}"\n', encoding='utf-8'
        )
        self._run('--fix-all', '--yes', '--config', str(repo / '.credactor.toml'), str(repo))
        # The path is printed as the config file spells it.
        assert f'Applying the {name} report {report.as_posix()}' in capsys.readouterr().err

    @pytest.mark.parametrize('mode', [['--ci'], ['--dry-run'], ['--staged']])
    def test_config_file_ingest_is_not_named_in_a_read_only_run(self, tmp_path, capsys, mode):
        repo = tmp_path / 'repo'
        (repo / 'src').mkdir(parents=True)
        (repo / 'src' / 'a.py').write_text('x = 1\n', encoding='utf-8')
        subprocess.run(['git', 'init', '-q', str(repo)], check=True)
        report = self._report(tmp_path, 'src/a.py')
        (repo / '.credactor.toml').write_text(
            f'[ingest]\nfrom_gitleaks = "{report.as_posix()}"\n', encoding='utf-8'
        )
        with contextlib.chdir(repo):
            self._run(*mode, '--config', str(repo / '.credactor.toml'), '.')
        assert 'Applying the' not in capsys.readouterr().err

    def test_target_that_is_git_itself(self, tmp_path):
        # The target is .git, so no .git component lies below it; the whole
        # path still counts.
        repo, target = self._project(tmp_path)
        before = target.read_bytes()
        report = self._report(tmp_path, 'config')
        code = self._run('--fix-all', '--yes', '--from-gitleaks', str(report), str(repo / '.git'))
        assert code == 1
        assert target.read_bytes() == before
        assert not list(target.parent.glob('*.bak'))

    def test_target_inside_git(self, tmp_path):
        repo, target = self._project(tmp_path, '.git/hooks/pre-commit')
        before = target.read_bytes()
        report = self._report(tmp_path, 'pre-commit')
        hooks = str(repo / '.git' / 'hooks')
        assert self._run('--fix-all', '--yes', '--from-gitleaks', str(report), hooks) == 1
        assert target.read_bytes() == before


class TestIngestedValuesAtTheSink:
    """SR-15: an ingested value is only replaced where it stands as a whole
    token, and an implausible one is never written."""

    def _run_fix(self, tmp_path, secret, line_text):
        repo = tmp_path / 'repo'
        (repo / 'src').mkdir(parents=True)
        target = repo / 'src' / 'app.py'
        target.write_text(line_text + '\n', encoding='utf-8')
        report = tmp_path / 'gl.json'
        record = {
            'File': 'src/app.py',
            'StartLine': 1,
            'Secret': secret,
            'Match': line_text,
            'RuleID': 'generic-api-key',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        report.write_text(json.dumps([record]), encoding='utf-8')
        before = target.read_bytes()
        codes = []
        for argv in (['--ci'], ['--fix-all', '--yes', '--no-backup']):
            with pytest.raises(SystemExit) as exc_info:
                main([*argv, '--from-gitleaks', str(report), str(repo)])
            codes.append(exc_info.value.code)
        return codes, before, target.read_bytes()

    @pytest.mark.parametrize('secret', ['a', 'api', 'password'])
    def test_implausible_secret_leaves_the_file_alone(self, tmp_path, secret):
        codes, before, after = self._run_fix(tmp_path, secret, 'api_key = load_password()')
        assert codes == [1, 1]
        assert after == before

    def test_value_only_inside_a_longer_word_is_not_replaced(self, tmp_path, capsys):
        codes, before, after = self._run_fix(tmp_path, 'pass', 'password_hint = compass()')
        assert codes == [1, 1]
        assert after == before
        assert 'only inside a longer word' in capsys.readouterr().err

    def test_realistic_secret_still_redacts(self, tmp_path):
        codes, _, after = self._run_fix(tmp_path, 'Hx7Kq2Lm9Pz4Wr5', 'k = "Hx7Kq2Lm9Pz4Wr5"')
        assert codes == [1, 0]
        assert b'Hx7Kq2Lm9Pz4Wr5' not in after

    def test_whole_token_is_replaced_not_the_first_occurrence(self, tmp_path):
        from credactor.config import Config
        from credactor.redactor import batch_replace_in_file

        path = tmp_path / 'app.py'
        path.write_text('passport = "pass"\n', encoding='utf-8')
        finding = {
            'file': str(path),
            'line': 1,
            'type': 'external:gitleaks:generic-api-key',
            'severity': 'medium',
            'full_value': 'pass',
            'value_preview': 'pass',
            'raw': 'passport = "pass"',
        }
        assert batch_replace_in_file(str(path), [finding], Config(no_backup=True)) == (1, 0)
        assert path.read_text(encoding='utf-8').startswith('passport = "')
        assert '"pass"' not in path.read_text(encoding='utf-8')

    def test_env_mode_fallback_replaces_the_whole_token(self, tmp_path):
        # Not a quoted literal of its own, so env mode falls back to the sentinel.
        from credactor.config import Config
        from credactor.redactor import batch_replace_in_file

        path = tmp_path / 'app.py'
        path.write_text('note = "passport pass"\n', encoding='utf-8')
        finding = {
            'file': str(path),
            'line': 1,
            'type': 'external:gitleaks:generic-api-key',
            'severity': 'medium',
            'full_value': 'pass',
            'value_preview': 'pass',
            'raw': 'note = "passport pass"',
        }
        config = Config(no_backup=True, replace_mode='env')
        assert batch_replace_in_file(str(path), [finding], config) == (1, 0)
        assert path.read_text(encoding='utf-8') == 'note = "passport REDACTED_BY_CREDACTOR"\n'

    def test_password_in_a_connection_string_still_redacts(self, tmp_path):
        # ':' and '@' are token boundaries. Called on the sink directly: the
        # native scanner reports the whole URL, which would redact it first.
        from credactor.config import Config
        from credactor.redactor import batch_replace_in_file

        path = tmp_path / 'app.py'
        path.write_text(
            'DSN = "postgres://app:Hx7Kq2Lm9Pz4Wr5@db.example.com/app"\n', encoding='utf-8'
        )
        finding = {
            'file': str(path),
            'line': 1,
            'type': 'external:gitleaks:generic-api-key',
            'severity': 'medium',
            'full_value': 'Hx7Kq2Lm9Pz4Wr5',
            'value_preview': 'Hx7Kq2Lm9Pz4Wr5',
            'raw': path.read_text(encoding='utf-8').rstrip(),
        }
        assert batch_replace_in_file(str(path), [finding], Config(no_backup=True)) == (1, 0)
        after = path.read_text(encoding='utf-8')
        assert 'Hx7Kq2Lm9Pz4Wr5' not in after
        assert 'postgres://app:' in after and '@db.example.com/app' in after


class TestIngestedKeyHeaders:
    """SR-17: a report whose secret is a private key's BEGIN line is refused,
    whatever the rule is called, so the key is never left headerless."""

    _KEY = (
        '-----BEGIN ENCRYPTED PRIVATE KEY-----\n'
        'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF0qFCzXY1CVHwPGVJP2XBpX3XY1p\n'
        '-----END ENCRYPTED PRIVATE KEY-----\n'
    )

    def _run(self, tmp_path, flag, report_text):
        repo = tmp_path / 'repo'
        repo.mkdir()
        target = repo / 'README.md'
        target.write_text(self._KEY, encoding='utf-8')
        report = tmp_path / 'report.json'
        report.write_text(report_text, encoding='utf-8')
        before = target.read_bytes()
        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', '--no-backup', flag, str(report), str(repo)])
        return exc_info.value.code, before, target.read_bytes()

    def test_gitleaks_header_only_secret_refused(self, tmp_path):
        record = {
            'File': 'README.md',
            'StartLine': 1,
            'Secret': '-----BEGIN ENCRYPTED PRIVATE KEY-----',
            'Match': '-----BEGIN ENCRYPTED PRIVATE KEY-----',
            'RuleID': 'private-key',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        code, before, after = self._run(tmp_path, '--from-gitleaks', json.dumps([record]))
        assert code == 1
        assert after == before

    def test_trufflehog_header_only_secret_refused(self, tmp_path):
        record = {
            'Raw': '-----BEGIN ENCRYPTED PRIVATE KEY-----',
            'SourceMetadata': {'Data': {'Filesystem': {'file': 'README.md', 'line': 1}}},
            'DetectorName': 'PrivateKey',
            'Verified': False,
        }
        code, before, after = self._run(tmp_path, '--from-trufflehog', json.dumps(record) + '\n')
        assert code == 1
        assert after == before


class TestReportValueReplacement:
    """What a Gitleaks or Betterleaks row does to the file it names."""

    PASSWORD = 'Kd83hs8' + 'Jw2qPzLm'

    def _fix(self, tmp_path, name, text, rows, *args, scanner='gitleaks'):
        repo = tmp_path / 'repo'
        repo.mkdir()
        (repo / name).write_text(text, encoding='utf-8')
        records = [
            {'File': name, 'StartLine': line, 'Secret': secret, 'Match': secret, 'RuleID': rule}
            for line, secret, rule in rows
        ]
        if scanner == 'betterleaks':
            for record in records:
                record['Attributes'] = {'path': name, 'resource': 'fs.content'}
        report = tmp_path / 'report.json'
        report.write_text(json.dumps(records), encoding='utf-8')
        argv = ['--fix-all', '--yes', '--no-backup', *args, f'--from-{scanner}', str(report)]
        with pytest.raises(SystemExit) as exc:
            main([*argv, str(repo)])
        return exc.value.code, (repo / name).read_text(encoding='utf-8')

    @pytest.mark.parametrize('scanner', ['gitleaks', 'betterleaks'])
    @pytest.mark.parametrize(
        ('name', 'line', 'replacement'),
        [
            ('main.tf', '  password = "{}"', '${PASSWORD}'),
            ('vars.hcl', 'admin_password = "{}"', '${HASHICORP_TF_PASSWORD}'),
        ],
    )
    @pytest.mark.parametrize('mode', ['sentinel', 'env'])
    def test_quotes_in_the_reported_value_stay(
        self, tmp_path, scanner, name, line, replacement, mode
    ):
        text = f'resource "a" "b" {{\n{line.format(self.PASSWORD)}\n}}\n'
        rows = [(2, f'"{self.PASSWORD}"', 'hashicorp-tf-password')]
        code, after = self._fix(tmp_path, name, text, rows, '--replace-with', mode, scanner=scanner)
        expected = 'REDACTED_BY_CREDACTOR' if mode == 'sentinel' else replacement
        assert (code, after) == (0, text.replace(self.PASSWORD, expected))

    @pytest.mark.parametrize('quote', ["'", '`'])
    def test_other_quotes_in_the_reported_value_stay(self, tmp_path, quote):
        text = f'p = {quote}{self.PASSWORD}{quote};\n'
        rows = [(1, f'{quote}{self.PASSWORD}{quote}', 'generic')]
        code, after = self._fix(tmp_path, 'a.js', text, rows)
        assert (code, after) == (0, text.replace(self.PASSWORD, 'REDACTED_BY_CREDACTOR'))

    def test_one_quote_in_the_reported_value_is_part_of_it(self, tmp_path):
        text = f'password = {self.PASSWORD}"x\n'
        rows = [(1, f'{self.PASSWORD}"x', 'generic')]
        code, after = self._fix(tmp_path, 'a.txt', text, rows)
        assert (code, after) == (0, 'password = REDACTED_BY_CREDACTOR\n')

    COMPOSE = (
        'services:\n'
        '  postgres:\n'
        '    image: postgres:16\n'
        '  app:\n'
        '    environment:\n'
        '      POSTGRES_USER: postgres\n'
        '      POSTGRES_PASSWORD: postgres\n'
        '      APP_DB_PASS: "postgres"\n'
        '      DATABASE_URL: postgres://postgres:postgres@postgres:5432/postgres\n'
        '    depends_on: [postgres]\n'
    )

    def test_plain_word_is_replaced_only_as_a_credential(self, tmp_path, capsys):
        rows = [(9, 'postgres', 'generic-credential-uri')]
        code, after = self._fix(tmp_path, 'docker-compose.yml', self.COMPOSE, rows)
        lines = self.COMPOSE.splitlines()
        lines[6] = '      POSTGRES_PASSWORD: REDACTED_BY_CREDACTOR'
        lines[7] = '      APP_DB_PASS: "REDACTED_BY_CREDACTOR"'
        lines[8] = '      DATABASE_URL: REDACTED_BY_CREDACTOR'
        assert (code, after.splitlines()) == (0, lines)
        # The lines that still hold the word are named, the word is not.
        warnings = [ln for ln in capsys.readouterr().err.splitlines() if 'plain word' in ln]
        assert len(warnings) == 1
        assert '4 other line(s), which were not changed: 2, 3, 6, 10.' in warnings[0]
        assert 'postgres' not in warnings[0].split('docker-compose.yml', 1)[1]

    @pytest.mark.parametrize('value', ['postgres1', 'pine-cone', 'postGres'])
    def test_other_values_are_still_swept_everywhere(self, tmp_path, value):
        rows = [(1, value, 'generic-api-key')]
        code, after = self._fix(tmp_path, 'a.txt', f'{value} a\nb {value}\n', rows)
        assert (code, after) == (0, 'REDACTED_BY_CREDACTOR a\nb REDACTED_BY_CREDACTOR\n')

    def test_word_that_is_also_a_native_finding_is_swept_everywhere(self, tmp_path):
        word = 'correcthorsebatterystaple'
        text = f'password = "{word}"\nlogin("{word}")\n'
        code, after = self._fix(tmp_path, 'a.py', text, [(1, word, 'generic-api-key')])
        assert (code, after.count(word)) == (0, 0)


class TestMalformedReportFieldsCLI:
    """SR-19: a malformed report field neither crashes the run nor hides the
    finding."""

    def _run(self, tmp_path, capsys, **fields):
        repo = tmp_path / 'repo'
        repo.mkdir()
        (repo / 'app.py').write_text('k = "Hx7Kq2Lm9Pz4Wr5"\n', encoding='utf-8')
        record = {
            'File': 'app.py',
            'StartLine': 1,
            'Secret': 'Hx7Kq2Lm9Pz4Wr5',
            'Match': 'k = "Hx7Kq2Lm9Pz4Wr5"',
            'RuleID': 'generic-api-key',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
            **fields,
        }
        report = tmp_path / 'gl.json'
        report.write_text(json.dumps([record]), encoding='utf-8')
        with pytest.raises(SystemExit) as exc_info:
            main(['--ci', '-f', 'json', '--from-gitleaks', str(report), str(repo)])
        out, err = capsys.readouterr()
        assert 'Traceback' not in err
        return exc_info.value.code, out, err

    @pytest.mark.parametrize('rule_id', [[1], {'a': 1}, 7, None])
    def test_bad_rule_id_keeps_the_finding(self, tmp_path, capsys, rule_id):
        code, out, _ = self._run(tmp_path, capsys, RuleID=rule_id, Tags={'x': 1})
        assert code == 1
        types = {f['type'] for f in json.loads(out)['findings']}
        assert 'external:gitleaks:unknown' in types

    def test_secret_with_a_lone_surrogate_is_invalid(self, tmp_path, capsys):
        code, _, err = self._run(tmp_path, capsys, Secret='Hx7Kq2Lm9Pz4Wr5' + chr(0xD800))
        # No finding is left, so the run exits 0, and the warning says why.
        assert code == 0
        assert '1 Gitleaks record(s) skipped as invalid' in err


_NO_LINE = object()


class TestInvalidLineNumbersCLI:
    """PA-05: a finding whose report gives no valid line number is
    reported and unresolved under --ci and --fix-all, and the file is never
    written."""

    _SECRET = 'Hx7Kq2Lm9Pz4Wr5'

    def _report(self, tmp_path, parser, line):
        if parser == 'trufflehog':
            source = {'file': 'app.py'}
            if line is not _NO_LINE:
                source['line'] = line
            record = {
                'Raw': self._SECRET,
                'DetectorName': 'Generic',
                'Verified': False,
                'SourceMetadata': {'Data': {'Filesystem': source}},
            }
            path = tmp_path / 'th.json'
            path.write_text(json.dumps(record) + '\n', encoding='utf-8')
            return '--from-trufflehog', path
        record = {
            'File': 'app.py',
            'Secret': self._SECRET,
            'Match': f'k = "{self._SECRET}"',
            'RuleID': 'generic-api-key',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        if line is not _NO_LINE:
            record['StartLine'] = line
        path = tmp_path / f'{parser}.json'
        path.write_text(json.dumps([record]), encoding='utf-8')
        return f'--from-{parser}', path

    @pytest.mark.parametrize('parser', ['gitleaks', 'betterleaks', 'trufflehog'])
    @pytest.mark.parametrize('line', ['x', '3', True, 0, -1, 1.5, _NO_LINE])
    def test_reported_unresolved_and_not_written(self, tmp_path, capsys, parser, line):
        repo = tmp_path / 'repo'
        repo.mkdir()
        target = repo / 'app.py'
        target.write_text(f'k = "{self._SECRET}"\n', encoding='utf-8')
        flag, report = self._report(tmp_path, parser, line)
        before = target.read_bytes()
        with pytest.raises(SystemExit) as exc_info:
            main(['--ci', '-f', 'json', flag, str(report), str(repo)])
        assert exc_info.value.code == 1
        (finding,) = json.loads(capsys.readouterr().out)['findings']
        assert finding['line'] == 0
        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', '--no-backup', flag, str(report), str(repo)])
        assert exc_info.value.code == 1
        assert target.read_bytes() == before


class TestIngestedSymlinkCLI:
    """SR-18: --fix-all on a report that names a symlink
    rewrites the file it points to, leaves the link, and says which file."""

    def test_target_redacted_link_kept_and_named(self, tmp_path, capsys):
        repo = tmp_path / 'repo'
        repo.mkdir()
        real = repo / 'real.py'
        real.write_text('k = "Hx7Kq2Lm9Pz4Wr5"\n', encoding='utf-8')
        link = repo / 'link.py'
        try:
            os.symlink('real.py', link)
        except (OSError, NotImplementedError):
            pytest.skip('symlinks not supported')
        record = {
            'File': 'link.py',
            'StartLine': 1,
            'Secret': 'Hx7Kq2Lm9Pz4Wr5',
            'Match': 'k = "Hx7Kq2Lm9Pz4Wr5"',
            'RuleID': 'generic-api-key',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        report = tmp_path / 'gl.json'
        report.write_text(json.dumps([record]), encoding='utf-8')
        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', '--no-backup', '--from-gitleaks', str(report), str(repo)])
        assert exc_info.value.code == 0
        assert link.is_symlink()
        assert 'Hx7Kq2Lm9Pz4Wr5' not in real.read_text(encoding='utf-8')
        err = capsys.readouterr().err
        assert "'link.py' goes through a symlink" in err
        assert "'real.py'" in err


class TestSweepRespectsSuppressions:
    """SR-22: the copy sweep leaves a line the user suppressed, inline or by a
    .credactorignore file:line entry, byte-identical, in --fix-all and in
    interactive review. Other copies are still swept."""

    KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def _repo(self, tmp_path, ignore=''):
        repo = tmp_path / 'repo'
        repo.mkdir()
        (repo / 'dupes.py').write_text(
            f'first = "{self.KEY}"\n'
            f'second = "{self.KEY}"  # credactor:ignore\n'
            f'third = "{self.KEY}"\n'
            f'# a copy: {self.KEY}\n',
            encoding='utf-8',
        )
        if ignore:
            (repo / '.credactorignore').write_text(ignore, encoding='utf-8')
        return repo

    def _lines(self, repo):
        return (repo / 'dupes.py').read_text(encoding='utf-8').splitlines()

    def test_fix_all_leaves_an_inline_ignored_line(self, tmp_path):
        repo = self._repo(tmp_path)
        with pytest.raises(SystemExit):
            main(['--fix-all', '--yes', '--no-backup', str(repo)])
        lines = self._lines(repo)
        assert lines[1] == f'second = "{self.KEY}"  # credactor:ignore'
        assert self.KEY not in lines[0] + lines[2] + lines[3]

    def test_fix_all_leaves_a_file_line_entry(self, tmp_path):
        repo = self._repo(tmp_path, ignore='dupes.py:3\n')
        with pytest.raises(SystemExit):
            main(['--fix-all', '--yes', '--no-backup', str(repo)])
        lines = self._lines(repo)
        assert lines[2] == f'third = "{self.KEY}"'
        assert lines[1] == f'second = "{self.KEY}"  # credactor:ignore'
        assert self.KEY not in lines[0] + lines[3]

    def test_interactive_review_leaves_them_too(self, tmp_path, monkeypatch):
        repo = self._repo(tmp_path, ignore='dupes.py:3\n')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        with pytest.raises(SystemExit):
            main(['--no-backup', str(repo)])
        lines = self._lines(repo)
        assert lines[1] == f'second = "{self.KEY}"  # credactor:ignore'
        assert lines[2] == f'third = "{self.KEY}"'
        assert self.KEY not in lines[0] + lines[3]


class TestFixAllThroughAnAliasedRoot:
    """SR-20: the walker resolves file paths, while the scan root reaches the
    write path as typed. A target reached through a link above it (macOS
    /tmp) must still be redacted."""

    def test_target_through_a_link_above_it(self, tmp_path):
        real = tmp_path / 'real'
        (real / 'proj').mkdir(parents=True)
        try:
            os.symlink(real, tmp_path / 'alias', target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip('symlinks not supported')
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        (real / 'proj' / 'a.py').write_text(f'aws_key = "{key}"\n', encoding='utf-8')
        with pytest.raises(SystemExit) as exc_info:
            main(['--fix-all', '--yes', '--no-backup', str(tmp_path / 'alias' / 'proj')])
        assert exc_info.value.code == 0
        assert key not in (real / 'proj' / 'a.py').read_text(encoding='utf-8')


class TestConfigFileIngestCLI:
    """P4.3 / P4.4: [ingest] from_gitleaks / from_trufflehog in .credactor.toml."""

    def _setup_project(self, tmp_dir: str) -> tuple[str, str]:
        """Create a project dir with one low-entropy source file (native scanner ignores it)."""
        repo = os.path.join(tmp_dir, 'repo')
        src = os.path.join(repo, 'src')
        os.makedirs(src)
        src_file = os.path.join(src, 'config.py')
        with open(src_file, 'w') as f:
            f.write('api_key = "aaaaaaaaaa"\n')
        return repo, src_file

    def test_config_file_from_gitleaks_consumed(self, tmp_dir):
        """P4.3: [ingest] from_gitleaks in .credactor.toml must produce exit 1."""
        repo, _ = self._setup_project(tmp_dir)
        finding = {
            'File': 'src/config.py',
            'StartLine': 1,
            'Secret': 'aaaaaaaaaa',
            'Match': 'api_key = "aaaaaaaaaa"',
            'RuleID': 'generic-api-key',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        report = os.path.join(tmp_dir, 'report.json')
        with open(report, 'w') as f:
            json.dump([finding], f)
        with open(os.path.join(repo, '.credactor.toml'), 'w') as f:
            f.write('[ingest]\n')
            # as_posix(): a Windows path's backslashes are escape sequences inside a
            # double-quoted TOML string (tomllib parse error -> config ignored).
            f.write(f'from_gitleaks = "{Path(report).as_posix()}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', repo])
        assert exc_info.value.code == 1

    def test_config_file_from_trufflehog_consumed(self, tmp_dir):
        """P4.4: [ingest] from_trufflehog in .credactor.toml must produce exit 1."""
        repo, _ = self._setup_project(tmp_dir)
        finding = {
            'Raw': 'aaaaaaaaaa',
            'SourceMetadata': {'Data': {'Filesystem': {'file': 'src/config.py', 'line': 1}}},
            'DetectorName': 'CustomRegex',
            'Verified': False,
        }
        report = os.path.join(tmp_dir, 'report.jsonl')
        with open(report, 'w') as f:
            f.write(json.dumps(finding) + '\n')
        with open(os.path.join(repo, '.credactor.toml'), 'w') as f:
            f.write('[ingest]\n')
            f.write(f'from_trufflehog = "{Path(report).as_posix()}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', repo])
        assert exc_info.value.code == 1

    def test_config_file_ingest_with_scan_history_rejected(self, tmp_dir, credactor_caplog):
        """A config-file [ingest] table must not slip past the --scan-history
        rejection. The check runs after the config file is applied, so a
        config-sourced ingest path exits 2 just like the CLI flag does."""
        repo, _ = self._setup_project(tmp_dir)
        report = os.path.join(tmp_dir, 'report.json')
        with open(report, 'w') as f:
            json.dump([], f)
        with open(os.path.join(repo, '.credactor.toml'), 'w') as f:
            f.write('[ingest]\n')
            # as_posix(): a Windows path's backslashes are escape sequences inside a
            # double-quoted TOML string (tomllib parse error -> config ignored).
            f.write(f'from_gitleaks = "{Path(report).as_posix()}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--scan-history', repo])
        assert exc_info.value.code == 2
        msgs = [r.getMessage() for r in credactor_caplog.records]
        assert any('--scan-history cannot be combined with' in m for m in msgs)

    def test_cli_ingest_flag_beats_config(self, tmp_dir):
        """S9: an explicit --from-gitleaks overrides a same-kind [ingest] entry
        (CLI > config, consistent with --replacement). The CLI report carries a
        finding (-> exit 1); the config report is empty (-> would be exit 0), so
        the resulting exit code proves which report was actually ingested."""
        repo, _ = self._setup_project(tmp_dir)
        finding = {
            'File': 'src/config.py',
            'StartLine': 1,
            'Secret': 'aaaaaaaaaa',
            'Match': 'api_key = "aaaaaaaaaa"',
            'RuleID': 'generic-api-key',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        cli_report = os.path.join(tmp_dir, 'cli.json')
        with open(cli_report, 'w') as f:
            json.dump([finding], f)
        cfg_report = os.path.join(tmp_dir, 'cfg.json')
        with open(cfg_report, 'w') as f:
            json.dump([], f)  # empty: if config won, the run would exit 0
        with open(os.path.join(repo, '.credactor.toml'), 'w') as f:
            f.write('[ingest]\n')
            f.write(f'from_gitleaks = "{Path(cfg_report).as_posix()}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', '--from-gitleaks', cli_report, repo])
        assert exc_info.value.code == 1  # CLI report's finding -> exit 1

    def test_empty_from_gitleaks_is_fatal(self, tmp_dir):
        """S9 edge: an explicit --from-gitleaks "" (e.g. an unset shell var) is a
        user error, not a silent no-op. It must fail closed (exit 2), mirroring
        --replacement "" — never silently disable ingest (incl. a config source)."""
        repo, _ = self._setup_project(tmp_dir)
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', '--from-gitleaks', '', repo])
        assert exc_info.value.code == 2

    def test_empty_from_trufflehog_is_fatal(self, tmp_dir):
        repo, _ = self._setup_project(tmp_dir)
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', '--from-trufflehog', '', repo])
        assert exc_info.value.code == 2

    def test_empty_cli_from_flag_does_not_clobber_config_ingest(self, tmp_dir):
        """S9 edge, false-clean guard: --from-gitleaks "" alongside a config
        [ingest] source that yields a finding must NOT silently drop to exit 0;
        it fails closed (exit 2) rather than flipping a CI gate green."""
        repo, _ = self._setup_project(tmp_dir)
        finding = {
            'File': 'src/config.py',
            'StartLine': 1,
            'Secret': 'aaaaaaaaaa',
            'Match': 'api_key = "aaaaaaaaaa"',
            'RuleID': 'generic-api-key',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        cfg_report = os.path.join(tmp_dir, 'cfg.json')
        with open(cfg_report, 'w') as f:
            json.dump([finding], f)
        with open(os.path.join(repo, '.credactor.toml'), 'w') as f:
            f.write('[ingest]\n')
            f.write(f'from_gitleaks = "{Path(cfg_report).as_posix()}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', '--from-gitleaks', '', repo])
        assert exc_info.value.code == 2


class TestGitleaksAllowlistIntegration:
    """Allowlist suppression must apply to --from-gitleaks findings."""

    def _make_repo(self, tmp_dir: str) -> tuple[str, str]:
        """Create a minimal repo dir with one source file; return (repo, src_file)."""
        repo = os.path.join(tmp_dir, 'repo')
        src = os.path.join(repo, 'src')
        os.makedirs(src)
        src_file = os.path.join(src, 'config.py')
        with open(src_file, 'w') as f:
            f.write('aws_key = "AKIAIOSFODNN7EXAMPLE"\n')
        return repo, src_file

    def _write_report(self, tmp_dir: str, findings: list) -> str:
        path = os.path.join(tmp_dir, 'report.json')
        with open(path, 'w') as f:
            json.dump(findings, f)
        return path

    def test_gitleaks_suppressed_value_not_reported(self, tmp_dir):
        """A value suppressed in .credactorignore must not surface as a finding."""
        repo, src_file = self._make_repo(tmp_dir)
        secret = 'AKIAIOSFODNN7EXAMPLE'

        # Suppress by value literal
        with open(os.path.join(repo, '.credactorignore'), 'w') as f:
            f.write(f'{secret}\n')

        finding = {
            'File': 'src/config.py',
            'StartLine': 1,
            'Secret': secret,
            'Match': f'aws_key = "{secret}"',
            'RuleID': 'aws-access-token',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        report = self._write_report(tmp_dir, [finding])

        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', '--from-gitleaks', report, repo])
        # No unsuppressed findings → exit 0
        assert exc_info.value.code == 0

    def test_gitleaks_unsuppressed_value_is_reported(self, tmp_dir):
        """Without a suppression entry the finding should be reported (exit 1)."""
        repo, src_file = self._make_repo(tmp_dir)
        secret = 'AKIAIOSFODNN7EXAMPLE'

        finding = {
            'File': 'src/config.py',
            'StartLine': 1,
            'Secret': secret,
            'Match': f'aws_key = "{secret}"',
            'RuleID': 'aws-access-token',
            'Tags': [],
            'Commit': '',
            'SymlinkFile': '',
        }
        report = self._write_report(tmp_dir, [finding])

        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', '--from-gitleaks', report, repo])
        assert exc_info.value.code == 1


_NOT_ROOT = pytest.mark.skipif(
    not hasattr(os, 'getuid') or os.getuid() == 0,
    reason='chmod 000 is not honoured as root / on Windows',
)


class TestPhase1Fixes:
    """Regression tests for e2e findings H1, H4, H6."""

    # --- H1: single-file target is scanned (os.walk on a file yields nothing) ---
    def test_single_file_target_is_scanned(self, make_file):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = make_file('config.py', f'aws_key = "{key}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', path])  # file path, not its directory
        assert exc_info.value.code == 1  # findings present

    def test_single_file_parity_with_directory(self, make_file):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = make_file('config.py', f'aws_key = "{key}"\n')
        for target in (path, os.path.dirname(path)):
            with pytest.raises(SystemExit) as exc_info:
                main(['--dry-run', target])
            assert exc_info.value.code == 1

    # --- H4: --fail-on-error must surface unreadable files ---
    @_NOT_ROOT
    def test_fail_on_error_exits_2_on_unreadable_file(self, make_file):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = make_file('secret.py', f'aws_key = "{key}"\n')
        os.chmod(path, 0o000)
        try:
            with pytest.raises(SystemExit) as exc_info:
                main(['--fail-on-error', '--dry-run', os.path.dirname(path)])
            assert exc_info.value.code == 2
        finally:
            os.chmod(path, 0o644)

    @_NOT_ROOT
    def test_unreadable_file_without_fail_on_error_exits_0(self, make_file):
        """Characterization: without --fail-on-error an unreadable file is a
        warning only (no SystemExit(2))."""
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = make_file('secret.py', f'aws_key = "{key}"\n')
        os.chmod(path, 0o000)
        try:
            with pytest.raises(SystemExit) as exc_info:
                main(['--dry-run', os.path.dirname(path)])
            assert exc_info.value.code == 0  # unread -> no findings, no error gate
        finally:
            os.chmod(path, 0o644)

    # --- H6: protected-dir guard resolves symlinked roots (macOS /etc) ---
    def test_etc_is_refused(self):
        from pathlib import Path

        if not Path('/etc').exists():
            pytest.skip('no /etc on this platform')
        with pytest.raises(SystemExit) as exc_info:
            main(['/etc'])
        assert exc_info.value.code == 2

    def test_resolved_protected_set_includes_symlink_targets(self):
        from pathlib import Path

        from credactor.cli import _PROTECTED_DIRS_RESOLVED

        # Require /etc to EXIST as well as resolve differently: on Windows
        # '/etc' also resolves to something else (C:\etc), which would run the
        # macOS-symlink assertion against a path that was never protected.
        if Path('/etc').exists() and Path('/etc').resolve() != Path('/etc'):
            assert str(Path('/etc').resolve()) in _PROTECTED_DIRS_RESOLVED

    # --- H5: a dangerous replacement supplied via .credactor.toml is rejected ---
    def test_config_file_replacement_is_validated(self, tmp_dir):
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w') as f:
            f.write('replacement = "x$(whoami)"\n')
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(tmp_dir, 'app.py'), 'w') as f:
            f.write(f'aws = "{key}"\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', tmp_dir])
        assert exc_info.value.code == 2

    # --- M6: a newline in the replacement injects a new source line ---
    def test_newline_in_replacement_rejected(self):
        with pytest.raises(SystemExit) as exc:
            _validate_replacement(Config(custom_replacement='SAFE\nimport os'))
        assert exc.value.code == 2

    # --- M5: the replacement guard is an allowlist (markup/quote chars rejected) ---
    def test_markup_replacement_rejected(self):
        # <>"'/ passed the old shell-only denylist and could inject into XML/HTML
        with pytest.raises(SystemExit) as exc:
            _validate_replacement(Config(custom_replacement='"></secret><x>'))
        assert exc.value.code == 2

    def test_benign_replacement_accepted(self):
        # alphanumeric + underscore + hyphen passes (no exit)
        _validate_replacement(Config(custom_replacement='MY-REDACTION_1'))

    def test_empty_replacement_rejected(self):
        # S5: '' must be rejected — the allowlist regex uses + not *; otherwise
        # --replacement '' excises the secret with no marker.
        with pytest.raises(SystemExit) as exc:
            _validate_replacement(Config(replace_mode='custom', custom_replacement=''))
        assert exc.value.code == 2

    def test_trailing_newline_replacement_rejected(self):
        # fullmatch (not search) is required: the regex `$` matches before a
        # trailing newline, so a search-based guard would let this inject a line
        with pytest.raises(SystemExit) as exc:
            _validate_replacement(Config(custom_replacement='REDACTED\n'))
        assert exc.value.code == 2

    # --- H7: the empty-result message is not an absolute guarantee ---
    def test_clean_report_states_sensitivity_not_absolute(self, capsys):
        _emit_report([], '/tmp', Config(no_color=True))
        out = capsys.readouterr().out
        assert 'Safe for commits' not in out
        assert 'entropy floor' in out


@pytest.mark.skipif(shutil.which('git') is None, reason='git not installed')
class TestStagedReadFailures:
    """SR-14: the pre-commit gate cannot call a commit clean when it could
    not read it."""

    def _repo(self, tmp_path):
        run = dict(cwd=tmp_path, check=True, capture_output=True)
        subprocess.run(['git', 'init', '-q'], **run)
        subprocess.run(['git', 'config', 'user.email', 't@t'], **run)
        subprocess.run(['git', 'config', 'user.name', 't'], **run)
        (tmp_path / 'app.py').write_text('x = 1\n', encoding='utf-8')
        subprocess.run(['git', 'add', 'app.py'], **run)
        return tmp_path

    def test_corrupt_index_exits_2(self, tmp_path):
        repo = self._repo(tmp_path)
        subprocess.run(['git', 'commit', '-qm', 'x'], cwd=repo, check=True, capture_output=True)
        index = repo / '.git' / 'index'
        index.write_bytes(b'DIRC\0\0\0\2\0\0\0\5garbage')
        with pytest.raises(SystemExit) as exc_info:
            main(['--staged', '--ci', str(repo)])
        assert exc_info.value.code == 2
        assert index.read_bytes() == b'DIRC\0\0\0\2\0\0\0\5garbage'  # left alone

    def test_unreadable_staged_blob_exits_2_without_fail_on_error(self, tmp_path, capsys):
        repo = self._repo(tmp_path)
        real_run = subprocess.run

        def run(args, **kwargs):
            if 'show' in args:
                return subprocess.CompletedProcess(args, 128, b'', b'fatal: bad object')
            return real_run(args, **kwargs)

        with (
            mock.patch('credactor.walker.subprocess.run', side_effect=run),
            pytest.raises(SystemExit) as exc_info,
        ):
            main(['--staged', '--ci', str(repo)])
        assert exc_info.value.code == 2
        assert 'staged file(s) could not be read' in capsys.readouterr().err


@pytest.mark.skipif(shutil.which('git') is None, reason='git not installed')
class TestStagedEntries:
    """What --staged reads from the index."""

    _KEY = 'AKIA' + 'IOSFODNN7EXAMPLE'

    def _git(self, repo, *args):
        return subprocess.run(
            ['git', '-c', 'user.email=t@t', '-c', 'user.name=t', *args],
            cwd=repo,
            check=True,
            capture_output=True,
        )

    def _repo(self, path):
        path.mkdir(parents=True, exist_ok=True)
        self._git(path, 'init', '-q')
        (path / 'x.py').write_text('x = 1\n', encoding='utf-8')
        self._git(path, 'add', 'x.py')
        self._git(path, 'commit', '-qm', 'x')
        return path

    def _staged(self, repo):
        with pytest.raises(SystemExit) as exc_info:
            main(['--staged', '--ci', str(repo)])
        return exc_info.value.code

    def test_submodule_with_a_scanned_name_is_skipped(self, tmp_path):
        # A gitlink is a commit id with no blob in the superproject, so
        # showing it can fail ('bad object'); it must not be read at all, or
        # the hook would fail every commit that adds or bumps the submodule.
        sub = self._repo(tmp_path / 'sub')
        repo = self._repo(tmp_path / 'main')
        self._git(
            repo, '-c', 'protocol.file.allow=always', 'submodule', 'add', str(sub), 'lib/three.js'
        )
        real_run = subprocess.run

        def run(args, **kwargs):
            if 'show' in args and args[-1].endswith('lib/three.js'):
                return subprocess.CompletedProcess(args, 128, b'', b'fatal: bad object')
            return real_run(args, **kwargs)

        with mock.patch('credactor.walker.subprocess.run', side_effect=run):
            assert self._staged(repo) == 0

    @pytest.mark.skipif(sys.platform == 'win32', reason='file names with a colon')
    def test_path_that_looks_like_a_stage_number(self, tmp_path):
        # 'git show :0:x.py' would be stage 0 of x.py, not the file '0:x.py'.
        repo = self._repo(tmp_path / 'main')
        (repo / '0:x.py').write_text(f'k = "{self._KEY}"\n', encoding='utf-8')
        self._git(repo, 'add', '0:x.py')
        assert self._staged(repo) == 1

    @pytest.mark.skipif(sys.platform == 'win32', reason='symlinks')
    def test_symlink_replaced_by_a_file_is_scanned(self, tmp_path):
        repo = self._repo(tmp_path / 'main')
        (repo / 'cfg.py').symlink_to('x.py')
        self._git(repo, 'add', 'cfg.py')
        self._git(repo, 'commit', '-qm', 'link')
        (repo / 'cfg.py').unlink()
        (repo / 'cfg.py').write_text(f'k = "{self._KEY}"\n', encoding='utf-8')
        self._git(repo, 'add', 'cfg.py')
        assert self._staged(repo) == 1


class TestStagedReadOnly:
    """M7: --staged is read-only — it forces dry-run so a staged scan never
    rewrites the working tree, even when --fix-all is also passed."""

    def test_staged_forces_dry_run(self):
        config = Config(staged_only=True, dry_run=False)
        _validate_invocation(config)
        assert config.dry_run is True

    def test_staged_fix_all_warns_and_forces_dry_run(self, credactor_caplog):
        config = Config(staged_only=True, fix_all=True, dry_run=False)
        _validate_invocation(config)
        assert config.dry_run is True
        assert any('--staged is read-only' in r.message for r in credactor_caplog.records)


class TestScanHistoryReadOnly:
    """--scan-history is read-only — history findings carry synthetic
    'file (commit abc123)' paths no write pass can open, so dry-run is forced
    and a redaction pass (which could only fail per finding) is never offered."""

    def test_scan_history_forces_dry_run(self):
        config = Config(scan_history=True, dry_run=False)
        _validate_invocation(config)
        assert config.dry_run is True

    def test_scan_history_fix_all_warns_and_forces_dry_run(self, credactor_caplog):
        config = Config(scan_history=True, fix_all=True, dry_run=False)
        _validate_invocation(config)
        assert config.dry_run is True
        assert any('--scan-history is read-only' in r.message for r in credactor_caplog.records)


class TestReplacementEnvModeWarning:
    """--replacement is never consulted in env mode (which generates
    language-aware references) — passing both must warn, not silently ignore."""

    def test_replacement_with_env_mode_warns(self, tmp_dir, credactor_caplog):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(tmp_dir, 'app.py'), 'w') as f:
            f.write(f'aws = "{key}"\n')
        with pytest.raises(SystemExit):
            main(['--dry-run', '--replace-with', 'env', '--replacement', 'CUSTOM', tmp_dir])
        assert any('--replacement has no effect' in r.message for r in credactor_caplog.records)

    def test_no_warning_without_env_mode(self, tmp_dir, credactor_caplog):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(tmp_dir, 'app.py'), 'w') as f:
            f.write(f'aws = "{key}"\n')
        with pytest.raises(SystemExit):
            main(['--dry-run', '--replacement', 'CUSTOM', tmp_dir])
        assert not any('--replacement has no effect' in r.message for r in credactor_caplog.records)


class TestReplacementPrecedence:
    """M10: an explicit --replacement overrides a config-file 'replacement'
    (precedence CLI > config > default)."""

    def test_config_from_args_resolves_none_to_default(self):
        args = build_parser().parse_args([])
        assert _config_from_args(args).custom_replacement == 'REDACTED_BY_CREDACTOR'

    def test_config_from_args_defers_explicit_to_main_inner(self):
        # P2/#46: _config_from_args no longer bakes in --replacement; it leaves
        # the Config default in place and the override is applied in _main_inner
        # (so precedence is CLI > config-file > default). The end-to-end CLI
        # override is covered by test_cli_replacement_overrides_config below.
        args = build_parser().parse_args(['--replacement', 'FROM_CLI'])
        assert _config_from_args(args).custom_replacement == 'REDACTED_BY_CREDACTOR'
        assert args.replacement == 'FROM_CLI'  # value still captured for _main_inner

    def _make_repo(self, tmp_dir):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        src = os.path.join(tmp_dir, 'app.py')
        with open(src, 'w') as f:
            f.write(f'api_key = "{key}"\n')
        return src, key

    def test_cli_replacement_overrides_config(self, tmp_dir, monkeypatch):
        src, key = self._make_repo(tmp_dir)
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w') as f:
            f.write('replacement = "FROM_CONFIG"\n')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        with pytest.raises(SystemExit):
            main(['--fix-all', '--replace-with', 'custom', '--replacement', 'FROM_CLI', tmp_dir])
        with open(src) as f:
            out = f.read()
        assert 'FROM_CLI' in out and 'FROM_CONFIG' not in out and key not in out

    def test_config_replacement_applies_without_cli_flag(self, tmp_dir, monkeypatch):
        src, key = self._make_repo(tmp_dir)
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w') as f:
            f.write('replacement = "FROM_CONFIG"\n')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        with pytest.raises(SystemExit):
            main(['--fix-all', '--replace-with', 'custom', tmp_dir])
        with open(src) as f:
            assert 'FROM_CONFIG' in f.read()


class TestFixAllYes:
    """L3: --fix-all needs a TTY or --yes; --yes proceeds non-interactively, while
    a non-TTY stdin without --yes aborts (no destructive surprise in a pipe)."""

    def _repo(self, tmp_dir):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        src = os.path.join(tmp_dir, 'app.py')
        with open(src, 'w') as f:
            f.write(f'api_key = "{key}"\n')
        return src, key

    def test_fix_all_without_yes_aborts_on_eof_at_tty(self, tmp_dir, monkeypatch):
        # isatty=True so this pins the EOF (Ctrl-D at the prompt) handler —
        # the non-TTY pipe case is owned by TestTtyGates and would otherwise
        # gate first, leaving this branch uncovered.
        src, key = self._repo(tmp_dir)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)

        def _raise_eof(*_a):
            raise EOFError()

        monkeypatch.setattr('builtins.input', _raise_eof)
        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', tmp_dir])
        assert exc.value.code == 1
        with open(src) as f:
            assert key in f.read()  # file left untouched

    def test_fix_all_yes_proceeds_without_prompt(self, tmp_dir, monkeypatch):
        src, key = self._repo(tmp_dir)

        def _no_prompt(*_a):
            raise AssertionError('--yes must not prompt')

        monkeypatch.setattr('builtins.input', _no_prompt)
        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', '--yes', tmp_dir])
        assert exc.value.code == 0
        with open(src) as f:
            assert key not in f.read()  # redacted


class TestGitUnavailableExit:
    """L4: --staged/--scan-history in a non-git directory is a hard exit 2, not a
    false-clean exit 0."""

    def test_staged_non_git_dir_exits_2(self, tmp_dir):
        with pytest.raises(SystemExit) as exc:
            main(['--staged', tmp_dir])
        assert exc.value.code == 2

    def test_scan_history_non_git_dir_exits_2(self, tmp_dir):
        with pytest.raises(SystemExit) as exc:
            main(['--scan-history', tmp_dir])
        assert exc.value.code == 2


class TestIngestErrorMessages:
    """P2/#1: the collapsed _ingest_one helper must render tool/flag names exactly."""

    def _report(self, tmp_dir):
        report = os.path.join(tmp_dir, 'report.json')
        with open(report, 'w') as f:
            json.dump([], f)
        return report

    def _file_target(self, tmp_dir):
        repo = os.path.join(tmp_dir, 'repo')
        os.makedirs(repo)
        target = os.path.join(repo, 'a.py')
        with open(target, 'w') as f:
            f.write('x = 1\n')
        return target

    def test_gitleaks_file_not_found_message(self, tmp_dir, credactor_caplog):
        missing = os.path.join(tmp_dir, 'nope.json')
        with pytest.raises(SystemExit) as exc:
            main(['--from-gitleaks', missing, tmp_dir])
        assert exc.value.code == 2
        assert any('Gitleaks file not found' in r.getMessage() for r in credactor_caplog.records)

    def test_trufflehog_file_not_found_message(self, tmp_dir, credactor_caplog):
        missing = os.path.join(tmp_dir, 'nope.json')
        with pytest.raises(SystemExit) as exc:
            main(['--from-trufflehog', missing, tmp_dir])
        assert exc.value.code == 2
        assert any('TruffleHog file not found' in r.getMessage() for r in credactor_caplog.records)

    def test_gitleaks_directory_target_message(self, tmp_dir, credactor_caplog):
        report = self._report(tmp_dir)
        with pytest.raises(SystemExit):
            main(['--from-gitleaks', report, self._file_target(tmp_dir)])
        msgs = [r.getMessage() for r in credactor_caplog.records]
        assert any(
            '--from-gitleaks requires a directory target' in m and 'Gitleaks report' in m
            for m in msgs
        )

    def test_trufflehog_directory_target_message(self, tmp_dir, credactor_caplog):
        report = self._report(tmp_dir)
        with pytest.raises(SystemExit):
            main(['--from-trufflehog', report, self._file_target(tmp_dir)])
        msgs = [r.getMessage() for r in credactor_caplog.records]
        assert any(
            '--from-trufflehog requires a directory target' in m and 'TruffleHog report' in m
            for m in msgs
        )


class TestNoColorEnv:
    """P1 quick win: honor the NO_COLOR convention (no-color.org)."""

    def test_no_color_env_disables_color(self, monkeypatch):
        monkeypatch.setenv('NO_COLOR', '1')
        assert _config_from_args(build_parser().parse_args([])).no_color is True

    def test_empty_no_color_does_not_disable(self, monkeypatch):
        monkeypatch.setenv('NO_COLOR', '')  # convention: empty value = not set
        assert _config_from_args(build_parser().parse_args([])).no_color is False

    def test_absent_no_color_keeps_default(self, monkeypatch):
        monkeypatch.delenv('NO_COLOR', raising=False)
        assert _config_from_args(build_parser().parse_args([])).no_color is False


class TestJsonSkippedNotice:
    """P1/#1B: a default scan must not imply 'clean' when .json files were held
    back (they are only scanned under --scan-json)."""

    def test_notice_when_json_present_and_not_scanned(self, tmp_dir, capsys):
        with open(os.path.join(tmp_dir, 'data.json'), 'w') as f:
            f.write('{"k": "v"}\n')
        with pytest.raises(SystemExit):
            main(['--dry-run', tmp_dir])
        err = capsys.readouterr().err
        assert '.json file(s) present but not scanned' in err


class TestExitCodeEdgeBranches:
    """Three small exit paths that had no coverage: a non-text format WITH
    findings exits 1; Ctrl-C anywhere in main exits 130; declining the
    --fix-all confirmation aborts with exit 1 and touches nothing."""

    def _make_secret(self, tmp_dir):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        path = os.path.join(tmp_dir, 'app.py')
        with open(path, 'w') as f:
            f.write(f'aws = "{key}"\n')
        return path, key

    def test_json_format_with_findings_exits_1(self, tmp_dir, capsys):
        self._make_secret(tmp_dir)
        with pytest.raises(SystemExit) as exc:
            main(['--format', 'json', tmp_dir])
        assert exc.value.code == 1
        assert '"count": 1' in capsys.readouterr().out

    def test_keyboard_interrupt_exits_130(self, monkeypatch, capsys):
        def boom(argv=None):
            raise KeyboardInterrupt

        monkeypatch.setattr('credactor.cli._main_inner', boom)
        with pytest.raises(SystemExit) as exc:
            main([])
        assert exc.value.code == 130
        assert 'Interrupted' in capsys.readouterr().err

    def test_fix_all_decline_aborts_exit_1(self, tmp_dir, monkeypatch, capsys):
        # isatty=True so the answer branch is what's covered here — without
        # it the TTY gate aborts first and 'n' is never read.
        path, key = self._make_secret(tmp_dir)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *a: 'n')
        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', tmp_dir])
        assert exc.value.code == 1
        assert 'Aborted' in capsys.readouterr().out
        with open(path) as f:
            assert key in f.read()  # nothing was redacted


class TestScanJsonEndToEnd:
    """S33: --scan-json detection end-to-end — a secret whose only home is a
    .json file flips the exit code only when the flag is passed (the flag's
    actual scanning branch was previously untested; only the skip notice was)."""

    def _make_json_secret(self, tmp_dir):
        key = 'AKIA' + 'IOSFODNN7EXAMPLE'
        with open(os.path.join(tmp_dir, 'cfg.json'), 'w') as f:
            f.write(f'{{"aws_key": "{key}"}}\n')

    def test_json_secret_found_with_flag(self, tmp_dir):
        self._make_json_secret(tmp_dir)
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--scan-json', tmp_dir])
        assert exc.value.code == 1

    def test_json_secret_missed_without_flag(self, tmp_dir):
        self._make_json_secret(tmp_dir)
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', tmp_dir])
        assert exc.value.code == 0

    def test_interactive_mode_scans_json_without_picker(self, tmp_dir, monkeypatch, capsys):
        # --scan-json is the explicit opt-in: interactive mode scans all
        # collected .json like every other mode. The former numbered
        # file-picker prompt is gone — the only prompt is Replace?.
        self._make_json_secret(tmp_dir)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *a: 'n')
        with pytest.raises(SystemExit) as exc:
            main(['--scan-json', tmp_dir])
        assert exc.value.code == 1  # found, then skipped at the prompt
        out = capsys.readouterr().out
        assert 'Selection' not in out  # no picker prompt
        assert 'INTERACTIVE REDACTION' in out  # went straight to review


class TestCredactorignoreFileTarget:
    """MV-2: .credactorignore loads only for a directory scan (its root is the
    scanned dir). A single-file target never applies one, so warn when an ignore
    file sits beside the target instead of suppressing nothing silently."""

    _KEY = 'AKIA4HJR6WPT3XLQ8NVB'

    def test_file_target_warns_credactorignore_inert(self, make_file, tmp_dir, credactor_caplog):
        # The glob would suppress this file on a DIR scan (-> 0), but is inert
        # for the file target (finding stays -> exit 1). The miss must not be
        # silent: a default-visible WARN names it.
        path = make_file('app.py', f'aws_key = "{self._KEY}"\n')
        Path(tmp_dir, '.credactorignore').write_text('app.py\n', encoding='utf-8')

        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', path])

        assert exc.value.code == 1  # NOT suppressed — proves the inertness
        assert any(
            'single-file target' in r.getMessage() and r.levelname == 'WARNING'
            for r in credactor_caplog.records
        )

    def test_file_target_no_warn_without_ignore_file(self, make_file, credactor_caplog):
        # No .credactorignore present -> no spurious warning on a normal scan.
        path = make_file('app.py', f'aws_key = "{self._KEY}"\n')

        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', path])

        assert exc.value.code == 1
        assert not any('single-file target' in r.getMessage() for r in credactor_caplog.records)

    def test_dir_target_applies_credactorignore_and_no_warn(
        self, make_file, tmp_dir, credactor_caplog
    ):
        # The directory scan still loads and applies .credactorignore (-> 0) and
        # does NOT emit the single-file-target warning.
        make_file('app.py', f'aws_key = "{self._KEY}"\n')
        Path(tmp_dir, '.credactorignore').write_text('app.py\n', encoding='utf-8')

        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', tmp_dir])

        assert exc.value.code == 0  # suppressed by the glob
        assert not any('single-file target' in r.getMessage() for r in credactor_caplog.records)


class TestReportPathErrorAccuracy:
    """K-1 completion: a dangling-symlink report path exists in the directory
    listing, so 'file not found' (plus the CWD hint) is the phantom-typo chase
    the accuracy fix was written to end."""

    @pytest.mark.skipif(os.name != 'posix', reason='symlinks are unreliable off POSIX')
    def test_dangling_symlink_report_path_exits_2_named(self, tmp_dir, credactor_caplog):
        link = os.path.join(tmp_dir, 'gl.json')
        os.symlink(os.path.join(tmp_dir, 'gone.json'), link)
        with pytest.raises(SystemExit) as exc_info:
            main(['--from-gitleaks', link, '--dry-run', tmp_dir])
        assert exc_info.value.code == 2
        assert 'broken symlink' in credactor_caplog.text
        assert 'file not found' not in credactor_caplog.text


class TestIngestConfigEmptyPathExitsTwo:
    """The config spelling of an empty ingest path is as fatal as the flag
    spelling — previously it silently disabled ingestion and could exit 0."""

    def test_empty_ingest_path_in_config_exits_2(self, tmp_dir, credactor_caplog):
        cfg = os.path.join(tmp_dir, 'cred.toml')
        with open(cfg, 'w', encoding='utf-8') as f:
            f.write('[ingest]\nfrom_gitleaks = ""\n')
        with pytest.raises(SystemExit) as exc_info:
            main(['--config', cfg, '--ci', tmp_dir])
        assert exc_info.value.code == 2
        assert 'ingest.from_gitleaks is empty' in credactor_caplog.text


class TestStagedHistoryModeGuards:
    """Conflicting or unsupported mode/target pairings must fail loudly with
    exit 2 — not silently drop a scan or traceback with exit 1."""

    def test_staged_plus_scan_history_exits_2(self):
        # Dispatch would run --staged and never reach the history scan: a repo
        # whose only secret lives in history would gate green.
        with pytest.raises(SystemExit) as exc:
            _validate_invocation(Config(staged_only=True, scan_history=True))
        assert exc.value.code == 2

    def test_staged_or_history_with_file_target_exits_2(self, make_file):
        path = make_file('lone.py', 'x = 1\n')
        for cfg in (
            Config(staged_only=True, target=path),
            Config(scan_history=True, target=path),
        ):
            with pytest.raises(SystemExit) as exc:
                _validate_invocation(cfg)
            assert exc.value.code == 2


class TestNonRegularTarget:
    """A FIFO/device named directly as the target used to fall into the
    directory branch, walk nothing, and report a clean [OK] exit 0 — a silent
    no-op on an explicitly named target."""

    @pytest.mark.skipif(os.name != 'posix', reason='mkfifo is POSIX-only')
    def test_fifo_target_exits_2(self, tmp_dir, credactor_caplog):
        fifo = os.path.join(tmp_dir, 'pipe.txt')
        os.mkfifo(fifo)
        with pytest.raises(SystemExit) as exc_info:
            main(['--dry-run', fifo])
        assert exc_info.value.code == 2
        assert 'not a regular file or directory' in credactor_caplog.text


# ---------------------------------------------------------------------------
# Betterleaks ingestion (--from-betterleaks) — CLI surface
# ---------------------------------------------------------------------------
# Every value below is low-entropy filler ('aaaaaaaaaa' and friends): the native
# scanner ignores it, so any finding in the output can only have come from the
# ingested report. No credential literal is written to disc by these tests.


def _bl_finding(**kwargs) -> dict:
    """Return a minimal valid Betterleaks finding object, overridden by kwargs.

    Keys are the Go field names verbatim, exactly as the real 1.8.1 binary
    writes them (no struct tags), including the deprecated-but-populated
    File/SymlinkFile/Commit mirrors.
    """
    base = {
        'RuleID': 'generic-api-key',
        'Description': 'Generic API Key',
        'StartLine': 1,
        'EndLine': 1,
        'StartColumn': 1,
        'EndColumn': 22,
        'Match': 'api_key = "aaaaaaaaaa"',
        'Secret': 'aaaaaaaaaa',
        'Attributes': {'path': 'src/config.py', 'resource': 'fs.content'},
        'Tags': [],
        'Fingerprint': 'src/config.py:generic-api-key:1',
        'File': 'src/config.py',
        'SymlinkFile': '',
        'Commit': '',
        'Entropy': 2.5,
        'Author': '',
        'Email': '',
        'Date': '',
        'Message': '',
    }
    base.update(kwargs)
    return base


def _write_bl_report(tmp_dir: str, payload, name: str = 'bl.json') -> str:
    """Write a Betterleaks JSON report; ``payload=None`` writes literal ``null``,
    which is what Betterleaks emits for a zero-finding scan."""
    path = os.path.join(tmp_dir, name)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(payload, f)
    return path


def _make_bl_repo(tmp_dir: str, name: str = 'repo') -> str:
    """Create a repo dir holding src/config.py with a filler value the native
    scanner does not flag, so exit codes attribute cleanly to ingestion."""
    repo = os.path.join(tmp_dir, name)
    os.makedirs(os.path.join(repo, 'src'))
    _bl_write_source(repo, 'src/config.py', 'aaaaaaaaaa')
    return repo


def _bl_write_source(repo: str, rel: str, value: str) -> str:
    """Write ``api_key = "<value>"`` at <repo>/<rel> and return the path."""
    path = os.path.join(repo, *rel.split('/'))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(f'api_key = "{value}"\n')
    return path


def _bl_types(capsys) -> list[str]:
    """Return the 'type' of every finding in a --format json run's stdout."""
    return [f['type'] for f in json.loads(capsys.readouterr().out)['findings']]


class TestBetterleaksParserSurface:
    """--from-betterleaks must exist on the parser as a third, independent ingest
    source, default to None, and reach Config unchanged.

    Prevents: a flag that parses but is never carried into Config — the report
    would be silently ignored and an ingesting gate would read clean. The
    None default is what distinguishes 'flag not passed' from an explicit
    empty value, so CLI-beats-config precedence depends on it.
    """

    def test_default_is_none(self):
        assert build_parser().parse_args([]).from_betterleaks is None

    def test_dest_captures_the_value(self):
        args = build_parser().parse_args(['--from-betterleaks', '/tmp/bl.json'])
        assert args.from_betterleaks == '/tmp/bl.json'

    def test_config_from_args_maps_the_flag(self):
        args = build_parser().parse_args(['--from-betterleaks', '/tmp/bl.json', '/tmp/x'])
        config = _config_from_args(args)
        assert config.from_betterleaks == '/tmp/bl.json'
        # C1: the third source must not disturb the two that already work.
        assert config.from_gitleaks is None
        assert config.from_trufflehog is None


class TestBetterleaksEmptyFlagIsFatal:
    """--from-betterleaks "" is a user error (exit 2), never a silent disable.

    Prevents: an unset shell var collapsing the flag to "" and quietly turning
    an ingesting run into a native-only one. Worse, it must not clobber a
    .credactor.toml [ingest] source into a false-clean exit 0. Same contract as
    --from-gitleaks "" and --replacement "".
    """

    def test_empty_value_exits_2(self, tmp_dir):
        repo = _make_bl_repo(tmp_dir)
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--from-betterleaks', '', repo])
        assert exc.value.code == 2

    def test_empty_value_does_not_clobber_config_source(self, tmp_dir, credactor_caplog):
        repo = _make_bl_repo(tmp_dir)
        cfg_report = _write_bl_report(tmp_dir, [_bl_finding()], name='cfg.json')
        with open(os.path.join(repo, '.credactor.toml'), 'w', encoding='utf-8') as f:
            f.write('[ingest]\n')
            # as_posix(): a Windows path's backslashes are escape sequences
            # inside a double-quoted TOML string (parse error -> config ignored).
            f.write(f'from_betterleaks = "{Path(cfg_report).as_posix()}"\n')
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--from-betterleaks', '', repo])
        assert exc.value.code == 2  # fails closed, not a silent drop to 0
        assert '--from-betterleaks requires a non-empty report path' in credactor_caplog.text


class TestBetterleaksScanHistoryRejection:
    """--scan-history plus --from-betterleaks exits 2, and the message names the
    flag the user actually passed.

    Prevents: history mode (committed content) silently swallowing an ingest
    source that references on-disc files, and a rejection message that lists
    only the two older flags so the user cannot tell which one is at fault.
    """

    def test_validate_invocation_rejects_the_pair(self):
        config = Config(scan_history=True, from_betterleaks='/tmp/bl.json')
        with pytest.raises(SystemExit) as exc:
            _validate_invocation(config)
        assert exc.value.code == 2

    def test_cli_message_names_the_flag(self, tmp_dir, credactor_caplog):
        repo = _make_bl_repo(tmp_dir)
        report = _write_bl_report(tmp_dir, [])
        with pytest.raises(SystemExit) as exc:
            main(['--scan-history', '--from-betterleaks', report, repo])
        assert exc.value.code == 2
        msgs = [r.getMessage() for r in credactor_caplog.records]
        assert any(
            '--scan-history cannot be combined with' in m and '--from-betterleaks' in m
            for m in msgs
        )


class TestBetterleaksFileTargetRejection:
    """--from-betterleaks against a file target exits 2 with a message naming the
    flag and the scanner.

    Prevents: report paths (relative to a repo root) being joined onto a single
    file, which resolves nothing and would report a clean run.
    """

    def test_file_target_exits_2(self, tmp_dir, credactor_caplog):
        repo = _make_bl_repo(tmp_dir)
        report = _write_bl_report(tmp_dir, [])
        with pytest.raises(SystemExit) as exc:
            main(['--from-betterleaks', report, os.path.join(repo, 'src', 'config.py')])
        assert exc.value.code == 2
        msgs = [r.getMessage() for r in credactor_caplog.records]
        assert any(
            '--from-betterleaks requires a directory target' in m and 'Betterleaks report' in m
            for m in msgs
        )


class TestBetterleaksReportPathErrors:
    """A report path that is missing, not a regular file, or unreadable exits 2
    with a message that distinguishes the three cases and names Betterleaks.

    Prevents: the phantom-typo chase — 'file not found' for a path plainly
    visible in a directory listing — and prevents an unreadable report
    tracebacking (exit 1, which a gate reads as 'findings') instead of the
    contracted fatal exit 2.
    """

    def test_missing_report_exits_2(self, tmp_dir, credactor_caplog):
        repo = _make_bl_repo(tmp_dir)
        missing = os.path.join(tmp_dir, 'nope.json')  # absolute: no CWD hint
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--from-betterleaks', missing, repo])
        assert exc.value.code == 2
        assert any('Betterleaks file not found' in r.getMessage() for r in credactor_caplog.records)

    def test_directory_report_path_exits_2(self, tmp_dir, credactor_caplog):
        repo = _make_bl_repo(tmp_dir)
        as_dir = os.path.join(tmp_dir, 'report.json')
        os.makedirs(as_dir)
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--from-betterleaks', as_dir, repo])
        assert exc.value.code == 2
        assert 'Betterleaks report path is not a regular file' in credactor_caplog.text
        assert 'Betterleaks file not found' not in credactor_caplog.text

    @_NOT_ROOT
    def test_unreadable_report_exits_2(self, tmp_dir, credactor_caplog):
        repo = _make_bl_repo(tmp_dir)
        report = _write_bl_report(tmp_dir, [_bl_finding()])
        os.chmod(report, 0o000)
        try:
            with pytest.raises(SystemExit) as exc:
                main(['--dry-run', '--from-betterleaks', report, repo])
        finally:
            os.chmod(report, 0o600)
        assert exc.value.code == 2
        assert 'Cannot open Betterleaks file' in credactor_caplog.text


class TestBetterleaksNullReportIsClean:
    """D0, the must-fix: a Betterleaks report that is literal `null` (what the
    binary writes for a zero-finding scan) over an otherwise-clean tree exits 0.

    Prevents: the worst CI failure mode there is — a CLEAN upstream scan turning
    the build red. Without the null coercion the non-list guard fires and the
    run exits 2 with 'must be a JSON array at top level (got NoneType)', so
    every clean run of the gate fails with a malformed-report message.
    """

    def test_null_report_clean_tree_exits_0(self, tmp_dir, credactor_caplog):
        repo = _make_bl_repo(tmp_dir)
        report = _write_bl_report(tmp_dir, None)
        with open(report, encoding='utf-8') as f:
            assert f.read().strip() == 'null'  # the exact bytes betterleaks writes
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--from-betterleaks', report, repo])
        assert exc.value.code == 0
        assert 'must be a JSON array at top level' not in credactor_caplog.text

    def test_null_report_still_exits_1_on_a_native_finding(self, tmp_dir):
        """A null report is empty, not a mute: the native scan still gates."""
        repo = _make_bl_repo(tmp_dir)
        # credactor:ignore
        _bl_write_source(repo, 'src/aws.py', 'AKIA' + 'IOSFODNN7EXAMPLE')
        report = _write_bl_report(tmp_dir, None)
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--from-betterleaks', report, repo])
        assert exc.value.code == 1


class TestBetterleaksCliBeatsConfigFile:
    """An explicit --from-betterleaks overrides a same-kind [ingest]
    from_betterleaks entry in .credactor.toml (CLI > config > default).

    Prevents: a stale config-file report silently winning over the one the user
    named on the command line. The CLI report carries a finding (exit 1) while
    the config report is a clean `null` (exit 0), so the exit code alone proves
    which report was actually ingested.
    """

    def test_cli_report_wins(self, tmp_dir):
        repo = _make_bl_repo(tmp_dir)
        cli_report = _write_bl_report(tmp_dir, [_bl_finding()], name='cli.json')
        cfg_report = _write_bl_report(tmp_dir, None, name='cfg.json')
        with open(os.path.join(repo, '.credactor.toml'), 'w', encoding='utf-8') as f:
            f.write('[ingest]\n')
            # as_posix(): a Windows path's backslashes are escape sequences
            # inside a double-quoted TOML string (parse error -> config ignored).
            f.write(f'from_betterleaks = "{Path(cfg_report).as_posix()}"\n')
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--from-betterleaks', cli_report, repo])
        assert exc.value.code == 1  # the CLI report's finding

    def test_config_file_source_is_consumed_when_no_flag(self, tmp_dir):
        """The config spelling works on its own — the flag is not the only path in."""
        repo = _make_bl_repo(tmp_dir)
        cfg_report = _write_bl_report(tmp_dir, [_bl_finding()], name='cfg.json')
        with open(os.path.join(repo, '.credactor.toml'), 'w', encoding='utf-8') as f:
            f.write('[ingest]\n')
            f.write(f'from_betterleaks = "{Path(cfg_report).as_posix()}"\n')
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', repo])
        assert exc.value.code == 1


class TestBetterleaksEndToEnd:
    """A valid Betterleaks report over a real tree produces findings attributed
    to Betterleaks and exits 1.

    Prevents: D1 regressing to the Gitleaks type string. Provenance is not
    cosmetic — the last colon segment drives --replace-with env variable names,
    and a mislabelled finding tells the user the wrong scanner found it.
    """

    def test_finding_type_is_external_betterleaks(self, tmp_dir, capsys):
        repo = _make_bl_repo(tmp_dir)
        report = _write_bl_report(tmp_dir, [_bl_finding()])
        with pytest.raises(SystemExit) as exc:
            main(['--format', 'json', '--dry-run', '--from-betterleaks', report, repo])
        assert exc.value.code == 1
        types = _bl_types(capsys)
        assert types == ['external:betterleaks:generic-api-key']
        assert all(t.startswith('external:betterleaks:') for t in types)

    def test_attributes_path_only_report_is_ingested(self, tmp_dir, capsys):
        """Attributes['path'] alone is enough — the deprecated File mirror may go."""
        repo = _make_bl_repo(tmp_dir)
        finding = _bl_finding(File='', SymlinkFile='')
        report = _write_bl_report(tmp_dir, [finding])
        with pytest.raises(SystemExit) as exc:
            main(['--format', 'json', '--dry-run', '--from-betterleaks', report, repo])
        assert exc.value.code == 1
        assert _bl_types(capsys) == ['external:betterleaks:generic-api-key']


class TestRedactedReportWritesNoBytes:
    """A report made with the scanner's own ``--redact`` flag must abort the run
    (exit 2) with the tree untouched.

    Prevents the whole-file corruption it used to cause. ``--redact`` writes the
    literal ``REDACTED`` into ``Secret``, the redactor applies ``full_value`` as
    a substring replacement and then sweeps the file for further copies, and
    every line holding that word was rewritten, including Credactor's own
    ``REDACTED_BY_CREDACTOR`` sentinel, which is what a re-scan of an
    already-redacted tree reports. The run then claimed ``1 replaced | 0 failed``
    and exited 0, so nothing in the gate signalled the damage, and under
    --no-backup the originals were gone.
    """

    def test_fix_all_aborts_and_leaves_the_tree_byte_identical(self, tmp_dir):
        repo = _make_bl_repo(tmp_dir)
        source = _bl_write_source(repo, 'src/config.py', 'REDACTED_BY_CREDACTOR')
        before = Path(source).read_bytes()
        report = _write_bl_report(
            tmp_dir,
            [_bl_finding(Secret='REDACTED', Match='api_key = "REDACTED"')],
        )
        with pytest.raises(SystemExit) as exc:
            main(['--from-betterleaks', report, '--fix-all', '--yes', '--no-backup', repo])
        assert exc.value.code == 2
        assert Path(source).read_bytes() == before
        assert not list(Path(repo).rglob('*.bak'))


class TestBetterleaksCombinedWithOtherSources:
    """All three ingest sources may be named in one invocation; each contributes
    its own findings under its own type string.

    Prevents: a third source turning the two-source condition into an
    either/or — one flag winning and the others' reports being dropped without
    a word, which is a silent partial gate.
    """

    def test_three_sources_in_one_run(self, tmp_dir, capsys):
        repo = _make_bl_repo(tmp_dir)
        _bl_write_source(repo, 'src/other.py', 'bbbbbbbbbb')
        _bl_write_source(repo, 'src/third.py', 'cccccccccc')

        gl_report = os.path.join(tmp_dir, 'gl.json')
        with open(gl_report, 'w', encoding='utf-8') as f:
            json.dump(
                [
                    {
                        'File': 'src/config.py',
                        'StartLine': 1,
                        'Secret': 'aaaaaaaaaa',
                        'Match': 'api_key = "aaaaaaaaaa"',
                        'RuleID': 'generic-api-key',
                        'Tags': [],
                        'Commit': '',
                        'SymlinkFile': '',
                    }
                ],
                f,
            )

        th_report = os.path.join(tmp_dir, 'th.jsonl')
        with open(th_report, 'w', encoding='utf-8') as f:
            f.write(
                json.dumps(
                    {
                        'DetectorName': 'CustomRegex',
                        'Raw': 'bbbbbbbbbb',
                        'Verified': False,
                        'SourceMetadata': {
                            'Data': {'Filesystem': {'file': 'src/other.py', 'line': 1}}
                        },
                    }
                )
                + '\n'
            )

        bl_report = _write_bl_report(
            tmp_dir,
            [
                _bl_finding(
                    Secret='cccccccccc',
                    Match='api_key = "cccccccccc"',
                    File='src/third.py',
                    Attributes={'path': 'src/third.py', 'resource': 'fs.content'},
                )
            ],
        )

        with pytest.raises(SystemExit) as exc:
            main(
                [
                    '--format',
                    'json',
                    '--dry-run',
                    '--from-gitleaks',
                    gl_report,
                    '--from-trufflehog',
                    th_report,
                    '--from-betterleaks',
                    bl_report,
                    repo,
                ]
            )
        assert exc.value.code == 1
        types = _bl_types(capsys)
        assert 'external:gitleaks:generic-api-key' in types
        assert 'external:trufflehog:CustomRegex' in types
        assert 'external:betterleaks:generic-api-key' in types


class TestBetterleaksDispatchOrder:
    """The documented dedup priority Credactor > Gitleaks > TruffleHog >
    Betterleaks is produced ONLY by the append order of the three ``if`` blocks
    in ``cli._ingest_external``; nothing in ingest.py asserts it.

    Prevents: reordering those blocks, which would silently change a documented,
    user-visible ``type`` string on every cross-scanner duplicate while the rest
    of the suite stayed green. The severity merge is order-independent, so the
    type string is the only observable, which is exactly why it needs pinning.
    """

    def test_trufflehog_identity_beats_betterleaks_on_a_duplicate(self, tmp_dir, capsys):
        repo = _make_bl_repo(tmp_dir)
        secret = 'z' * 24
        _bl_write_source(repo, 'src/dup.py', secret)

        th_report = os.path.join(tmp_dir, 'th.ndjson')
        with open(th_report, 'w', encoding='utf-8') as f:
            f.write(
                json.dumps(
                    {
                        'Raw': secret,
                        'DetectorName': 'AWS',
                        'SourceMetadata': {
                            'Data': {'Filesystem': {'file': 'src/dup.py', 'line': 1}}
                        },
                    }
                )
                + '\n'
            )
        bl_report = _write_bl_report(
            tmp_dir,
            [
                _bl_finding(
                    Secret=secret,
                    Attributes={'path': 'src/dup.py', 'resource': 'fs.content'},
                    File='src/dup.py',
                    Fingerprint='src/dup.py:generic-api-key:1',
                )
            ],
        )

        with pytest.raises(SystemExit) as exc:
            main(
                [
                    repo,
                    '--ci',
                    '--format',
                    'json',
                    '--from-trufflehog',
                    th_report,
                    '--from-betterleaks',
                    bl_report,
                ]
            )
        assert exc.value.code == 1
        types = _bl_types(capsys)
        # One surviving finding for the shared file:line:value, and TruffleHog
        # keeps the identity because it is dispatched first.
        dup = [t for t in types if t.endswith(':AWS') or 'betterleaks' in t]
        assert dup == ['external:trufflehog:AWS'], types


class TestBetterleaksLeavesGitleaksAlone:
    """C1 regression guard: --from-gitleaks behaves exactly as it did before,
    whether or not --from-betterleaks is also passed.

    Prevents: the third source being wired in by widening the Gitleaks path.
    A Gitleaks report must still yield external:gitleaks: types, and adding an
    empty Betterleaks report alongside must change neither the reported
    findings nor the exit code.
    """

    def _gitleaks_report(self, tmp_dir: str) -> str:
        report = os.path.join(tmp_dir, 'gl.json')
        with open(report, 'w', encoding='utf-8') as f:
            json.dump(
                [
                    {
                        'File': 'src/config.py',
                        'StartLine': 1,
                        'Secret': 'aaaaaaaaaa',
                        'Match': 'api_key = "aaaaaaaaaa"',
                        'RuleID': 'generic-api-key',
                        'Tags': [],
                        'Commit': '',
                        'SymlinkFile': '',
                    }
                ],
                f,
            )
        return report

    def test_gitleaks_output_unchanged_by_a_betterleaks_flag(self, tmp_dir, capsys):
        repo = _make_bl_repo(tmp_dir)
        gl_report = self._gitleaks_report(tmp_dir)
        bl_report = _write_bl_report(tmp_dir, None)  # clean: contributes nothing

        with pytest.raises(SystemExit) as exc:
            main(['--format', 'json', '--dry-run', '--from-gitleaks', gl_report, repo])
        alone_code, alone_out = exc.value.code, capsys.readouterr().out

        with pytest.raises(SystemExit) as exc:
            main(
                [
                    '--format',
                    'json',
                    '--dry-run',
                    '--from-gitleaks',
                    gl_report,
                    '--from-betterleaks',
                    bl_report,
                    repo,
                ]
            )
        both_code, both_out = exc.value.code, capsys.readouterr().out

        assert alone_code == both_code == 1
        assert json.loads(alone_out) == json.loads(both_out)
        assert json.loads(both_out)['findings'][0]['type'] == 'external:gitleaks:generic-api-key'

    def test_gitleaks_type_survives_a_populated_betterleaks_report(self, tmp_dir, capsys):
        repo = _make_bl_repo(tmp_dir)
        _bl_write_source(repo, 'src/third.py', 'cccccccccc')
        gl_report = self._gitleaks_report(tmp_dir)
        bl_report = _write_bl_report(
            tmp_dir,
            [
                _bl_finding(
                    Secret='cccccccccc',
                    Match='api_key = "cccccccccc"',
                    File='src/third.py',
                    Attributes={'path': 'src/third.py', 'resource': 'fs.content'},
                )
            ],
        )
        with pytest.raises(SystemExit) as exc:
            main(
                [
                    '--format',
                    'json',
                    '--dry-run',
                    '--from-gitleaks',
                    gl_report,
                    '--from-betterleaks',
                    bl_report,
                    repo,
                ]
            )
        assert exc.value.code == 1
        types = _bl_types(capsys)
        assert 'external:gitleaks:generic-api-key' in types
        assert 'external:betterleaks:generic-api-key' in types


class TestMaskCliFlagsAndWarnings:
    def _repo(self, tmp_dir: str) -> tuple[str, str]:
        token = 'ghp_' + 'x9Kq2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2Ue4Io'
        src = os.path.join(tmp_dir, 'app.py')
        with open(src, 'w', encoding='utf-8') as f:
            f.write(f'token = "{token}"\n')
        return src, token

    @pytest.mark.parametrize(
        'flag_args',
        [
            ['--keep-start', '5'],
            ['--keep-start', '-1'],
            ['--keep-start', 'x'],
            ['--keep-end', '5'],
            ['--keep-end', '-1'],
            ['--keep-end', 'x'],
        ],
        ids=['start_5', 'start_neg1', 'start_x', 'end_5', 'end_neg1', 'end_x'],
    )
    def test_keep_flags_out_of_range_or_non_int_x8(self, flag_args):
        with pytest.raises(SystemExit) as exc:
            build_parser().parse_args(['--replace-with', 'mask', *flag_args])
        assert exc.value.code == 2

    def test_keep_flag_without_mask_mode_is_fatal_x9(self, tmp_dir, credactor_caplog, monkeypatch):
        src, token = self._repo(tmp_dir)
        called = False

        def _should_not_scan(*_a, **_kw):
            nonlocal called
            called = True
            return [], [], [], []

        monkeypatch.setattr('credactor.cli.walk_and_scan', _should_not_scan)
        with pytest.raises(SystemExit) as exc:
            main(['--keep-end', '2', tmp_dir])
        assert exc.value.code == 2
        assert not called
        with open(src, encoding='utf-8') as f:
            has_token = token in f.read()
        assert has_token, 'file should remain untouched'
        assert any(
            '--keep-start and --keep-end only apply with --replace-with mask.' in r.message
            for r in credactor_caplog.records
        )

    def test_keep_zero_zero_is_fatal_x10(self, tmp_dir, credactor_caplog):
        self._repo(tmp_dir)
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', '--keep-start', '0', '--keep-end', '0', tmp_dir])
        assert exc.value.code == 2
        assert any(
            '--keep-start 0 with --keep-end 0 keeps nothing.' in r.message
            for r in credactor_caplog.records
        )

    def test_replacement_with_mask_mode_warns(self, tmp_dir, credactor_caplog):
        self._repo(tmp_dir)
        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '--replace-with', 'mask', '--replacement', 'CUSTOM', tmp_dir])
        assert exc.value.code == 1
        assert any(
            '--replacement has no effect with --replace-with mask' in r.message
            for r in credactor_caplog.records
        )

    @pytest.mark.parametrize('bad_value', ['', 'bad;rm'], ids=['empty', 'shell_meta'])
    def test_invalid_replacement_with_mask_mode_exits_2(self, tmp_dir, credactor_caplog, bad_value):
        src, _ = self._repo(tmp_dir)
        before = Path(src).read_bytes()
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', '--replacement', bad_value, tmp_dir])
        assert exc.value.code == 2
        assert any(
            'Replacement string is empty or contains characters outside the allowed set.'
            in r.getMessage()
            for r in credactor_caplog.records
        )
        assert Path(src).read_bytes() == before

    def test_toml_invalid_replacement_with_mask_mode_exits_2(self, tmp_dir, credactor_caplog):
        src, _ = self._repo(tmp_dir)
        before = Path(src).read_bytes()
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w', encoding='utf-8') as f:
            f.write('replacement = "bad;rm"\n')
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', tmp_dir])
        assert exc.value.code == 2
        assert any(
            'Replacement string is empty or contains characters outside the allowed set.'
            in r.getMessage()
            for r in credactor_caplog.records
        )
        assert Path(src).read_bytes() == before

    @pytest.mark.parametrize('fmt', ['json', 'sarif'])
    def test_non_text_format_mask_mode_warns_read_only(self, tmp_dir, monkeypatch, capsys, fmt):
        src, _ = self._repo(tmp_dir)
        before = Path(src).read_bytes()
        monkeypatch.setattr(
            'builtins.input',
            lambda *_a: (_ for _ in ()).throw(AssertionError('read-only run must not prompt')),
        )
        with pytest.raises(SystemExit) as exc:
            main(['-f', fmt, '--replace-with', 'mask', tmp_dir])
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert '[WARN] --replace-with mask has no effect in a read-only run.' in captured.err
        data = json.loads(captured.out)
        if fmt == 'json':
            assert len(data['findings']) == 1
        else:
            assert data['version'] == '2.1.0'
            assert len(data['runs'][0]['results']) == 1
        assert Path(src).read_bytes() == before

    def test_json_fix_all_mask_mode_omits_read_only_warning(
        self, tmp_dir, monkeypatch, capsys, credactor_caplog
    ):
        self._repo(tmp_dir)
        answers = iter(['y', 'y'])
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('credactor.cli._is_terminal', lambda _stream: True)
        monkeypatch.setattr('builtins.input', lambda *_a: next(answers))
        with pytest.raises(SystemExit) as exc:
            main(['-f', 'json', '--fix-all', '--replace-with', 'mask', tmp_dir])
        assert exc.value.code == 0
        captured = capsys.readouterr()
        assert 'Keep these fragments in the files? [y/N]:' in captured.err
        assert list(answers) == []
        assert '--replace-with mask has no effect in a read-only run.' not in captured.err
        assert not any(
            '--replace-with mask has no effect in a read-only run.' in r.getMessage()
            for r in credactor_caplog.records
        )
        assert len(json.loads(captured.out)['findings']) == 1

    @pytest.mark.parametrize(
        'mode_flag',
        ['--ci', '--dry-run', '--staged', '--scan-history'],
        ids=['ci', 'dry_run', 'staged', 'scan_history'],
    )
    def test_readonly_modes_warn_and_do_not_prompt_c8(
        self, tmp_dir, credactor_caplog, monkeypatch, mode_flag
    ):
        src, token = self._repo(tmp_dir)
        if mode_flag in ('--staged', '--scan-history'):
            subprocess.run(['git', 'init', '-q'], cwd=tmp_dir, check=True)
            if mode_flag == '--staged':
                subprocess.run(['git', 'add', 'app.py'], cwd=tmp_dir, check=True)
            else:
                subprocess.run(
                    [
                        'git',
                        '-c',
                        'user.name=t',
                        '-c',
                        'user.email=t@e.invalid',
                        'add',
                        'app.py',
                    ],
                    cwd=tmp_dir,
                    check=True,
                )
                subprocess.run(
                    [
                        'git',
                        '-c',
                        'user.name=t',
                        '-c',
                        'user.email=t@e.invalid',
                        'commit',
                        '-q',
                        '--no-verify',
                        '-m',
                        'init',
                    ],
                    cwd=tmp_dir,
                    check=True,
                )

        def _no_input(*_a):
            raise AssertionError('read-only run must not prompt')

        monkeypatch.setattr('builtins.input', _no_input)
        with pytest.raises(SystemExit) as exc:
            main([mode_flag, '--replace-with', 'mask', tmp_dir])
        expected_code = 1 if mode_flag in ('--ci', '--dry-run', '--staged', '--scan-history') else 0
        assert exc.value.code == expected_code
        assert any(
            '--replace-with mask has no effect in a read-only run.' in r.message
            for r in credactor_caplog.records
        )
        with open(src, encoding='utf-8') as f:
            has_token = token in f.read()
        assert has_token, 'read-only run modified file'

    def test_toml_cannot_enable_mask_mode_l8(self, tmp_dir, credactor_caplog, monkeypatch):
        src, token = self._repo(tmp_dir)
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w', encoding='utf-8') as f:
            f.write(
                'replace_with = "mask"\n'
                'mask_keep_start = 2\n'
                'mask_keep_end = 1\n'
                'mask_fill = "****"\n'
            )
        monkeypatch.setattr('builtins.input', lambda *_a: (_ for _ in ()).throw(AssertionError()))
        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', '--yes', tmp_dir])
        assert exc.value.code == 0
        with open(src, encoding='utf-8') as f:
            content = f.read()
        has_token = token in content
        assert not has_token, 'secret survived redaction'
        assert 'REDACTED_BY_CREDACTOR' in content
        for key in ('replace_with', 'mask_keep_start', 'mask_keep_end', 'mask_fill'):
            assert any(
                'Unknown config key' in r.message and key in r.message
                for r in credactor_caplog.records
            )


class TestMaskConfirmationPrompt:
    def _repo(self, tmp_dir: str) -> tuple[str, str, str]:
        tail = 'Ue4Io'
        token = 'ghp_' + 'x9Kq2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2' + tail
        src = os.path.join(tmp_dir, 'app.py')
        with open(src, 'w', encoding='utf-8') as f:
            f.write(f'token = "{token}"\n')
        return src, token, tail[-4:]

    def test_fix_all_yes_terminal_asks_only_mask_prompt_c1_l9(
        self, tmp_dir, monkeypatch, capsys, credactor_caplog
    ):
        src, token, tail = self._repo(tmp_dir)
        prompts = 0

        def _answer(*_a):
            nonlocal prompts
            prompts += 1
            return 'y'

        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', _answer)
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', '--fix-all', '--yes', tmp_dir])
        assert exc.value.code == 0
        assert prompts == 1
        out = capsys.readouterr()
        assert 'Keep these fragments in the files? [y/N]:' in out.out
        assert 'Proceed? [y/N]:' not in out.out
        with open(src, encoding='utf-8') as f:
            content = f.read()
        has_token = token in content
        assert not has_token, 'secret survived redaction'
        expected_mask, _ = partial_mask(token, 4, 4)
        assert expected_mask is not None
        expected_line = f'token = "{expected_mask}"\n'
        assert hashlib.sha256(content.encode('utf-8')).hexdigest() == (
            hashlib.sha256(expected_line.encode('utf-8')).hexdigest()
        )
        # L9: tail never appears on stdout, stderr, or in logs.
        combined_logs = '\n'.join(r.getMessage() for r in credactor_caplog.records)
        leaked_out = tail in out.out
        leaked_err = tail in out.err
        leaked_log = tail in combined_logs
        assert not leaked_out, 'kept tail leaked to stdout'
        assert not leaked_err, 'kept tail leaked to stderr'
        assert not leaked_log, 'kept tail leaked to logs'

    def test_fix_all_without_yes_asks_mask_then_proceed_c2(self, tmp_dir, monkeypatch, capsys):
        src, token, _ = self._repo(tmp_dir)
        answers = iter(['y', 'y'])
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *_a: next(answers))
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', '--fix-all', tmp_dir])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        mask_pos = out.find('Keep these fragments in the files? [y/N]:')
        proceed_pos = out.find('Proceed? [y/N]:')
        assert 0 <= mask_pos < proceed_pos
        with open(src, encoding='utf-8') as f:
            has_token = token in f.read()
        assert not has_token, 'secret survived redaction'

    @pytest.mark.parametrize('reply', ['n', '', 'maybe'], ids=['no', 'empty', 'maybe'])
    def test_declined_answers_abort_with_no_changes_c3(self, tmp_dir, monkeypatch, capsys, reply):
        src, token, _ = self._repo(tmp_dir)
        before = Path(src).read_bytes()
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *_a: reply)
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', '--fix-all', '--yes', tmp_dir])
        assert exc.value.code == 1
        assert 'Aborted. No files were changed.' in capsys.readouterr().out
        assert hashlib.sha256(Path(src).read_bytes()).hexdigest() == (
            hashlib.sha256(before).hexdigest()
        )
        assert not Path(src + '.bak').exists()
        has_token = token in Path(src).read_text(encoding='utf-8')
        assert has_token, 'secret should remain untouched'

    @pytest.mark.parametrize(
        'exc_cls',
        [EOFError, KeyboardInterrupt],
        ids=['eof', 'ctrl_c'],
    )
    def test_eof_or_ctrl_c_aborts_cleanly_c4(self, tmp_dir, monkeypatch, capsys, exc_cls):
        src, _, _ = self._repo(tmp_dir)
        before = Path(src).read_bytes()
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)

        def _raise(*_a):
            raise exc_cls()

        monkeypatch.setattr('builtins.input', _raise)
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', '--fix-all', '--yes', tmp_dir])
        assert exc.value.code == 1
        assert 'Aborted. No files were changed.' in capsys.readouterr().out
        assert hashlib.sha256(Path(src).read_bytes()).hexdigest() == (
            hashlib.sha256(before).hexdigest()
        )
        assert not Path(src + '.bak').exists()

    @pytest.mark.parametrize('use_yes', [False, True], ids=['no_yes', 'with_yes'])
    def test_non_tty_and_none_stdin_abort_without_reading_input_c5(
        self, tmp_dir, monkeypatch, capsys, use_yes
    ):
        import io

        src, _, _ = self._repo(tmp_dir)
        before = Path(src).read_bytes()

        class _NonTtyPipe(io.StringIO):
            def isatty(self) -> bool:
                return False

        def _no_input(*_a):
            raise AssertionError('input() must not be called without a terminal')

        monkeypatch.setattr('builtins.input', _no_input)
        for fake_stdin in (_NonTtyPipe('y\n'), None):
            monkeypatch.setattr(sys, 'stdin', fake_stdin)
            argv = ['--replace-with', 'mask', '--fix-all']
            if use_yes:
                argv.append('--yes')
            argv.append(tmp_dir)
            with pytest.raises(SystemExit) as exc:
                main(argv)
            assert exc.value.code == 1
            err = capsys.readouterr().err
            assert (
                'Aborted: --replace-with mask asks for confirmation on every run and needs a '
                'terminal. --yes does not answer it.'
            ) in err
            assert hashlib.sha256(Path(src).read_bytes()).hexdigest() == (
                hashlib.sha256(before).hexdigest()
            )

    def test_interactive_asks_mask_prompt_before_first_finding_c6(
        self, tmp_dir, monkeypatch, capsys
    ):
        src, _, _ = self._repo(tmp_dir)
        before = Path(src).read_bytes()
        calls = 0

        def _decline_mask(*_a):
            nonlocal calls
            calls += 1
            return 'n'

        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', _decline_mask)
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', tmp_dir])
        assert exc.value.code == 1
        assert calls == 1
        out = capsys.readouterr().out
        assert 'INTERACTIVE REDACTION' not in out
        assert hashlib.sha256(Path(src).read_bytes()).hexdigest() == (
            hashlib.sha256(before).hexdigest()
        )

        # Approving the mask prompt proceeds to the per-finding interactive prompt.
        answers = iter(['y', 'y'])
        monkeypatch.setattr('builtins.input', lambda *_a: next(answers))
        with pytest.raises(SystemExit) as exc2:
            main(['--replace-with', 'mask', '--no-backup', tmp_dir])
        assert exc2.value.code == 0
        out2 = capsys.readouterr().out
        mask_pos = out2.find('Keep these fragments in the files? [y/N]:')
        review_pos = out2.find('INTERACTIVE REDACTION')
        assert 0 <= mask_pos < review_pos
        assert hashlib.sha256(Path(src).read_bytes()).hexdigest() != (
            hashlib.sha256(before).hexdigest()
        )

    def test_no_findings_skips_mask_prompt_c7(self, tmp_dir, monkeypatch):
        with open(os.path.join(tmp_dir, 'clean.py'), 'w', encoding='utf-8') as f:
            f.write('x = 1\n')
        monkeypatch.setattr('builtins.input', lambda *_a: (_ for _ in ()).throw(AssertionError()))
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', '--fix-all', '--yes', tmp_dir])
        assert exc.value.code == 0

    def test_json_fix_all_separates_stdout_and_stderr_c9_w13(self, tmp_dir, monkeypatch, capsys):
        monkeypatch.setattr('credactor.cli._is_terminal', lambda _stream: True)
        self._repo(tmp_dir)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *_a: 'yes')
        with pytest.raises(SystemExit) as exc:
            main(['--format', 'json', '--replace-with', 'mask', '--fix-all', '--yes', tmp_dir])
        assert exc.value.code == 0
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert len(parsed['findings']) == 1
        assert 'WARNING: mask mode does not fully redact.' in captured.err
        assert 'Keep these fragments in the files? [y/N]:' in captured.err

    def test_json_without_fix_all_does_not_prompt_c10(self, tmp_dir, monkeypatch, capsys):
        self._repo(tmp_dir)
        monkeypatch.setattr('builtins.input', lambda *_a: (_ for _ in ()).throw(AssertionError()))
        with pytest.raises(SystemExit) as exc:
            main(['--format', 'json', '--replace-with', 'mask', tmp_dir])
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert len(json.loads(captured.out)['findings']) == 1
        assert 'Keep these fragments' not in captured.err

    def test_warning_text_matches_tiers_and_keep_flags_c11(self, tmp_dir, monkeypatch, capsys):
        self._repo(tmp_dir)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *_a: 'n')
        with pytest.raises(SystemExit) as exc:
            main(
                [
                    '--replace-with',
                    'mask',
                    '--keep-start',
                    '1',
                    '--keep-end',
                    '2',
                    '--fix-all',
                    '--yes',
                    tmp_dir,
                ]
            )
        assert exc.value.code == 1
        out = capsys.readouterr().out
        for i, (lo, keep) in enumerate(MASK_TIERS):
            label = (
                f'{lo} characters or more'
                if i == 0
                else f'{lo} to {MASK_TIERS[i - 1][0] - 1} characters'
            )
            assert label in out
            assert f'up to the first {keep} and last {keep} stay' in out
        assert 'This run: --keep-start 1, --keep-end 2.' in out

    def test_env_vars_cannot_skip_mask_prompt_c13(self, tmp_dir, monkeypatch):
        self._repo(tmp_dir)
        monkeypatch.setenv('CREDACTOR_YES', '1')
        monkeypatch.setenv('CREDACTOR_CONFIRM_MASK', 'yes')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
        monkeypatch.setattr('builtins.input', lambda *_a: (_ for _ in ()).throw(AssertionError()))
        with pytest.raises(SystemExit) as exc:
            main(['--replace-with', 'mask', '--fix-all', '--yes', tmp_dir])
        assert exc.value.code == 1


class TestHiddenUrlPartCliRegression:
    """Messages that print a file path keep a hidden URL password masked."""

    @staticmethod
    def _pw() -> str:
        return 'X9kL' + 'm2PqR7vT'

    @staticmethod
    def _tok() -> str:
        return 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'

    @staticmethod
    def _runs3(text: str) -> list[str]:
        return [text[i : i + 3] for i in range(len(text) - 2)]

    def _write_external_report(
        self, tmp_path: Path, scanner: str, rel_file: str, app: Path, pw: str
    ) -> tuple[str, Path]:
        if scanner == 'gitleaks':
            rp = tmp_path / 'gl.json'
            rp.write_text(
                json.dumps(
                    [
                        {
                            'File': rel_file,
                            'StartLine': 1,
                            'EndLine': 1,
                            'Secret': pw,
                            'Match': pw,
                            'RuleID': 'generic-api-key',
                            'Tags': [],
                            'Commit': '',
                            'SymlinkFile': '',
                        }
                    ]
                ),
                encoding='utf-8',
            )
            return '--from-gitleaks', rp
        if scanner == 'trufflehog':
            rp = tmp_path / 'th.json'
            rp.write_text(
                json.dumps(
                    {
                        'DetectorName': 'Generic',
                        'Verified': True,
                        'Raw': pw,
                        'SourceMetadata': {
                            'Data': {'Filesystem': {'file': str(app), 'line': 1}},
                        },
                    }
                )
                + '\n',
                encoding='utf-8',
            )
            return '--from-trufflehog', rp
        rp = tmp_path / 'bl.json'
        rp.write_text(
            json.dumps(
                [
                    {
                        'RuleID': 'generic-api-key',
                        'Description': 'Generic API Key',
                        'StartLine': 1,
                        'EndLine': 1,
                        'StartColumn': 1,
                        'EndColumn': 1 + len(pw),
                        'Match': pw,
                        'Secret': pw,
                        'Attributes': {
                            'path': rel_file,
                            'resource': 'fs.content',
                            'confidence': 'high',
                        },
                        'Commit': '',
                    }
                ]
            ),
            encoding='utf-8',
        )
        return '--from-betterleaks', rp

    @pytest.mark.parametrize('scanner', ['gitleaks', 'trufflehog', 'betterleaks'])
    def test_cli_ingest_reports_and_fix_all_hide_url_password(self, tmp_path, scanner, capsys):
        pw = self._pw()
        tok = self._tok()
        repo = tmp_path / 'repo'
        repo.mkdir()
        app = repo / 'app.py'
        app.write_text(
            f'DSN = "postgres://{tok}:{pw}@db.example.com/prod"\n',
            encoding='utf-8',
        )
        flag, report = self._write_external_report(tmp_path, scanner, 'app.py', app, pw)
        runs = self._runs3(pw)

        for fmt_args in (
            ['--ci', '--no-color'],
            ['--ci', '--format', 'json'],
            ['--ci', '--format', 'sarif'],
        ):
            with pytest.raises(SystemExit) as exc:
                main([*fmt_args, flag, str(report), str(repo)])
            assert exc.value.code == 1
            out = capsys.readouterr().out
            for run in runs:
                assert run not in out

        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', '--yes', '--no-backup', '--no-color', flag, str(report), str(repo)])
        assert exc.value.code == 0
        fix_out = capsys.readouterr().out
        for run in runs:
            assert run not in fix_out
        assert pw not in app.read_text(encoding='utf-8')

    def test_cli_stderr_warnings_mask_hidden_dir(self, tmp_path, monkeypatch, capsys):
        pw = self._pw()
        tok = self._tok()
        repo = tmp_path / 'repo'
        subdir = repo / pw
        subdir.mkdir(parents=True)
        extra = 'Hx7K' + 'q2Lm9Pz4Wr5'
        app = subdir / 'app.py'
        app.write_text(
            f'DSN = "postgres://{tok}:{pw}@db.example.com/prod"\n'
            f'api_key = "{extra}"\n'
            f'print("{extra}")\n',
            encoding='utf-8',
        )
        unreadable = subdir / 'unreadable.py'
        unreadable.write_text('x = 1\n', encoding='utf-8')
        runs = self._runs3(pw)

        orig_scan = __import__('credactor.walker', fromlist=['scan_file']).scan_file

        def flaky_scan(fp, **kw):
            if Path(fp) == unreadable:
                raise OSError('permission denied')
            return orig_scan(fp, **kw)

        monkeypatch.setattr('credactor.walker.scan_file', flaky_scan)

        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', '--yes', '--no-backup', '--no-color', str(repo)])
        assert exc.value.code == 0
        captured = capsys.readouterr()
        assert 'of the same secret(s) in this file' in captured.err
        assert 'Error scanning' in captured.err
        assert '[REDACTED]' in captured.err
        for run in runs:
            assert run not in captured.err
            assert run not in captured.out

    def test_cli_verbose_mask_fallback_masks_hidden_dir(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr('credactor.cli._is_terminal', lambda _stream: True)
        pw = self._pw()
        tok = self._tok()
        repo = tmp_path / 'repo'
        subdir = repo / pw
        subdir.mkdir(parents=True)
        app = subdir / 'app.py'
        non_plain = 'K9!mL2' + '@vQ7#nR5'
        app.write_text(
            f'DSN = "postgres://{tok}:{pw}@db.example.com/prod"\napi_key = "{non_plain}"\n',
            encoding='utf-8',
        )
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *_a: 'y')
        with pytest.raises(SystemExit) as exc:
            main(
                [
                    '--fix-all',
                    '--yes',
                    '--no-backup',
                    '--no-color',
                    '--replace-with',
                    'mask',
                    '--verbose',
                    str(repo),
                ]
            )
        assert exc.value.code == 0
        err = capsys.readouterr().err
        assert 'mask not applied' in err
        assert '[REDACTED]' in err
        for run in self._runs3(pw):
            assert run not in err

    def test_cli_verbose_dedup_severity_masks_hidden_dir(self, tmp_path, capsys):
        pw = self._pw()
        tok = self._tok()
        repo = tmp_path / 'repo'
        subdir = repo / pw
        subdir.mkdir(parents=True)
        app = subdir / 'app.py'
        app.write_text(
            f'DSN = "postgres://{tok}:{pw}@db.example.com/prod"\n',
            encoding='utf-8',
        )
        flag, report = self._write_external_report(tmp_path, 'trufflehog', f'{pw}/app.py', app, pw)
        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--no-color', '--verbose', flag, str(report), str(repo)])
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert 'Dedup raised severity' in err
        assert '[REDACTED]' in err
        for run in self._runs3(pw):
            assert run not in err


class TestMaskPromptStreamAndFlush:
    """Prompts go to stderr when stdout is redirected, and type-ahead is flushed."""

    def _repo(self, tmp_path: Path) -> tuple[Path, str]:
        target_dir = tmp_path / 'repo'
        target_dir.mkdir()
        token = 'gh' + 'p_' + 'x9Kq2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2Ue4Io'
        src = target_dir / 'app.py'
        src.write_text(f'token = "{token}"\n', encoding='utf-8')
        return src, token

    @staticmethod
    def _read_until(fd: int, marker: bytes, timeout: float = 10.0) -> tuple[bytes, bool]:
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            try:
                chunk = os.read(fd, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            buf.extend(chunk)
            if marker in buf:
                return bytes(buf), True
        return bytes(buf), marker in buf

    @staticmethod
    def _read_to_eof(fd: int, timeout: float = 10.0) -> bytes:
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            try:
                chunk = os.read(fd, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    @staticmethod
    def _drain_briefly(fd: int, delay: float = 0.15) -> bytes:
        buf = bytearray()
        deadline = time.monotonic() + delay
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            try:
                chunk = os.read(fd, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    @staticmethod
    def _spawn_redirected_mask_pty(
        target_dir: Path, out_file: Path, prefill: bytes
    ) -> tuple[int, int]:
        import pty

        repo_root = str(Path(__file__).resolve().parent.parent)
        cmd = (
            f'{shlex.quote(sys.executable)} -m credactor --fix-all '
            f'--replace-with mask --no-backup {shlex.quote(str(target_dir))} '
            f'> {shlex.quote(str(out_file))}'
        )
        pid, master_fd = pty.fork()
        if pid == 0:
            try:
                os.environ['PYTHONPATH'] = repo_root
                os.execvp('sh', ['sh', '-c', cmd])
            except BaseException:
                os._exit(127)
        os.write(master_fd, prefill)
        return pid, master_fd

    @staticmethod
    def _cleanup_pty(pid: int, master_fd: int) -> None:
        with contextlib.suppress(OSError):
            os.close(master_fd)
        with contextlib.suppress(ChildProcessError):
            waited, _ = os.waitpid(pid, os.WNOHANG)
            if waited == 0:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, 9)
                os.waitpid(pid, 0)

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX pty test')
    def test_pty_redirected_stdout_discards_typeahead_and_aborts_on_n(self, tmp_path):
        src, _ = self._repo(tmp_path)
        before = src.read_bytes()
        out_file = tmp_path / 'report.txt'
        pid, master_fd = self._spawn_redirected_mask_pty(src.parent, out_file, b'y\ny\n')
        try:
            pty_out, found = self._read_until(
                master_fd, b'Keep these fragments in the files? [y/N]: '
            )
            assert found, f'Mask prompt missing from pty stderr: {pty_out!r}'
            pty_extra = self._drain_briefly(master_fd)
            combined_so_far = pty_out + pty_extra
            assert b'Proceed?' not in combined_so_far
            assert b'Aborted' not in combined_so_far
            assert os.waitpid(pid, os.WNOHANG) == (0, 0)

            os.write(master_fd, b'n\n')
            pty_rest = self._read_to_eof(master_fd)
            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 1

            full_pty = (combined_so_far + pty_rest).decode('utf-8', errors='replace')
            assert 'WARNING: mask mode does not fully redact.' in full_pty
            assert 'Keep these fragments in the files? [y/N]:' in full_pty
            assert 'Aborted. No files were changed.' in full_pty

            report_text = out_file.read_text(encoding='utf-8')
            assert 'WARNING: mask mode does not fully redact.' not in report_text
            assert 'Keep these fragments in the files? [y/N]:' not in report_text
            assert src.read_bytes() == before
        finally:
            self._cleanup_pty(pid, master_fd)

    @pytest.mark.skipif(sys.platform == 'win32', reason='POSIX pty test')
    def test_pty_redirected_stdout_discards_typeahead_and_succeeds_on_yy(self, tmp_path):
        src, token = self._repo(tmp_path)
        out_file = tmp_path / 'report.txt'
        pid, master_fd = self._spawn_redirected_mask_pty(src.parent, out_file, b'y\ny\n')
        try:
            pty_out, found_mask = self._read_until(
                master_fd, b'Keep these fragments in the files? [y/N]: '
            )
            assert found_mask, f'Mask prompt missing from pty stderr: {pty_out!r}'
            pty_extra = self._drain_briefly(master_fd)
            assert b'Proceed?' not in (pty_out + pty_extra)
            assert os.waitpid(pid, os.WNOHANG) == (0, 0)

            os.write(master_fd, b'y\n')
            pty_mid, found_proceed = self._read_until(master_fd, b'Proceed? [y/N]: ')
            assert found_proceed, f'Proceed prompt missing from pty stderr: {pty_mid!r}'

            os.write(master_fd, b'y\n')
            pty_rest = self._read_to_eof(master_fd)
            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 0

            full_pty = (pty_out + pty_extra + pty_mid + pty_rest).decode('utf-8', errors='replace')
            assert 'WARNING: mask mode does not fully redact.' in full_pty
            assert 'Keep these fragments in the files? [y/N]:' in full_pty
            assert 'Proceed? [y/N]:' in full_pty

            report_text = out_file.read_text(encoding='utf-8')
            assert 'Summary:' in report_text
            assert 'WARNING: mask mode does not fully redact.' not in report_text
            assert 'Keep these fragments in the files? [y/N]:' not in report_text
            assert 'Proceed? [y/N]:' not in report_text
            assert token not in src.read_text(encoding='utf-8')
        finally:
            self._cleanup_pty(pid, master_fd)

    def test_interactive_redirected_stdout_sends_prompts_to_stderr(
        self, tmp_path, monkeypatch, capsys
    ):
        src, token = self._repo(tmp_path)
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr(sys.stdout, 'isatty', lambda: False)
        monkeypatch.setattr('builtins.input', lambda *_a: 'y')
        with pytest.raises(SystemExit) as exc:
            main(['--no-backup', str(src.parent)])
        assert exc.value.code == 0
        captured = capsys.readouterr()
        assert 'INTERACTIVE REDACTION' in captured.err
        assert 'Replace? [y/N]: ' in captured.err
        assert '-> Replaced.' in captured.err
        assert 'INTERACTIVE REDACTION' not in captured.out
        assert 'Replace? [y/N]:' not in captured.out
        assert 'Summary:' in captured.out
        assert token not in src.read_text(encoding='utf-8')

    @pytest.mark.parametrize('fmt', ['json', 'sarif'])
    def test_non_text_fix_all_mask_stdout_is_valid_json(self, tmp_path, monkeypatch, capsys, fmt):
        monkeypatch.setattr('credactor.cli._is_terminal', lambda _stream: True)
        src, token = self._repo(tmp_path)
        answers = iter(['y', 'y'])
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *_a: next(answers))
        with pytest.raises(SystemExit) as exc:
            main(['-f', fmt, '--fix-all', '--replace-with', 'mask', '--no-backup', str(src.parent)])
        assert exc.value.code == 0
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert isinstance(parsed, dict)
        assert 'WARNING: mask mode does not fully redact.' in captured.err
        assert 'Keep these fragments in the files? [y/N]:' in captured.err
        assert 'Proceed? [y/N]:' in captured.err
        assert token not in src.read_text(encoding='utf-8')


class TestMaskPromptNeedsATerminal:
    def test_mask_aborts_when_stdout_and_stderr_are_both_redirected(
        self, tmp_path, monkeypatch, capsys
    ):
        tok = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'
        app = tmp_path / 'app.py'
        app.write_text(f'token = "{tok}"\n', encoding='utf-8')
        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *a: 'y')
        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', '--replace-with', 'mask', '--no-backup', str(tmp_path)])
        assert exc.value.code == 1
        assert app.read_text(encoding='utf-8') == f'token = "{tok}"\n'
        assert 'stdout and stderr are both redirected' in capsys.readouterr().err


class TestMultilineBlockCapCliOutput:
    @pytest.mark.parametrize('fmt', ['json', 'sarif'])
    def test_oversized_block_warns_on_stderr_with_valid_stdout(self, tmp_path, capsys, fmt):
        rng = random.Random(2026)
        hex_val = ''.join(rng.choice('0123456789abcdef') for _ in range(40))
        filler = 'filler_line_marker_padding_00\n'
        target = tmp_path / 'huge_block.py'
        target.write_text(
            'blob = """\n' + filler * 300 + f'{hex_val}\n' + '"""\n',
            encoding='utf-8',
        )
        with pytest.raises(SystemExit) as exc:
            main(['-f', fmt, '--ci', str(target)])
        assert exc.value.code in (0, 1)
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert isinstance(parsed, dict)
        if fmt == 'sarif':
            assert 'runs' in parsed
        else:
            assert 'findings' in parsed
        assert 'content past that limit was not scanned' not in captured.out
        assert f'{target}:1:' in captured.err
        assert str(_MAX_BLOCK_SIZE) in captured.err
        assert 'content past that limit was not scanned' in captured.err
        assert 'filler_line_marker' not in captured.err
        assert hex_val not in captured.err


class TestSuppressedBlockLinesAndUrlPasswordReports:
    """CLI reports never leak suppressed block lines or short/delimited URL passwords."""

    @staticmethod
    def _hex_val(seed: int, length: int = 40) -> str:
        rng = random.Random(seed)
        return ''.join(rng.choice('0123456789abcdef') for _ in range(length))

    @staticmethod
    def _tok() -> str:
        return 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'

    @staticmethod
    def _runs(text: str, width: int) -> list[str]:
        return [text[i : i + width] for i in range(len(text) - width + 1)]

    def test_suppressed_lines_in_triple_quoted_block_never_leak_in_reports(self, tmp_path, capsys):
        inline_hex = self._hex_val(2026122201)
        fileline_hex = self._hex_val(2026122202)
        reported_a = self._hex_val(2026122203)
        reported_b = self._hex_val(2026122204)
        weak_pw = 'Maple' + 'Winter99!'

        repo = tmp_path / 'repo'
        repo.mkdir()
        app = repo / 'blocks.py'
        app.write_text(
            'FIRST = """\n'
            f'ignored_inline = {inline_hex}  # credactor:ignore\n'
            f'ignored_fileline = {fileline_hex}\n'
            f'password = "{weak_pw}"  # credactor:ignore\n'
            f'reported_one = {reported_a}\n'
            '"""\n'
            'SECOND = """\n'
            f'reported_two = {reported_b}\n'
            '"""\n',
            encoding='utf-8',
        )
        (repo / '.credactorignore').write_text('blocks.py:3\n', encoding='utf-8')

        forbidden = [
            *self._runs(inline_hex, 8),
            *self._runs(fileline_hex, 8),
            *self._runs(weak_pw, 6),
        ]

        for argv in (
            ['--dry-run', '--no-color', '-v', str(repo)],
            ['--ci', '--no-color', str(repo)],
            ['--ci', '--format', 'json', str(repo)],
            ['--ci', '--format', 'sarif', str(repo)],
        ):
            with pytest.raises(SystemExit) as exc:
                main(argv)
            assert exc.value.code == 1
            cap = capsys.readouterr()
            combined = cap.out + cap.err
            for frag in forbidden:
                assert frag not in combined
            assert reported_a[:4] in cap.out
            assert reported_b[:4] in cap.out

        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--format', 'json', str(repo)])
        assert exc.value.code == 1
        parsed = json.loads(capsys.readouterr().out)
        assert [f['line'] for f in parsed['findings']] == [5, 8]

    @pytest.mark.parametrize(
        ('line_template', 'host_marker'),
        [
            ('v = "{s3} https://{tok}:{s3}@github.com/r.git"\n', '@github.com'),
            ('v = "{s3} redis://:{s3}@redis.internal/0?key={tok}"\n', '@redis.internal'),
            ('v = "{s3} https://admin:{s3}@db.internal/x?key={tok}"\n', '@db.internal'),
        ],
    )
    def test_short_url_password_cli_reports_review_and_fix_all(
        self, tmp_path, monkeypatch, capsys, line_template, host_marker
    ):
        s3 = 'A' + 'b9'
        tok = self._tok()
        repo = tmp_path / 'repo'
        repo.mkdir()
        app = repo / 'app.py'
        app.write_text(line_template.format(s3=s3, tok=tok), encoding='utf-8')

        for argv in (
            ['--dry-run', '--no-color', str(repo)],
            ['--ci', '--no-color', str(repo)],
        ):
            with pytest.raises(SystemExit) as exc:
                main(argv)
            assert exc.value.code == 1
            cap = capsys.readouterr()
            assert s3 not in cap.out + cap.err

        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--format', 'json', str(repo)])
        assert exc.value.code == 1
        json_out = capsys.readouterr().out
        assert s3 not in json_out
        parsed_json = json.loads(json_out)
        conn_items = [
            f for f in parsed_json['findings'] if f['type'] == 'pattern:connection string'
        ]
        assert conn_items and all(item['value'] == '[REDACTED]' for item in conn_items)

        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--format', 'sarif', str(repo)])
        assert exc.value.code == 1
        sarif_out = capsys.readouterr().out
        assert s3 not in sarif_out
        parsed_sarif = json.loads(sarif_out)
        sarif_conn = [
            r
            for r in parsed_sarif['runs'][0]['results']
            if r['ruleId'] == 'pattern-connection string'
        ]
        assert sarif_conn and all('([REDACTED])' in r['message']['text'] for r in sarif_conn)

        monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
        monkeypatch.setattr('builtins.input', lambda *_a: 'n')
        with pytest.raises(SystemExit) as exc:
            main(['--no-color', '--no-backup', str(repo)])
        assert exc.value.code == 1
        review_cap = capsys.readouterr()
        assert s3 not in review_cap.out + review_cap.err

        with pytest.raises(SystemExit) as exc:
            main(['--fix-all', '--yes', '--no-backup', '--no-color', str(repo)])
        assert exc.value.code == 0
        fix_cap = capsys.readouterr()
        assert s3 not in fix_cap.out + fix_cap.err
        rewritten = app.read_text(encoding='utf-8')
        assert tok not in rewritten
        assert f':{s3}@' not in rewritten
        assert f'admin:{s3}@' not in rewritten
        assert host_marker in rewritten

    @pytest.mark.parametrize(
        'line_template',
        [
            'v = "{pw} https://{tok}:{pw}@github.com/r.git"\n',
            'v = "{pw} https://admin:{pw}@db.internal/x?key={tok}"\n',
        ],
    )
    def test_longer_delimited_url_password_masked_in_text_and_ci(
        self, tmp_path, capsys, line_template
    ):
        pw = 'S4c' + 'r3t'
        tok = self._tok()
        repo = tmp_path / 'repo'
        repo.mkdir()
        app = repo / 'app.py'
        app.write_text(line_template.format(pw=pw, tok=tok), encoding='utf-8')
        runs = self._runs(pw, 3)

        for argv in (
            ['--dry-run', '--no-color', str(repo)],
            ['--ci', '--no-color', str(repo)],
        ):
            with pytest.raises(SystemExit) as exc:
                main(argv)
            assert exc.value.code == 1
            cap = capsys.readouterr()
            assert 'v = "[REDACTED]' in cap.out
            for run in runs:
                assert run not in cap.out + cap.err

    def test_plain_word_url_password_does_not_mask_directory_path_in_cli(self, tmp_path, capsys):
        word = 'pa' + 'ss'
        shown = str(Path(word, 'config.py'))
        tok = self._tok()
        repo = tmp_path / 'repo'
        sub = repo / word
        sub.mkdir(parents=True)
        app = sub / 'config.py'
        app.write_text(f'v = "https://{tok}:{word}@github.com/r.git"\n', encoding='utf-8')

        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--no-color', str(repo)])
        assert exc.value.code == 1
        assert shown in capsys.readouterr().out

        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--format', 'json', str(repo)])
        assert exc.value.code == 1
        parsed_json = json.loads(capsys.readouterr().out)
        assert all(item['file'] == shown for item in parsed_json['findings'])

        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--format', 'sarif', str(repo)])
        assert exc.value.code == 1
        parsed_sarif = json.loads(capsys.readouterr().out)
        uris = [
            r['locations'][0]['physicalLocation']['artifactLocation']['uri']
            for r in parsed_sarif['runs'][0]['results']
        ]
        assert uris and all(uri == shown for uri in uris)


class TestMultilineAllowlistVerboseCli:
    """CLI --verbose emits a single [SKIP] line for allowlisted multiline inner lines."""

    @staticmethod
    def _hex_secret(seed: int, length: int = 40) -> str:
        rng = random.Random(seed)
        return ''.join(rng.choice('0123456789abcdef') for _ in range(length))

    @pytest.mark.parametrize(
        ('filename', 'open_line', 'close_line'),
        [
            ('a.js', 'const cfg = `\n', '`;\n'),
            ('a.py', 'cfg = """\n', '"""\n'),
        ],
    )
    def test_verbose_json_dry_run_logs_inner_block_allowlist_skip_once(
        self, tmp_path, capsys, filename, open_line, close_line
    ):
        suppressed_a = self._hex_secret(2026122301)
        suppressed_b = self._hex_secret(2026122302)
        active_hex = self._hex_secret(2026122303)
        app = tmp_path / filename
        app.write_text(
            f'{open_line}{suppressed_a} {suppressed_b}\n{active_hex}\n{close_line}',
            encoding='utf-8',
        )
        (tmp_path / '.credactorignore').write_text(f'{filename}:2\n', encoding='utf-8')

        with pytest.raises(SystemExit) as exc:
            main(['--dry-run', '-f', 'json', '-v', str(tmp_path)])
        assert exc.value.code == 1

        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert [(item['file'], item['line']) for item in parsed['findings']] == [(filename, 3)]

        expected_tail = f'{filename}:2 suppressed by allowlist (file:line)'
        matching_lines = [line for line in captured.err.splitlines() if expected_tail in line]
        assert len(matching_lines) == 1
        assert '[SKIP]' in matching_lines[0]


def test_package_exports_finding():
    assert credactor.Finding.__name__ == 'Finding'
    with pytest.raises(AttributeError):
        _ = credactor.nothing


class TestRunFromTheScannedFolder:
    """python -m credactor started inside the repository it scans."""

    _LINE = 'api_key = "Vq7mRz4k' + 'Tn9LwXs2"\n'

    def _run(self, cwd, *args, **env):
        root = str(Path(credactor.__file__).resolve().parents[1])
        return subprocess.run(
            [sys.executable, '-m', 'credactor', *args],
            cwd=cwd,
            capture_output=True,
            env={**os.environ, 'PYTHONPATH': root, **env},
        )

    @pytest.mark.parametrize('module', ['json', 'typing', 'ast', 'argparse'])
    def test_module_of_the_scanned_folder_is_not_imported(self, tmp_path, module):
        (tmp_path / 'a.py').write_text(self._LINE)
        (tmp_path / f'{module}.py').write_text('open("ran", "w").close()\nraise SystemExit(0)\n')
        result = self._run(tmp_path, '--ci', '.')
        assert result.returncode == 1
        assert not (tmp_path / 'ran').exists()

    @pytest.mark.parametrize('encoding', ['cp1252', 'ascii', 'cp437'])
    @pytest.mark.parametrize('name', ['a.py', '\u8a2d\u5b9a.py'])
    def test_narrow_output_encoding(self, tmp_path, encoding, name):
        (tmp_path / name).write_text(self._LINE)
        env = {'PYTHONIOENCODING': encoding}
        report = self._run(tmp_path, '--ci', '.', **env)
        assert report.returncode == 1
        assert b'api_key' in report.stdout
        fixed = self._run(tmp_path, '--fix-all', '--yes', '--no-backup', '.', **env)
        assert fixed.returncode == 0
        assert 'REDACTED_BY_CREDACTOR' in (tmp_path / name).read_text()


@pytest.mark.skipif(sys.platform == 'win32', reason='Windows keeps a directory in use')
class TestDeletedWorkingDirectory:
    """A run started in a directory that was removed ends with one error line."""

    _MODULE = ('-m', 'credactor')
    _SAFE = ('-P', '-m', 'credactor')
    _MAIN = ('-c', 'from credactor.cli import main; main()')

    def _run(self, tmp_path, form, *args):
        """Run credactor from a directory that is removed just before it starts."""
        gone = tmp_path / 'gone'
        gone.mkdir()
        start = (
            'import os, sys; os.chdir(sys.argv[1]); os.rmdir(sys.argv[1]); '
            'os.execv(sys.executable, [sys.executable, *sys.argv[2:]])'
        )
        root = str(Path(credactor.__file__).resolve().parents[1])
        return subprocess.run(
            [sys.executable, '-c', start, str(gone), *form, *args],
            capture_output=True,
            text=True,
            env={**os.environ, 'PYTHONPATH': root},
        )

    @pytest.mark.parametrize('form', [_MODULE, _SAFE, _MAIN], ids=['module', 'safe', 'main'])
    @pytest.mark.parametrize(
        'args',
        [
            (),
            ('--ci', '.'),
            ('--staged', '.'),
            ('--dry-run', 'src'),
            ('--ci', '--from-gitleaks', 'x.json', '.'),
        ],
    )
    def test_relative_target_is_one_error_line(self, tmp_path, form, args):
        result = self._run(tmp_path, form, *args)
        assert result.returncode == 2
        assert result.stdout == ''
        lines = result.stderr.splitlines()
        assert len(lines) == 1
        assert lines[0].startswith('[ERROR] the current working directory cannot be used')

    def test_relative_backup_directory_is_one_error_line(self, tmp_path):
        app = tmp_path / 'app.py'
        app.write_text(TestRunFromTheScannedFolder._LINE)
        args = ('--fix-all', '--yes', '--secure-backup-dir', 'bk', str(app))
        result = self._run(tmp_path, self._MODULE, *args)
        assert result.returncode == 2
        assert len(result.stderr.splitlines()) == 1
        assert app.read_text() == TestRunFromTheScannedFolder._LINE

    @pytest.mark.parametrize('form', [_MODULE, _SAFE, _MAIN], ids=['module', 'safe', 'main'])
    def test_absolute_target_is_scanned(self, tmp_path, form):
        repo = tmp_path / 'repo'
        repo.mkdir()
        (repo / 'app.py').write_text(TestRunFromTheScannedFolder._LINE)
        result = self._run(tmp_path, form, '--ci', str(repo))
        assert result.returncode == 1
        assert 'api_key' in result.stdout
        assert 'Traceback' not in result.stderr

    @pytest.mark.parametrize('flag', ['--version', '--help'])
    def test_version_and_help_work(self, tmp_path, flag):
        result = self._run(tmp_path, self._MODULE, flag)
        assert result.returncode == 0
        assert 'credactor' in result.stdout
        assert result.stderr == ''

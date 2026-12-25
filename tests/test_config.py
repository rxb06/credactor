"""Tests for configuration loading."""

import os

import pytest

from credactor.cli import main
from credactor.config import (
    ENTROPY_DEFAULT,
    Config,
    ConfigError,
    apply_config_file,
    load_config_file,
)


class TestConfigPostInit:
    def test_rejects_negative_entropy(self):
        with pytest.raises(ValueError, match='entropy_threshold'):
            Config(entropy_threshold=-1.0)

    def test_rejects_excessive_entropy(self):
        with pytest.raises(ValueError, match='entropy_threshold'):
            Config(entropy_threshold=99.0)

    def test_rejects_zero_min_value_length(self):
        with pytest.raises(ValueError, match='min_value_length'):
            Config(min_value_length=0)

    def test_rejects_bad_replace_mode(self):
        with pytest.raises(ValueError, match='replace_mode'):
            Config(replace_mode='nonsense')

    def test_rejects_bad_output_format(self):
        with pytest.raises(ValueError, match='output_format'):
            Config(output_format='xml')

    def test_validate_replacement_rejects_empty_and_bad_chars(self):
        # S6: data-layer validation of custom_replacement (charset + non-empty),
        # gated on the mode that consumes it (sentinel/custom).
        with pytest.raises(ValueError, match='custom_replacement'):
            Config(replace_mode='custom', custom_replacement='').validate_replacement()
        with pytest.raises(ValueError, match='custom_replacement'):
            Config(replace_mode='custom', custom_replacement='bad;rm').validate_replacement()
        # valid value, and env mode does not consume custom_replacement
        Config(replace_mode='custom', custom_replacement='OK-1_x').validate_replacement()
        Config(replace_mode='env', custom_replacement='ignored;here').validate_replacement()

    def test_validate_replacement_rejects_invalid_in_mask_mode(self):
        with pytest.raises(ValueError, match='custom_replacement'):
            Config(replace_mode='mask', custom_replacement='').validate_replacement()
        with pytest.raises(ValueError, match='custom_replacement'):
            Config(replace_mode='mask', custom_replacement='bad;rm').validate_replacement()
        Config(replace_mode='mask', custom_replacement='OK-1_x').validate_replacement()

    def test_accepts_mask_mode_and_validates_keep_counts_x7(self):
        cfg = Config(replace_mode='mask', mask_keep_start=0, mask_keep_end=4)
        assert cfg.replace_mode == 'mask'
        with pytest.raises(ValueError, match='mask_keep_start'):
            Config(replace_mode='mask', mask_keep_start=9)
        with pytest.raises(ValueError, match='mask_keep_start'):
            Config(replace_mode='mask', mask_keep_start=-1)
        with pytest.raises(ValueError, match='mask_keep_end'):
            Config(replace_mode='mask', mask_keep_end=5)
        with pytest.raises(ValueError, match='mask_keep_start'):
            Config(replace_mode='mask', mask_keep_start=True)

    def test_toml_replacement_charset_validated(self):
        # S6 (plan step 2.2): a .credactor.toml that sets a dangerous
        # 'replacement' must not smuggle an unsafe string into file writes.
        # apply_config_file applies the raw TOML value to custom_replacement; the
        # shared validate_replacement() (also run at the CLI front door and the
        # redactor sink) rejects it — so the TOML-application path is covered,
        # not only the direct-construction case above.
        cfg = Config(replace_mode='custom')
        apply_config_file(cfg, {'replacement': 'bad;rm -rf'})
        assert cfg.custom_replacement == 'bad;rm -rf'  # raw TOML value applied
        with pytest.raises(ValueError, match='custom_replacement'):
            cfg.validate_replacement()  # ...but rejected on validate

    def test_accepts_valid_extremes(self):
        Config(entropy_threshold=0.0, min_value_length=1)
        Config(entropy_threshold=6.0, min_value_length=200)


class TestConfigDefaults:
    def test_default_values(self):
        c = Config()
        assert c.entropy_threshold == 3.5
        assert c.min_value_length == 8
        assert c.skip_dirs == set()
        assert c.skip_files == set()
        assert c.extra_extensions == set()
        assert c.extra_safe_values == set()
        assert c.ci_mode is False
        assert c.dry_run is False
        assert c.fix_all is False
        assert c.staged_only is False
        assert c.scan_history is False
        assert c.scan_json is False
        assert c.no_backup is False
        assert c.no_color is False
        assert c.fail_on_error is False
        assert c.replace_mode == 'sentinel'
        assert c.custom_replacement == 'REDACTED_BY_CREDACTOR'
        assert c.mask_keep_start == 4
        assert c.mask_keep_end == 4
        assert c.mask_masked == 0
        assert c.mask_fallback == 0
        assert c.output_format == 'text'
        assert c.target == '.'

    def test_custom_values(self):
        c = Config(entropy_threshold=4.0, min_value_length=12, ci_mode=True)
        assert c.entropy_threshold == 4.0
        assert c.min_value_length == 12
        assert c.ci_mode is True


class TestLoadConfigFile:
    def test_no_config_file(self, tmp_dir):
        result = load_config_file(tmp_dir)
        assert result == {}

    def test_explicit_path(self, tmp_dir):
        config_path = os.path.join(tmp_dir, '.credactor.toml')
        with open(config_path, 'w') as f:
            f.write('entropy_threshold = 4.0\n')
            f.write('min_value_length = 12\n')
        result = load_config_file(tmp_dir, config_path)
        assert result['entropy_threshold'] == 4.0
        assert result['min_value_length'] == 12

    def test_auto_discovery(self, tmp_dir):
        config_path = os.path.join(tmp_dir, '.credactor.toml')
        with open(config_path, 'w') as f:
            f.write('min_value_length = 10\n')
        result = load_config_file(tmp_dir)
        assert result['min_value_length'] == 10

    def test_parent_dir_discovery(self, tmp_dir):
        # A config at the project root (.git present) is discovered when scanning
        # a subdirectory — the supported monorepo case (M14 keeps this working;
        # only configs ABOVE the project root are refused).
        os.makedirs(os.path.join(tmp_dir, '.git'))
        config_path = os.path.join(tmp_dir, '.credactor.toml')
        with open(config_path, 'w') as f:
            f.write('min_value_length = 15\n')
        child = os.path.join(tmp_dir, 'sub', 'dir')
        os.makedirs(child)
        result = load_config_file(child)
        assert result['min_value_length'] == 15

    def test_parent_dir_discovery_five_levels(self, tmp_dir):
        # The documented contract is the target dir plus up to FIVE parent
        # directories. The walk's first iteration is the target itself, so
        # this needs max_depth + 1 iterations — pins the boundary at 5.
        os.makedirs(os.path.join(tmp_dir, '.git'))
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w') as f:
            f.write('min_value_length = 15\n')
        child = os.path.join(tmp_dir, 's1', 's2', 's3', 's4', 's5')
        os.makedirs(child)
        result = load_config_file(child)
        assert result['min_value_length'] == 15

    def test_parent_dir_discovery_stops_after_five_levels(self, tmp_dir):
        # Companion boundary: 6 parent levels up is out of reach, so the next
        # off-by-one in either direction fails one of this pair.
        os.makedirs(os.path.join(tmp_dir, '.git'))
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w') as f:
            f.write('min_value_length = 15\n')
        child = os.path.join(tmp_dir, 's1', 's2', 's3', 's4', 's5', 's6')
        os.makedirs(child)
        assert load_config_file(child) == {}

    def test_explicit_missing_returns_empty(self, tmp_dir):
        result = load_config_file(tmp_dir, '/nonexistent/.credactor.toml')
        assert result == {}

    def test_explicit_invalid_toml_raises(self, tmp_dir):
        # An explicitly named config that exists but won't parse must signal
        # the caller (which exits 2) rather than silently degrade to defaults.
        cfg = os.path.join(tmp_dir, 'bad.toml')
        with open(cfg, 'w') as f:
            f.write('min_value_length = = 9\n')
        with pytest.raises(ConfigError):
            load_config_file(tmp_dir, explicit_path=cfg)

    def test_implicit_invalid_toml_warns_and_skips(self, tmp_dir, credactor_caplog):
        # Scoped to --config only: a malformed config found by DISCOVERY must
        # not abort the scan — a stray broken .credactor.toml shouldn't take a
        # repo down. It warns and falls back to defaults (no raise).
        with open(os.path.join(tmp_dir, '.credactor.toml'), 'w') as f:
            f.write('min_value_length = = 9\n')
        result = load_config_file(tmp_dir)  # implicit discovery
        assert result == {}
        assert 'invalid toml' in credactor_caplog.text.lower()

    # Files that tomllib refuses with something other than a TOMLDecodeError.
    _NOT_TOML = pytest.mark.parametrize(
        'data',
        [
            b'# caf\xe9\nmin_value_length = 150\n',
            b'skip_dirs = ["caf\xe9"]\n',
            'min_value_length = 150\n'.encode('utf-16'),
            b'min_value_length = 150\n\x00',
            b'min_value_length = ' + b'9' * 5000 + b'\n',
            b'skip_dirs = ' + b'[' * 100_000,
        ],
        ids=['latin-1 comment', 'latin-1 value', 'utf-16', 'null byte', 'long number', 'nested'],
    )

    @_NOT_TOML
    @pytest.mark.parametrize('ci_mode', [False, True])
    def test_unreadable_text_acts_like_invalid_toml(
        self, tmp_path, credactor_caplog, data, ci_mode
    ):
        config = tmp_path / '.credactor.toml'
        config.write_bytes(data)
        assert load_config_file(str(tmp_path), ci_mode=ci_mode) == {}
        assert [r.levelname for r in credactor_caplog.records] == ['WARNING']
        assert f'Invalid TOML in {config.resolve()}' in credactor_caplog.text
        with pytest.raises(ConfigError, match='invalid TOML in '):
            load_config_file(str(tmp_path), explicit_path=str(config), ci_mode=ci_mode)

    @_NOT_TOML
    def test_unreadable_text_through_the_cli(self, tmp_path, capsys, data):
        (tmp_path / 'a.py').write_text('password = "Vq7mRz4k' + 'Tn9LwXs2"\n')
        config = tmp_path / '.credactor.toml'
        config.write_bytes(data)
        with pytest.raises(SystemExit) as exc:
            main(['--ci', str(tmp_path)])
        out = capsys.readouterr()
        assert exc.value.code == 1  # the finding, with default settings
        assert '[WARN] Invalid TOML in ' in out.err
        assert 'Traceback' not in out.err
        with pytest.raises(SystemExit) as exc:
            main(['--ci', '--config', str(config), str(tmp_path)])
        out = capsys.readouterr()
        assert exc.value.code == 2
        assert out.err.startswith('[ERROR] invalid TOML in ')
        assert len(out.err.splitlines()) == 1

    def test_message_names_the_encoding(self, tmp_path, credactor_caplog):
        (tmp_path / '.credactor.toml').write_bytes(b'# caf\xe9\n')
        load_config_file(str(tmp_path))
        assert 'not UTF-8 text' in credactor_caplog.text

    def test_directory_named_like_the_config_is_passed_over(self, tmp_path, credactor_caplog):
        (tmp_path / '.credactor.toml').mkdir()
        assert load_config_file(str(tmp_path)) == {}
        assert credactor_caplog.records == []

    def test_load_config_ingest_section(self, tmp_dir):
        config_path = os.path.join(tmp_dir, '.credactor.toml')
        with open(config_path, 'w') as f:
            f.write('[ingest]\n')
            f.write('from_gitleaks = "/tmp/r.json"\n')
        file_data = load_config_file(tmp_dir)
        c = Config()
        apply_config_file(c, file_data)
        assert c.from_gitleaks == '/tmp/r.json'


class TestApplyConfigFile:
    def test_apply_threshold(self):
        c = Config()
        apply_config_file(c, {'entropy_threshold': 4.2})
        assert c.entropy_threshold == 4.2

    def test_apply_min_value_length(self):
        c = Config()
        apply_config_file(c, {'min_value_length': 16})
        assert c.min_value_length == 16

    def test_apply_entropy_invalid_type_uses_default(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'entropy_threshold': 'not-a-number'})
        assert c.entropy_threshold == 3.5
        assert any(
            'entropy_threshold' in r.message and 'invalid type' in r.message
            for r in credactor_caplog.records
        )

    def test_apply_entropy_out_of_range_uses_default(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'entropy_threshold': 99.0})
        assert c.entropy_threshold == 3.5
        assert any(
            'entropy_threshold' in r.message and 'out of valid range' in r.message
            for r in credactor_caplog.records
        )

    def test_apply_min_value_length_invalid_type_uses_default(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'min_value_length': 'not-a-number'})
        assert c.min_value_length == 8
        assert any(
            'min_value_length' in r.message and 'invalid type' in r.message
            for r in credactor_caplog.records
        )

    def test_apply_min_value_length_out_of_range_uses_default(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'min_value_length': 9999})
        assert c.min_value_length == 8
        assert any(
            'min_value_length' in r.message and 'out of valid range' in r.message
            for r in credactor_caplog.records
        )

    @pytest.mark.parametrize(
        ('key', 'raw', 'value', 'written', 'advice'),
        [
            ('min_value_length', '150', 150, '"150"', 'min_value_length = 150'),
            ('min_value_length', 150.7, 150, '150.7', 'min_value_length = 150'),
            ('min_value_length', True, 1, 'true', 'min_value_length = 1'),
            ('entropy_threshold', '2.0', 2.0, '"2.0"', 'entropy_threshold = 2.0'),
            ('entropy_threshold', True, 1.0, 'true', 'entropy_threshold = 1.0'),
            ('entropy_threshold', False, 0.0, 'false', 'entropy_threshold = 0.0'),
        ],
    )
    def test_converted_number_is_used_with_a_warning(
        self, credactor_caplog, key, raw, value, written, advice
    ):
        c = Config()
        apply_config_file(c, {key: raw})
        assert getattr(c, key) == value
        messages = [r.getMessage() for r in credactor_caplog.records]
        assert len(messages) == 1
        assert f'{key} = {written} ' in messages[0]
        assert messages[0].endswith(f'Write it as: {advice}')

    @pytest.mark.parametrize(
        ('key', 'raw'),
        [
            ('min_value_length', 150),
            ('min_value_length', 8.0),
            ('entropy_threshold', 2.5),
            ('entropy_threshold', 3),
        ],
    )
    def test_plain_number_gives_no_warning(self, credactor_caplog, key, raw):
        c = Config()
        apply_config_file(c, {key: raw})
        assert getattr(c, key) == raw
        assert credactor_caplog.records == []

    @pytest.mark.parametrize(
        ('key', 'raw'),
        [
            ('min_value_length', '9999'),
            ('min_value_length', float('inf')),
            ('min_value_length', float('nan')),
            ('entropy_threshold', float('inf')),
            pytest.param('entropy_threshold', 10**400, id='entropy_threshold-huge'),
            # A hex number has no digit limit when read, only when printed.
            pytest.param('min_value_length', 16**5000, id='min_value_length-huge'),
        ],
    )
    def test_unusable_number_uses_default_with_one_warning(self, credactor_caplog, key, raw):
        c = Config()
        apply_config_file(c, {key: raw})
        assert getattr(c, key) == getattr(Config(), key)
        assert len(credactor_caplog.records) == 1
        assert 'using default' in credactor_caplog.text

    def test_apply_skip_dirs(self):
        c = Config()
        apply_config_file(c, {'skip_dirs': ['vendor', '.terraform']})
        assert 'vendor' in c.skip_dirs
        assert '.terraform' in c.skip_dirs

    def test_apply_skip_files(self):
        c = Config()
        apply_config_file(c, {'skip_files': ['generated.py']})
        assert 'generated.py' in c.skip_files

    def test_apply_extra_extensions(self):
        c = Config()
        apply_config_file(c, {'extra_extensions': ['.env.encrypted']})
        assert '.env.encrypted' in c.extra_extensions

    def test_apply_extra_safe_values(self):
        c = Config()
        apply_config_file(c, {'extra_safe_values': ['TestToken123']})
        assert 'testtoken123' in c.extra_safe_values

    # M8: a non-string element is skipped instead of crashing on .lower()
    def test_extra_safe_values_non_string_element_skipped(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'extra_safe_values': [123, 'OK']})
        assert c.extra_safe_values == {'ok'}
        assert any(
            'extra_safe_values' in r.message and 'not a string' in r.message
            for r in credactor_caplog.records
        )

    # M9: a bare string is rejected whole, not char-split into single letters
    def test_list_key_given_string_is_rejected(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'skip_dirs': 'vendor'})
        assert c.skip_dirs == set()
        assert any(
            'skip_dirs' in r.message and 'list of strings' in r.message
            for r in credactor_caplog.records
        )

    # M9: a non-iterable scalar is rejected instead of raising TypeError
    def test_list_key_given_scalar_is_rejected(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'skip_dirs': 5})
        assert c.skip_dirs == set()
        assert any('skip_dirs' in r.message for r in credactor_caplog.records)

    # M9 parity: a valid list still merges and keeps case (must NOT be lowercased)
    def test_skip_dirs_case_preserved(self):
        c = Config()
        apply_config_file(c, {'skip_dirs': ['VendorDir']})
        assert 'VendorDir' in c.skip_dirs

    # M15: extra_extensions entries are lowercased to match the lowercased suffix
    def test_extra_extensions_lowercased(self):
        from credactor.scanner import should_scan_file

        c = Config()
        apply_config_file(c, {'extra_extensions': ['.TXT']})
        assert should_scan_file('foo.txt', c.extra_extensions)

    # M15 (leading dot): an un-dotted entry warns — it only matches files named
    # exactly that, never files carrying that extension.
    def test_extra_extensions_no_leading_dot_warns(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'extra_extensions': ['txt']})
        assert any(
            'extra_extensions' in r.message and 'leading dot' in r.message
            for r in credactor_caplog.records
        )

    def test_extra_extensions_dotted_does_not_warn(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'extra_extensions': ['.txt']})
        assert not any('leading dot' in r.message for r in credactor_caplog.records)

    # M15 (leading dot): the un-dotted name-match is preserved, NOT auto-prepended
    # — `dockerfile` still matches a file named Dockerfile but not *.dockerfile.
    def test_extra_extensions_name_match_preserved(self):
        from credactor.scanner import should_scan_file

        c = Config()
        apply_config_file(c, {'extra_extensions': ['dockerfile']})
        assert should_scan_file('Dockerfile', c.extra_extensions)
        assert not should_scan_file('foo.dockerfile', c.extra_extensions)

    def test_apply_replacement(self):
        c = Config()
        apply_config_file(c, {'replacement': 'REMOVED'})
        assert c.custom_replacement == 'REMOVED'

    def test_unknown_keys_ignored(self):
        c = Config()
        apply_config_file(c, {'unknown_key': 'value'})
        assert not hasattr(c, 'unknown_key')

    def test_unknown_keys_warn(self, credactor_caplog):
        # A typo'd key must not be dropped silently — every malformed KNOWN key
        # already warns, and a typo can mean scanning at the wrong sensitivity.
        c = Config()
        apply_config_file(c, {'entropy_treshold': 3.0})
        assert c.entropy_threshold == ENTROPY_DEFAULT  # typo did not take effect
        assert any('entropy_treshold' in r.message for r in credactor_caplog.records)

    def test_known_keys_do_not_warn_as_unknown(self, credactor_caplog):
        # All eight consumed keys at once — a key dropped from _KNOWN_KEYS (or
        # a future consumed key not added to it) would warn spuriously here.
        c = Config()
        apply_config_file(
            c,
            {
                'entropy_threshold': 4.0,
                'min_value_length': 10,
                'skip_dirs': ['vendor'],
                'skip_files': ['generated.py'],
                'extra_extensions': ['.dockerfile'],
                'extra_safe_values': ['sample'],
                'replacement': 'GONE',
                'ingest': {'from_gitleaks': 'r.json'},
            },
        )
        assert not any('Unknown config key' in r.message for r in credactor_caplog.records)

    def test_merges_with_existing(self):
        c = Config(skip_dirs={'existing'})
        apply_config_file(c, {'skip_dirs': ['new_dir']})
        assert 'existing' in c.skip_dirs
        assert 'new_dir' in c.skip_dirs

    def test_apply_ingest_from_gitleaks(self):
        c = Config()
        apply_config_file(c, {'ingest': {'from_gitleaks': '/tmp/r.json'}})
        assert c.from_gitleaks == '/tmp/r.json'

    def test_apply_ingest_from_trufflehog(self):
        c = Config()
        apply_config_file(c, {'ingest': {'from_trufflehog': '/tmp/r.jsonl'}})
        assert c.from_trufflehog == '/tmp/r.jsonl'

    def test_apply_ingest_both_keys(self):
        c = Config()
        apply_config_file(
            c, {'ingest': {'from_gitleaks': '/tmp/g.json', 'from_trufflehog': '/tmp/t.jsonl'}}
        )
        assert c.from_gitleaks == '/tmp/g.json'
        assert c.from_trufflehog == '/tmp/t.jsonl'

    def test_apply_ingest_non_string_warns(self, capsys):
        c = Config()
        apply_config_file(c, {'ingest': {'from_gitleaks': 42}})
        assert c.from_gitleaks is None
        captured = capsys.readouterr()
        assert '[WARN]' in captured.err

    def test_apply_ingest_non_dict_warns(self, capsys):
        c = Config()
        apply_config_file(c, {'ingest': 'not-a-table'})
        assert c.from_gitleaks is None
        assert c.from_trufflehog is None
        captured = capsys.readouterr()
        assert '[WARN]' in captured.err

    def test_apply_ingest_empty_section(self):
        c = Config()
        apply_config_file(c, {'ingest': {}})
        assert c.from_gitleaks is None
        assert c.from_trufflehog is None

    def test_unknown_ingest_keys_warn(self, credactor_caplog):
        # Same typo guard as the top-level keys: a misspelled from_gitleaks
        # means ingestion silently never runs.
        c = Config()
        apply_config_file(c, {'ingest': {'from_gitleeks': 'r.json'}})
        assert any('ingest.from_gitleeks' in r.message for r in credactor_caplog.records)

    def test_apply_unknown_ingest_keys_ignored(self):
        c = Config()
        apply_config_file(c, {'ingest': {'unknown_key': 'x'}})
        assert not hasattr(c, 'unknown_key')


class TestReplacementValidation:
    def test_non_string_replacement_ignored_with_warning(self, credactor_caplog):
        # P8/#21: a non-str replacement now warns-and-ignores (keeps the default)
        # instead of being coerced to its repr — matching the ingest-key discipline.
        c = Config()
        apply_config_file(c, {'replacement': 123})
        assert c.custom_replacement == 'REDACTED_BY_CREDACTOR'
        assert any('replacement must be a string' in r.message for r in credactor_caplog.records)

    def test_string_replacement_applied(self):
        c = Config()
        apply_config_file(c, {'replacement': 'SCRUBBED'})
        assert c.custom_replacement == 'SCRUBBED'


def test_threshold_defaults_single_sourced():
    # P8/#4: the field defaults and the _SCALAR_VALIDATORS defaults must come from
    # the same constants (no triplication drift). scanner.py has no aliases of
    # its own any more — its no-Config fallbacks use these constants directly.
    from credactor.config import (
        _SCALAR_VALIDATORS,
        ENTROPY_DEFAULT,
        MIN_LEN_DEFAULT,
    )

    defaults = {key: default for key, _coerce, _bounds, default in _SCALAR_VALIDATORS}
    assert Config().entropy_threshold == ENTROPY_DEFAULT == defaults['entropy_threshold']
    assert Config().min_value_length == MIN_LEN_DEFAULT == defaults['min_value_length']


class TestIngestEmptyPathFatal:
    """Parity with the fatal empty --from-* flag: an empty [ingest] path must
    not silently disable a configured ingest gate into a false-clean exit 0."""

    def test_empty_from_gitleaks_raises(self):
        c = Config()
        with pytest.raises(ConfigError, match=r'ingest\.from_gitleaks is empty'):
            apply_config_file(c, {'ingest': {'from_gitleaks': ''}})
        assert c.from_gitleaks is None

    def test_empty_from_trufflehog_raises(self):
        c = Config()
        with pytest.raises(ConfigError, match=r'ingest\.from_trufflehog is empty'):
            apply_config_file(c, {'ingest': {'from_trufflehog': ''}})
        assert c.from_trufflehog is None


class TestIngestFromBetterleaksConfigKey:
    """`[ingest] from_betterleaks = "report.json"` must reach Config.from_betterleaks.

    Prevents the field existing on the dataclass and on the CLI flag while the
    config-file spelling is never applied — a user who pins the ingest gate in
    .credactor.toml would get a scan that silently ingests nothing and exits 0.
    """

    def test_apply_config_file_sets_field(self):
        c = Config()
        apply_config_file(c, {'ingest': {'from_betterleaks': '/tmp/b.json'}})
        assert c.from_betterleaks == '/tmp/b.json'

    def test_round_trip_from_toml_file(self, tmp_dir):
        # The whole path a user actually exercises: TOML on disk -> load -> apply.
        config_path = os.path.join(tmp_dir, '.credactor.toml')
        with open(config_path, 'w') as f:
            f.write('[ingest]\n')
            f.write('from_betterleaks = "report.json"\n')
        c = Config()
        apply_config_file(c, load_config_file(tmp_dir))
        assert c.from_betterleaks == 'report.json'

    def test_does_not_disturb_the_other_two_gates(self):
        # C1: the betterleaks key is additive — it must not set or clear the
        # gitleaks/trufflehog fields as a side effect.
        c = Config()
        apply_config_file(c, {'ingest': {'from_betterleaks': '/tmp/b.json'}})
        assert c.from_gitleaks is None
        assert c.from_trufflehog is None


class TestIngestFromBetterleaksNonString:
    """A non-string `ingest.from_betterleaks` warns and is ignored.

    Prevents an integer/table/list TOML value being coerced into a path-shaped
    repr (or crashing open()) — the field stays None and the user is told, the
    same warn-and-ignore discipline the other two ingest keys follow.
    """

    def test_int_warns_and_leaves_field_none(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'ingest': {'from_betterleaks': 42}})
        assert c.from_betterleaks is None
        assert any(
            'ingest.from_betterleaks' in r.message and 'string path' in r.message
            for r in credactor_caplog.records
        )

    def test_list_warns_and_leaves_field_none(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'ingest': {'from_betterleaks': ['a.json', 'b.json']}})
        assert c.from_betterleaks is None
        assert any(
            'ingest.from_betterleaks' in r.message and 'string path' in r.message
            for r in credactor_caplog.records
        )

    def test_non_string_is_not_fatal(self):
        # Deliberate asymmetry with the empty string below: a wrong TYPE warns,
        # only an EMPTY string is fatal. A regression that raised here would
        # abort scans on a merely sloppy config.
        c = Config()
        apply_config_file(c, {'ingest': {'from_betterleaks': True}})
        assert c.from_betterleaks is None


class TestIngestFromBetterleaksEmptyPathFatal:
    """An empty `ingest.from_betterleaks` raises ConfigError — parity with the
    other two keys, and for the same reason: an empty value must not silently
    disable a configured ingest gate into a false-clean exit 0.

    Prevents `from_betterleaks = ""` being treated as "unset" (warn, or worse,
    applied as a falsy path that the CLI then skips), which would turn a
    configured gate into a green build that ingested nothing.
    """

    def test_empty_from_betterleaks_raises(self):
        c = Config()
        with pytest.raises(ConfigError, match=r'ingest\.from_betterleaks is empty'):
            apply_config_file(c, {'ingest': {'from_betterleaks': ''}})
        assert c.from_betterleaks is None

    def test_empty_is_fatal_even_beside_a_valid_sibling_key(self):
        # A valid from_gitleaks alongside must not make the empty betterleaks
        # value look harmless — the gate the user asked for is still missing.
        c = Config()
        with pytest.raises(ConfigError, match=r'ingest\.from_betterleaks is empty'):
            apply_config_file(
                c, {'ingest': {'from_gitleaks': '/tmp/g.json', 'from_betterleaks': ''}}
            )
        assert c.from_betterleaks is None


class TestIngestBetterleaksTypoGuard:
    """An unknown key inside `[ingest]` still warns as a typo, and a valid
    from_betterleaks alongside it does not suppress that warning.

    Prevents the typo guard being widened or short-circuited when the third key
    was added: `from_betterleeks = "r.json"` must not be dropped in silence,
    because the misspelling means the ingest gate never runs at all.
    """

    def test_misspelled_betterleaks_key_warns(self, credactor_caplog):
        c = Config()
        apply_config_file(c, {'ingest': {'from_betterleeks': 'r.json'}})
        assert c.from_betterleaks is None
        assert any('ingest.from_betterleeks' in r.message for r in credactor_caplog.records)

    def test_typo_still_warns_beside_the_real_key(self, credactor_caplog):
        c = Config()
        apply_config_file(
            c, {'ingest': {'from_betterleaks': '/tmp/b.json', 'from_betterleeks': 'r.json'}}
        )
        assert c.from_betterleaks == '/tmp/b.json'  # the real key still applies
        assert any('ingest.from_betterleeks' in r.message for r in credactor_caplog.records)

    def test_valid_betterleaks_key_alone_does_not_warn(self, credactor_caplog):
        # The other half of the guard: from_betterleaks must be IN the known set,
        # or every correct config would warn about its own valid key.
        c = Config()
        apply_config_file(c, {'ingest': {'from_betterleaks': '/tmp/b.json'}})
        assert not any('Unknown config key' in r.message for r in credactor_caplog.records)


class TestIngestAllThreeKeysTogether:
    """All three ingest keys can be set in one `[ingest]` table.

    Prevents the third branch being written as an elif (or otherwise made
    mutually exclusive), which would silently drop one of the report gates in a
    config that ingests from several scanners at once.
    """

    def test_three_keys_in_one_table(self):
        c = Config()
        apply_config_file(
            c,
            {
                'ingest': {
                    'from_gitleaks': '/tmp/g.json',
                    'from_trufflehog': '/tmp/t.jsonl',
                    'from_betterleaks': '/tmp/b.json',
                }
            },
        )
        assert c.from_gitleaks == '/tmp/g.json'
        assert c.from_trufflehog == '/tmp/t.jsonl'
        assert c.from_betterleaks == '/tmp/b.json'

    def test_three_keys_from_toml_file(self, tmp_dir, credactor_caplog):
        config_path = os.path.join(tmp_dir, '.credactor.toml')
        with open(config_path, 'w') as f:
            f.write('[ingest]\n')
            f.write('from_gitleaks = "g.json"\n')
            f.write('from_trufflehog = "t.jsonl"\n')
            f.write('from_betterleaks = "b.json"\n')
        c = Config()
        apply_config_file(c, load_config_file(tmp_dir))
        assert (c.from_gitleaks, c.from_trufflehog, c.from_betterleaks) == (
            'g.json',
            't.jsonl',
            'b.json',
        )
        assert not any('Unknown config key' in r.message for r in credactor_caplog.records)


class TestKnownIngestKeysRoster:
    """`_KNOWN_INGEST_KEYS` holds exactly the three supported names.

    Prevents a fourth key being added to the Config dataclass and to
    _apply_ingest_config but forgotten in the typo guard — it would then warn
    "unknown key" on a perfectly valid config — and equally prevents a name
    being left in the set after its branch is removed, which would make a real
    typo pass unremarked.
    """

    def test_roster_is_exactly_the_three_names(self):
        from credactor.config import _KNOWN_INGEST_KEYS

        assert set(_KNOWN_INGEST_KEYS) == {
            'from_gitleaks',
            'from_trufflehog',
            'from_betterleaks',
        }

    def test_every_known_key_is_a_config_field(self):
        # The set and the dataclass must not drift: each guarded name has to be
        # a real Config attribute, or the key it protects goes nowhere.
        from credactor.config import _KNOWN_INGEST_KEYS

        c = Config()
        for key in _KNOWN_INGEST_KEYS:
            assert hasattr(c, key), key
            assert getattr(c, key) is None


class TestMaskConfigNotConfigurableL8:
    def test_mask_keys_in_toml_are_ignored_with_warning(self, credactor_caplog):
        c = Config()
        apply_config_file(
            c,
            {
                'replace_with': 'mask',
                'mask_keep_start': 2,
                'mask_keep_end': 1,
                'mask_fill': '****',
            },
        )
        assert c.replace_mode == 'sentinel'
        assert c.mask_keep_start == 4
        assert c.mask_keep_end == 4
        for key in ('replace_with', 'mask_keep_start', 'mask_keep_end', 'mask_fill'):
            assert any(
                'Unknown config key' in r.message and key in r.message
                for r in credactor_caplog.records
            )

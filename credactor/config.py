"""
Configuration loading from ``.credactor.toml`` files.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._log import logger
from .masking import MASK_MAX_KEEP
from .utils import is_within_root

# Single source of truth for the two numeric thresholds — referenced by the
# Config field defaults, __post_init__, and _SCALAR_VALIDATORS so they can't drift.
ENTROPY_BOUNDS: tuple[float, float] = (0.0, 6.0)
ENTROPY_DEFAULT: float = 3.5
MIN_LEN_BOUNDS: tuple[int, int] = (1, 200)
MIN_LEN_DEFAULT: int = 8

# The fixed, always-syntactically-safe sentinel: the default custom_replacement,
# and the fallback the redactor falls back to when an env/custom replacement
# would break the surrounding code. Single source so the sites cannot drift.
DEFAULT_REPLACEMENT = 'REDACTED_BY_CREDACTOR'

# Parsed-TOML config shape.
TomlData = dict[str, Any]

# M5/S5: a custom replacement must be alphanumeric/underscore/hyphen and
# NON-EMPTY. The '+' (not '*') rejects an empty --replacement, which would
# excise the secret with no marker. fullmatch (not search) is required: `$`
# matches before a trailing newline, so a search-based guard would let an
# injected "X\n" line through. Single source — cli and Config both use this.
_SAFE_REPLACEMENT_RE = re.compile(r'[A-Za-z0-9_-]+')


class ConfigError(Exception):
    """An explicitly-named config (``--config``) could not be loaded.

    Raised only for an *explicit* path; implicit discovery of a malformed
    config warns and falls back to defaults instead. The CLI converts this to
    a fatal exit 2 so a content typo is as loud as a filename typo.
    """


@dataclass
class Config:
    """Runtime configuration — populated from CLI flags and/or config file."""

    # Thresholds
    entropy_threshold: float = ENTROPY_DEFAULT
    min_value_length: int = MIN_LEN_DEFAULT

    # Directories / files
    skip_dirs: set[str] = field(default_factory=set)
    skip_files: set[str] = field(default_factory=set)
    extra_extensions: set[str] = field(default_factory=set)
    extra_safe_values: set[str] = field(default_factory=set)

    # Behaviour flags (populated by CLI)
    ci_mode: bool = False
    dry_run: bool = False
    fix_all: bool = False
    assume_yes: bool = False  # L3: skip the --fix-all confirmation prompt
    staged_only: bool = False
    scan_history: bool = False
    scan_json: bool = False
    no_backup: bool = False
    secure_backup_dir: str | None = None
    secure_delete: bool = False
    no_color: bool = False
    fail_on_error: bool = False
    verbose: bool = False
    replace_mode: str = 'sentinel'  # 'sentinel' | 'env' | 'custom' | 'mask'
    custom_replacement: str = DEFAULT_REPLACEMENT
    mask_keep_start: int = MASK_MAX_KEEP
    mask_keep_end: int = MASK_MAX_KEEP
    output_format: str = 'text'  # 'text' | 'json' | 'sarif'
    target: str = '.'
    config_path: str | None = None
    from_gitleaks: str | None = None
    from_trufflehog: str | None = None
    from_betterleaks: str | None = None
    backup_warn_shown: bool = False
    mask_masked: int = 0
    mask_fallback: int = 0
    # Run state like the field above, kept here until it moves to a per-run
    # tally: the open --secure-backup-dir warning is printed once per run, and
    # a copy the sweep keeps is reported once however many sweeps see it.
    backup_dir_warn_shown: bool = False
    sweep_kept_reported: set[tuple[str, str, int]] = field(default_factory=set)

    def __post_init__(self) -> None:
        lo_e, hi_e = ENTROPY_BOUNDS
        if not lo_e <= self.entropy_threshold <= hi_e:
            raise ValueError(
                f'entropy_threshold must be in [{lo_e}, {hi_e}], got {self.entropy_threshold}'
            )
        lo_m, hi_m = MIN_LEN_BOUNDS
        if not lo_m <= self.min_value_length <= hi_m:
            raise ValueError(
                f'min_value_length must be in [{lo_m}, {hi_m}], got {self.min_value_length}'
            )
        if self.replace_mode not in ('sentinel', 'env', 'custom', 'mask'):
            raise ValueError(
                f'replace_mode must be sentinel|env|custom|mask, got {self.replace_mode!r}'
            )
        for field_name in ('mask_keep_start', 'mask_keep_end'):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val <= MASK_MAX_KEEP:
                raise ValueError(
                    f'{field_name} must be an integer in [0, {MASK_MAX_KEEP}], got {val!r}'
                )
        if self.output_format not in ('text', 'json', 'sarif'):
            raise ValueError(f'output_format must be text|json|sarif, got {self.output_format!r}')

    def validate_replacement(self) -> None:
        """Raise ValueError if the custom replacement is outside the allowlist.

        S6: enforced at the data layer (and called from the redactor sink) so a
        library caller that builds a Config directly — bypassing the CLI's
        _validate_replacement front door — cannot get an un-validated string
        written into files. Enforced unless replace_mode is env, which derives
        names separately.
        """
        if self.replace_mode in ('sentinel', 'custom', 'mask') and not (
            _SAFE_REPLACEMENT_RE.fullmatch(self.custom_replacement)
        ):
            raise ValueError(
                'custom_replacement must be non-empty and match [A-Za-z0-9_-]+ '
                f'(alphanumeric, underscore, hyphen), got '
                f'{self.custom_replacement!r}'
            )


def _find_project_root(start: Path) -> Path | None:
    """Walk up from *start* looking for a ``.git`` directory.

    Returns the directory containing ``.git``, or ``None`` if not found.
    """
    p = start.resolve()
    for _ in range(20):  # reasonable upper bound
        if (p / '.git').exists():
            return p
        if p.parent == p:
            break
        p = p.parent
    return None


def load_config_file(
    root: str,
    explicit_path: str | None = None,
    ci_mode: bool = False,
) -> TomlData:
    """Load a .credactor.toml config file and return the raw dict.

    Searches for .credactor.toml in root, then parent dirs up to /.
    If explicit_path is given, only that path is tried.
    """
    if explicit_path:
        candidates = [Path(explicit_path)]
    else:
        # Limit traversal depth to prevent picking up config files
        # from shared parent directories (e.g. /tmp/.credactor.toml).
        # Walk up at most 5 levels — enough for monorepo nesting.
        # +1: the first iteration is the target directory itself; max_depth
        # counts parent levels, matching the manual's "up to 5 parents".
        max_depth = 5
        candidates = []
        p = Path(root).resolve()
        for _ in range(max_depth + 1):
            candidates.append(p / '.credactor.toml')
            if p.parent == p:
                break
            p = p.parent

    project_root = _find_project_root(Path(root).resolve())
    # Without .git the target is the root: its own directory for a single file.
    scan_dir = Path(root).resolve()
    if scan_dir.is_file():
        scan_dir = scan_dir.parent

    for candidate in candidates:
        if candidate.is_file():
            _cand = str(candidate.resolve())

            if project_root:
                _root = str(project_root)
                outside = not is_within_root(_cand, _root)
            else:
                outside = not is_within_root(_cand, str(scan_dir))

            if outside:
                ref = project_root or scan_dir
                if explicit_path and not ci_mode:
                    # M14: an outside-root config is honoured only when the user
                    # points --config at it explicitly (non-CI). Implicit
                    # discovery of a config above the project root — or any
                    # outside config in CI — is refused: it can silently weaken
                    # detection or inject a replacement (couples with H5).
                    logger.warning(
                        'Loading config from outside project root via --config: '
                        '%s (project root: %s)',
                        candidate,
                        ref,
                    )
                elif explicit_path:
                    # GA-H5: under --ci an explicit --config that cannot be
                    # honoured must be fatal, like a missing or unparseable one —
                    # a stderr-only refusal lets the gate pass with defaults
                    # (false-clean) when the pipeline expected config-driven
                    # settings or [ingest] sources.
                    raise ConfigError(
                        f'Refusing to load config from outside project root '
                        f'under --ci: {candidate} (project root: {ref}). '
                        f'CI honours only a config inside the project root.'
                    )
                else:
                    hint = '' if ci_mode else ' Pass --config to load it explicitly.'
                    logger.error(
                        'Refusing to load config from outside project root: '
                        '%s (project root: %s).%s',
                        candidate,
                        ref,
                        hint,
                    )
                    return {}
            # An explicit --config that won't parse is fatal (ConfigError);
            # a discovered one warns and is skipped. When explicit_path is set
            # this is the only candidate, so it carries the explicit signal.
            return _parse_toml(candidate, fatal=bool(explicit_path))

    return {}


def _parse_toml(path: Path, *, fatal: bool = False) -> TomlData:
    """Parse a TOML file using stdlib tomllib (Python 3.11+).

    With ``fatal=True`` (an explicit ``--config`` path) a read or parse failure
    raises :class:`ConfigError` instead of warning and degrading to defaults —
    silently scanning at the wrong sensitivity is the exact CI-gate-flip risk
    the explicit-path guards exist to prevent. With ``fatal=False`` (implicit
    discovery) a stray malformed config warns and is skipped.

    Callers must gate on ``Path.is_file()`` first (a FIFO would block this
    ``open()`` forever); both entry points do.
    """
    import tomllib

    try:
        with open(path, 'rb') as fh:
            return tomllib.load(fh)
    except OSError as exc:
        if fatal:
            raise ConfigError(f'cannot read config {path}: {exc}') from exc
        logger.warning('Could not read config %s: %s', path, exc)
        return {}
    except (ValueError, RecursionError) as exc:
        # ValueError covers TOMLDecodeError, the UnicodeDecodeError of a file
        # that is not UTF-8, and a number with more digits than int() takes;
        # RecursionError is thousands of nested brackets.
        reason = f'not UTF-8 text ({exc})' if isinstance(exc, UnicodeDecodeError) else str(exc)
        if fatal:
            raise ConfigError(f'invalid TOML in {path}: {reason}') from exc
        logger.warning('Invalid TOML in %s: %s', path, reason)
        return {}


# Scalar config keys validated uniformly: (key, coerce, (lo, hi), default).
# An invalid type or out-of-range value logs a warning and falls back to the
# default — identical behaviour to the per-field blocks this table replaced.
_SCALAR_VALIDATORS = (
    ('entropy_threshold', float, ENTROPY_BOUNDS, ENTROPY_DEFAULT),
    ('min_value_length', int, MIN_LEN_BOUNDS, MIN_LEN_DEFAULT),
)


def _coerce_scalar(
    key: str,
    raw: object,
    coerce: Callable[[Any], Any],
    bounds: tuple[float, float],
    default: Any,
) -> Any:
    """Coerce *raw* via *coerce* and range-check it against *bounds*; warn and
    return *default* on a type error or out-of-range value.

    A value that only converts (a number in quotes, ``true``, a fraction for a
    whole number) is used, as it always was, with a warning that shows how to
    write it. A whole float such as ``8.0`` passes for an integer.
    """
    lo, hi = bounds
    try:
        val = coerce(raw)
        str(val)  # ValueError above 4,300 digits, which a hex number can have
    except (ValueError, TypeError, OverflowError):
        logger.warning('%s has invalid type, using default %s', key, default)
        return default
    if not lo <= val <= hi:
        logger.warning(
            '%s=%s out of valid range (%s-%s), using default %s', key, val, lo, hi, default
        )
        return default
    if isinstance(raw, bool) or val != raw:
        # json.dumps writes these three types the way TOML does.
        logger.warning(
            '%s = %s is not a %s; it is read as %s. Write it as: %s = %s',
            key,
            json.dumps(raw),
            'whole number' if coerce is int else 'number',
            val,
            key,
            val,
        )
    return val


def _coerce_str_list(key: str, raw: object, *, lower: bool = False) -> list[str]:
    """Normalize a config list key into a list of strings, warn-and-skipping a
    malformed shape or element.

    A bare string or non-sequence is rejected whole — a string would otherwise
    char-split through ``set.update`` (``"vendor"`` -> ``{'v','e',...}``) and a
    scalar would raise ``TypeError`` (M9). Non-string elements are dropped rather
    than crashing on ``.lower()`` (M8). ``lower`` lowercases entries, used for
    extra_safe_values (case-insensitive match) and extra_extensions (M15).
    """
    if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
        logger.warning('%s must be a list of strings, ignoring', key)
        return []
    out: list[str] = []
    for el in raw:
        if not isinstance(el, str):
            logger.warning('%s entry %r is not a string, skipping', key, el)
            continue
        out.append(el.lower() if lower else el)
    return out


_KNOWN_INGEST_KEYS = frozenset({'from_gitleaks', 'from_trufflehog', 'from_betterleaks'})


def _apply_ingest_config(config: Config, file_data: TomlData) -> None:
    """Apply the optional ``[ingest]`` table.

    Keys: from_gitleaks / from_trufflehog / from_betterleaks.
    """
    ingest = file_data.get('ingest', {})
    if not isinstance(ingest, dict):
        logger.warning('[ingest] config section must be a table, ignoring')
        return
    # Same typo guard as the top-level keys: a misspelled from_gitleaks means
    # ingestion silently never runs.
    for key in sorted(ingest.keys() - _KNOWN_INGEST_KEYS):
        logger.warning("Unknown config key 'ingest.%s' ignored — check for typos.", key)
    if 'from_gitleaks' in ingest:
        val = ingest['from_gitleaks']
        if not isinstance(val, str):
            logger.warning('ingest.from_gitleaks must be a string path, ignoring')
        elif not val:
            # Parity with the CLI flag: --from-gitleaks '' is fatal, and for
            # the same reason — an empty value must not silently disable a
            # configured ingest gate into a false-clean exit 0. The config
            # spelling of the identical mistake must not be quieter.
            raise ConfigError('ingest.from_gitleaks is empty — set a report path or remove the key')
        else:
            config.from_gitleaks = val
    if 'from_trufflehog' in ingest:
        val = ingest['from_trufflehog']
        if not isinstance(val, str):
            logger.warning('ingest.from_trufflehog must be a string path, ignoring')
        elif not val:
            raise ConfigError(
                'ingest.from_trufflehog is empty — set a report path or remove the key'
            )
        else:
            config.from_trufflehog = val
    if 'from_betterleaks' in ingest:
        val = ingest['from_betterleaks']
        if not isinstance(val, str):
            logger.warning('ingest.from_betterleaks must be a string path, ignoring')
        elif not val:
            raise ConfigError(
                'ingest.from_betterleaks is empty — set a report path or remove the key'
            )
        else:
            config.from_betterleaks = val


# Top-level keys apply_config_file consumes. Anything else warns: every
# MALFORMED known key already warns, so a silently dropped typo (e.g.
# 'entropy_treshold') was the one config mistake with no signal — for a
# security tool that can mean scanning at the wrong sensitivity unnoticed.
_KNOWN_KEYS = frozenset(
    {
        'entropy_threshold',
        'min_value_length',
        'skip_dirs',
        'skip_files',
        'extra_extensions',
        'extra_safe_values',
        'replacement',
        'ingest',
    }
)


def apply_config_file(config: Config, file_data: TomlData) -> None:
    """Merge values from a parsed config file into the Config object."""
    for key in sorted(file_data.keys() - _KNOWN_KEYS):
        logger.warning('Unknown config key %r ignored — check for typos.', key)
    for key, coerce, bounds, default in _SCALAR_VALIDATORS:
        if key in file_data:
            setattr(config, key, _coerce_scalar(key, file_data[key], coerce, bounds, default))
    if 'skip_dirs' in file_data:
        config.skip_dirs.update(_coerce_str_list('skip_dirs', file_data['skip_dirs']))
    if 'skip_files' in file_data:
        config.skip_files.update(_coerce_str_list('skip_files', file_data['skip_files']))
    if 'extra_extensions' in file_data:
        exts = _coerce_str_list('extra_extensions', file_data['extra_extensions'], lower=True)
        for ext in exts:
            # M15: an un-dotted entry only matches a file named *exactly* that
            # (the should_scan_file name fallback), never files carrying that
            # extension — surface the likely footgun without changing matching
            # (auto-prepending '.' would break the legitimate Dockerfile match).
            if ext and not ext.startswith('.'):
                logger.warning(
                    'extra_extensions entry %r has no leading dot; it will only '
                    'match files named exactly %r, not files with that extension',
                    ext,
                    ext,
                )
        config.extra_extensions.update(exts)
    if 'extra_safe_values' in file_data:
        config.extra_safe_values.update(
            _coerce_str_list('extra_safe_values', file_data['extra_safe_values'], lower=True)
        )
    if 'replacement' in file_data:
        val = file_data['replacement']
        if not isinstance(val, str):
            logger.warning('replacement must be a string, ignoring')
        else:
            config.custom_replacement = val
    _apply_ingest_config(config, file_data)

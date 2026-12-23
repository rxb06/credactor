"""
Output formatting: text (with colors), JSON, SARIF.

Addresses: #2/#29 (masked secrets), #7 (JSON/SARIF), #31 (ANSI color),
           #32 (progress indicator)
"""

from __future__ import annotations

import html
import json
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .types import Finding
from .utils import (
    KNOWN_MIN_LEN,
    OutputMasker,
    _Hidden,
    conn_string_passwords,
    defuse_json_ci_commands,
    group_by_file,
    hidden_values,
    mask_value,
    name_secrets,
    relativize,
    sanitize_for_display,
)

# ---------------------------------------------------------------------------
# ANSI color helpers (#31)
# ---------------------------------------------------------------------------
_COLORS = {
    'reset': '\033[0m',
    'bold': '\033[1m',
    'red': '\033[91m',
    'magenta': '\033[95m',
    'yellow': '\033[93m',
    'cyan': '\033[96m',
    'green': '\033[92m',
    'dim': '\033[2m',
}

_SEVERITY_COLOR = {
    'critical': 'magenta',  # distinct from high so the top two severities differ
    'high': 'red',
    'medium': 'yellow',
    'low': 'cyan',
}


def _c(text: str, color: str, *, use_color: bool = True) -> str:
    """Wrap text in ANSI color codes if use_color is True."""
    if not use_color:
        return text
    code = _COLORS.get(color, '')
    return f'{code}{text}{_COLORS["reset"]}' if code else text


def _should_use_color(no_color: bool, stream: TextIO) -> bool:
    """Determine whether to use ANSI color output on *stream*."""
    if no_color:
        return False
    return stream.isatty()


# ---------------------------------------------------------------------------
# Text report (#2, #29 — masked secrets)
# ---------------------------------------------------------------------------
def print_report(
    findings: list[Finding],
    root: str,
    *,
    no_color: bool = False,
    stream: TextIO | None = None,
) -> None:
    """Print the human-readable text report (secrets masked, paths sanitized).

    Prints nothing for empty findings: the 'clean scan' message is owned by
    ``cli._emit_report`` alone, so a second (drift-prone) copy of that message
    does not live here — and a 0-finding report frame with the 'rotate your
    credentials' footer would be misleading.
    """
    if not findings:
        return
    if stream is None:
        stream = sys.stdout  # looked up per call, so redirection is honoured
    color = _should_use_color(no_color, stream)
    root_path = Path(root).resolve()
    by_file = group_by_file(findings)
    # SR-05/PA-04/SR-07: every value found in the run is masked wherever the
    # report shows it: in lines, types (an ingested type holds a report's
    # label) and paths.
    hidden = hidden_values(findings)
    hidden_idx: _Hidden | tuple[()] = _Hidden(hidden) if hidden else ()
    masker = OutputMasker(
        (f['full_value'] for f in findings), hidden | conn_string_passwords(findings)
    )
    # A hidden value too short to mask inside other text: a line of the same
    # file that holds it is not shown.
    short: dict[str, set[str]] = {}
    for f in findings:
        for val in hidden_values((f,)) | conn_string_passwords((f,)):
            if len(val) < KNOWN_MIN_LEN:
                short.setdefault(f['file'], set()).add(val)

    print(f'\n{"=" * 70}', file=stream)
    header = f'  CREDENTIAL SCAN REPORT  --  {len(findings)} finding(s) in {len(by_file)} file(s)'
    print(_c(header, 'bold', use_color=color), file=stream)
    print(f'{"=" * 70}\n', file=stream)

    for filepath, file_findings in sorted(by_file.items()):
        rel = relativize(filepath, root_path)
        shown_rel = masker.show_name(rel)
        print(_c(f'  FILE: {shown_rel}', 'bold', use_color=color), file=stream)
        if shown_rel != sanitize_for_display(rel):
            print(f'  Note: {_NAME_NOTE}.', file=stream)
        print(f'  {"─" * 60}', file=stream)
        unsafe = short.get(filepath, set())
        holds: dict[str, bool] = {}  # by line text: findings on one line share it
        for finding in file_findings:
            severity = finding['severity']
            line_text = finding['raw']
            if line_text not in holds:
                holds[line_text] = _holds_short(line_text, unsafe)
            sev_color = _SEVERITY_COLOR.get(severity, 'dim')

            # #2/#29: mask the credentials in the raw line display.
            safe_raw = _mask_in_line(
                line_text,
                finding['full_value'],
                masker,
                hidden=hidden_idx,
                unsafe=holds[line_text],
            )
            safe_type = masker.show_name(finding['type'])
            sev_label = _c(f'[{severity.upper()}]', sev_color, use_color=color)
            print(f'  Line {finding["line"]:>4}  {sev_label}  [{safe_type}]', file=stream)
            print(f'           {safe_raw}', file=stream)
        print(file=stream)

    print(f'{"=" * 70}', file=stream)
    print('  ACTION REQUIRED: Rotate/revoke any real credentials above.', file=stream)
    print('  Use environment variables or a secrets manager instead.', file=stream)
    print(f'{"=" * 70}\n', file=stream)


_RAW_DISPLAY = 120
# SR-07: the name itself is the leak, so renaming is part of the fix.
_NAME_NOTE = 'the path holds a secret, so rename the file or directory as well'


def _is_word_char(ch: str) -> bool:
    """Whether *ch* is an ASCII identifier character."""
    return ch.isascii() and (ch.isalnum() or ch == '_')


def _holds_short(text: str, values: set[str] | frozenset[str]) -> bool:
    """Whether *text* holds one of *values* at ASCII word boundaries.
    Each piece of *text* is looked up, so the time does not grow with how
    many values there are."""
    if not values:
        return False
    end = len(text)
    sizes = {len(v) for v in values}
    for n in sizes:
        for i in range(end - n + 1):
            if (
                text[i : i + n] in values
                and (i == 0 or not _is_word_char(text[i - 1]))
                and (i + n == end or not _is_word_char(text[i + n]))
            ):
                return True
    return False


def _mask_in_line(
    raw_line: str,
    full_value: str,
    masker: OutputMasker,
    *,
    hidden: _Hidden | Iterable[str] = (),
    unsafe: bool = False,
) -> str:
    """Return the raw line with every known value masked, safe to display and
    cut to ``_RAW_DISPLAY`` characters after masking.

    If ``full_value`` is not a verbatim substring of ``raw_line``, masking
    would silently no-op and print the raw line WITH the secret. This happens
    for ingested findings whose stored value differs from the on-disk form
    (e.g. a TruffleHog URL-decoded value vs the encoded source). Fail closed:
    show only the masked value rather than the raw line, so a credential is
    never emitted unmasked. The same holds for a value too short for
    ``KnownSecrets`` to mask inside other text, and for a line that holds a
    short hidden value the masker cannot find in text (*unsafe*).
    """
    if len(full_value) >= KNOWN_MIN_LEN and full_value in raw_line and not unsafe:
        return masker.show_line(raw_line, limit=_RAW_DISPLAY)
    return sanitize_for_display(mask_value(full_value, hidden))


# ---------------------------------------------------------------------------
# JSON output (#7)
# ---------------------------------------------------------------------------
def json_report(findings: list[Finding], root: str) -> str:
    """Return findings as a JSON string.

    The raw source line is not emitted. It must never be added without the
    masking the text report applies to it (``_mask_in_line``).
    """
    root_path = Path(root).resolve()
    hidden = hidden_values(findings)
    hidden_idx: _Hidden | tuple[()] = _Hidden(hidden) if hidden else ()
    in_names = hidden | conn_string_passwords(findings)
    names = name_secrets((f['full_value'] for f in findings), in_names)  # PA-04, SR-07
    output = [
        {
            'file': names.redact(relativize(f['file'], root_path)),
            'line': f['line'],
            'type': names.redact(f['type']),
            'severity': f['severity'],
            'value': mask_value(f['full_value'], hidden_idx),
            'commit': f.get('commit'),
        }
        for f in findings
    ]
    # SR-06: JSON often goes to stdout in a pipeline, so a job log reads it.
    return defuse_json_ci_commands(json.dumps({'findings': output, 'count': len(output)}, indent=2))


# ---------------------------------------------------------------------------
# SARIF output (#7)
# ---------------------------------------------------------------------------
def sarif_report(findings: list[Finding], root: str) -> str:
    """Return findings as a SARIF 2.1.0 JSON string.

    The raw source line is read only to compute columns and is not emitted.
    It must never be added without the masking the text report applies to it
    (``_mask_in_line``).
    """
    root_path = Path(root).resolve()

    rules: dict[str, dict[str, Any]] = {}
    rule_index: dict[str, int] = {}
    results = []
    # PA-04: the type becomes the rule id, its descriptions and the message,
    # and an ingested type holds a report's label, so it is masked first.
    hidden = hidden_values(findings)
    hidden_idx: _Hidden | tuple[()] = _Hidden(hidden) if hidden else ()
    in_names = hidden | conn_string_passwords(findings)
    names = name_secrets((f['full_value'] for f in findings), in_names)

    for f in findings:
        safe_type = html.escape(names.redact(f['type']))
        rule_id = safe_type.replace(':', '-')
        if rule_id not in rules:
            rule_index[rule_id] = len(rules)
            rules[rule_id] = {
                'id': rule_id,
                'shortDescription': {'text': safe_type},
                'fullDescription': {
                    'text': f'Credactor detected a potential hardcoded credential ({safe_type})',
                },
                'help': {
                    'text': (
                        'Remove the hardcoded credential and use an'
                        ' environment variable or secrets manager instead.'
                    ),
                },
                'defaultConfiguration': {
                    'level': _sarif_level(f['severity']),
                },
            }

        # SR-07: a secret in the path is masked. That breaks the link to the
        # file, which is accepted: the name is the leak.
        rel = relativize(f['file'], root_path)
        uri = names.redact(rel)
        name_note = f'. {_NAME_NOTE.capitalize()}.' if uri != rel else ''

        # Column positions for precise annotation. Omit them when the value
        # isn't found on the stored line rather than pointing at a wrong column,
        # and for a multi-line finding, whose raw is the whole block.
        raw_line = f['raw']
        full_val = f['full_value']
        multiline = f['type'].startswith('multiline:')
        idx = raw_line.find(full_val) if full_val and not multiline else -1

        region: dict[str, Any] = {
            'startLine': f['line'],
            'endLine': f['line'],
        }
        if idx >= 0:
            region['startColumn'] = idx + 1
            region['endColumn'] = idx + 1 + len(full_val)
        location: dict[str, Any] = {'artifactLocation': {'uri': uri}}
        if f['line'] >= 1:
            # PA-05: line 0 is a line the report did not give; SARIF lines
            # start at 1, so the result names the file only.
            location['region'] = region

        results.append(
            {
                'ruleId': rule_id,
                'ruleIndex': rule_index[rule_id],
                'level': _sarif_level(f['severity']),
                'message': {
                    'text': (
                        f'Potential credential detected: {safe_type}'
                        f' ({html.escape(mask_value(f["full_value"], hidden_idx))}){name_note}'
                    ),
                },
                'locations': [{'physicalLocation': location}],
            }
        )

    sarif = {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [
            {
                'tool': {
                    'driver': {
                        'name': 'Credactor',
                        'version': __version__,
                        'informationUri': 'https://github.com/rxb06/credactor',
                        'rules': list(rules.values()),
                    },
                },
                # S13: startColumn/endColumn are computed with str.find/len, i.e.
                # Unicode code points. SARIF 2.1.0 defaults to utf16CodeUnits when
                # columnKind is absent, so GitHub would mis-highlight any line with
                # astral-plane chars before the secret. Declare the actual unit.
                'columnKind': 'unicodeCodePoints',
                'results': results,
            }
        ],
    }
    return defuse_json_ci_commands(json.dumps(sarif, indent=2))  # SR-06


_SARIF_LEVELS = {
    'critical': 'error',
    'high': 'error',
    'medium': 'warning',
    'low': 'note',
}


def _sarif_level(severity: str) -> str:
    """Map our severity to SARIF level."""
    return _SARIF_LEVELS.get(severity, 'warning')


# ---------------------------------------------------------------------------
# Gitignore skip report
# ---------------------------------------------------------------------------
def print_gitignore_skipped(
    skipped: list[str],
    root: str,
    *,
    no_color: bool = False,
    stream: TextIO | None = None,
    values: Iterable[str] = (),
    hidden: Iterable[str] = (),
) -> None:
    """List the files a ``.gitignore`` pattern excluded from the scan, with
    the secret *values* found in the run masked in their names (SR-07)."""
    if not skipped:
        return
    if stream is None:
        stream = sys.stdout
    root_path = Path(root).resolve()
    color = _should_use_color(no_color, stream)
    print(
        _c(
            f'\n  [{len(skipped)} file(s) not scanned -- covered by .gitignore]',
            'dim',
            use_color=color,
        ),
        file=stream,
    )
    masker = OutputMasker(values, hidden)
    for s in sorted(skipped):
        print(f'    {masker.show_name(relativize(s, root_path))}', file=stream)
    print(file=stream)

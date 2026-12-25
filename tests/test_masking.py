"""Tests for partial mask generation and shape matching (#33)."""

from __future__ import annotations

import hashlib

import pytest

from credactor.masking import (
    LOW_ENTROPY,
    MASK_FILL,
    NOT_A_TOKEN,
    NOTHING_TO_KEEP,
    SHORT_HEX,
    TOO_SHORT,
    is_partial_mask,
    is_scanned_partial_mask,
    mask_spans,
    partial_mask,
)
from tests.differential.corpus import AWS, CONN, GITHUB, HEX, JWT, PASSWORD, SLACK, STRIPE


def _h(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()[:16]


def _m(head: str, tail: str) -> str:
    return head + MASK_FILL + tail


_AK_LONG = 'AKCp' + '8C1234512345' + 'GgNN' + 'ZKpf'
_AK_SHORT_1 = 'AKCp' + '8CjXaKR2N' + 'ZKpf'
_AK_SHORT_2 = 'AKCp' + '123412345' + 'eYp5'
_TOK_16 = 'x9Kq' + '2Lm8Rt4W' + 'v6Yb'
_TOK_15 = 'x9Kq' + '2Lm8Rt4W' + 'v6Y'
_TOK_23 = 'x9Kq' + '2Lm8Rt4Wv6Yb1Nc' + '3Pd5'
_TOK_24 = 'x9Kq' + '2Lm8Rt4Wv6Yb1Nc' + '3Pd5F'
_TOK_12 = 'x9Kq' + '2Lm8' + 'Rt4W'
_TOK_11 = 'x9Kq' + '2Lm8' + 'Rt4'
_TOK_8 = 'x9Kq' + '2Lm8'
_TOK_8_REP = 'x9Kq' + '2Lm9'
_TOK_7 = 'x9Kq' + '2Lm'
_TOK_12_PAD = 'x9Kq' + '2Lm8Rt' + '=='
_LOW_8 = 'xxxx' + 'yyyy'
_HEX_8 = '9f86' + 'd081'
_DIGITS_10 = '12345' + '67890'
_HEX_16 = '9f86d081' + '884c7d65'
_HEX_23 = '9f86d081' + '884c7d65' + '9a2feaa'
_HEX_24 = '9f86d081' + '884c7d65' + '9a2feaa0'
_PASS_12 = 'Welcome' + '12345'
_PASS_10 = 'Summer' + '2024'
_PASS_8 = 'pass' + 'word'
_PHRASE = 'correct ' + 'horse ' + 'battery ' + 'staple ' + 'extra'
_LOW_24 = 'aaaaaaaa' + 'bbbbbbbb' + 'cccccccc'
_LOW_25 = 'password' + 'password' + 'password1'
_CUT_RUN = 'ab+d' + '9Kq2Lm8Rt4Wv6Yb1Nc3Pd5Fg' + '2/45'
_B64_45 = 'Qm9z' + '7Kp2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2U' + 'Iw8aBbC=='
_NO_SAFE_32 = '+/+/' + 'x9Kq2Lm8Rt4Wv6Yb1Nc3Pd5F' + '+/+/'
_BASE_24 = 'x9Kq2Lm8' + 'Rt4Wv6Yb' + '1Nc3Pd5F'
_UUID = '550e8400' + '-e29b-41d4-' + 'a716-' + '446655440000'

_MASK_VECTORS: list[tuple[str, str, int, int, str | None, str]] = [
    ('github_4_4', GITHUB, 4, 4, _m('ghp_', 'e4Io'), ''),
    ('github_0_4', GITHUB, 0, 4, _m('', 'e4Io'), ''),
    ('github_2_0', GITHUB, 2, 0, _m('gh', ''), ''),
    ('github_0_0', GITHUB, 0, 0, None, NOTHING_TO_KEEP),
    ('stripe_4_4', STRIPE, 4, 4, _m('sk_l', 'Kl12'), ''),
    ('slack_4_4', SLACK, 4, 4, _m('xoxb', '7Kp2'), ''),
    ('hex32_4_4', HEX, 4, 4, _m('9f86', 'd015'), ''),
    ('jwt_4_4', JWT, 4, 4, _m('eyJh', 'sw5c'), ''),
    ('ak_24_4_4', _AK_LONG, 4, 4, _m('AKCp', 'ZKpf'), ''),
    ('ak_17_a_4_4', _AK_SHORT_1, 4, 4, _m('AK', 'pf'), ''),
    ('ak_17_b_4_4', _AK_SHORT_2, 4, 4, _m('AK', 'p5'), ''),
    ('aws_20_4_4', AWS, 4, 4, _m('AK', 'LE'), ''),
    ('tok16_4_4', _TOK_16, 4, 4, _m('x9', 'Yb'), ''),
    ('tok16_0_4', _TOK_16, 0, 4, _m('', 'Yb'), ''),
    ('tok16_2_1', _TOK_16, 2, 1, _m('x9', 'b'), ''),
    ('tok16_1_0', _TOK_16, 1, 0, _m('x', ''), ''),
    ('tok15_4_4', _TOK_15, 4, 4, _m('x9', '6Y'), ''),
    ('tok23_4_4', _TOK_23, 4, 4, _m('x9', 'd5'), ''),
    ('tok24_4_4', _TOK_24, 4, 4, _m('x9Kq', 'Pd5F'), ''),
    ('tok12_4_4', _TOK_12, 4, 4, _m('x9', '4W'), ''),
    ('tok11_4_4', _TOK_11, 4, 4, _m('x', '4'), ''),
    ('tok8_4_4', _TOK_8, 4, 4, _m('x', '8'), ''),
    ('tok8_0_4', _TOK_8, 0, 4, _m('', '8'), ''),
    ('tok8_1_0', _TOK_8, 1, 0, _m('x', ''), ''),
    ('tok8_rep_4_4', _TOK_8_REP, 4, 4, _m('x', '9'), ''),
    ('tok7_4_4', _TOK_7, 4, 4, None, TOO_SHORT),
    ('tok12_pad_4_4', _TOK_12_PAD, 4, 4, _m('x', 't'), ''),
    ('low8_4_4', _LOW_8, 4, 4, None, LOW_ENTROPY),
    ('hex8_4_4', _HEX_8, 4, 4, None, SHORT_HEX),
    ('digits10_4_4', _DIGITS_10, 4, 4, None, SHORT_HEX),
    ('hex16_4_4', _HEX_16, 4, 4, None, SHORT_HEX),
    ('hex23_4_4', _HEX_23, 4, 4, None, SHORT_HEX),
    ('hex24_4_4', _HEX_24, 4, 4, _m('9f86', 'eaa0'), ''),
    ('pass12_4_4', _PASS_12, 4, 4, _m('We', '45'), ''),
    ('pass10_4_4', _PASS_10, 4, 4, _m('S', '4'), ''),
    ('pass8_4_4', _PASS_8, 4, 4, _m('p', 'd'), ''),
    ('password_punct', PASSWORD, 4, 4, None, NOT_A_TOKEN),
    ('conn_str', CONN, 4, 4, None, NOT_A_TOKEN),
    ('passphrase', _PHRASE, 4, 4, None, NOT_A_TOKEN),
    ('low24', _LOW_24, 4, 4, None, LOW_ENTROPY),
    ('low25', _LOW_25, 4, 4, None, LOW_ENTROPY),
    ('cut_run', _CUT_RUN, 4, 4, _m('ab', '45'), ''),
    ('no_safe_32', _NO_SAFE_32, 4, 4, None, NOTHING_TO_KEEP),
    ('escape_n', _BASE_24 + '\\n', 4, 4, None, NOT_A_TOKEN),
    ('shell_subst', _BASE_24 + '$(id)', 4, 4, None, NOT_A_TOKEN),
    ('non_ascii', _BASE_24 + '\u00e9', 4, 4, None, NOT_A_TOKEN),
    ('uuid', _UUID, 4, 4, _m('550e', '0000'), ''),
]


@pytest.mark.parametrize(
    'case_id,value,keep_start,keep_end,expected,expected_reason',
    _MASK_VECTORS,
    ids=[row[0] for row in _MASK_VECTORS],
)
def test_partial_mask_vectors(
    case_id: str,
    value: str,
    keep_start: int,
    keep_end: int,
    expected: str | None,
    expected_reason: str,
) -> None:
    mask, reason = partial_mask(value, keep_start, keep_end)
    assert reason == expected_reason, f'{case_id}: unexpected reason {reason!r}'
    if expected is None:
        assert mask is None, f'{case_id}: expected None mask'
    else:
        assert mask is not None, f'{case_id}: expected non-None mask'
        assert len(mask) == len(expected), f'{case_id}: mask length mismatch'
        assert _h(mask) == _h(expected), f'{case_id}: mask digest mismatch'


def test_base64_45_chars_drops_padding() -> None:
    assert len(_B64_45) == 45
    mask, reason = partial_mask(_B64_45, 4, 4)
    assert reason == ''
    assert mask is not None
    expected = _m('Qm9z', 'aBbC')
    assert len(mask) == len(expected)
    assert _h(mask) == _h(expected)


@pytest.mark.parametrize(
    'bad_args',
    [(5, 4), (-1, 4), (4, 5), (4, -1)],
    ids=['start_5', 'start_neg1', 'end_5', 'end_neg1'],
)
def test_partial_mask_rejects_out_of_range_keep(bad_args: tuple[int, int]) -> None:
    keep_start, keep_end = bad_args
    with pytest.raises(ValueError, match='between 0 and 4'):
        partial_mask(_BASE_24, keep_start, keep_end)


_SHAPE_CASES: list[tuple[str, str, bool]] = [
    ('full_4_4', _m('ghp_', 'Ue4I'), True),
    ('tail_only', _m('', 'Ue4I'), True),
    ('head_only', _m('gh', ''), True),
    ('dots_only', MASK_FILL, False),
    ('five_leading', _m('abcde', 'wxyz'), False),
    ('three_dots', 'abcd' + '...' + 'wxyz', False),
    ('five_dots', 'abcd' + '.....' + 'wxyz', False),
    ('dot_in_head', _m('ab.d', 'wxyz'), False),
    ('space_in_tail', _m('abcd', 'wx z'), False),
    ('empty', '', False),
]


@pytest.mark.parametrize(
    'case_id,candidate,expected',
    _SHAPE_CASES,
    ids=[row[0] for row in _SHAPE_CASES],
)
def test_is_partial_mask(case_id: str, candidate: str, expected: bool) -> None:
    assert is_partial_mask(candidate) is expected, f'{case_id}: shape check failed'


def test_tier_boundaries_l2() -> None:
    # L2: 7 -> None; 8 and 11 -> 1+1; 12 and 23 -> 2+2; 24 -> 4+4.
    lengths_and_sides = [
        (_TOK_7, None),
        (_TOK_8, (1, 1)),
        (_TOK_11, (1, 1)),
        (_TOK_12, (2, 2)),
        (_TOK_23, (2, 2)),
        (_TOK_24, (4, 4)),
    ]
    for token, sides in lengths_and_sides:
        mask, _ = partial_mask(token, 4, 4)
        if sides is None:
            assert mask is None, f'len={len(token)} expected sentinel'
        else:
            assert mask is not None, f'len={len(token)} expected mask'
            head, sep, tail = mask.partition(MASK_FILL)
            assert sep == MASK_FILL
            assert (len(head), len(tail)) == sides, f'len={len(token)} side lengths wrong'


def test_short_hex_vs_24_hex_l2b() -> None:
    for short_hex in (_HEX_8, _DIGITS_10, _HEX_16, _HEX_23):
        mask, reason = partial_mask(short_hex, 4, 4)
        assert mask is None
        assert reason == SHORT_HEX
    mask_24, reason_24 = partial_mask(_HEX_24, 4, 4)
    assert reason_24 == ''
    assert mask_24 is not None
    assert len(mask_24) == 4 + len(MASK_FILL) + 4


def test_entropy_floor_short_values_l2c() -> None:
    mask_rep, reason_rep = partial_mask(_LOW_8, 4, 4)
    assert mask_rep is None
    assert reason_rep == LOW_ENTROPY

    mask_one_rep, reason_one_rep = partial_mask(_TOK_8_REP, 4, 4)
    assert mask_one_rep is not None
    assert reason_one_rep == ''


@pytest.mark.parametrize(
    'tier_id,token',
    [('tier_8', _TOK_8), ('tier_16', _TOK_16), ('tier_32', GITHUB)],
    ids=['tier_8', 'tier_16', 'tier_32'],
)
def test_flag_subsets_never_reveal_more_than_4_4_l3(tier_id: str, token: str) -> None:
    # L3: across all 24 non-(0, 0) flag pairs, shown positions stay inside the (4, 4) mask.
    max_mask, reason = partial_mask(token, 4, 4)
    assert reason == ''
    assert max_mask is not None
    max_head, _, max_tail = max_mask.partition(MASK_FILL)
    for start in range(5):
        for end in range(5):
            if start == 0 and end == 0:
                mask, r = partial_mask(token, start, end)
                assert mask is None and r == NOTHING_TO_KEEP
                continue
            mask, r = partial_mask(token, start, end)
            assert r == '' and mask is not None, f'{tier_id} ({start}, {end}) failed'
            head, sep, tail = mask.partition(MASK_FILL)
            assert sep == MASK_FILL
            ok_head = max_head.startswith(head)
            ok_tail = max_tail.endswith(tail)
            assert ok_head, f'{tier_id} ({start}, {end}) head widened'
            assert ok_tail, f'{tier_id} ({start}, {end}) tail widened'


def test_compound_and_escaped_values_l4_l5_l6() -> None:
    # L4: connection string, id:secret, URL with userinfo.
    id_secret = 'client123456' + ':' + 's3cr3t998877665544'
    userinfo_url = 'https://user:' + 'Pass98765432' + '@example.invalid/api'
    for compound in (CONN, id_secret, userinfo_url):
        mask, reason = partial_mask(compound, 4, 4)
        assert mask is None and reason == NOT_A_TOKEN

    # L5: escape sequence or percent-encoding.
    pct_val = 'x9Kq2Lm8Rt4W' + '%20' + 'v6Yb1Nc3Pd5F'
    esc_val = 'x9Kq2Lm8Rt4W' + '\\x41' + 'v6Yb1Nc3Pd5F'
    for val in (pct_val, esc_val):
        mask, reason = partial_mask(val, 4, 4)
        assert mask is None and reason == NOT_A_TOKEN

    # L6: low-entropy long value.
    mask_low, reason_low = partial_mask(_LOW_24, 4, 4)
    assert mask_low is None and reason_low == LOW_ENTROPY


def test_length_disclosure_same_filler_l10() -> None:
    tok_100 = _TOK_24 + 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789' * 2 + 'Zz99'
    assert len(tok_100) == 100
    m24, _ = partial_mask(_TOK_24, 4, 4)
    m100, _ = partial_mask(tok_100, 4, 4)
    assert m24 is not None and m100 is not None
    assert len(m24) == len(m100) == 4 + len(MASK_FILL) + 4


def test_two_secrets_same_edges_collide_w7() -> None:
    s1 = 'AKCp' + 'AlphaBeta1234567' + 'ZKpf'
    s2 = 'AKCp' + 'GammaDelta987654' + 'ZKpf'
    m1, r1 = partial_mask(s1, 4, 4)
    m2, r2 = partial_mask(s2, 4, 4)
    assert r1 == '' and r2 == ''
    assert m1 is not None and m2 is not None
    assert _h(m1) == _h(m2)


_M = _m('ab', 'cd')

_SCANNED_CASES = [
    ('bare', _M, True),
    ('double', f'"{_M}"', True),
    ('single', f"'{_M}'", True),
    ('backtick', f'`{_M}`', True),
    ('triple_double', f'"""{_M}"""', True),
    ('padded', f'  `{_M}`  ', True),
    ('five_leading_backtick', f'`{_m("abcde", "wxyz")}`', False),
    ('two_strings', f'"{_M}" + "x"', False),
    ('trailing_text', f'`{_M}`x', False),
]


@pytest.mark.parametrize(
    'case_id,candidate,expected',
    _SCANNED_CASES,
    ids=[row[0] for row in _SCANNED_CASES],
)
def test_is_scanned_partial_mask(case_id: str, candidate: str, expected: bool) -> None:
    assert is_scanned_partial_mask(candidate) is expected, f'{case_id}: scanned check failed'


def test_mask_spans_finds_whole_masks_only() -> None:
    line = f'a = "{_m("Zq8W", "4HjK")}"; b = x{_m("abcd", "cd")}; c = "{_m("", "e4Io")}"'
    spans = mask_spans(line)
    assert [line[s:e] for s, e in spans] == [_m('Zq8W', '4HjK'), _m('', 'e4Io')]
    assert mask_spans('nothing here') == []


_SCHEMELESS_WEBHOOK_CASES: list[tuple[str, str]] = [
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
        'discord.com/api/webhooks/' + '123456789012345678/' + 'aB1cD2eF3gH4iJ5kL6mN' * 3 + '7qW9',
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
]


@pytest.mark.parametrize(
    'case_id,url',
    _SCHEMELESS_WEBHOOK_CASES,
    ids=[row[0] for row in _SCHEMELESS_WEBHOOK_CASES],
)
def test_partial_mask_rejects_schemeless_webhook_urls(case_id: str, url: str) -> None:
    mask, reason = partial_mask(url, 4, 4)
    assert (mask, reason) == (None, NOT_A_TOKEN), f'{case_id}: webhook URL was partially masked'


_MASKABLE_CONTROL_CASES: list[tuple[str, str, str]] = [
    (
        'base64_slash_plus_eq',
        'Qm9z' + '+7Kp/2Lm8Rt4Wv6Yb1Nc3Pd5Fg7Hj0Sa2U' + 'Iw8aBbC==',
        _m('Qm9z', 'aBbC'),
    ),
    (
        'azure_storage_key',
        'Ab12'
        + '+Cd3/Ef45Gh67+Ij89/Kl01Mn23+Op45/Qr67St89'
        + '+Uv01/Wx23Yz45+Ab67/Cd89Ef01+Gh23/Ij4'
        + 'Lm8N'
        + '==',
        _m('Ab12', 'Lm8N'),
    ),
    (
        'sendgrid',
        'SG.' + 'aB1cD2eF3gH4iJ5kL6mN7o' + '.' + 'pQ8rS9tU0vW1xY2zA3bC4dE5fG6hI7jK8lM9nO0qR1s',
        _m('SG', 'qR1s'),
    ),
    (
        'vault',
        'hvs.' + 'aB1cD2eF3gH4iJ5kL6' * 5,
        _m('hvs', '5kL6'),
    ),
    (
        'terraform_cloud',
        'AbCd1234EfGh56' + '.atlasv1.' + 'aB1cD2eF3g' * 6,
        _m('AbCd', 'eF3g'),
    ),
    (
        'stripe_webhook_secret',
        'whsec_' + 'aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV',
        _m('whse', 'T0uV'),
    ),
]


@pytest.mark.parametrize(
    'case_id,token,expected',
    _MASKABLE_CONTROL_CASES,
    ids=[row[0] for row in _MASKABLE_CONTROL_CASES],
)
def test_partial_mask_keeps_maskable_tokens(case_id: str, token: str, expected: str) -> None:
    mask, reason = partial_mask(token, 4, 4)
    assert reason == '', f'{case_id}: unexpected fallback reason {reason!r}'
    assert mask is not None, f'{case_id}: expected non-None mask'
    assert len(mask) == len(expected), f'{case_id}: mask length mismatch'
    assert _h(mask) == _h(expected), f'{case_id}: mask digest mismatch'

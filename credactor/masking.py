"""Partial mask generation and exact mask shape recognition (#33)."""

from __future__ import annotations

import math
import re

from .patterns import is_webhook_url
from .utils import entropy

MASK_FILL = '....'
MASK_MAX_KEEP = 4
# (minimum length, most characters kept per side), longest tier first.
MASK_TIERS: tuple[tuple[int, int], ...] = ((24, 4), (12, 2), (8, 1))
MASK_MIN_ENTROPY = 3.0
# A short value cannot reach 3.0 bits per character (8 distinct characters
# give exactly 3.0), so the floor scales with length below 16.
MASK_ENTROPY_SHARE = 0.8

_MASKABLE_RE = re.compile(r'[A-Za-z0-9_\-+/=.]+')
_HEX_RE = re.compile(r'[0-9A-Fa-f]+')
_KEEP_HEAD_RE = re.compile(r'[A-Za-z0-9_-]*')
_KEEP_TAIL_RE = re.compile(r'[A-Za-z0-9_-]*\Z')
_MASK_SHAPE_RE = re.compile(r'[A-Za-z0-9_-]{0,4}\.{4}[A-Za-z0-9_-]{0,4}')
# A whole mask-shaped token inside a line: not glued to more token text.
_MASK_TOKEN_RE = re.compile(
    r'(?<![A-Za-z0-9_.-])[A-Za-z0-9_-]{0,4}\.{4}[A-Za-z0-9_-]{0,4}(?![A-Za-z0-9_.-])'
)

NOT_A_TOKEN = 'not a plain token'
TOO_SHORT = 'shorter than 8 characters'
SHORT_HEX = 'short hex value'
LOW_ENTROPY = 'low entropy'
NOTHING_TO_KEEP = 'no safe characters to keep'


def _entropy_floor(length: int) -> float:
    """Return the minimum Shannon entropy required for a token of *length*."""
    return min(MASK_MIN_ENTROPY, MASK_ENTROPY_SHARE * math.log2(length))


def _tier_keep(length: int) -> int:
    """Return the maximum characters kept per side for a token of *length*."""
    for min_length, keep in MASK_TIERS:
        if length >= min_length:
            return keep
    return 0


def partial_mask(value: str, keep_start: int = 4, keep_end: int = 4) -> tuple[str | None, str]:
    """Return ``(mask, '')`` for a maskable token, or ``(None, reason)``."""
    if not (0 <= keep_start <= MASK_MAX_KEEP and 0 <= keep_end <= MASK_MAX_KEEP):
        raise ValueError('keep_start and keep_end must be between 0 and 4')
    if not _MASKABLE_RE.fullmatch(value) or is_webhook_url(value):
        return None, NOT_A_TOKEN
    core = value.rstrip('=')
    cap = _tier_keep(len(core))
    if not cap:
        return None, TOO_SHORT
    if cap < MASK_MAX_KEEP and _HEX_RE.fullmatch(core):
        return None, SHORT_HEX
    if entropy(core) < _entropy_floor(len(core)):
        return None, LOW_ENTROPY
    keep_start = min(keep_start, cap)
    keep_end = min(keep_end, cap)
    head_match = _KEEP_HEAD_RE.match(core[:keep_start])
    head = head_match.group(0) if head_match else ''
    tail = ''
    if keep_end:
        tail_match = _KEEP_TAIL_RE.search(core[len(core) - keep_end :])
        tail = tail_match.group(0) if tail_match else ''
    if not head and not tail:
        return None, NOTHING_TO_KEEP
    return head + MASK_FILL + tail, ''


def is_partial_mask(text: str) -> bool:
    """Return True when *text* matches the exact partial mask shape."""
    return len(text) > len(MASK_FILL) and _MASK_SHAPE_RE.fullmatch(text) is not None


def is_scanned_partial_mask(raw: str) -> bool:
    """Return True when a scanned value is a partial mask, bare or quoted.

    Backticks count as quotes (JS template literals, Go raw strings), so a
    mask written into them re-scans clean like one in ordinary quotes.
    """
    return is_partial_mask(raw.strip().strip('"\'`'))


def mask_spans(line: str) -> list[tuple[int, int]]:
    """Return the ``(start, end)`` offsets of every partial mask in *line*."""
    return [m.span() for m in _MASK_TOKEN_RE.finditer(line) if is_partial_mask(m.group(0))]

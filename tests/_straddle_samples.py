"""Shared synthetic samples for line-cap straddling tests."""

from __future__ import annotations

import random

CAP_ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
CAP_ALNUM_DASH = CAP_ALNUM + '_-'
CAP_UPPER_DIGITS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
CAP_LETTERS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
CAP_HEX_LOWER = '0123456789abcdef'
CAP_DIGITS = '0123456789'
CAP_B64 = CAP_ALNUM + '+/'


def cap_rand(rng: random.Random, alphabet: str, n: int) -> str:
    """Return *n* pseudorandom characters drawn from *alphabet*."""
    return ''.join(rng.choice(alphabet) for _ in range(n))


def deterministic_vendor_straddle_samples() -> list[tuple[str, str, str]]:
    """Build synthetic (label, inline_prefix, token) for every deterministic rule."""
    rng = random.Random(2026121701)
    return [
        ('AWS access key', '', 'AK' + 'IA' + cap_rand(rng, CAP_UPPER_DIGITS, 16)),
        ('GCP API key', '', 'AI' + 'za' + cap_rand(rng, CAP_ALNUM_DASH, 35)),
        ('Stripe live key', '', 'sk_' + 'live_' + cap_rand(rng, CAP_ALNUM, 32)),
        ('GitHub token', '', 'gh' + 'p_' + cap_rand(rng, CAP_ALNUM, 36)),
        ('GitLab token', '', 'gl' + 'pat-' + cap_rand(rng, CAP_ALNUM_DASH, 32)),
        (
            'Slack token',
            '',
            'xo' + 'xb-' + cap_rand(rng, CAP_DIGITS, 12) + '-' + cap_rand(rng, CAP_ALNUM, 24),
        ),
        ('npm token', '', 'np' + 'm_' + cap_rand(rng, CAP_ALNUM, 36)),
        ('PyPI token', '', 'py' + 'pi-AgEIcHlwaS5vcmc' + cap_rand(rng, CAP_ALNUM_DASH, 28)),
        ('OpenAI API key', '', 'sk-' + 'proj-' + cap_rand(rng, CAP_ALNUM_DASH, 60)),
        (
            'Anthropic API key',
            '',
            'sk-' + 'ant-api03-' + cap_rand(rng, CAP_ALNUM_DASH, 93) + 'AA',
        ),
        ('Hugging Face token', '', 'hf' + '_' + cap_rand(rng, CAP_LETTERS, 34)),
        ('Groq API key', '', 'gs' + 'k_' + cap_rand(rng, CAP_ALNUM, 52)),
        ('Atlassian API token', '', 'AT' + 'ATT3' + cap_rand(rng, CAP_ALNUM + '_=-', 190)),
        ('Docker Hub token', '', 'dc' + 'kr_pat_' + cap_rand(rng, CAP_ALNUM_DASH, 27)),
        ('DigitalOcean token', '', 'do' + 'p_v1_' + cap_rand(rng, CAP_HEX_LOWER, 64)),
        (
            'Azure AD client secret',
            '',
            cap_rand(rng, CAP_ALNUM, 3) + '8' + 'Q~' + cap_rand(rng, CAP_ALNUM + '_~.-', 32),
        ),
        ('Azure storage key', 'AccountKey=', cap_rand(rng, CAP_B64, 86) + '=='),
        ('Vercel token', '', 'vc' + 'p_' + cap_rand(rng, CAP_ALNUM_DASH, 56)),
        (
            'Cloudflare API token',
            '',
            'cf' + 'ut_' + cap_rand(rng, CAP_ALNUM, 40) + cap_rand(rng, CAP_HEX_LOWER, 8),
        ),
        ('Databricks token', '', 'da' + 'pi' + cap_rand(rng, CAP_HEX_LOWER, 32)),
        ('Vault token', '', 'hv' + 's.' + cap_rand(rng, CAP_ALNUM_DASH, 120)),
        (
            'Terraform Cloud token',
            '',
            cap_rand(rng, CAP_ALNUM, 14) + '.atlas' + 'v1.' + cap_rand(rng, CAP_ALNUM + '_=-', 64),
        ),
        (
            'Slack webhook URL',
            '',
            'https://'
            + 'hooks.slack.com/services/'
            + 'T'
            + cap_rand(rng, CAP_UPPER_DIGITS, 8)
            + '/B'
            + cap_rand(rng, CAP_UPPER_DIGITS, 8)
            + '/'
            + cap_rand(rng, CAP_ALNUM, 26),
        ),
        (
            'Discord webhook URL',
            '',
            'https://'
            + 'discord.com/api/webhooks/'
            + cap_rand(rng, CAP_DIGITS, 18)
            + '/'
            + cap_rand(rng, CAP_ALNUM_DASH, 68),
        ),
        (
            'Telegram bot token',
            '',
            cap_rand(rng, CAP_DIGITS, 9) + ':A' + 'A' + cap_rand(rng, CAP_ALNUM_DASH, 33),
        ),
        (
            'SendGrid API key',
            '',
            'S'
            + 'G.'
            + cap_rand(rng, CAP_ALNUM_DASH, 22)
            + '.'
            + cap_rand(rng, CAP_ALNUM_DASH, 43),
        ),
        ('Twilio API key', '', 'S' + 'K' + cap_rand(rng, CAP_HEX_LOWER, 32)),
        ('Stripe webhook secret', '', 'wh' + 'sec_' + cap_rand(rng, CAP_ALNUM, 36)),
        ('Square token', '', 'sq0' + 'atp-' + cap_rand(rng, CAP_ALNUM_DASH, 28)),
        ('Square access token', 'Bearer ', 'EA' + 'AA' + cap_rand(rng, CAP_ALNUM_DASH, 60)),
        ('Shopify token', '', 'sh' + 'pat_' + cap_rand(rng, CAP_HEX_LOWER, 32)),
        ('Sentry auth token', '', 'snt' + 'ryu_' + cap_rand(rng, CAP_HEX_LOWER, 64)),
        ('New Relic key', '', 'NR' + 'AK-' + cap_rand(rng, CAP_ALNUM, 27)),
        (
            'Grafana token',
            '',
            'gl' + 'sa_' + cap_rand(rng, CAP_ALNUM, 32) + '_' + cap_rand(rng, CAP_HEX_LOWER, 8),
        ),
        (
            'Postman API key',
            '',
            'PM'
            + 'AK-'
            + cap_rand(rng, CAP_HEX_LOWER, 24)
            + '-'
            + cap_rand(rng, CAP_HEX_LOWER, 34),
        ),
        (
            'Notion token',
            '',
            'nt' + 'n_' + cap_rand(rng, CAP_DIGITS, 11) + cap_rand(rng, CAP_ALNUM, 35),
        ),
        ('Google OAuth client secret', '', 'GO' + 'CSPX-' + cap_rand(rng, CAP_ALNUM_DASH, 28)),
    ]


DETERMINISTIC_STRADDLE_SAMPLES = deterministic_vendor_straddle_samples()


def specific_long_straddle_cases() -> list[tuple[str, str, int]]:
    """Build (case_id, token, chars_before_cap) for long straddling token shapes."""
    rng = random.Random(2026121702)
    return [
        ('openai_sk_proj_100', 'sk-' + 'proj-' + cap_rand(rng, CAP_ALNUM, 100), 60),
        ('github_ghr_60', 'gh' + 'r_' + cap_rand(rng, CAP_ALNUM, 60), 30),
        ('vault_hvs_200', 'hv' + 's.' + cap_rand(rng, CAP_ALNUM, 200), 110),
        (
            'terraform_atlasv1_70',
            cap_rand(rng, CAP_ALNUM, 14) + '.atlas' + 'v1.' + cap_rand(rng, CAP_ALNUM, 70),
            85,
        ),
        ('gitlab_glpat_80', 'gl' + 'pat-' + cap_rand(rng, CAP_ALNUM, 80), 40),
        (
            'slack_xoxb_12d_60a',
            'xo' + 'xb-' + cap_rand(rng, CAP_DIGITS, 12) + '-' + cap_rand(rng, CAP_ALNUM, 60),
            30,
        ),
    ]


SPECIFIC_STRADDLE_CASES = specific_long_straddle_cases()


def place_at_column(col: int, inline_prefix: str, token: str) -> str:
    """Build a valid Python line where *token* begins at exact column *col*."""
    lead = 'p = "'
    mid = '"; v = "' + inline_prefix
    pad_len = col - len(lead) - len(mid)
    assert pad_len >= 0
    line = f'{lead}{"c" * pad_len}{mid}{token}"\n'
    assert line.index(token) == col
    return line

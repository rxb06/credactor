"""
Regex patterns, constants, and safe-value lists for credential detection.

Addresses: #17 (connection strings), #18 (PEM keys), #19 (provider prefixes),
           #20 (Vault/SOPS dynamic lookups), #21 (XML attributes)
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from .types import Severity

# ---------------------------------------------------------------------------
# File types to scan
# ---------------------------------------------------------------------------
SCAN_EXTENSIONS = {
    '.py',
    '.js',
    '.ts',
    '.jsx',
    '.tsx',
    '.sh',
    '.bash',
    '.env',
    '.cfg',
    '.ini',
    '.toml',
    '.yaml',
    '.yml',
    '.rb',
    '.go',
    '.java',
    '.php',
    '.cs',
    '.kt',
    '.tf',
    '.hcl',
    '.conf',
    '.config',
    '.properties',
    '.xml',
    '.pem',
    '.key',
    '.crt',  # M1: standalone PEM / key / cert files
    '.txt',  # notes/scratch files — measured clean on prose and
    # sha256-pinned requirements; a real leak vector (2.5.0)
}

# M1: extensionless private-key files, matched by name in should_scan_file.
KEY_FILENAMES = {'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519'}

# Directories / files to skip entirely
SKIP_DIRS = {
    '.git',
    '__pycache__',
    'node_modules',
    '.venv',
    'venv',
    '.tox',
    '.mypy_cache',
    '.pytest_cache',
    'dist',
    'build',
    '.eggs',
    '.idea',
    '.vscode',
    '.vs',
}
SKIP_FILES = {'package-lock.json', 'yarn.lock', 'poetry.lock', 'pnpm-lock.yaml'}

# ---------------------------------------------------------------------------
# Placeholder / safe values – findings with these values are suppressed
# ---------------------------------------------------------------------------
SAFE_VALUES = {
    '',
    'xxxxx',
    'your_key_here',
    'your_api_key',
    'replace_me',
    'changeme',
    'placeholder',
    'none',
    'null',
    'true',
    'false',
    'todo',
    '<your_key>',
    '<api_key>',
    'example',
    'test',
    'dummy',
    'your_secret',
    'your_token',
    'your_password',
    'enter_here',
    'your_client_id',
    'your_client_secret',
    'your_tenant_id',
    'xxxx',
    'xxxxxx',
    'xxxxxxx',
    'xxxxxxxx',
    'redacted_by_credactor',
    # Test/mock/fake prefixed values
    'test_password',
    'mock_password',
    'fake_password',
    'test_api_key',
    'mock_api_key',
    'fake_api_key',
    'test_secret',
    'mock_secret',
    'fake_secret',
    'test_token',
    'mock_token',
    'fake_token',
    # Common .env.example placeholders
    'change_this',
    'replace_this',
    'update_me',
    'set_me',
    'fill_in',
    'add_your_key',
    'put_your_key_here',
}

# ---------------------------------------------------------------------------
# Dynamic / runtime secret-retrieval patterns
# Lines containing these patterns fetch secrets at runtime — not hardcoded.
# Addresses #20: added Vault and SOPS patterns.
# ---------------------------------------------------------------------------
DYNAMIC_LOOKUP_RE = re.compile(
    r'(?:'
    r'Variable\.get'  # Apache Airflow Variable store
    r'|os\.getenv'  # os.getenv('KEY')
    r'|os\.environ(?:\.get)?\s*[\[({]'  # os.environ['KEY'] / os.environ.get(
    r'|environ\.get\s*\('  # environ.get(
    r'|getenv\s*\('  # standalone getenv(
    r'|config\.get\s*\('  # config.get(
    r'|settings\.get\s*\('  # settings.get(
    r'|SecretClient.*\.get_secret'  # Azure Key Vault
    r'|boto3.*\.get_secret'  # AWS Secrets Manager
    r'|keyring\.get_password'  # system keyring
    # #20 – Hashicorp Vault / SOPS
    r'|vault:secret/'  # Vault secret reference
    r'|ENC\[AES256_GCM,'  # SOPS-encrypted value
    r'|hvac\.Client'  # Hashicorp Vault Python client
    r'|Vault\.read\s*\('  # Vault read call
    # Runtime env lookups across languages
    r'|process\.env\.'  # JS/Node: process.env.VAR
    r'|Rails\.application\.credentials'  # Ruby on Rails encrypted credentials
    # Terraform / HCL references. T29e: not inside a longer name or a path
    # (metadata.json, user-data.sh, config/data.json), and not JS module.exports.
    r'|(?<![\w./-])data\.\w+'  # Terraform: any data.* source
    r'|(?<![\w./-])var\.\w+'  # Terraform: var.name references
    r'|(?<![\w./-])local\.\w+'  # Terraform: local.* values
    r'|(?<![\w./-])module\.(?!exports\b)\w+'  # Terraform: module.* outputs
    r'|(?<![\w./-])random_password\.\w+'  # Terraform: random_password resource
    # Platform-specific runtime lookups
    r'|BuildConfig\.\w+'  # Android/Kotlin: compile-time constants
    r'|op://[\w/]+'  # 1Password CLI: op://vault/item/field
    r'|doppler\.get\s*\('  # Doppler SDK
    r'|infisical\.get\s*\('  # Infisical SDK
    r'|SecretManager.*\.access_secret'  # GCP Secret Manager
    r'|config\.require_secret\s*\('  # Pulumi secret config
    r')',
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Suspicious variable name patterns (case-insensitive)
# ---------------------------------------------------------------------------
CRED_VAR_PATTERNS = re.compile(
    r'\b('
    # prefix-tolerant like `secret` below: \b cannot match after '_', so
    # test_api_key / my_api_key / aws_api_key need the explicit optional
    # prefix (which demands a _/- separator — okapi_key stays unmatched).
    # The old standalone `apikey` alternative is subsumed.
    r'(?:\w+[_\-])?api[_\-]?key|api[_\-]?token|'
    r'(?:\w+[_\-])?(?:o?auth|access|bearer|refresh|bot)[_\-]?token|'
    r'client[_\-]?secret|secret[_\-]?key|app[_\-]?secret|'
    r'(?:\w+[_\-])?secret(?:[_\-]\w+)?|'
    r'private[_\-]?key|signing[_\-]?key|'
    r'password|passwd|passphrase|pwd|'
    r'access[_\-]?key|access[_\-]?id|secret[_\-]?id|'
    r'client[_\-]?id|tenant[_\-]?id|app[_\-]?id|'
    r'ssh[_\-]?key|encryption[_\-]?key|'
    r'db[_\-]?password|database[_\-]?password|'
    r'db[_\-]?pass|db[_\-]?pwd|'
    r'postgres[_\-]?password|mysql[_\-]?(?:root[_\-]?)?password|'
    r'mongo[_\-]?(?:uri|url|password)|redis[_\-]?(?:url|password)|'
    r'database[_\-]?url|db[_\-]?(?:url|uri)|db[_\-]?conn(?:ection)?(?:[_\-]?string)?|'
    r'smtp[_\-]?password|mail[_\-]?password|'
    r'webhook[_\-]?secret|'
    r'consumer[_\-]?key|consumer[_\-]?secret|'
    # bare `token` last: a literal alternative only — \b cannot match after
    # '_' or inside camelCase, so snake/camel compounds (csrf_token,
    # next_page_token, pageToken, max_tokens) stay unmatched; a
    # prefix-tolerant variant that would catch them was rejected. \b DOES
    # match after '-'/'.' though, so kebab keys flag: vault-token /
    # session-token / id-token are genuine secrets (fail-closed), at the
    # accepted cost that kebab cursors (next-page-token:) with high-entropy
    # values flag too — suppressible via the usual mechanisms; see tests.
    r'token'
    r')\b',
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# High-value credential value patterns — (regex, label, min_entropy, severity)
# #19: Added GCP, Stripe, Slack, GitHub, GitLab, npm, PyPI prefixes.
# #17: Added connection string pattern.
# #18: Added PEM private key header.
# ---------------------------------------------------------------------------
_END = r'(?![A-Za-z0-9_-])'

_JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}')
# ACCA plus 16 of A/C/G/T is a DNA sequence (a common primer or guide shape),
# not a key: the chance of a real ACCA key body being all A/C/G/T is about
# (4/36)^16. The guard is for ACCA only, so all-A placeholders after the other
# prefixes stay flagged.
_AWS_RE = re.compile(
    r'\b(AKIA|ASIA|ABIA|ACCA(?![ACGT]{16}\b)|AROA|AIDA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b'
)
_HEX_RE = re.compile(r'\b[0-9a-fA-F]{32,64}\b')
_B64_RE = re.compile(r'[A-Za-z0-9+/=_\-]{60,}')

# #19 – Provider-specific token prefixes (deterministic, near-zero false positives)
_GCP_RE = re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b')
_STRIPE_LIVE_RE = re.compile(r'\b[sr]k_live_[0-9a-zA-Z]{24,}\b')
_STRIPE_TEST_RE = re.compile(r'\b[sr]k_test_[0-9a-zA-Z]{24,}\b')
_SLACK_RE = re.compile(
    r'\bxox[bpsa]-[0-9A-Za-z-]{10,}\b'
    # xoxe-/xoxo-/xoxr- bodies start with a digit (xoxe-1-...), which keeps
    # words such as "xoxo-message-container" out.
    r'|\bxox[eor]-\d[0-9A-Za-z-]{9,}\b'
    r'|\bxapp-\d-[A-Z0-9]{1,32}-\d{1,32}-[a-z0-9]{1,128}\b'
)
_GITHUB_RE = re.compile(
    # Installation tokens since 2026: ghs_<app id>_<JWT>, with two dots.
    r'\bghs_\d+_eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
    r'|\b(?:ghp_|gho_|ghs_|ghu_|ghr_|github_pat_)[0-9A-Za-z_]{16,}\b'
)
# Newer GitLab tokens end in a dot, two characters of version and nine of checksum.
_GITLAB_TAIL = r'(?:(?:\.[0-9a-z]{2})?\.[0-9a-z]{9}(?![0-9A-Za-z_-]))?'
_GITLAB_RE = re.compile(
    rf'\bglpat-[0-9A-Za-z_-]{{20,}}\b{_GITLAB_TAIL}'
    r'|\b(?:gldt|glrt|glft|glsoat|glffct|glimt|glagent|gloas|glcbt|glptt)'
    rf'-[0-9A-Za-z_-]{{20,300}}{_END}{_GITLAB_TAIL}'
)
_NPM_RE = re.compile(r'\bnpm_[0-9a-zA-Z]{36}\b')
_PYPI_RE = re.compile(
    rf'\bpypi-AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw)[0-9A-Za-z_-]{{16,}}(?:\.[0-9A-Za-z_-]+)*{_END}'
)

# host:8080/path is a port and a path, not a password, when the path runs into a
# query, a fragment or '@scope' (host:8080/path?email=a@b and host:443/@scope).
# It is one all the same when that query has an '@' and a value under a credential
# name (jdbc:mysql://host:3306/db?password=p@ss), unless the value is a variable or
# a format field. The query ends where a joined URL starts. Bounded like the runs
# below.
_PORT_AND_PATH = (
    r'\d{1,5}/(?:@|'
    r'(?!(?=(?:[^@\s:]|:(?!//)){0,256}@)'
    r'(?:[^\s:]|:(?!//)){0,256}(?i:(?<!com)(?<!by)pass(?:word|phrase|wd|code)?|pwd|secret|token|'
    r'(?:api|access|private|secret|auth|consumer|encryption|signing|ssl)[_-]?key)='
    r'(?!\$[A-Z_{(]|[{<]|%\()[^&;#\s]{8})'
    r'[^@\s]{0,256}[?#])'
)

# #17 – Connection strings with embedded credentials (scheme://user:pass@host)
_CONN_START = (
    # S4: bounded userinfo runs keep matching linear on adversarial input while
    # the host/path/query tail stays unbounded so long URLs match whole. The
    # user name may be empty (redis://:pw@host) and cannot hold '/'. The
    # password can, since generated passwords often do, and may even start with
    # digits followed by '/', see _PORT_AND_PATH.
    r'[a-zA-Z][a-zA-Z0-9+.-]{0,30}://[^:@/\s]{0,256}:'
    rf'(?!{_PORT_AND_PATH})[^@\s]{{1,256}}@'
)
_CONN_STRING_RE = re.compile(_CONN_START + r'[^\s"\']{3,}')
# Its start alone, to look for the next URL without reading to the end each time.
_CONN_START_RE = re.compile(_CONN_START)
# The user:password part of a _CONN_STRING_RE match, same character classes. A
# password written with a raw '@' runs to the last '@' before the path.
_CONN_USERINFO_RE = re.compile(
    r'://(?P<userinfo>[^:@/\s]{0,256}:'
    rf'(?P<password>(?!{_PORT_AND_PATH})[^@\s]{{1,256}}'
    r'(?:@[^@/?#\s"\'`]{0,256}(?=@))*))@'
)
# A 'password' that is a port, a path and the start of a query, see _PORT_AND_PATH.
_PORT_AND_QUERY_RE = re.compile(r'\d{1,5}/[^?#]*[?#]')
# A key=value query or fragment parameter of a connection-string URL. The value
# stops at a backslash or bracket, which a URL would carry percent-encoded.
# A bracket or a '>' belongs to the value when a letter or digit follows it.
_URL_PARAM_RE = re.compile(
    r'[?&;#](?P<key>[A-Za-z0-9_.-]{1,64})='
    r'(?P<value>(?:[^&;#\s"\'`<>()\\\[\]{}]|(?<!=)[()\[\]>](?=[A-Za-z0-9]))+)'
)

# #18 – PEM private key header. T29d: PKCS#8 ENCRYPTED and PGP armoured keys too.
_PEM_KEY_RE = re.compile(
    r'-----BEGIN\s+(?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----'
)

# Vendor key patterns (deterministic, min_entropy=0.0). Several shapes follow
# the Gitleaks and Betterleaks default rule sets, both MIT licensed.
_OPENAI_RE = re.compile(
    rf'\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{{40,200}}{_END}'
    r'|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b'
)
_ANTHROPIC_RE = re.compile(rf'\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{{93}}AA{_END}')
_HUGGINGFACE_RE = re.compile(r'\b(?:hf|api_org)_[A-Za-z]{34}\b')
_GROQ_RE = re.compile(r'\bgsk_[A-Za-z0-9]{52}\b')
_ATLASSIAN_RE = re.compile(r'\bATATT3[A-Za-z0-9_=-]{186,}(?:\.[A-Za-z0-9_=-]+)*(?![A-Za-z0-9_=-])')
_DOCKERHUB_RE = re.compile(rf'\bdckr_(?:pat_[A-Za-z0-9_-]{{27}}|oat_[A-Za-z0-9_-]{{32}}){_END}')
_DIGITALOCEAN_RE = re.compile(r'\bdo[opr]_v1_[a-f0-9]{64}\b')
_AZURE_AD_RE = re.compile(
    r'(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])'
)
_AZURE_STORAGE_RE = re.compile(r'(?<=AccountKey=)[A-Za-z0-9+/]{86}==')
_VERCEL_RE = re.compile(rf'\bvc[parik]_[A-Za-z0-9_-]{{56}}{_END}')
_CLOUDFLARE_RE = re.compile(r'\bcf[ua]t_[A-Za-z0-9]{40}[a-f0-9]{8}\b')
_DATABRICKS_RE = re.compile(r'\bdapi[a-f0-9]{32}(?:-\d)?\b')
_VAULT_RE = re.compile(rf'\bhv[sbr]\.[A-Za-z0-9_-]{{24,400}}{_END}')
_TERRAFORM_CLOUD_RE = re.compile(
    r'\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,}(?:\.[A-Za-z0-9_=-]+)*(?![A-Za-z0-9_=-])'
)
# Webhook URLs match whole, scheme included when present, so env mode can
# swap the full URL for one variable. The path must end where the match ends:
# a match that stopped inside a longer path would leave the rest of the secret
# behind after --fix-all (workflow URLs run past 60 characters).
_SLACK_WEBHOOK_RE = re.compile(
    r'(?:\bhttps?://)?\bhooks\.slack\.com/(?:services|workflows|triggers)/'
    r'[A-Za-z0-9+/]{43,120}(?![A-Za-z0-9+/])'
)
_DISCORD_WEBHOOK_RE = re.compile(
    r'(?:\bhttps?://)?(?:\b(?:canary|ptb)\.)?\bdiscord(?:app)?\.com/api/(?:v\d{1,2}/)?'
    rf'webhooks/\d{{17,20}}/[A-Za-z0-9_-]{{60,100}}{_END}'
)


def is_webhook_url(value: str) -> bool:
    """Return True when *value* is a Slack or Discord webhook URL."""
    return (
        _SLACK_WEBHOOK_RE.fullmatch(value) is not None
        or _DISCORD_WEBHOOK_RE.fullmatch(value) is not None
    )


# The token also appears in Bot API URLs, glued to the path: .../bot<id>:AA...
# A longer word ending in "bot" counts too: the shape alone is specific enough.
_TELEGRAM_RE = re.compile(rf'(?:(?<=bot)|\b)\d{{8,10}}:AA[A-Za-z0-9_-]{{33}}{_END}')
_SENDGRID_RE = re.compile(rf'\bSG\.[A-Za-z0-9_-]{{22}}\.[A-Za-z0-9_-]{{43}}{_END}')
# SK... is the key SID and AC... is the account SID. Take the secret too when
# it follows as SID:secret, so the secret is not left in clear next to a
# redacted SID.
_TWILIO_RE = re.compile(
    rf'\bSK[0-9a-f]{{32}}(?::[A-Za-z0-9_-]+)?{_END}'
    rf'|\bAC[0-9a-f]{{32}}:[0-9a-fA-F]{{32,}}{_END}'
)
_STRIPE_WEBHOOK_RE = re.compile(r'\bwhsec_[A-Za-z0-9+/]{32,88}={0,2}(?![A-Za-z0-9+/=_])')
_SQUARE_RE = re.compile(rf'\b(?:sq0atp|sq0csp)-[A-Za-z0-9_-]{{22,43}}{_END}')
# EAAA is a weak prefix: base64 of zero-padded binary data (fonts) often
# contains it, so this row also needs the line to mention Square or Bearer,
# and a match glued to base64 characters is skipped. '=' only pads the end of
# base64, so it may precede the token (SQUARE_TOKEN=EAAA...).
_SQUARE_EAAA_RE = re.compile(r'(?<![A-Za-z0-9+/_-])EAAA[A-Za-z0-9_-]{60}(?![A-Za-z0-9+/=_-])')
_SHOPIFY_RE = re.compile(r'\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b')
_SENTRY_RE = re.compile(
    r'\bsntryu_[a-f0-9]{64}\b|\bsntrys_eyJ[A-Za-z0-9+/=_-]{60,}(?:\.[A-Za-z0-9+/=_-]+)*(?![A-Za-z0-9+/=_-])'
)
_NEW_RELIC_RE = re.compile(r'\bNR(?:AK-[A-Za-z0-9]{27}|II-[A-Za-z0-9-]{32}|JS-[a-f0-9]{19})\b')
_GRAFANA_RE = re.compile(
    r'\bglsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}\b|\bglc_[A-Za-z0-9+/=_-]{32,}(?:\.[A-Za-z0-9+/=_-]+)*(?![A-Za-z0-9+/=_-])'
)
_POSTMAN_RE = re.compile(r'\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b')
_NOTION_RE = re.compile(r'\bntn_[0-9]{11}[A-Za-z0-9]{35}\b')
_GOOGLE_OAUTH_RE = re.compile(rf'\bGOCSPX-[A-Za-z0-9_-]{{24,64}}{_END}')


# severity: critical > high > medium > low
class ValuePattern(NamedTuple):
    pattern: re.Pattern[str]
    label: str
    min_entropy: float
    severity: Severity
    keywords: tuple[str, ...] = ()
    env_name: str | None = None
    # Extra literals of which at least one must appear on the line (or block),
    # anywhere, for the row to run. Unlike keywords they need not be part of
    # the match. Used for weak prefixes that need surrounding context.
    context: tuple[str, ...] = ()


VALUE_PATTERNS: list[ValuePattern] = [
    # Deterministic provider prefixes — critical severity. L12: min_entropy 0.0
    # because the fixed prefix + length already constrains the format, so the
    # entropy gate is redundant and would otherwise drop a format-valid but
    # low-entropy leaked token (a prefix + all-constant body). Matches the PEM
    # row, which already uses 0.0. Intentional FP-over-FN tradeoff: format-valid
    # placeholders (e.g. an AKIA + constant body in a .env.example) are also
    # flagged — a false positive is noise, a missed live key is a leak. Suppress
    # known placeholders via .credactorignore.
    ValuePattern(
        _AWS_RE,
        'AWS access key',
        0.0,
        'critical',
        keywords=('AKIA', 'ASIA', 'ABIA', 'ACCA', 'AROA', 'AIDA', 'ANPA', 'ANVA', 'AIPA'),
    ),
    ValuePattern(_GCP_RE, 'GCP API key', 0.0, 'critical', keywords=('AIza',)),
    ValuePattern(_STRIPE_LIVE_RE, 'Stripe live key', 0.0, 'critical', keywords=('k_live_',)),
    ValuePattern(
        _GITHUB_RE,
        'GitHub token',
        0.0,
        'critical',
        keywords=('ghp_', 'gho_', 'ghs_', 'ghu_', 'ghr_', 'github_pat_'),
    ),
    ValuePattern(
        _GITLAB_RE,
        'GitLab token',
        0.0,
        'critical',
        keywords=(
            'glpat-',
            'gldt-',
            'glrt-',
            'glft-',
            'glsoat-',
            'glffct-',
            'glimt-',
            'glagent-',
            'gloas-',
            'glcbt-',
            'glptt-',
        ),
    ),
    ValuePattern(_SLACK_RE, 'Slack token', 0.0, 'critical', keywords=('xox', 'xapp-')),
    ValuePattern(_NPM_RE, 'npm token', 0.0, 'critical', keywords=('npm_',)),
    ValuePattern(_PYPI_RE, 'PyPI token', 0.0, 'critical', keywords=('pypi-AgE',)),
    ValuePattern(_PEM_KEY_RE, 'private key header', 0.0, 'critical', keywords=('-----BEGIN',)),
    # Vendor rules, grouped by provider category
    ValuePattern(
        _OPENAI_RE,
        'OpenAI API key',
        0.0,
        'critical',
        keywords=('sk-proj-', 'sk-svcacct-', 'sk-admin-', 'T3BlbkFJ'),
        env_name='OPENAI_API_KEY',
    ),
    ValuePattern(
        _ANTHROPIC_RE,
        'Anthropic API key',
        0.0,
        'critical',
        keywords=('sk-ant-',),
        env_name='ANTHROPIC_API_KEY',
    ),
    ValuePattern(
        _HUGGINGFACE_RE,
        'Hugging Face token',
        0.0,
        'critical',
        keywords=('hf_', 'api_org_'),
        env_name='HF_TOKEN',
    ),
    ValuePattern(
        _GROQ_RE,
        'Groq API key',
        0.0,
        'critical',
        keywords=('gsk_',),
        env_name='GROQ_API_KEY',
    ),
    ValuePattern(
        _ATLASSIAN_RE,
        'Atlassian API token',
        0.0,
        'critical',
        keywords=('ATATT3',),
        env_name='ATLASSIAN_API_TOKEN',
    ),
    ValuePattern(
        _DOCKERHUB_RE,
        'Docker Hub token',
        0.0,
        'critical',
        keywords=('dckr_',),
        env_name='DOCKERHUB_TOKEN',
    ),
    ValuePattern(
        _DIGITALOCEAN_RE,
        'DigitalOcean token',
        0.0,
        'critical',
        keywords=('doo_v1_', 'dop_v1_', 'dor_v1_'),
        env_name='DIGITALOCEAN_TOKEN',
    ),
    ValuePattern(
        _AZURE_AD_RE,
        'Azure AD client secret',
        0.0,
        'critical',
        keywords=('Q~',),
        env_name='AZURE_CLIENT_SECRET',
    ),
    ValuePattern(
        _AZURE_STORAGE_RE,
        'Azure storage key',
        0.0,
        'critical',
        keywords=('AccountKey=',),
        env_name='AZURE_STORAGE_KEY',
    ),
    ValuePattern(
        _VERCEL_RE,
        'Vercel token',
        0.0,
        'critical',
        keywords=('vcp_', 'vca_', 'vcr_', 'vci_', 'vck_'),
        env_name='VERCEL_TOKEN',
    ),
    ValuePattern(
        _CLOUDFLARE_RE,
        'Cloudflare API token',
        0.0,
        'critical',
        keywords=('cfut_', 'cfat_'),
        env_name='CLOUDFLARE_API_TOKEN',
    ),
    ValuePattern(
        _DATABRICKS_RE,
        'Databricks token',
        0.0,
        'critical',
        keywords=('dapi',),
        env_name='DATABRICKS_TOKEN',
    ),
    ValuePattern(
        _VAULT_RE,
        'Vault token',
        0.0,
        'critical',
        keywords=('hvs.', 'hvb.', 'hvr.'),
        env_name='VAULT_TOKEN',
    ),
    ValuePattern(
        _TERRAFORM_CLOUD_RE,
        'Terraform Cloud token',
        0.0,
        'critical',
        keywords=('.atlasv1.',),
        env_name='TFE_TOKEN',
    ),
    ValuePattern(
        _SLACK_WEBHOOK_RE,
        'Slack webhook URL',
        0.0,
        'high',
        keywords=('hooks.slack.com/',),
        env_name='SLACK_WEBHOOK_URL',
    ),
    ValuePattern(
        _DISCORD_WEBHOOK_RE,
        'Discord webhook URL',
        0.0,
        'high',
        keywords=('discord',),
        env_name='DISCORD_WEBHOOK_URL',
    ),
    ValuePattern(
        _TELEGRAM_RE,
        'Telegram bot token',
        0.0,
        'critical',
        keywords=(':AA',),
        env_name='TELEGRAM_BOT_TOKEN',
    ),
    ValuePattern(
        _SENDGRID_RE,
        'SendGrid API key',
        0.0,
        'critical',
        keywords=('SG.',),
        env_name='SENDGRID_API_KEY',
    ),
    ValuePattern(
        _TWILIO_RE,
        'Twilio API key',
        0.0,
        'critical',
        keywords=('SK', 'AC'),
        env_name='TWILIO_API_KEY',
    ),
    ValuePattern(
        _STRIPE_WEBHOOK_RE,
        'Stripe webhook secret',
        0.0,
        'critical',
        keywords=('whsec_',),
        env_name='STRIPE_WEBHOOK_SECRET',
    ),
    ValuePattern(
        _SQUARE_RE,
        'Square token',
        0.0,
        'critical',
        keywords=('sq0atp-', 'sq0csp-'),
        env_name='SQUARE_ACCESS_TOKEN',
    ),
    ValuePattern(
        _SQUARE_EAAA_RE,
        'Square access token',
        0.0,
        'critical',
        keywords=('EAAA',),
        env_name='SQUARE_ACCESS_TOKEN',
        # 'Bearer': the token is sent as Authorization: Bearer EAAA...
        context=('square', 'Square', 'SQUARE', 'Bearer', 'bearer', 'BEARER'),
    ),
    ValuePattern(
        _SHOPIFY_RE,
        'Shopify token',
        0.0,
        'critical',
        keywords=('shpat_', 'shpca_', 'shppa_', 'shpss_'),
        env_name='SHOPIFY_ACCESS_TOKEN',
    ),
    ValuePattern(
        _SENTRY_RE,
        'Sentry auth token',
        0.0,
        'critical',
        keywords=('sntryu_', 'sntrys_'),
        env_name='SENTRY_AUTH_TOKEN',
    ),
    ValuePattern(
        _NEW_RELIC_RE,
        'New Relic key',
        0.0,
        'critical',
        keywords=('NRAK-', 'NRII-', 'NRJS-'),
        env_name='NEW_RELIC_API_KEY',
    ),
    ValuePattern(
        _GRAFANA_RE,
        'Grafana token',
        0.0,
        'critical',
        keywords=('glsa_', 'glc_'),
        env_name='GRAFANA_TOKEN',
    ),
    ValuePattern(
        _POSTMAN_RE,
        'Postman API key',
        0.0,
        'critical',
        keywords=('PMAK-',),
        env_name='POSTMAN_API_KEY',
    ),
    ValuePattern(
        _NOTION_RE,
        'Notion token',
        0.0,
        'critical',
        keywords=('ntn_',),
        env_name='NOTION_TOKEN',
    ),
    ValuePattern(
        _GOOGLE_OAUTH_RE,
        'Google OAuth client secret',
        0.0,
        'critical',
        keywords=('GOCSPX-',),
        env_name='GOOGLE_CLIENT_SECRET',
    ),
    # Structural patterns — high severity
    ValuePattern(_JWT_RE, 'JWT token', 3.3, 'high', keywords=('eyJ',)),
    ValuePattern(_CONN_STRING_RE, 'connection string', 2.5, 'high', keywords=('://',)),
    ValuePattern(_STRIPE_TEST_RE, 'Stripe test key', 3.0, 'medium', keywords=('k_test_',)),
    # Heuristic patterns, medium/low severity (ungated: always run)
    ValuePattern(_HEX_RE, 'hex credential', 3.5, 'medium'),
    ValuePattern(_B64_RE, 'high-entropy string', 3.8, 'low'),
]


def _build_keyword_gate(patterns: list[ValuePattern]) -> re.Pattern[str]:
    """Compile one literal alternation of every keyword across *patterns*."""
    kws = sorted({kw for vp in patterns for kw in vp.keywords}, key=len, reverse=True)
    return re.compile('|'.join(re.escape(kw) for kw in kws))


_KEYWORD_GATE: re.Pattern[str] = _build_keyword_gate(VALUE_PATTERNS)
_UNGATED_PATTERNS: tuple[ValuePattern, ...] = tuple(vp for vp in VALUE_PATTERNS if not vp.keywords)
VALUE_PATTERN_ENV_NAMES: dict[str, str] = {
    vp.label: vp.env_name for vp in VALUE_PATTERNS if vp.env_name is not None
}

# ---------------------------------------------------------------------------
# Assignment detection — variable/key name on the left, value on the right
# #13: Fixed greedy capture for unquoted values.
# #21: Added XML attribute pattern.
# ---------------------------------------------------------------------------

# Standard assignment: VAR = "value" / VAR = 'value' / "key": "value"
# #13 fix: quoted values capture up to closing quote; unquoted values stop
# at whitespace or comment characters.
ASSIGNMENT_RE = re.compile(
    r"""
        ["']?                          # optional quote around key name
        (?P<var>[\w.\-]{1,128})        # variable or key name — bounded: no real
                                       # name is longer, and an unbounded + here
                                       # backtracks quadratically on a 4 KiB
                                       # unbroken word run (~280 ms per line)
        ["']?                          # optional closing quote around key name
        \s*(?::=|[:=])\s*              # assignment, dict colon, or Go := (M4)
        (?:
            (?P<q>["'`])               # opening quote or backtick
            (?P<val_q>(?:(?!(?P=q)).)+)  # value: everything up to matching quote
            (?P=q)                     # closing quote
        |
            `{0,3}                     # unclosed multiline or doubled backtick opening
            (?P<val_u>
                \$\{[A-Za-z_][A-Za-z0-9_]*\}   # complete ${POSIX_NAME}: keep the
                                               # closing brace so the safe-value
                                               # check sees a closed env ref —
                                               # ONLY the pure-name form; ${VAR:-x}
                                               # must keep arriving unclosed (the
                                               # fallback can be a real secret)
            |
                [^\s#;,\]}"'`][^\s#;,\]}"']*   # unquoted: keep internal backticks
            )
        )
    """,
    re.VERBOSE,
)

# #21 – XML attribute: <... key="Password" value="secret" ...>
# Supports both orderings: key/name before or after value.
_XML_KEY_FIRST = re.compile(
    r'<[^>]*?\b(?:key|name)\s*=\s*["\'](?P<xml_key>[^"\']+)["\']'
    r'[^>]*?\bvalue\s*=\s*["\'](?P<xml_val>[^"\']+)["\']',
    re.IGNORECASE,
)
_XML_VAL_FIRST = re.compile(
    r'<[^>]*?\bvalue\s*=\s*["\'](?P<xml_val>[^"\']+)["\']'
    r'[^>]*?\b(?:key|name)\s*=\s*["\'](?P<xml_key>[^"\']+)["\']',
    re.IGNORECASE,
)


def xml_attr_finditer(line: str) -> Iterator[tuple[str, str, tuple[int, int]]]:
    """Yield ``(xml_key, xml_val, val_span)`` from XML attribute matches in
    either order. ``val_span`` is the ``(start, end)`` of the value within
    *line*, used by the scanner's per-line span dedup (L2)."""
    # Hot-path guard: both patterns anchor on '<', so a line without it can never
    # match — skip the two regex passes on the overwhelming majority of lines.
    if '<' not in line:
        return
    seen = set()
    for pattern in (_XML_KEY_FIRST, _XML_VAL_FIRST):
        # Try one '<' per run of text without a '>': a later '<' of the same run
        # can only match where the first one does, and trying them all is cubic.
        pos = line.find('<')
        while pos >= 0:
            m = pattern.match(line, pos)
            if m is None:
                gt = line.find('>', pos)
                pos = line.find('<', gt) if gt >= 0 else -1
                continue
            pos = line.find('<', m.end())
            key, val = m.group('xml_key'), m.group('xml_val')
            if (key, val) not in seen:
                seen.add((key, val))
                yield key, val, m.span('xml_val')


# ---------------------------------------------------------------------------
# Inline suppression comment pattern (#3)
# ---------------------------------------------------------------------------
# The directive must immediately follow a comment opener (only whitespace
# between), so a bare prose/string mention of "credactor:ignore" no longer
# silences a real secret on the same line.  Openers cover every scanned
# language's comment syntax (#, //, /*, <!--); SQL `--` is intentionally
# excluded — no scanned file type uses it and it recurs in non-comment text.
SUPPRESS_RE = re.compile(r'(?:#|//|/\*|<!--)\s*credactor:\s*ignore', re.IGNORECASE)


# Key-scoped context check: a hex/base64 value whose OWN assignment key looks
# like a hash/digest/checksum/commit/integrity/revision field is a hash output,
# not a raw credential, so the quoted hex/Base64 value detectors skip it. S3: the
# widened name set stops --fix-all auto-rewriting commit SHAs, SRI integrity
# hashes, and checksums (which would silently corrupt code).
#
# SCAN-1: the terms are matched against the key bound to the matched value only
# (extracted by _HASH_KEY_RE), NOT line-global, so (a) a hash key on one part of
# a multi-assignment line cannot suppress an unrelated secret elsewhere, and (b)
# a credential keyword in the key (see _CRED_KEYWORDS) vetoes the suppression so
# api_key_rev / token_rev / private_key_rev / oauth_token_sri / api_key_commit
# still flag: the credential keyword takes precedence (matches the manual).
_HASH_CONTEXT_RE = re.compile(
    r'(?:_hash|_hashed|_digest|_checksum|_fingerprint|_hmac|sha\d+|sha|md5'
    r'|commit|integrity|checksum|digest|rev|revision|sri)$',
    re.IGNORECASE,
)

# Capture the assignment key immediately preceding a value's opening quote, i.e.
# the trailing `KEY :=/=/:` of the text before the value. Anchored at the end so
# it isolates the single key bound to THIS value on a multi-assignment line.
_HASH_KEY_RE = re.compile(
    r'["\']?(?P<key>[\w.\-]{1,128})["\']?\s*(?::=|[:=])\s*$',
)

# SCAN-1: credential keywords whose presence ANYWHERE in the key vetoes the
# hash-context suppression (the credential keyword takes precedence per the
# manual). These are plain substrings, unlike CRED_VAR_PATTERNS' \b-anchored
# alternatives, so a credential-keyed name with a hash-ish suffix such as
# api_key_rev / token_rev / private_key_rev / oauth_token_sri / api_key_commit /
# token_integrity is correctly NOT treated as a hash and flags again (as on
# origin/main). None of the genuine hash keys (commit/checksum/digest/integrity/
# md5/sha256/*_hash/git_rev) contains one of these, so they still suppress.
_CRED_KEYWORDS = (
    'api',
    'key',
    'token',
    'secret',
    'password',
    'passwd',
    'passphrase',
    'pwd',
    'auth',
    'cred',
    'oauth',
    'private',
    'bearer',
)


def _is_hash_context_at(line: str, value_start: int) -> bool:
    """True if the heuristic hex/Base64 value at ``value_start`` is keyed like a
    hash/digest/commit/integrity field (a hash output, not a raw credential).

    SCAN-1: the key is taken from the single assignment immediately preceding the
    value's opening quote, scoped to THIS value and not line-global, so a hash key
    elsewhere on a multi-assignment line cannot suppress an unrelated secret. A
    credential keyword anywhere in the key vetoes the suppression (the credential
    keyword takes precedence), so api_key_rev / token_rev / private_key_rev /
    oauth_token_sri / api_key_commit still flag as on origin/main."""
    key_match = _HASH_KEY_RE.search(line[:value_start])
    if key_match is None:
        return False
    key = key_match.group('key').lower()
    if any(kw in key for kw in _CRED_KEYWORDS):
        return False
    return bool(_HASH_CONTEXT_RE.search(key))


# How far back the key of a value is looked for: room for the longest key the
# key pattern takes (128), its quotes, the operator and some spacing. Looking
# back further cost time in proportion to the value's offset on the line.
_KEY_WINDOW = 256


def _hash_keyed(line: str, start: int) -> bool:
    """Whether the value starting at *start* on *line* is keyed like a hash,
    commit or revision field, by the scanner's own rule (a credential keyword
    in the key vetoes it)."""
    at = start - 1 if start and line[start - 1] in '"\'' else start
    lo = max(0, at - _KEY_WINDOW)
    return _is_hash_context_at(line[lo:at], at - lo)


# The two value detectors that look at a value's shape only (bare hex, or
# high-entropy Base64). The scanner applies the hash-field exemption to them
# alone: a value one of the other detectors recognises (a provider prefix, a
# JWT, a key header, a connection string) is a credential under any key.
_HEURISTIC_VALUE_LABELS = ('hex credential', 'high-entropy string')


def _known_format(value: str, line: str | None = None) -> bool:
    """Whether a detector other than the two shape heuristics recognises
    *value*, so no hash-like key can make it a hash output. A rule that needs
    context on the line counts only when *line* is given and holds it, as in
    the scanner."""
    gate_hit = _KEYWORD_GATE.search(value) is not None
    for vp in VALUE_PATTERNS:
        if vp.label in _HEURISTIC_VALUE_LABELS:
            continue
        if vp.keywords and (not gate_hit or not any(kw in value for kw in vp.keywords)):
            continue
        if vp.context and (line is None or not any(c in line for c in vp.context)):
            continue
        if vp.pattern.search(value):
            return True
    return False

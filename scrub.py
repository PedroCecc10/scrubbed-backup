"""Find and redact secrets in text. Pure functions, no file or git access.

Three kinds of secret are handled:
  1. token-shaped strings (cloud keys, API tokens, private key blocks, webhook URLs);
  2. NAME=value secrets: a random-looking value given to a name like API_KEY, client_secret, password;
  3. known values: every value read from a secret file (.env, *.pem, ...) that was left out of the
     copy, so a pasted copy of it elsewhere is redacted too.

The patterns start at word boundaries and use possessive quantifiers, so they stay fast on
large files (Python 3.11+).
"""
import collections
import json
import math
import re

REDACTED = '<redacted>'

# Files that are never copied. Their values are harvested and redacted wherever else they appear.
SECRET_FILE = re.compile(
    r'^\.env(?!\.(example|sample|template)$)'                 # .env, .env.local (not .env.example)
    r'|^\.[\w.-]*(token|secret|credential|password)'           # .npm-token, .secrets, ...
    r'|\.(pem|p12|pfx|key)$|^id_(rsa|ed25519|ecdsa)$|^\.netrc$'
    r'|^credentials[\w.-]*\.json$|-service-account\.json$', re.I)

# name -> (pattern, replacement)
PATTERNS = {
    'private key block': (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----', re.S),
                          REDACTED),
    'Stripe-style secret key': (re.compile(r'\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}+'), REDACTED),
    'GitHub token': (re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}+|github_pat_[A-Za-z0-9_]{30,}+)'), REDACTED),
    'Slack token': (re.compile(r'\bxox[abposr]-[A-Za-z0-9-]{10,}+'), REDACTED),
    'OpenAI/Anthropic-style key': (re.compile(r'\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{30,}+'), REDACTED),
    'AWS access key id': (re.compile(r'\bAKIA[0-9A-Z]{16}\b'), REDACTED),
    'Google API key': (re.compile(r'\bAIza[0-9A-Za-z_-]{35}'), REDACTED),
    'Bearer token': (re.compile(r'(Bearer\s++)[A-Za-z0-9._~+/=-]{30,}+'), r'\1' + REDACTED),
    'Slack webhook URL': (re.compile(r'(hooks\.slack\.com/services/)[A-Za-z0-9/]++'), r'\1' + REDACTED),
    'URL with password': (re.compile(r'(\b[a-z][a-z0-9+.-]*+://[^\s:/@]++:)[^\s@/<]{6,}+(@)'), r'\1' + REDACTED + r'\2'),
}

# NAME = "value", NAME: 'value', NAME=value (env style). The name must look like a credential.
ASSIGNED = re.compile(r'(?<![\w.])([A-Za-z_]\w*+)[\'"]?\s*+[:=]\s*+([\'"]?)([A-Za-z0-9_\-./+=]{16,}+)\2(?![\w\-./+=])')
CREDENTIAL_NAME = re.compile(r'(?i)(api[_-]?key|secret|token|password|passwd|client[_-]?secret|private[_-]?key)$')
PLACEHOLDER = re.compile(r'(?i)x{6,}|\*{3,}|replace|your[_-]|placeholder|redacted|example|dummy|changeme')


def entropy(s):
    counts = collections.Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def looks_random(value):
    """True for values like real keys, false for words, paths and placeholders."""
    mixed = any(ch.isdigit() for ch in value) or (value.lower() != value and value.upper() != value)
    return not PLACEHOLDER.search(value) and entropy(value) > 3.3 and mixed


def assigned_secrets(text):
    """(name, value) for every random-looking literal given to a credential-looking name."""
    return [(m.group(1), m.group(3)) for m in ASSIGNED.finditer(text)
            if CREDENTIAL_NAME.search(m.group(1)) and looks_random(m.group(3))]


def harvest_secret_file(text):
    """(name, value) pairs from a .env-style or JSON secret file. Short values are ignored."""
    pairs = []
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict):
        pairs = [(k, v) for k, v in data.items() if isinstance(v, str)]
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            m = re.match(r'(?:export\s+)?(\w+)\s*=\s*[\'"]?([^\'"\s]+)', line)
            if m:
                pairs.append((m.group(1), m.group(2)))
            elif '=' not in line:
                pairs.append(('contents', line))
    return [(k, v) for k, v in pairs if len(v) >= 12]


def values_pattern(values):
    """One regex matching any known secret value, longest first."""
    if not values:
        return None
    return re.compile('|'.join(map(re.escape, sorted(values, key=len, reverse=True))))


def scrub(text, known=None):
    """Text with every known value, token-shaped string and NAME=value secret replaced."""
    if known:
        text = known.sub(REDACTED, text)
    for rx, rep in PATTERNS.values():
        text = rx.sub(rep, text)
    for _, value in assigned_secrets(text):
        text = text.replace(value, REDACTED)
    return text


def leftovers(text, known=None):
    """Names of the secret kinds still present. Empty means clean."""
    hits = [name for name, (rx, _) in PATTERNS.items() if rx.search(text)]
    if known and known.search(text):
        hits.append('a known secret value')
    if assigned_secrets(text):
        hits.append('a NAME=value secret')
    return hits

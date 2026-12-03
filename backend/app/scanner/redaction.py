"""Redaction helpers for scanner observations.

Query secrets, URL userinfo, fragments, and non-HTTP payloads are removed before
an observation is stored. These helpers never log the original URL.
"""

import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_TOKEN_ALPHABET_RE = re.compile(r"^[A-Za-z0-9._~+/=-]+$")
_SAFE_ERROR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_NET_ERROR_RE = re.compile(r"(net::[A-Z0-9_]+|NS_ERROR_[A-Z0-9_]+)")

# Exact query names that commonly carry credentials, session ids, or personal data.
EXACT_SENSITIVE_QUERY_NAMES = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "session_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "session",
        "sessionid",
        "session_id",
        "phpsessid",
        "jsessionid",
        "sid",
        "jwt",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "cookie",
        "signature",
        "sig",
        "key",
        "code",
        "email",
        "phone",
        "ssn",
        "nonce",
        "credential",
        "credentials",
        "csrf",
        "csrf_token",
        "xsrf",
        "xsrf_token",
    }
)

_SENSITIVE_QUERY_NAME_RE = re.compile(
    r"(^|_)("
    r"token|secret|password|passwd|pwd|sessionid|session|credential|credentials|"
    r"apikey|api_key|authorization|authentication|auth|jwt|signature|sig|cookie|"
    r"csrf|xsrf|email|phone|ssn|nonce|bearer"
    r")($|_)"
)

_SENSITIVE_STORAGE_KEY_RE = re.compile(
    r"(^|[^a-z0-9])("
    r"password|passwd|pwd|secret|token|authorization|authentication|sessionid|session|"
    r"jwt|api[_-]?key|credential|cookie|private[_-]?key|ssn|email|phone|auth|bearer"
    r")([^a-z0-9]|$)",
    re.IGNORECASE,
)

EXACT_SENSITIVE_STORAGE_KEYS = frozenset(
    {
        "sid",
        "jwt",
        "auth",
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "cookie",
        "email",
        "phone",
        "ssn",
        "key",
    }
)

_MAX_URL_LENGTH = 2048
_OPAQUE_SCHEMES = frozenset({"data", "blob", "javascript", "file"})


def looks_like_secret_material(value: str) -> bool:
    """Return True when a string looks like a token rather than a short label."""
    compact = value.strip()
    if not compact:
        return False
    if _JWT_RE.match(compact):
        return True
    if len(compact) >= 48 and _TOKEN_ALPHABET_RE.fullmatch(compact):
        return True
    return False


def is_sensitive_query_name(name: str) -> bool:
    """Return True for parameter names that typically carry secrets or identifiers."""
    normalized = re.sub(r"[^a-z0-9_]+", "_", name.strip().lower()).strip("_")
    if not normalized:
        return False
    if normalized in EXACT_SENSITIVE_QUERY_NAMES:
        return True
    return _SENSITIVE_QUERY_NAME_RE.search(normalized) is not None


def is_sensitive_query_value(value: str) -> bool:
    """Return True for values that look like bearer tokens or JWTs."""
    stripped = value.strip()
    if not stripped:
        return False
    if _JWT_RE.match(stripped):
        return True
    if stripped.lower().startswith("bearer "):
        return True
    return looks_like_secret_material(stripped)


def is_sensitive_storage_key(key: str) -> bool:
    """Return True when a storage key name matches a sensitive-name pattern."""
    normalized = key.strip().lower()
    if normalized in EXACT_SENSITIVE_STORAGE_KEYS:
        return True
    return _SENSITIVE_STORAGE_KEY_RE.search(normalized) is not None


def classify_storage_key(key: object) -> tuple[str | None, str, str]:
    """Return display text, availability, and sensitivity for a storage key.

    The raw storage value is never accepted here. Long or token-like key names
    are replaced so a secret stuffed into the key is not retained.
    """
    if key == "":
        return "", "observed", "not_flagged"
    if not isinstance(key, str):
        return None, "unavailable", "unknown"
    if looks_like_secret_material(key) or len(key) > 128:
        return "[REDACTED_KEY]", "redacted", "redacted"
    if is_sensitive_storage_key(key):
        return key[:128], "observed", "sensitive"
    return key[:128], "observed", "not_flagged"


def sanitize_failure_reason(reason: object) -> str | None:
    """Keep a browser error code and drop any URL or token embedded in the text."""
    if not isinstance(reason, str):
        return None
    match = _NET_ERROR_RE.search(reason)
    if match:
        return match.group(1)[:120]
    return "request_failed"


def sanitize_error_name(value: object) -> str | None:
    """Accept a short browser error name and reject free-form exception text."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if _SAFE_ERROR_RE.fullmatch(cleaned):
        return cleaned
    return None


def redact_query(query: str) -> str:
    """Redact sensitive query pairs and cap ordinary values."""
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True, errors="replace")
    redacted: list[tuple[str, str]] = []
    for name, value in pairs:
        safe_name = name.replace("\r", "").replace("\n", "")[:128]
        if is_sensitive_query_name(safe_name) or is_sensitive_query_value(value):
            redacted.append((safe_name, "REDACTED"))
        else:
            redacted.append((safe_name, value[:256]))
    return urlencode(redacted, doseq=True)


def redact_url(raw_url: object) -> str | None:
    """Return a URL safe to store, or None when it cannot be represented safely."""
    if not isinstance(raw_url, str):
        return None
    candidate = raw_url.strip()
    if not candidate:
        return None
    prefix = candidate[:16].lower()
    for scheme in _OPAQUE_SCHEMES:
        if prefix.startswith(f"{scheme}:"):
            return f"{scheme}:[REDACTED]"
    if len(candidate) > 16384:
        candidate = candidate[:16384]

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme == "about":
        path = (parsed.path or "").lower()
        if path in {"blank", "srcdoc"}:
            return f"about:{path}"
        return "about:[REDACTED]"
    if scheme not in {"http", "https", ""}:
        if scheme and re.fullmatch(r"[a-z][a-z0-9+.-]{0,31}", scheme):
            return f"{scheme}:[REDACTED]"
        return None

    query = redact_query(parsed.query)
    if scheme in {"http", "https"}:
        hostname = parsed.hostname
        if not hostname:
            return None
        host = f"[{hostname}]" if ":" in hostname else hostname
        netloc = host
        if parsed.port and not (
            (scheme == "http" and parsed.port == 80) or (scheme == "https" and parsed.port == 443)
        ):
            netloc = f"{host}:{parsed.port}"
        rebuilt = urlunparse((scheme, netloc, parsed.path, "", query, ""))
        return rebuilt[:_MAX_URL_LENGTH]

    path = parsed.path or ""
    if not path and not query:
        return None
    relative = path
    if query:
        relative = f"{relative}?{query}"
    return relative[:_MAX_URL_LENGTH]


def hostname_from_url(redacted_url: str | None) -> str | None:
    """Extract a hostname from an already redacted http(s) URL."""
    if not redacted_url:
        return None
    parsed = urlparse(redacted_url)
    if parsed.scheme not in {"http", "https"}:
        return None
    host = parsed.hostname
    if not host:
        return None
    return host.lower().rstrip(".")

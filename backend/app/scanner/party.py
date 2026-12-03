"""First-party and third-party hostname comparison.

The comparison uses a short public-suffix list. Hosts with an unrecognized
suffix are not folded into a guessed registrable domain.
"""

import ipaddress
from typing import Literal

PartyType = Literal["first_party", "third_party", "unknown"]

# Limited multi-part suffixes. This is not a full Public Suffix List.
MULTI_PART_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "com.mx",
        "com.sg",
        "co.nz",
        "co.in",
        "co.za",
        "com.tr",
        "co.kr",
    }
)

SINGLE_PART_SUFFIXES = frozenset(
    {
        "com",
        "org",
        "net",
        "edu",
        "gov",
        "io",
        "ai",
        "app",
        "dev",
        "info",
        "biz",
        "me",
        "us",
        "uk",
        "de",
        "fr",
        "ca",
        "au",
        "jp",
        "br",
        "in",
        "ru",
        "nl",
        "se",
        "no",
        "fi",
        "es",
        "it",
        "ch",
        "pl",
        "eu",
        "tv",
        "cc",
        "xyz",
        "online",
        "site",
        "tech",
        "cloud",
        "page",
    }
)


def normalize_hostname(value: object) -> str | None:
    """Lowercase a hostname or IP and strip a single leading-dot cookie prefix."""
    if not isinstance(value, str):
        return None
    host = value.strip().lower().rstrip(".")
    while host.startswith("."):
        host = host[1:]
    if not host or any(char.isspace() for char in host):
        return None
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if host.count(":") == 1:
        name, _, port = host.partition(":")
        if port.isdigit():
            host = name
    if not host or len(host) > 253:
        return None
    if any(not (char.isalnum() or char in ".-") for char in host):
        return None
    return host


def site_key(hostname: str) -> str:
    """Return a conservative site key, or the full host when the suffix is unknown."""
    host = normalize_hostname(hostname)
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = [label for label in host.split(".") if label]
    if len(labels) < 2:
        return host
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    if labels[-1] in SINGLE_PART_SUFFIXES:
        return ".".join(labels[-2:])
    return host


def classify_party(resource_host: object, target_host: object) -> PartyType:
    """Classify a resource host against the scanned site without guessing vendors."""
    resource = normalize_hostname(resource_host)
    target = normalize_hostname(target_host)
    if not resource or not target:
        return "unknown"
    if resource == target:
        return "first_party"
    resource_key = site_key(resource)
    target_key = site_key(target)
    if resource_key and resource_key == target_key:
        return "first_party"
    if resource.endswith("." + target) or target.endswith("." + resource):
        return "first_party"
    return "third_party"

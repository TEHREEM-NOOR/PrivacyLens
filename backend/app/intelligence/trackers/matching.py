"""Exact and explicit-subdomain matching for the tracker seed.

This module does not implement a public-suffix parser. The project has no
public-suffix dependency. A host matches a dataset domain only by normalized
equality, or by an explicit ``match_subdomains`` rule on that entry.
``example-tracker.com`` does not match ``tracker.com``.
"""

import ipaddress
from dataclasses import dataclass
from typing import Literal

from app.intelligence.trackers.dataset import TrackerDataset, TrackerDatasetEntry
from app.scanner.party import normalize_hostname

MatchKind = Literal["exact_domain", "explicit_subdomain"]


@dataclass(frozen=True)
class DomainMatch:
    """A deterministic dataset hit. Absence of a match is not a DomainMatch."""

    entry: TrackerDatasetEntry
    normalized_hostname: str
    match_kind: MatchKind


class DomainMatcher:
    """Match normalized hosts against one dataset."""

    def __init__(self, dataset: TrackerDataset) -> None:
        self.dataset = dataset
        exact: dict[str, TrackerDatasetEntry] = {}
        subdomain_rules: list[tuple[str, TrackerDatasetEntry]] = []
        for entry in dataset.entries:
            domain = normalize_hostname(entry.domain)
            if domain is None or domain != entry.domain or _is_ip(domain):
                raise ValueError(f"Dataset domain is not a normalized hostname: {entry.domain}")
            if domain in exact:
                raise ValueError(f"Duplicate dataset domain: {domain}")
            if not entry.evidence_source.startswith("https://"):
                raise ValueError(f"Dataset source must be an https URL: {entry.domain}")
            exact[domain] = entry
            if entry.match_subdomains:
                subdomain_rules.append((domain, entry))
        subdomain_rules.sort(key=lambda item: len(item[0]), reverse=True)
        self._exact = exact
        self._subdomain_rules = tuple(subdomain_rules)

    def match(self, hostname: object) -> DomainMatch | None:
        """Return the dataset hit, or None when the host is usable but unlisted.

        ``None`` with a normalized host means unknown. Callers that cannot
        normalize the input treat it as not assessed before calling this method.
        IP addresses return None and are reported as unknown by the assessor.
        """
        host = normalize_hostname(hostname)
        if host is None or _is_ip(host):
            return None
        exact = self._exact.get(host)
        if exact is not None:
            return DomainMatch(entry=exact, normalized_hostname=host, match_kind="exact_domain")
        for domain, entry in self._subdomain_rules:
            if host.endswith("." + domain):
                return DomainMatch(
                    entry=entry,
                    normalized_hostname=host,
                    match_kind="explicit_subdomain",
                )
        return None


def hostname_assessment_input(hostname: object) -> tuple[str | None, str]:
    """Return ``(normalized_host, reason)``.

    ``reason`` is ``ok``, ``ip_address``, or ``invalid_hostname``.
    """
    host = normalize_hostname(hostname)
    if host is None:
        return None, "invalid_hostname"
    if _is_ip(host):
        return host, "ip_address"
    return host, "ok"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True

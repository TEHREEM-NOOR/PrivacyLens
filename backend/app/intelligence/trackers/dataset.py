"""Original PRIVACYLENS tracker seed.

This list is not a copy of EasyList, EasyPrivacy, Disconnect, or DuckDuckGo
Tracker Radar. Those projects have their own licenses and are not redistributed
here. Each row cites a public vendor page for the hostname and the service
description. Provider names are the product names on those pages. Parent-company
ownership is not inferred beyond that.

Subdomains match only when ``match_subdomains`` is true for that row.
"""

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Classification = Literal["known_tracker", "known_provider"]
Reliability = Literal["high", "medium", "low"]
Category = Literal[
    "analytics",
    "advertising",
    "social_media",
    "fingerprinting",
    "session_replay",
    "customer_engagement",
    "content_delivery",
    "functional",
]

DATASET_VERSION = "2026.12.03"
DATASET_UPDATED_AT = datetime(2026, 12, 3, tzinfo=timezone.utc)

DATASET_LICENSE_NOTE = (
    "Original PRIVACYLENS seed dataset, version 2026.12.03. "
    "Entries are short paraphrases of public vendor documentation with source URLs. "
    "No third-party blocklist is copied. "
    "A match names a documented service. It does not prove personal-data transmission, "
    "malicious behavior, or that an unlisted domain is safe."
)


class TrackerDatasetEntry(BaseModel):
    """One cited domain rule. Fields align with the existing ``tracker_domains`` columns."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    domain: str
    provider_name: str = Field(min_length=2, max_length=255)
    category: Category
    classification: Classification
    known_purpose: str = Field(min_length=12, max_length=1000)
    match_subdomains: bool
    evidence_source: str = Field(min_length=12, max_length=255)
    source_reliability: Reliability
    related_domains: tuple[str, ...] = ()

    def registry_fields(self) -> dict[str, object]:
        """Return values that fit the existing TrackerDomain columns. Does not insert a row."""
        return {
            "domain": self.domain,
            "company": self.provider_name,
            "category": self.category,
            "known_purpose": self.known_purpose,
            "related_domains": list(self.related_domains),
            "evidence_source": self.evidence_source,
            "source_reliability": self.source_reliability,
            "last_verified_at": DATASET_UPDATED_AT,
        }


class TrackerDataset(BaseModel):
    """Versioned, immutable seed list used by the matcher."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str
    updated_at: datetime
    license_note: str
    entries: tuple[TrackerDatasetEntry, ...]


def _entry(
    domain: str,
    *,
    provider_name: str,
    category: Category,
    classification: Classification,
    known_purpose: str,
    match_subdomains: bool,
    evidence_source: str,
) -> TrackerDatasetEntry:
    return TrackerDatasetEntry(
        domain=domain,
        provider_name=provider_name,
        category=category,
        classification=classification,
        known_purpose=known_purpose,
        match_subdomains=match_subdomains,
        evidence_source=evidence_source,
        source_reliability="high",
    )


DEFAULT_ENTRIES: tuple[TrackerDatasetEntry, ...] = (
    _entry(
        "google-analytics.com",
        provider_name="Google Analytics",
        category="analytics",
        classification="known_tracker",
        known_purpose=(
            "Google documents Google Analytics as a site measurement product and "
            "serves collection endpoints on google-analytics.com. Subdomains are "
            "included by an explicit rule for those collection hosts."
        ),
        match_subdomains=True,
        evidence_source="https://developers.google.com/analytics/devguides/collection/ga4",
    ),
    _entry(
        "googletagmanager.com",
        provider_name="Google Tag Manager",
        category="functional",
        classification="known_provider",
        known_purpose=(
            "Google documents Tag Manager as a tag management system and serves the "
            "container script from googletagmanager.com. This is a known provider, "
            "not an advertising-tracker verdict. Subdomains are an explicit rule."
        ),
        match_subdomains=True,
        evidence_source="https://developers.google.com/tag-platform/tag-manager",
    ),
    _entry(
        "doubleclick.net",
        provider_name="Google advertising",
        category="advertising",
        classification="known_tracker",
        known_purpose=(
            "Google's advertising-technologies documentation describes DoubleClick "
            "advertising cookies and ad serving on doubleclick.net. Subdomains are "
            "included by an explicit rule for those ad hosts."
        ),
        match_subdomains=True,
        evidence_source="https://policies.google.com/technologies/ads",
    ),
    _entry(
        "connect.facebook.net",
        provider_name="Meta Pixel",
        category="advertising",
        classification="known_tracker",
        known_purpose=(
            "Meta's Pixel getting-started guide loads the pixel script from "
            "connect.facebook.net. Only this exact host is listed."
        ),
        match_subdomains=False,
        evidence_source="https://developers.facebook.com/docs/meta-pixel/get-started",
    ),
    _entry(
        "hotjar.com",
        provider_name="Hotjar",
        category="session_replay",
        classification="known_tracker",
        known_purpose=(
            "Hotjar's privacy policy describes heatmaps, session recordings, and "
            "feedback tools. Subdomains are included by an explicit rule because "
            "Hotjar serves its script from static.hotjar.com."
        ),
        match_subdomains=True,
        evidence_source="https://www.hotjar.com/privacy/",
    ),
    _entry(
        "www.clarity.ms",
        provider_name="Microsoft Clarity",
        category="session_replay",
        classification="known_tracker",
        known_purpose=(
            "Microsoft's Clarity setup documentation installs the behavioral "
            "analytics tag from www.clarity.ms. Only that exact host is listed."
        ),
        match_subdomains=False,
        evidence_source="https://learn.microsoft.com/en-us/clarity/setup-and-installation/clarity-setup",
    ),
    _entry(
        "plausible.io",
        provider_name="Plausible",
        category="analytics",
        classification="known_tracker",
        known_purpose=(
            "Plausible's script documentation describes a website analytics script "
            "served from plausible.io. Subdomains are not included."
        ),
        match_subdomains=False,
        evidence_source="https://plausible.io/docs/script",
    ),
    _entry(
        "cdnjs.cloudflare.com",
        provider_name="cdnjs",
        category="content_delivery",
        classification="known_provider",
        known_purpose=(
            "The cdnjs about page describes a free CDN for JavaScript libraries. "
            "This entry is a known content-delivery provider, not a tracker. "
            "Only this exact host is listed."
        ),
        match_subdomains=False,
        evidence_source="https://cdnjs.com/about",
    ),
    _entry(
        "cdn.jsdelivr.net",
        provider_name="jsDelivr",
        category="content_delivery",
        classification="known_provider",
        known_purpose=(
            "jsDelivr describes a free CDN for open-source files. Only "
            "cdn.jsdelivr.net is listed, so other jsdelivr.net hosts stay unmatched."
        ),
        match_subdomains=False,
        evidence_source="https://www.jsdelivr.com/",
    ),
)


DEFAULT_DATASET = TrackerDataset(
    version=DATASET_VERSION,
    updated_at=DATASET_UPDATED_AT,
    license_note=DATASET_LICENSE_NOTE,
    entries=DEFAULT_ENTRIES,
)

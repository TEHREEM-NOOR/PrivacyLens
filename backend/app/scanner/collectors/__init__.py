"""Website data collectors used by the controlled scanner (M2-T02)."""

from app.scanner.collectors.cookies import CookieCollector
from app.scanner.collectors.lifecycle import CompositeScanHooks, WebsiteDataCollectionHooks
from app.scanner.collectors.limits import CollectionLimits
from app.scanner.collectors.network import NetworkCollector
from app.scanner.collectors.resources import ResourceCollector
from app.scanner.collectors.storage import STORAGE_PROBE_JAVASCRIPT, StorageCollector

__all__ = [
    "STORAGE_PROBE_JAVASCRIPT",
    "CollectionLimits",
    "CompositeScanHooks",
    "CookieCollector",
    "NetworkCollector",
    "ResourceCollector",
    "StorageCollector",
    "WebsiteDataCollectionHooks",
]

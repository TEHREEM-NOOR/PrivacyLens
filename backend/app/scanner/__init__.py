"""Website scanner package (M2-T01 foundation and M2-T02 collectors).

Exports are loaded on first use so importing a submodule such as ``party`` does
not pull the scanner engine while the tracker matcher is still initializing.
"""

import importlib

_EXPORTS = {
    "BlockedRequestRecord": ("app.scanner.context", "BlockedRequestRecord"),
    "BlockedTargetError": ("app.scanner.exceptions", "BlockedTargetError"),
    "CollectionLimits": ("app.scanner.collectors", "CollectionLimits"),
    "ControlledWebsiteScanner": ("app.scanner.base", "ControlledWebsiteScanner"),
    "CookieCollector": ("app.scanner.collectors", "CookieCollector"),
    "CookieObservation": ("app.scanner.observations", "CookieObservation"),
    "ExternalResourceObservation": ("app.scanner.observations", "ExternalResourceObservation"),
    "InvalidTargetURLError": ("app.scanner.exceptions", "InvalidTargetURLError"),
    "NetworkCollector": ("app.scanner.collectors", "NetworkCollector"),
    "NetworkRequestObservation": ("app.scanner.observations", "NetworkRequestObservation"),
    "NoOpScanHooks": ("app.scanner.hooks", "NoOpScanHooks"),
    "PlaywrightBrowserManager": ("app.scanner.browser_manager", "PlaywrightBrowserManager"),
    "ResourceCollector": ("app.scanner.collectors", "ResourceCollector"),
    "ResourceLimitExceededError": ("app.scanner.exceptions", "ResourceLimitExceededError"),
    "ScanConfig": ("app.scanner.config", "ScanConfig"),
    "ScanContext": ("app.scanner.context", "ScanContext"),
    "ScanExecutionResult": ("app.scanner.base", "ScanExecutionResult"),
    "ScanLifecycleHooks": ("app.scanner.hooks", "ScanLifecycleHooks"),
    "ScanTimeoutError": ("app.scanner.exceptions", "ScanTimeoutError"),
    "ScannerError": ("app.scanner.exceptions", "ScannerError"),
    "StorageCollector": ("app.scanner.collectors", "StorageCollector"),
    "StorageObservation": ("app.scanner.observations", "StorageObservation"),
    "URLSecurityValidator": ("app.scanner.url_security", "URLSecurityValidator"),
    "ValidatedTarget": ("app.scanner.url_security", "ValidatedTarget"),
    "WebsiteCollectionResult": ("app.scanner.observations", "WebsiteCollectionResult"),
    "WebsiteDataCollectionHooks": ("app.scanner.collectors", "WebsiteDataCollectionHooks"),
}

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attribute = target
    value = getattr(importlib.import_module(module_name), attribute)
    globals()[name] = value
    return value

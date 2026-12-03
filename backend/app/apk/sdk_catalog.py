"""Small, source-documented Android SDK signature catalog.

A prefix is a DEX class-descriptor prefix copied from the vendor's own
documentation or source tree. Matching means classes with that prefix are
present. It does not mean the SDK ran or that anyone received personal data.

This is not a copy of a public tracker blocklist, and it is not the Android
permission catalog.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import combinations

SDK_CATALOG_VERSION = "2026.12.03"
SDK_CATALOG_UPDATED_ON = "2026-12-03"

_SDK_ID = re.compile(r"[a-z][a-z0-9_]{2,63}")
_PREFIX_PART = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CATEGORIES = frozenset(
    {
        "advertising",
        "analytics",
        "crash_reporting",
        "attribution",
        "social",
        "messaging",
    }
)
_BROAD_SECOND_SEGMENTS = frozenset(
    {
        "google",
        "android",
        "facebook",
        "amazon",
        "apache",
        "example",
        "test",
        "internal",
        "common",
        "support",
        "gms",
        "ads",
    }
)


@dataclass(frozen=True)
class SdkCatalogEntry:
    """One third-party SDK and the class-descriptor prefixes that identify it."""

    sdk_id: str
    display_name: str
    vendor: str
    category: str
    prefixes: tuple[str, ...]
    documentation_url: str
    signature_note: str
    catalog_version: str = SDK_CATALOG_VERSION

    def __post_init__(self) -> None:
        if _SDK_ID.fullmatch(self.sdk_id) is None:
            raise ValueError(f"SDK id is not stable: {self.sdk_id}")
        if self.category not in _CATEGORIES:
            raise ValueError(f"SDK category is not one of the catalog categories: {self.category}")
        if not self.display_name.strip() or not self.vendor.strip() or not self.signature_note.strip():
            raise ValueError("SDK catalog text is blank.")
        if len(self.signature_note) > 500 or len(self.display_name) > 120:
            raise ValueError("SDK catalog text is too long.")
        if not self.documentation_url.startswith("https://") or " " in self.documentation_url:
            raise ValueError("SDK documentation URL must be an https URL.")
        if not self.prefixes:
            raise ValueError("An SDK entry needs at least one prefix.")
        for prefix in self.prefixes:
            validate_class_prefix(prefix)
        if len(set(self.prefixes)) != len(self.prefixes):
            raise ValueError("SDK prefixes are repeated.")
        if self.catalog_version != SDK_CATALOG_VERSION:
            raise ValueError("SDK entry catalog version does not match the catalog.")


@dataclass(frozen=True)
class SdkCatalog:
    """Exact prefix lookup. Unknown packages stay unknown."""

    version: str
    updated_on: str
    source_note: str
    entries: tuple[SdkCatalogEntry, ...]

    def __post_init__(self) -> None:
        if self.version != SDK_CATALOG_VERSION:
            raise ValueError("SDK catalog version does not match the module version.")
        ids = [entry.sdk_id for entry in self.entries]
        if len(ids) != len(set(ids)):
            raise ValueError("SDK catalog ids are not unique.")
        prefixes = [prefix for entry in self.entries for prefix in entry.prefixes]
        if len(prefixes) != len(set(prefixes)):
            raise ValueError("SDK catalog prefixes are not unique.")
        for left, right in combinations(prefixes, 2):
            if left.startswith(right) or right.startswith(left):
                raise ValueError("SDK catalog prefixes overlap.")
        object.__setattr__(self, "_by_id", {entry.sdk_id: entry for entry in self.entries})

    def get(self, sdk_id: str) -> SdkCatalogEntry | None:
        return self._by_id.get(sdk_id)


def validate_class_prefix(prefix: str) -> None:
    """Reject fragments that would match unrelated packages.

    A prefix is a DEX descriptor such as ``Lcom/example/sdk/``. It must end at
    a package boundary. Two-segment prefixes are accepted only when the last
    segment is specific. ``Lcom/google/`` and ``Lcom/facebook/`` are rejected.
    """
    if not isinstance(prefix, str) or not prefix.startswith("L") or not prefix.endswith("/"):
        raise ValueError(f"SDK prefix must be an L.../ descriptor prefix: {prefix!r}")
    if any(character in prefix for character in "*?[] \t\n\\"):
        raise ValueError(f"SDK prefix contains a wildcard or space: {prefix!r}")
    parts = prefix[1:-1].split("/")
    if len(parts) < 2 or len(prefix) < 11:
        raise ValueError(f"SDK prefix is too short: {prefix!r}")
    if any(_PREFIX_PART.fullmatch(part) is None for part in parts):
        raise ValueError(f"SDK prefix has a segment that is not a package name: {prefix!r}")
    if len(parts) == 2 and (len(parts[1]) < 6 or parts[1].lower() in _BROAD_SECOND_SEGMENTS):
        raise ValueError(f"SDK prefix is too broad: {prefix!r}")


def _entry(
    sdk_id: str,
    display_name: str,
    vendor: str,
    category: str,
    prefixes: tuple[str, ...],
    documentation_url: str,
    signature_note: str,
) -> SdkCatalogEntry:
    return SdkCatalogEntry(
        sdk_id=sdk_id,
        display_name=display_name,
        vendor=vendor,
        category=category,
        prefixes=prefixes,
        documentation_url=documentation_url,
        signature_note=signature_note,
    )


_ENTRIES: tuple[SdkCatalogEntry, ...] = (
    _entry(
        "google_mobile_ads",
        "Google Mobile Ads",
        "Google",
        "advertising",
        ("Lcom/google/android/gms/ads/",),
        "https://developers.google.com/android/reference/com/google/android/gms/ads/MobileAds",
        "Prefix of com.google.android.gms.ads.MobileAds in the Google Mobile Ads SDK reference. ERROR_DOMAIN on that page is com.google.android.gms.ads.",
    ),
    _entry(
        "firebase_analytics",
        "Firebase Analytics",
        "Google",
        "analytics",
        ("Lcom/google/firebase/analytics/",),
        "https://firebase.google.com/docs/reference/android/com/google/firebase/analytics/FirebaseAnalytics",
        "Prefix of com.google.firebase.analytics.FirebaseAnalytics in the Firebase Android reference.",
    ),
    _entry(
        "firebase_crashlytics",
        "Firebase Crashlytics",
        "Google",
        "crash_reporting",
        ("Lcom/google/firebase/crashlytics/",),
        "https://firebase.google.com/docs/reference/android/com/google/firebase/crashlytics/FirebaseCrashlytics",
        "Prefix of com.google.firebase.crashlytics.FirebaseCrashlytics in the Firebase Android reference.",
    ),
    _entry(
        "adjust",
        "Adjust SDK",
        "Adjust",
        "attribution",
        ("Lcom/adjust/sdk/",),
        "https://github.com/adjust/android_sdk/blob/master/Adjust/sdk-core/src/main/java/com/adjust/sdk/Adjust.java",
        "The Adjust Android SDK repository places the Adjust class in the com.adjust.sdk package.",
    ),
    _entry(
        "appsflyer",
        "AppsFlyer SDK",
        "AppsFlyer",
        "attribution",
        ("Lcom/appsflyer/",),
        "https://github.com/AppsFlyerSDK/appsflyer-android-app/blob/master/app/src/main/java/com/appsflyer/androidsampleapp/AFApplication.java",
        "The AppsFlyer Android sample imports com.appsflyer.AppsFlyerLib. The prefix stops at that package boundary.",
    ),
    _entry(
        "facebook_app_events",
        "Facebook App Events",
        "Meta",
        "social",
        ("Lcom/facebook/appevents/",),
        "https://github.com/facebook/facebook-android-sdk/blob/main/facebook-core/src/main/java/com/facebook/appevents/AppEventsConstants.kt",
        "The Facebook Android SDK keeps App Events types in com.facebook.appevents. The broader com.facebook package is not a signature.",
    ),
    _entry(
        "mixpanel_android",
        "Mixpanel Android",
        "Mixpanel",
        "analytics",
        ("Lcom/mixpanel/android/",),
        "https://github.com/mixpanel/mixpanel-android/blob/master/src/main/java/com/mixpanel/android/mpmetrics/MixpanelAPI.java",
        "The Mixpanel Android class MixpanelAPI is declared under com.mixpanel.android.",
    ),
    _entry(
        "sentry_android",
        "Sentry",
        "Sentry",
        "crash_reporting",
        ("Lio/sentry/",),
        "https://docs.sentry.io/platforms/android/",
        "The Sentry Android documentation imports io.sentry.Sentry and uses manifest keys under io.sentry.",
    ),
    _entry(
        "bugsnag_android",
        "BugSnag Android",
        "BugSnag",
        "crash_reporting",
        ("Lcom/bugsnag/android/",),
        "https://docs.bugsnag.com/platforms/android/",
        "The BugSnag Android guide uses the manifest key com.bugsnag.android.API_KEY and the Bugsnag class in that package.",
    ),
    _entry(
        "onesignal",
        "OneSignal",
        "OneSignal",
        "messaging",
        ("Lcom/onesignal/",),
        "https://github.com/OneSignal/OneSignal-Android-SDK/blob/main/MIGRATION_GUIDE.md",
        "The OneSignal Android migration guide imports com.onesignal.OneSignal. The library namespace is com.onesignal.",
    ),
)


ANDROID_SDK_CATALOG = SdkCatalog(
    version=SDK_CATALOG_VERSION,
    updated_on=SDK_CATALOG_UPDATED_ON,
    source_note=(
        "Each prefix is the package of a class or manifest key named by that "
        "vendor's documentation or source tree. The catalog is a short selection, "
        "not a complete list of third-party SDKs. A missing prefix stays unknown."
    ),
    entries=_ENTRIES,
)

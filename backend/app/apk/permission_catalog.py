"""In-repository Android permission catalog for M4-T04.

Descriptions and protection levels are short paraphrases of the Android
Developers permission reference and the permissions overview. They are not a
copy of that reference, and they are not a statement that an app was granted
the permission or used it.

A name that is not in this catalog stays unknown. Nothing here classifies an
unlisted permission as safe or dangerous.
"""

from __future__ import annotations

from dataclasses import dataclass

CATALOG_VERSION = "2026.12.03"
CATALOG_UPDATED_ON = "2026-12-03"
PERMISSION_REFERENCE = "https://developer.android.com/reference/android/Manifest.permission"
PERMISSION_OVERVIEW = "https://developer.android.com/guide/topics/permissions/overview"

_PROTECTION_LEVELS = frozenset({"normal", "dangerous", "signature", "appop"})
_CATEGORIES = frozenset(
    {
        "location",
        "camera",
        "microphone",
        "contacts",
        "calendar",
        "phone",
        "sms",
        "storage",
        "network",
        "bluetooth",
        "notifications",
        "sensors",
    }
)


def _reference(constant: str) -> str:
    return f"{PERMISSION_REFERENCE}#{constant}"


@dataclass(frozen=True)
class PermissionCatalogEntry:
    """One cited platform permission. Optional fields stay None when unset."""

    name: str
    description: str
    category: str
    protection_level: str | None = None
    privacy_relevance: str | None = None
    documentation_reference: str | None = None
    protection_level_reference: str | None = None

    def __post_init__(self) -> None:
        if not self.name or self.name != self.name.strip():
            raise ValueError("Catalog permission names must be exact non-blank strings.")
        if not self.description.strip():
            raise ValueError(f"Catalog entry {self.name} needs a description.")
        if self.category not in _CATEGORIES:
            raise ValueError(f"Catalog entry {self.name} has an unsupported category.")
        if self.protection_level is not None and self.protection_level not in _PROTECTION_LEVELS:
            raise ValueError(f"Catalog entry {self.name} has an unsupported protection level.")


@dataclass(frozen=True)
class PermissionCatalog:
    """Exact-name lookup. Matching does not trim or change case."""

    version: str
    updated_on: str
    source_note: str
    entries: tuple[PermissionCatalogEntry, ...]

    def __post_init__(self) -> None:
        names = [entry.name for entry in self.entries]
        if len(names) != len(set(names)):
            raise ValueError("The permission catalog contains a duplicate name.")
        object.__setattr__(self, "_by_name", {entry.name: entry for entry in self.entries})

    def get(self, name: str) -> PermissionCatalogEntry | None:
        return self._by_name.get(name)

    def categories(self) -> tuple[str, ...]:
        return tuple(sorted({entry.category for entry in self.entries}))


def _entry(
    constant: str,
    description: str,
    category: str,
    protection_level: str,
    privacy_relevance: str,
    *,
    protection_level_reference: str | None = None,
) -> PermissionCatalogEntry:
    return PermissionCatalogEntry(
        name=f"android.permission.{constant}",
        description=description,
        category=category,
        protection_level=protection_level,
        privacy_relevance=privacy_relevance,
        documentation_reference=_reference(constant),
        protection_level_reference=protection_level_reference or _reference(constant),
    )


# Protection levels below were read from the Android Developers reference on
# 2026-12-03, except CAMERA. That constant's converted reference text omitted
# the protection-level line. The permissions overview assigns the dangerous
# protection level to runtime permissions and names camera access as that kind
# of access, so CAMERA cites the overview for the level.
_ENTRIES: tuple[PermissionCatalogEntry, ...] = (
    _entry(
        "ACCESS_COARSE_LOCATION",
        "Allows an app to access approximate location.",
        "location",
        "dangerous",
        "Names approximate location. A declaration is not a location reading.",
    ),
    _entry(
        "ACCESS_FINE_LOCATION",
        "Allows an app to access precise location.",
        "location",
        "dangerous",
        "Names precise location. A declaration is not a location reading.",
    ),
    _entry(
        "ACCESS_BACKGROUND_LOCATION",
        "Allows an app to access location in the background. Android also requires a foreground location permission before this adds background access.",
        "location",
        "dangerous",
        "Names background location. A declaration is not a background location reading.",
    ),
    _entry(
        "CAMERA",
        "Required to access the camera device.",
        "camera",
        "dangerous",
        "Names camera access. A declaration is not a captured image or an active camera.",
        protection_level_reference=PERMISSION_OVERVIEW,
    ),
    _entry(
        "RECORD_AUDIO",
        "Allows an application to record audio.",
        "microphone",
        "dangerous",
        "Names audio recording. A declaration is not a recording.",
    ),
    _entry(
        "READ_CONTACTS",
        "Allows an application to read the user's contacts.",
        "contacts",
        "dangerous",
        "Names contact data. A declaration is not contact data collected from a device.",
    ),
    _entry(
        "WRITE_CONTACTS",
        "Allows an application to write the user's contacts.",
        "contacts",
        "dangerous",
        "Names the ability to change contacts. A declaration is not a contact write.",
    ),
    _entry(
        "READ_CALENDAR",
        "Allows an application to read the user's calendar data.",
        "calendar",
        "dangerous",
        "Names calendar data. A declaration is not calendar data collected from a device.",
    ),
    _entry(
        "WRITE_CALENDAR",
        "Allows an application to write the user's calendar data.",
        "calendar",
        "dangerous",
        "Names the ability to change calendar data. A declaration is not a calendar write.",
    ),
    _entry(
        "READ_PHONE_STATE",
        "Allows read-only access to phone state, including cellular network information, ongoing-call status, and registered phone accounts.",
        "phone",
        "dangerous",
        "Names phone-state data. A declaration is not a reading of the device phone state.",
    ),
    _entry(
        "READ_PHONE_NUMBERS",
        "Allows read access to the device phone numbers.",
        "phone",
        "dangerous",
        "Names device phone numbers. A declaration is not those numbers.",
    ),
    _entry(
        "READ_CALL_LOG",
        "Allows an application to read the user's call log.",
        "phone",
        "dangerous",
        "Names the call log. A declaration is not call-log data.",
    ),
    _entry(
        "SEND_SMS",
        "Allows an application to send SMS messages.",
        "sms",
        "dangerous",
        "Names sending SMS. A declaration is not a sent message.",
    ),
    _entry(
        "RECEIVE_SMS",
        "Allows an application to receive SMS messages.",
        "sms",
        "dangerous",
        "Names receiving SMS. A declaration is not a received message.",
    ),
    _entry(
        "READ_SMS",
        "Allows an application to read SMS messages.",
        "sms",
        "dangerous",
        "Names SMS contents. A declaration is not message contents.",
    ),
    _entry(
        "READ_EXTERNAL_STORAGE",
        "Allows an application to read from external storage. On newer platform versions this is limited or replaced by the media permissions.",
        "storage",
        "dangerous",
        "Names shared-storage reads. A declaration is not a file that was read.",
    ),
    _entry(
        "WRITE_EXTERNAL_STORAGE",
        "Allows an application to write to external storage. Android documents that this has no effect when the app targets Android 11 or higher.",
        "storage",
        "dangerous",
        "Names shared-storage writes. A declaration is not a file that was written.",
    ),
    _entry(
        "READ_MEDIA_IMAGES",
        "Allows an application to read image files from external storage.",
        "storage",
        "dangerous",
        "Names image files in shared storage. A declaration is not an image that was opened.",
    ),
    _entry(
        "READ_MEDIA_VIDEO",
        "Allows an application to read video files from external storage.",
        "storage",
        "dangerous",
        "Names video files in shared storage. A declaration is not a video that was opened.",
    ),
    _entry(
        "READ_MEDIA_AUDIO",
        "Allows an application to read audio files from external storage.",
        "storage",
        "dangerous",
        "Names audio files in shared storage. A declaration is not an audio file that was opened.",
    ),
    _entry(
        "INTERNET",
        "Allows applications to open network sockets.",
        "network",
        "normal",
        "Names the ability to open network sockets. Android classifies it as a normal permission. A declaration does not show what was sent or whether anything was sent.",
    ),
    _entry(
        "ACCESS_NETWORK_STATE",
        "Allows applications to access information about networks.",
        "network",
        "normal",
        "Names network-state information. Android classifies it as a normal permission. A declaration is not a network trace.",
    ),
    _entry(
        "ACCESS_WIFI_STATE",
        "Allows applications to access information about Wi-Fi networks.",
        "network",
        "normal",
        "Names Wi-Fi state information. Android classifies it as a normal permission. A declaration is not a scan of nearby networks.",
    ),
    _entry(
        "BLUETOOTH",
        "Allows applications to connect to paired Bluetooth devices.",
        "bluetooth",
        "normal",
        "Names connections to paired Bluetooth devices. Android classifies this legacy permission as normal. A declaration is not a connection.",
    ),
    _entry(
        "BLUETOOTH_CONNECT",
        "Required to connect to paired Bluetooth devices.",
        "bluetooth",
        "dangerous",
        "Names connections to paired Bluetooth devices. A declaration is not a connection.",
    ),
    _entry(
        "BLUETOOTH_SCAN",
        "Required to discover and pair nearby Bluetooth devices.",
        "bluetooth",
        "dangerous",
        "Names discovery of nearby Bluetooth devices. A declaration is not a scan result.",
    ),
    _entry(
        "BLUETOOTH_ADVERTISE",
        "Required to advertise to nearby Bluetooth devices.",
        "bluetooth",
        "dangerous",
        "Names Bluetooth advertising. A declaration is not an advertisement that was sent.",
    ),
    _entry(
        "POST_NOTIFICATIONS",
        "Allows an app to post notifications.",
        "notifications",
        "dangerous",
        "Names posting notifications. A declaration is not a notification that was shown.",
    ),
    _entry(
        "BODY_SENSORS",
        "Allows an application to access data from sensors that measure what is happening inside the user's body, such as heart rate.",
        "sensors",
        "dangerous",
        "Names body-sensor data such as heart rate. A declaration is not a sensor reading.",
    ),
    _entry(
        "ACTIVITY_RECOGNITION",
        "Allows an application to recognize physical activity.",
        "sensors",
        "dangerous",
        "Names physical-activity recognition. A declaration is not an activity reading.",
    ),
)


ANDROID_PERMISSION_CATALOG = PermissionCatalog(
    version=CATALOG_VERSION,
    updated_on=CATALOG_UPDATED_ON,
    source_note=(
        "Paraphrased from the Android Developers permission reference and the "
        "permissions overview. Protection levels are the base levels those pages "
        "state. This catalog does not include every platform permission. "
        "An omitted name is unknown, not safe and not dangerous."
    ),
    entries=_ENTRIES,
)

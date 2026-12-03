"""Caps for website observation collectors."""

from dataclasses import dataclass


@dataclass(frozen=True)
class CollectionLimits:
    """Upper bounds applied independently of scan pass/fail status."""

    max_cookies: int = 300
    max_storage_entries: int = 300
    max_storage_frames: int = 15
    max_network_observations: int = 500
    max_external_resources: int = 300

    def __post_init__(self) -> None:
        for name in (
            "max_cookies",
            "max_storage_entries",
            "max_storage_frames",
            "max_network_observations",
            "max_external_resources",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer.")

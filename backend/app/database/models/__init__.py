"""Export all ORM models so Alembic and SQLAlchemy metadata register every table."""

from app.database.base import Base
from app.database.models.apk_analysis import ApkAnalysis, ApkPermissionFinding, ApkSdkFinding
from app.database.models.consent import UserConsent, UserConsentHistory
from app.database.models.extension_snapshot import ExtensionSnapshot, ExtensionSnapshotResource
from app.database.models.intelligence import MLPrediction, RiskAssessment
from app.database.models.mobile_artifacts import ApplicationPermission, SDKRecord
from app.database.models.policy import PolicyFinding, PrivacyPolicy
from app.database.models.privacy_request import PrivacyRequest
from app.database.models.scan import Scan
from app.database.models.target import MobileApplication, Website
from app.database.models.tracker import TrackerDomain
from app.database.models.user import RevokedToken, User
from app.database.models.web_artifacts import Cookie, NetworkObservation, StorageRecord
from app.evidence.models import EvidenceRecord

__all__ = [
    "Base",
    "User",
    "RevokedToken",
    "UserConsent",
    "UserConsentHistory",
    "ExtensionSnapshot",
    "ExtensionSnapshotResource",
    "Website",
    "MobileApplication",
    "Scan",
    "EvidenceRecord",
    "TrackerDomain",
    "Cookie",
    "StorageRecord",
    "NetworkObservation",
    "ApplicationPermission",
    "SDKRecord",
    "ApkAnalysis",
    "ApkPermissionFinding",
    "ApkSdkFinding",
    "PrivacyPolicy",
    "PolicyFinding",
    "RiskAssessment",
    "MLPrediction",
    "PrivacyRequest",
]

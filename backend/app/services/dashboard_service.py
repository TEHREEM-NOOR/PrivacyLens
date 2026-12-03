"""Dashboard overview aggregation service backed strictly by live database records."""

import uuid

from app.evidence.schemas import EvidenceResponse
from app.repositories.evidence_repository import EvidenceRepository
from app.repositories.target_repository import TargetRepository
from app.schemas.dashboard import DashboardOverviewResponse, EvidenceTypeCounts


class DashboardService:
    """Computes real user-scoped metrics for the overview dashboard."""

    def __init__(self, target_repo: TargetRepository, evidence_repo: EvidenceRepository) -> None:
        self.target_repo = target_repo
        self.evidence_repo = evidence_repo

    def get_overview(self, user_id: uuid.UUID) -> DashboardOverviewResponse:
        summary = self.evidence_repo.summarize_for_user(user_id)
        by_type_raw = dict(summary["by_evidence_type"])
        recent_evidence_rows, _ = self.evidence_repo.list_filtered(
            user_id=user_id, page=1, page_size=5
        )
        recent_scans_rows, _ = self.target_repo.list_scans(user_id=user_id, page=1, page_size=5)

        return DashboardOverviewResponse(
            total_websites=self.target_repo.count_websites(user_id),
            total_mobile_apps=self.target_repo.count_mobile_apps(user_id),
            total_scans=self.target_repo.count_scans(user_id),
            total_evidence_records=int(summary["total"]),
            evidence_by_type=EvidenceTypeCounts(
                OBSERVED=int(by_type_raw.get("OBSERVED", 0)),
                DECLARED=int(by_type_raw.get("DECLARED", 0)),
                INFERRED=int(by_type_raw.get("INFERRED", 0)),
                UNKNOWN=int(by_type_raw.get("UNKNOWN", 0)),
            ),
            recent_evidence=[
                EvidenceResponse.model_validate(row) for row in recent_evidence_rows
            ],
            recent_scans=[
                {
                    "id": str(scan.id),
                    "target_type": scan.target_type,
                    "target_id": str(scan.target_id),
                    "scan_type": scan.scan_type,
                    "status": scan.status,
                    "created_at": scan.created_at.isoformat(),
                    "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                    "website_domain": (scan.summary_metrics or {}).get("website_domain"),
                    "known_tracker_count": (scan.summary_metrics or {}).get("known_tracker_count", 0),
                    "cookie_count": (scan.summary_metrics or {}).get("cookie_count", 0),
                }
                for scan in recent_scans_rows
            ],
        )

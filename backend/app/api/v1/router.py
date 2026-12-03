"""API v1 router registration."""

from fastapi import APIRouter

from app.api.v1.endpoints import (
    apk_analyses,
    auth,
    consents,
    dashboard,
    evidence,
    extension_snapshots,
    mobile_apps,
    scans,
    system,
    users,
    websites,
)

api_v1_router = APIRouter()
api_v1_router.include_router(system.router)
api_v1_router.include_router(auth.router)
api_v1_router.include_router(consents.router)
api_v1_router.include_router(users.router)
api_v1_router.include_router(evidence.router)
api_v1_router.include_router(websites.router)
api_v1_router.include_router(mobile_apps.router)
api_v1_router.include_router(scans.router)
api_v1_router.include_router(apk_analyses.router)
api_v1_router.include_router(extension_snapshots.router)
api_v1_router.include_router(dashboard.router)

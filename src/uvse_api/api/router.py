"""Versioned independent API composition; business capabilities are explicit."""

from fastapi import APIRouter

from uvse_api.api.journeys.router import router as journeys_router
from uvse_api.api.platform import router as platform_router
from uvse_api.domains.registry import register_domain_routers

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(platform_router)
api_router.include_router(journeys_router)
register_domain_routers(api_router)

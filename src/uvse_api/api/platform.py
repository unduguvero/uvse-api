"""No business data or authorization endpoints are exposed here."""

from fastapi import APIRouter

from uvse_api.domains.registry import domain_catalog

router = APIRouter(prefix="/platform", tags=["Platform"])


@router.get("/domains")
def list_domains() -> dict[str, list[dict[str, str]]]:
    return {"domains": domain_catalog()}

"""Explicit module registry. Only approved migrated modules can register routes."""

from dataclasses import dataclass
from typing import Literal

from fastapi import APIRouter


@dataclass(frozen=True)
class DomainModule:
    slug: str
    label: str
    status: Literal["planned", "active"] = "planned"
    router: APIRouter | None = None


DOMAINS: tuple[DomainModule, ...] = (
    DomainModule("iam", "Identity and access management"),
    DomainModule("organizations", "Organizations and membership"),
    DomainModule("finance", "Finance and ledger"),
    DomainModule("notifications", "Notifications and delivery"),
    DomainModule("communications", "Announcements, meetings and messages"),
    DomainModule("support", "Support and case management"),
    DomainModule("analytics", "Analytics and reporting"),
)


def register_domain_routers(api_router: APIRouter) -> None:
    for domain in DOMAINS:
        if domain.status == "active":
            if domain.router is None:
                raise RuntimeError(f"Active domain {domain.slug} is missing a router")
            api_router.include_router(domain.router)


def domain_catalog() -> list[dict[str, str]]:
    return [
        {"slug": domain.slug, "label": domain.label, "status": domain.status}
        for domain in DOMAINS
    ]

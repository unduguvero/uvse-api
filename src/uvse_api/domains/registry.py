"""Domain implementation status and registration for complete modules."""

from dataclasses import dataclass
from typing import Literal

from fastapi import APIRouter


@dataclass(frozen=True)
class DomainModule:
    slug: str
    label: str
    status: Literal["planned", "partial", "active"] = "planned"
    router: APIRouter | None = None


DOMAINS: tuple[DomainModule, ...] = (
    DomainModule("iam", "Identity and access management", status="partial"),
    DomainModule("compliance", "Legal consent and optional KYC", status="partial"),
    DomainModule("organizations", "Organizations and membership", status="partial"),
    DomainModule("finance", "Finance and ledger", status="partial"),
    DomainModule("notifications", "Notifications and delivery", status="partial"),
    DomainModule("communications", "Announcements, meetings and messages"),
    DomainModule("support", "Support and case management", status="partial"),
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
        {"slug": domain.slug, "label": domain.label, "status": domain.status} for domain in DOMAINS
    ]

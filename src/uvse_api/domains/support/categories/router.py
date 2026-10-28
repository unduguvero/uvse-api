"""Disabled-by-default internal probe; not a Django public API replacement."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import Connection

from uvse_api.domains.support.categories.database import get_pilot_connection
from uvse_api.domains.support.categories.schemas import TicketCategoryRead
from uvse_api.domains.support.categories.service import get_active_categories

router = APIRouter(prefix="/internal/migration/support")

type LegacyConnection = Annotated[Connection, Depends(get_pilot_connection)]


@router.get("/categories", response_model=list[TicketCategoryRead])
def list_categories(connection: LegacyConnection) -> list[TicketCategoryRead]:
    return get_active_categories(connection)

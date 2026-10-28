"""Support category application use case."""

from sqlalchemy import Connection

from uvse_api.domains.support.categories.repository import list_active_categories
from uvse_api.domains.support.categories.schemas import TicketCategoryRead


def get_active_categories(connection: Connection) -> list[TicketCategoryRead]:
    return list_active_categories(connection)

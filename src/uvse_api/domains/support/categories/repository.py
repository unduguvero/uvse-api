"""Django owns table and migrations; this adapter performs SELECT only."""

from sqlalchemy import Connection, text

from uvse_api.domains.support.categories.schemas import TicketCategoryRead

QUERY = text(
    "SELECT id, name, description FROM helpdesk_ticketcategory "
    "WHERE is_active = true ORDER BY name ASC"
)


def list_active_categories(connection: Connection) -> list[TicketCategoryRead]:
    return [
        TicketCategoryRead.model_validate(dict(row))
        for row in connection.execute(QUERY).mappings()
    ]

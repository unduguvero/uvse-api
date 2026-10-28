"""ASGI entry point and application factory."""

from fastapi import FastAPI

from uvse_api.api.health import router as health_router
from uvse_api.api.router import api_router
from uvse_api.domains.support.categories.router import router as support_pilot_router


def create_app() -> FastAPI:
    app = FastAPI(
        title="Undugu Vero Social Ecosystem API",
        version="0.1.0",
        description="FastAPI migration foundation; protected Django routes are not yet migrated.",
    )
    app.include_router(health_router)
    app.include_router(api_router)
    # Internal parity probe only, not a public business or auth route.
    app.include_router(support_pilot_router, include_in_schema=False)
    return app


app = create_app()

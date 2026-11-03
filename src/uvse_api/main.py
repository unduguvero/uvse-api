"""ASGI entry point and application factory."""

from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException
from starlette.responses import Response

from uvse_api.api.body_limits import RequestBodyLimitMiddleware
from uvse_api.api.health import router as health_router
from uvse_api.api.journeys.transport import http_error, validation_error
from uvse_api.api.router import api_router


def create_app() -> FastAPI:
    app = FastAPI(
        title="Undugu Vero Social Ecosystem API",
        version="0.1.0",
        description="Independent Client/Admin onboarding, private KYC, authenticator and Wallet PIN security, atomic activation, returning password/TOTP login and current scoped sessions. Refresh rotation and workspace switching remain planned.",
    )
    app.add_middleware(RequestBodyLimitMiddleware)
    app.add_exception_handler(RequestValidationError, validation_error)
    app.add_exception_handler(HTTPException, http_error)

    @app.middleware("http")
    async def private_responses(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        if request.url.path.startswith("/api/v1/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        return response

    app.include_router(health_router)
    app.include_router(api_router)
    return app


app = create_app()

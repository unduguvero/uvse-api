FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS build

COPY --from=ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /app

COPY pyproject.toml uv.lock ./
COPY src/ src/
COPY alembic/ alembic/
COPY alembic.ini ./

RUN uv sync --locked --no-dev --no-editable

# This target is built only by the opt-in local Finance fixture service.
FROM build AS finance-fixture-tools

RUN uv sync --locked --group dev --no-editable

COPY --chmod=0444 scripts/e2e/seed_database.py /app/seed_database.py
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001:10001

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS runtime

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10001 uvse \
    && useradd --system --uid 10001 --gid uvse --home-dir /nonexistent \
        --shell /usr/sbin/nologin uvse

WORKDIR /app

COPY --from=build --chown=10001:10001 /opt/venv /opt/venv
COPY --from=build --chown=10001:10001 /app/alembic /app/alembic
COPY --from=build --chown=10001:10001 /app/alembic.ini /app/alembic.ini
COPY --chown=10001:10001 --chmod=0444 uvse-hcode-service.py /app/uvse-hcode-service.py

USER 10001:10001

EXPOSE 8000

CMD ["python", "-m", "uvse_api.server"]

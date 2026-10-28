"""Celery bootstrap. Tasks will be migrated only with idempotency tests."""

from celery import Celery

from uvse_api.core.config import get_settings

settings = get_settings()
celery_app = Celery("uvse_api", broker=settings.redis_url, backend=settings.redis_url)

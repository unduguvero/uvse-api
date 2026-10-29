"""Public transactional audit writer for trusted domain commands."""

from uvse_api.domains.audit.records.service import append_audit

__all__ = ["append_audit"]

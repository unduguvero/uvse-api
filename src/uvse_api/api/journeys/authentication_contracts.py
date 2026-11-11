"""Strict returning-login bodies; proof secrets never appear in URLs."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, SecretStr

from uvse_api.api.journeys.contracts import Contract, LegalAcceptance, LegalDocumentView
from uvse_api.domains.iam.authentication.workspaces import ContextKind, ContextReference
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.organizations.contracts import OrganizationKind


class SelectedContext(Contract):
    kind: ContextKind
    id: UUID

    def reference(self) -> ContextReference:
        return ContextReference(self.kind, self.id)


class ContextChoice(Contract):
    reference: SelectedContext
    role: str
    organization_id: UUID | None
    organization_name: str | None
    organization_kind: OrganizationKind | None
    capabilities: list[str]


class LoginPreviewResponse(Contract):
    user_id: UUID
    audience: Audience
    expires_at: datetime
    missing_gates: list[str]
    ready: bool
    allowed_actions: list[str]
    legal_documents: list[LegalDocumentView]
    contexts: list[ContextChoice]
    next_cursor: UUID | None
    preferred_context: SelectedContext | None
    selected_context: SelectedContext | None


class LoginRequest(Contract):
    email: Annotated[str, Field(min_length=1, max_length=320)]
    password: Annotated[SecretStr, Field(min_length=1, max_length=1024)]
    audience: Audience


class LoginChallengeResponse(Contract):
    challenge_id: UUID
    challenge_token: str
    purpose: Literal["login_totp"] = "login_totp"
    required_factor: Literal["totp"] = "totp"
    expires_at: datetime


class LoginTotpRequest(Contract):
    audience: Audience
    challenge_token: Annotated[SecretStr, Field(min_length=43, max_length=43)]
    code: Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class LoginProofResponse(Contract):
    challenge_id: UUID
    proof_token: str
    purpose: Literal["login_selection"] = "login_selection"
    expires_at: datetime
    preview: LoginPreviewResponse


class LoginContextsRequest(Contract):
    audience: Audience
    proof_token: Annotated[SecretStr, Field(min_length=43, max_length=43)]
    cursor: UUID | None = None
    limit: Annotated[int, Field(strict=True, ge=1, le=100)] = 50


class WorkspaceChoicesResponse(Contract):
    items: list[ContextChoice]


class WorkspaceSwitchRequest(Contract):
    audience: Audience
    context: SelectedContext
    code: Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class LoginCompleteRequest(Contract):
    audience: Audience
    proof_token: Annotated[SecretStr, Field(min_length=43, max_length=43)]
    context: SelectedContext
    legal_acceptances: list[LegalAcceptance] = Field(default_factory=list, max_length=2)

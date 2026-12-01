"""FastAPI-owned audience-parity DTOs; secrets are input-only except issued bearer."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool

from uvse_api.domains.compliance.contracts import AcceptedLegalReference, LegalDocumentType
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.onboarding.contracts import OnboardingGates
from uvse_api.domains.iam.profiles.contracts import ProfileValues
from uvse_api.domains.organizations.contracts import ScopedRole

type NextAction = Literal[
    "accept_legal",
    "verify_email",
    "complete_profile",
    "verify_totp",
    "acknowledge_recovery_codes",
    "set_wallet_pin",
    "review_summary",
]

Proof = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)


class LegalDocumentView(Contract):
    id: UUID
    document_type: LegalDocumentType
    version: str
    content_hash: str
    title: str
    content: str
    effective_at: datetime
    published_at: datetime


class CurrentLegalResponse(Contract):
    documents: list[LegalDocumentView]


class LegalAcceptance(Contract):
    document_id: UUID
    document_type: LegalDocumentType
    version: Annotated[str, Field(min_length=1, max_length=64)]
    content_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    accepted: StrictBool

    def reference(self) -> AcceptedLegalReference:
        return AcceptedLegalReference(
            self.document_id, self.document_type, self.version, self.content_hash, self.accepted
        )


class ConsentRequest(Contract):
    legal_acceptances: Annotated[list[LegalAcceptance], Field(min_length=2, max_length=2)]


class ResolveInvitationRequest(Contract):
    proof: Proof
    audience: Audience
    email: Annotated[str | None, Field(min_length=3, max_length=320)] = None


class InvitationView(Contract):
    id: UUID
    audience: Audience
    target_role: str
    masked_email: str
    scope_name: str
    expires_at: datetime
    revision: int
    assigned_email: str | None = Field(default=None, repr=False)


class RegisterRequest(ConsentRequest):
    invitation_proof: Proof
    audience: Audience
    password: Annotated[SecretStr, Field(min_length=8, max_length=128)]


class PasswordResetStartRequest(Contract):
    email: Annotated[str, Field(min_length=3, max_length=320)]
    audience: Audience


class PasswordResetStartResponse(Contract):
    challenge_id: UUID
    expires_at: datetime


class PasswordResetConfirmRequest(Contract):
    challenge_id: UUID
    code: Annotated[str, Field(pattern=r"^[0-9]{6}$")]
    new_password: Annotated[SecretStr, Field(min_length=8, max_length=128)]


class ResumeRequest(Contract):
    email: Annotated[str, Field(min_length=3, max_length=320)]
    password: Annotated[SecretStr, Field(min_length=1, max_length=1024)]
    audience: Audience


class ContinuationResponse(Contract):
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    session_id: UUID
    user_id: UUID
    audience: Audience
    purpose: Literal["onboarding"] = "onboarding"
    expires_at: datetime
    next_action: NextAction


class ChallengeResponse(Contract):
    challenge_id: UUID
    expires_at: datetime
    retry_after_seconds: int
    attempts_remaining: int


class OnboardingCapabilities(Contract):
    profile: bool = True
    kyc: bool = True
    totp: bool = True
    wallet_pin: bool = True
    complete: bool = True


class OnboardingStateResponse(Contract):
    user_id: UUID
    audience: Audience
    purpose: Literal["onboarding"] = "onboarding"
    email_verified: bool
    legal_current: bool
    next_action: NextAction
    mfa_recent: bool = False
    mfa_proof_expires_at: datetime | None = None
    kyc_status: str = "not_submitted"
    kyc_revision: int = 0
    verification: ChallengeResponse | None
    state_version: int
    gates: OnboardingGates
    allowed_actions: list[str]
    profile: "ProfileView | None" = None
    capabilities: OnboardingCapabilities = Field(default_factory=OnboardingCapabilities)


class ConfirmEmailRequest(Contract):
    challenge_id: UUID
    code: Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class LogoutRequest(Contract):
    audience: Audience


class CreateInvitationRequest(Contract):
    recipient_email: Annotated[str, Field(min_length=3, max_length=320)]
    target_role: Literal["member", "foundation_admin", "branch_admin", "cbo_admin", "group_leader"]
    organization_id: UUID
    expires_in_hours: Annotated[int, Field(ge=1, le=168)] = 72


class DeliveryView(Contract):
    id: UUID
    state: str
    attempts: int
    valid_until: datetime
    completed_at: datetime | None
    last_error_code: str | None


class InvitationHistoryEvent(Contract):
    id: UUID
    action: str
    occurred_at: datetime
    request_id: UUID
    outcome: str


class InvitationHistoryResponse(Contract):
    events: list[InvitationHistoryEvent]


class AdminInvitationView(Contract):
    id: UUID
    audience: Audience
    target_role: str
    recipient_email: str
    organization_id: UUID
    revision: int
    state: str
    expires_at: datetime
    delivery: DeliveryView | None = None


class InvitationListResponse(Contract):
    invitations: list[AdminInvitationView]


class AdditionalAdminAssignmentRequest(Contract):
    proof: Proof
    expected_revision: Annotated[int, Field(strict=True, ge=1)]


class AdditionalAdminAssignmentResponse(Contract):
    id: UUID
    assignment_id: UUID
    organization_id: UUID
    role: ScopedRole
    revision: Annotated[int, Field(ge=2)]
    state: Literal["accepted"] = "accepted"


class ClientInvitationView(Contract):
    id: UUID
    organization_id: UUID
    organization_kind: Literal["cbo", "group"]
    organization_name: Annotated[str, Field(min_length=1, max_length=160)]
    target_role: Literal["member"] = "member"
    revision: Annotated[int, Field(ge=1)]
    state: Literal["pending"] = "pending"
    expires_at: datetime


class ClientInvitationListResponse(Contract):
    invitations: list[ClientInvitationView]
    next_cursor: UUID | None


class ClientInvitationResponseRequest(Contract):
    action: Literal["accept", "decline"]
    expected_revision: Annotated[int, Field(strict=True, ge=1)]


class ClientInvitationResponse(Contract):
    id: UUID
    state: Literal["accepted", "declined"]
    revision: Annotated[int, Field(ge=2)]
    membership_state: Literal["active", "pending"] | None
    placement_state: Literal["pending_review"] | None = None


class ErrorDetail(Contract):
    code: str
    message: str
    request_id: UUID
    blockers: list[str] | None = None


class ErrorResponse(Contract):
    error: ErrorDetail


class ProfileWriteRequest(ProfileValues):
    expected_revision: Annotated[int, Field(strict=True, ge=0)]


class ProfileAvatarView(Contract):
    id: UUID
    version: int
    media_type: Literal["image/jpeg", "image/png"]
    byte_length: int
    width: int
    height: int
    updated_at: datetime


class ProfileView(Contract):
    first_name: str
    middle_name: str | None
    last_name: str
    phone: str
    revision: int
    email: str
    email_verified: bool
    username: str | None = None
    avatar: ProfileAvatarView | None = None

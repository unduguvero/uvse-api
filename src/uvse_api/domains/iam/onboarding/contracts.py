"""Pure onboarding policy and safe display contracts, without persistence or routes.

Only trusted backend code may assemble OnboardingState from authoritative records.
Never deserialize request payloads into it. Gate flags are evidence conclusions,
not user assertions. The activation service reads, validates and writes confirmation
in one transaction, using the same version as the summary shown to the user.
"""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, model_validator

from uvse_api.domains.compliance.contracts import LegalDocumentType
from uvse_api.domains.iam.contracts import Audience

type StateVersion = Annotated[int, Field(strict=True, gt=0)]


class KycStatus(StrEnum):
    """Informational only; never an authorization or onboarding readiness gate."""

    NOT_SUBMITTED = "not_submitted"
    SKIPPED = "skipped"
    SUBMITTED = "submitted"
    PENDING_VERIFICATION = "pending_verification"
    VERIFIED = "verified"
    NEEDS_CHANGES = "needs_changes"
    REJECTED = "rejected"


class OnboardingGate(StrEnum):
    EMAIL_VERIFIED = "email_verified"
    PRIVACY_POLICY_CURRENT = "privacy_policy_current"
    TERMS_OF_SERVICE_CURRENT = "terms_of_service_current"
    PROFILE_COMPLETE = "profile_complete"
    TOTP_VERIFIED = "totp_verified"
    RECOVERY_CODES_ACKNOWLEDGED = "recovery_codes_acknowledged"
    WALLET_PIN_CONFIGURED = "wallet_pin_configured"


class OnboardingAction(StrEnum):
    """Navigation hints; these do not grant permission to perform any operation."""

    VERIFY_EMAIL = "verify_email"
    ACCEPT_PRIVACY_POLICY = "accept_privacy_policy"
    ACCEPT_TERMS_OF_SERVICE = "accept_terms_of_service"
    COMPLETE_PROFILE = "complete_profile"
    VERIFY_TOTP = "verify_totp"
    ACKNOWLEDGE_RECOVERY_CODES = "acknowledge_recovery_codes"
    SET_WALLET_PIN = "set_wallet_pin"
    EDIT_PROFILE = "edit_profile"
    REVIEW_SUMMARY = "review_summary"
    CONFIRM_SUMMARY = "confirm_summary"
    MANAGE_KYC = "manage_kyc"
    CONTINUE_HOME = "continue_home"


class _Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class OnboardingGates(_Contract):
    """Server conclusions; current legal flags require exact effective-document evidence."""

    email_verified: StrictBool = False
    privacy_policy_current: StrictBool = False
    terms_of_service_current: StrictBool = False
    profile_complete: StrictBool = False
    totp_verified: StrictBool = False
    recovery_codes_acknowledged: StrictBool = False
    wallet_pin_configured: StrictBool = False


@dataclass(frozen=True, slots=True)
class OnboardingState:
    """Internal evidence snapshot, scoped by the service to one authenticated user.

    Increment state_version on any summary-visible or readiness-relevant change,
    including effective legal publication and KYC updates. Confirmation must be
    invalidated/rechecked on such changes. No member approval flag is required.
    """

    state_version: int
    gates: OnboardingGates = field(default_factory=OnboardingGates)
    kyc_status: KycStatus = KycStatus.NOT_SUBMITTED
    confirmed_state_version: int | None = None

    def __post_init__(self) -> None:
        if type(self.state_version) is not int or self.state_version < 1:
            raise ValueError("state_version must be a positive integer")
        if self.confirmed_state_version is not None and (
            type(self.confirmed_state_version) is not int or self.confirmed_state_version < 1
        ):
            raise ValueError("confirmed_state_version must be a positive integer")


class OnboardingStatus(_Contract):
    state_version: StateVersion
    gates: OnboardingGates
    kyc_status: KycStatus
    missing_gates: tuple[OnboardingGate, ...]
    ready_for_confirmation: StrictBool
    complete: StrictBool
    allowed_actions: tuple[OnboardingAction, ...]
    next_action: OnboardingAction


_GATE_ACTIONS: tuple[tuple[OnboardingGate, OnboardingAction], ...] = (
    (OnboardingGate.EMAIL_VERIFIED, OnboardingAction.VERIFY_EMAIL),
    (OnboardingGate.PRIVACY_POLICY_CURRENT, OnboardingAction.ACCEPT_PRIVACY_POLICY),
    (OnboardingGate.TERMS_OF_SERVICE_CURRENT, OnboardingAction.ACCEPT_TERMS_OF_SERVICE),
    (OnboardingGate.PROFILE_COMPLETE, OnboardingAction.COMPLETE_PROFILE),
    (OnboardingGate.TOTP_VERIFIED, OnboardingAction.VERIFY_TOTP),
    (OnboardingGate.RECOVERY_CODES_ACKNOWLEDGED, OnboardingAction.ACKNOWLEDGE_RECOVERY_CODES),
    (OnboardingGate.WALLET_PIN_CONFIGURED, OnboardingAction.SET_WALLET_PIN),
)


def calculate_status(state: OnboardingState) -> OnboardingStatus:
    """Derive readiness; KYC and unrelated approval states never block completion."""
    missing = tuple(gate for gate, _ in _GATE_ACTIONS if not getattr(state.gates, gate.value))
    complete = not missing and state.confirmed_state_version == state.state_version
    actions: tuple[OnboardingAction, ...]
    if complete:
        actions = (OnboardingAction.CONTINUE_HOME,)
    else:
        actions = tuple(action for gate, action in _GATE_ACTIONS if gate in missing)
        actions += (OnboardingAction.REVIEW_SUMMARY,)
        if not missing:
            actions += (OnboardingAction.CONFIRM_SUMMARY,)
        actions += (OnboardingAction.EDIT_PROFILE, OnboardingAction.MANAGE_KYC)
    return OnboardingStatus(
        state_version=state.state_version,
        gates=state.gates,
        kyc_status=state.kyc_status,
        missing_gates=missing,
        ready_for_confirmation=not missing and not complete,
        complete=complete,
        allowed_actions=actions,
        next_action=actions[0],
    )


class FinalConfirmationRequest(_Contract):
    """The user echoes the summary's version; gates and completion are not input."""

    state_version: StateVersion
    confirmed: StrictBool


class ConfirmationRejected(ValueError):
    """Domain rejection code mapped by the HTTP application service."""


def validate_final_confirmation(state: OnboardingState, request: FinalConfirmationRequest) -> None:
    """Validate only; no activation, session grants or persistence happens here."""
    if request.state_version != state.state_version:
        raise ConfirmationRejected("stale_state_version")
    if not request.confirmed:
        raise ConfirmationRejected("confirmation_required")
    if calculate_status(state).missing_gates:
        raise ConfirmationRejected("missing_required_gates")


class PersonalSummary(_Contract):
    full_name: str
    username: str
    email: str
    phone: str


class AccountSummary(_Contract):
    source_type: Literal["invitation", "bootstrap"] = "invitation"
    audience: Audience
    invited_role: str
    organization_name: str | None = None
    scope_id: UUID | None = None
    assignment_id: UUID | None = None
    membership_id: UUID | None = None
    platform_grant_id: UUID | None = None
    invitation_id: UUID | None = None

    @model_validator(mode="after")
    def exact_authority(self) -> Self:
        if self.source_type == "bootstrap":
            if (
                self.audience != Audience.ADMIN
                or self.invited_role != "platform_admin"
                or self.platform_grant_id is None
                or any(
                    value is not None
                    for value in (
                        self.organization_name,
                        self.scope_id,
                        self.invitation_id,
                        self.assignment_id,
                        self.membership_id,
                    )
                )
            ):
                raise ValueError("Bootstrap summary requires exact platform authority")
        elif (
            not self.organization_name
            or self.scope_id is None
            or self.invitation_id is None
            or self.platform_grant_id is not None
            or (
                self.audience == Audience.CLIENT
                and (
                    self.invited_role != "member"
                    or self.membership_id is None
                    or self.assignment_id is not None
                )
            )
            or (
                self.audience == Audience.ADMIN
                and (
                    self.invited_role
                    not in {"foundation_admin", "branch_admin", "cbo_admin", "group_leader"}
                    or self.assignment_id is None
                    or self.membership_id is not None
                )
            )
        ):
            raise ValueError("Invitation summary requires exact audience placement")
        return self


class LegalAcceptanceSummary(_Contract):
    """document_id identifies the accepted immutable legal snapshot."""

    document_type: LegalDocumentType
    document_id: UUID
    title: str
    version: str
    accepted_at: AwareDatetime


class SecuritySummary(_Contract):
    email_verified: StrictBool
    totp_verified: StrictBool
    recovery_codes_acknowledged: StrictBool
    wallet_pin_configured: StrictBool


class OnboardingSummary(_Contract):
    state_version: StateVersion
    personal: PersonalSummary
    account: AccountSummary
    kyc_status: KycStatus
    kyc_document_types: tuple[str, ...]
    security: SecuritySummary
    legal_acceptances: tuple[LegalAcceptanceSummary, ...]
    status: OnboardingStatus


def build_summary(
    state: OnboardingState,
    *,
    personal: PersonalSummary,
    account: AccountSummary,
    legal_acceptances: tuple[LegalAcceptanceSummary, ...],
    kyc_document_types: tuple[str, ...] = (),
) -> OnboardingSummary:
    """Assemble allowlisted display values from one authorized, consistent snapshot.

    No arbitrary metadata, document URLs, password/PIN fields, factor secrets,
    recovery-code values or tokens are accepted. This is a final summary;
    both legal document acceptances must be supplied by the trusted caller.
    """
    if len(legal_acceptances) != 2 or {item.document_type for item in legal_acceptances} != {
        LegalDocumentType.PRIVACY_POLICY,
        LegalDocumentType.TERMS_OF_SERVICE,
    }:
        raise ValueError("Final summary requires acceptance evidence for both legal documents")
    return OnboardingSummary(
        state_version=state.state_version,
        personal=personal,
        account=account,
        kyc_status=state.kyc_status,
        kyc_document_types=kyc_document_types,
        security=SecuritySummary(
            email_verified=state.gates.email_verified,
            totp_verified=state.gates.totp_verified,
            recovery_codes_acknowledged=state.gates.recovery_codes_acknowledged,
            wallet_pin_configured=state.gates.wallet_pin_configured,
        ),
        legal_acceptances=legal_acceptances,
        status=calculate_status(state),
    )

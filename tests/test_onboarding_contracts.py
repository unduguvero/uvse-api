"""Readiness is server-derived; KYC cannot become an activation requirement."""

from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

import pytest
from pydantic import ValidationError

from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.onboarding.contracts import (
    AccountSummary,
    ConfirmationRejected,
    FinalConfirmationRequest,
    KycStatus,
    LegalAcceptanceSummary,
    LegalDocumentType,
    OnboardingAction,
    OnboardingGate,
    OnboardingGates,
    OnboardingState,
    PersonalSummary,
    build_summary,
    calculate_status,
    validate_final_confirmation,
)

_COMPLETE_GATES = OnboardingGates(
    email_verified=True,
    privacy_policy_current=True,
    terms_of_service_current=True,
    profile_complete=True,
    totp_verified=True,
    recovery_codes_acknowledged=True,
    wallet_pin_configured=True,
)


def ready_state(**overrides: object) -> OnboardingState:
    return replace(OnboardingState(state_version=7, gates=_COMPLETE_GATES), **overrides)


@pytest.mark.parametrize("kyc_status", list(KycStatus))
def test_every_kyc_state_allows_otherwise_ready_confirmation(kyc_status: KycStatus) -> None:
    state = ready_state(kyc_status=kyc_status)
    status = calculate_status(state)
    assert status.ready_for_confirmation
    assert not status.complete
    assert status.missing_gates == ()
    assert status.next_action is OnboardingAction.REVIEW_SUMMARY
    assert OnboardingAction.CONFIRM_SUMMARY in status.allowed_actions
    validate_final_confirmation(state, FinalConfirmationRequest(state_version=7, confirmed=True))


@pytest.mark.parametrize(
    ("field", "gate", "action"),
    [
        ("email_verified", OnboardingGate.EMAIL_VERIFIED, OnboardingAction.VERIFY_EMAIL),
        (
            "privacy_policy_current",
            OnboardingGate.PRIVACY_POLICY_CURRENT,
            OnboardingAction.ACCEPT_PRIVACY_POLICY,
        ),
        (
            "terms_of_service_current",
            OnboardingGate.TERMS_OF_SERVICE_CURRENT,
            OnboardingAction.ACCEPT_TERMS_OF_SERVICE,
        ),
        ("profile_complete", OnboardingGate.PROFILE_COMPLETE, OnboardingAction.COMPLETE_PROFILE),
        ("totp_verified", OnboardingGate.TOTP_VERIFIED, OnboardingAction.VERIFY_TOTP),
        (
            "recovery_codes_acknowledged",
            OnboardingGate.RECOVERY_CODES_ACKNOWLEDGED,
            OnboardingAction.ACKNOWLEDGE_RECOVERY_CODES,
        ),
        (
            "wallet_pin_configured",
            OnboardingGate.WALLET_PIN_CONFIGURED,
            OnboardingAction.SET_WALLET_PIN,
        ),
    ],
)
def test_each_mandatory_gate_blocks_confirmation_and_forged_completion(
    field: str, gate: OnboardingGate, action: OnboardingAction
) -> None:
    gates = OnboardingGates.model_validate({**_COMPLETE_GATES.model_dump(), field: False})
    state = ready_state(gates=gates, confirmed_state_version=7)
    status = calculate_status(state)
    assert not status.ready_for_confirmation
    assert not status.complete
    assert status.missing_gates == (gate,)
    assert status.next_action is action
    assert OnboardingAction.CONFIRM_SUMMARY not in status.allowed_actions
    with pytest.raises(ConfirmationRejected, match="missing_required_gates"):
        validate_final_confirmation(
            state, FinalConfirmationRequest(state_version=7, confirmed=True)
        )


def test_fresh_identity_starts_at_email_verification_without_completion() -> None:
    status = calculate_status(OnboardingState(state_version=1))
    assert not status.complete
    assert not status.ready_for_confirmation
    assert len(status.missing_gates) == 7
    assert status.next_action is OnboardingAction.VERIFY_EMAIL


def test_confirmation_must_match_exact_current_state_version() -> None:
    state = ready_state()
    with pytest.raises(ConfirmationRejected, match="stale_state_version"):
        validate_final_confirmation(
            state, FinalConfirmationRequest(state_version=6, confirmed=True)
        )
    with pytest.raises(ConfirmationRejected, match="stale_state_version"):
        validate_final_confirmation(
            state, FinalConfirmationRequest(state_version=8, confirmed=True)
        )
    assert not calculate_status(replace(state, confirmed_state_version=6)).complete


def test_explicit_confirmation_is_required_and_current_confirmation_completes() -> None:
    state = ready_state()
    with pytest.raises(ConfirmationRejected, match="confirmation_required"):
        validate_final_confirmation(
            state, FinalConfirmationRequest(state_version=7, confirmed=False)
        )
    status = calculate_status(replace(state, confirmed_state_version=7))
    assert status.complete
    assert not status.ready_for_confirmation
    assert status.next_action is OnboardingAction.CONTINUE_HOME
    assert status.allowed_actions == (OnboardingAction.CONTINUE_HOME,)


@pytest.mark.parametrize(
    "payload",
    [
        {"state_version": 7, "confirmed": True, "complete": True},
        {"state_version": 7, "confirmed": True, "gates": {"wallet_pin_configured": True}},
        {"state_version": 7, "confirmed": "true"},
        {"state_version": True, "confirmed": True},
        {"state_version": 0, "confirmed": True},
    ],
)
def test_confirmation_input_rejects_client_asserted_state_and_ambiguous_types(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        FinalConfirmationRequest.model_validate(payload)


def test_final_summary_uses_only_allowlisted_display_fields() -> None:
    summary = build_summary(
        ready_state(kyc_status=KycStatus.PENDING_VERIFICATION),
        personal=PersonalSummary(
            full_name="Amina Example",
            username="amina_example",
            email="amina@example.test",
            phone="+254700000000",
        ),
        account=AccountSummary(
            audience=Audience.CLIENT,
            invited_role="member",
            organization_name="Example CBO",
            scope_id=UUID(int=1),
            membership_id=UUID(int=2),
            invitation_id=UUID(int=3),
        ),
        legal_acceptances=(
            LegalAcceptanceSummary(
                document_type=LegalDocumentType.PRIVACY_POLICY,
                document_id=UUID(int=4),
                title="Privacy Policy",
                version="2",
                accepted_at=datetime(2026, 10, 29, tzinfo=UTC),
            ),
            LegalAcceptanceSummary(
                document_type=LegalDocumentType.TERMS_OF_SERVICE,
                document_id=UUID(int=5),
                title="Terms of Service",
                version="3",
                accepted_at=datetime(2026, 10, 29, tzinfo=UTC),
            ),
        ),
        kyc_document_types=("national_identity",),
    )
    payload = summary.model_dump(mode="json")
    assert payload["state_version"] == 7
    assert payload["kyc_status"] == "pending_verification"
    assert payload["security"]["wallet_pin_configured"] is True
    assert payload["legal_acceptances"][0]["document_id"] == str(UUID(int=4))
    assert payload["personal"] == {
        "full_name": "Amina Example",
        "username": "amina_example",
        "email": "amina@example.test",
        "phone": "+254700000000",
    }
    for secret_field in (
        "password",
        "wallet_pin",
        "totp_secret",
        "recovery_codes",
        "refresh_token",
    ):
        with pytest.raises(ValidationError):
            PersonalSummary.model_validate({**payload["personal"], secret_field: "secret-value"})
    assert "secret-value" not in summary.model_dump_json()


def test_summary_does_not_accept_missing_or_duplicate_legal_document_evidence() -> None:
    acceptance = LegalAcceptanceSummary(
        document_type=LegalDocumentType.PRIVACY_POLICY,
        document_id=UUID(int=4),
        title="Privacy Policy",
        version="2",
        accepted_at=datetime(2026, 10, 29, tzinfo=UTC),
    )
    with pytest.raises(ValueError, match="both legal documents"):
        build_summary(
            ready_state(),
            personal=PersonalSummary(
                full_name="Amina", username="amina", email="a@example.test", phone="1"
            ),
            account=AccountSummary(
                audience=Audience.ADMIN,
                invited_role="cbo_admin",
                organization_name="Example CBO",
                scope_id=UUID(int=1),
                assignment_id=UUID(int=2),
                invitation_id=UUID(int=3),
            ),
            legal_acceptances=(acceptance, acceptance),
        )


def test_legal_summary_rejects_naive_acceptance_time() -> None:
    with pytest.raises(ValidationError):
        LegalAcceptanceSummary(
            document_type=LegalDocumentType.PRIVACY_POLICY,
            document_id=UUID(int=4),
            title="Privacy Policy",
            version="2",
            accepted_at=datetime(2026, 10, 29),
        )


@pytest.mark.parametrize("version", [0, -1, True])
def test_authoritative_state_requires_a_positive_integer_version(version: int) -> None:
    with pytest.raises(ValueError, match="state_version"):
        OnboardingState(state_version=version)

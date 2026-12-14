"""Pure tests for bounded, versioned Grow member eligibility rules."""

from uuid import UUID, uuid4

import pytest

from uvse_api.api.journeys.finance_grow_program_catalogue import (
    GrowProgramCatalogueCreateRequest,
    GrowProgramCatalogueView,
    GrowProgramEligibilityRulesRequest,
    _grow_content_payload,
)
from uvse_api.domains.finance.programs.contracts import (
    GrowProgramEligibilityRules,
    evaluate_grow_program_membership_eligibility,
    grow_program_eligibility_rules_from_storage,
    grow_program_eligibility_rules_to_storage,
)
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
)


def _membership(*, cbo_id: UUID, group_id: UUID | None = None) -> MembershipSnapshot:
    foundation_id, branch_id = uuid4(), uuid4()
    organization_id = group_id or cbo_id
    kind = OrganizationKind.GROUP if group_id else OrganizationKind.CBO
    return MembershipSnapshot(
        id=uuid4(),
        user_id=uuid4(),
        cbo_id=cbo_id,
        group_id=group_id,
        scope=OrganizationScope(
            organization_id=organization_id,
            foundation_id=foundation_id,
            ancestry=(organization_id, cbo_id, branch_id, foundation_id),
            kind=kind,
        ),
    )


def test_legacy_null_rules_are_scope_only_without_reading_free_text() -> None:
    publisher_id = uuid4()
    cbo_id = uuid4()
    member = _membership(cbo_id=cbo_id)
    member = MembershipSnapshot(
        id=member.id,
        user_id=member.user_id,
        cbo_id=member.cbo_id,
        group_id=member.group_id,
        scope=OrganizationScope(
            organization_id=member.scope.organization_id,
            foundation_id=member.scope.foundation_id,
            ancestry=(*member.scope.ancestry, publisher_id),
            kind=member.scope.kind,
        ),
    )

    eligible, reason = evaluate_grow_program_membership_eligibility(
        publisher_organization_id=publisher_id,
        membership=member,
        stored_rules=None,
    )

    assert eligible is True
    assert reason == "active_member_in_publisher_scope"


@pytest.mark.parametrize("allowed_kind", ["cbo", "group"])
def test_exact_allowed_cbo_or_group_matches_current_member(allowed_kind: str) -> None:
    publisher_id = uuid4()
    cbo_id = uuid4()
    group_id = uuid4() if allowed_kind == "group" else None
    member = _membership(cbo_id=cbo_id, group_id=group_id)
    member = MembershipSnapshot(
        id=member.id,
        user_id=member.user_id,
        cbo_id=member.cbo_id,
        group_id=member.group_id,
        scope=OrganizationScope(
            organization_id=member.scope.organization_id,
            foundation_id=member.scope.foundation_id,
            ancestry=(*member.scope.ancestry, publisher_id),
            kind=member.scope.kind,
        ),
    )
    allowed_id = cbo_id if allowed_kind == "cbo" else group_id
    stored_rules = {"eligible_organization_ids": [str(allowed_id)]}

    eligible, reason = evaluate_grow_program_membership_eligibility(
        publisher_organization_id=publisher_id,
        membership=member,
        stored_rules=stored_rules,
    )

    assert eligible is True
    assert reason == "member_in_allowed_cohort"


def test_allowlist_denies_other_cohort_without_exposing_allowed_ids() -> None:
    publisher_id = uuid4()
    member = _membership(cbo_id=uuid4())
    member = MembershipSnapshot(
        id=member.id,
        user_id=member.user_id,
        cbo_id=member.cbo_id,
        group_id=member.group_id,
        scope=OrganizationScope(
            organization_id=member.scope.organization_id,
            foundation_id=member.scope.foundation_id,
            ancestry=(*member.scope.ancestry, publisher_id),
            kind=member.scope.kind,
        ),
    )
    restricted_id = uuid4()

    eligible, reason = evaluate_grow_program_membership_eligibility(
        publisher_organization_id=publisher_id,
        membership=member,
        stored_rules={"eligible_organization_ids": [str(restricted_id)]},
    )

    assert eligible is False
    assert reason == "member_not_in_allowed_cohort"
    assert str(restricted_id) not in reason


def test_publisher_scope_is_required_even_when_rule_is_unrestricted() -> None:
    eligible, reason = evaluate_grow_program_membership_eligibility(
        publisher_organization_id=uuid4(),
        membership=_membership(cbo_id=uuid4()),
        stored_rules={"eligible_organization_ids": []},
    )

    assert eligible is False
    assert reason == "member_outside_publisher_scope"


@pytest.mark.parametrize(
    "stored_rules",
    [
        {"eligible_organization_ids": ["not-a-uuid"]},
        {"eligible_organization_ids": [], "expression": "true"},
        {"eligible_organization_ids": ""},
    ],
)
def test_unknown_or_malformed_rules_fail_closed(stored_rules: object) -> None:
    with pytest.raises(ValueError, match="grow_program_eligibility_rules_invalid"):
        grow_program_eligibility_rules_from_storage(stored_rules)


def test_rules_round_trip_and_duplicate_ids_are_rejected() -> None:
    organization_id = uuid4()
    rules = GrowProgramEligibilityRules((organization_id,))

    assert (
        grow_program_eligibility_rules_from_storage(
            grow_program_eligibility_rules_to_storage(rules)
        )
        == rules
    )
    with pytest.raises(ValueError, match="grow_program_eligibility_rules_invalid"):
        GrowProgramEligibilityRules((organization_id, organization_id))


def test_api_omission_preserves_legacy_null_scope_only_rule() -> None:
    request = GrowProgramCatalogueCreateRequest.model_validate(
        {
            "title": "Cohort",
            "objective": "A defined learning objective.",
            "sponsor": "Foundation",
            "eligibility": "See the published eligibility details.",
            "scope_organization_id": str(uuid4()),
            "capacity": None,
            "enrollment_mode": "approval",
            "enrollment_opens_at": "2026-12-20T00:00:00Z",
            "enrollment_closes_at": "2027-01-20T00:00:00Z",
            "schedule": "Monthly",
            "budget_minor": None,
            "benefits": "Training.",
            "terms": "Participation terms.",
        }
    )

    assert request.content().eligibility_rules is None
    assert "eligibility_rules" not in _grow_content_payload(request)

    explicit_scope_only = GrowProgramCatalogueCreateRequest.model_validate(
        {
            **request.model_dump(mode="json"),
            "eligibility_rules": {"eligible_organization_ids": []},
        }
    )
    assert _grow_content_payload(explicit_scope_only)["eligibility_rules"] == {
        "eligible_organization_ids": []
    }
    assert explicit_scope_only.content().eligibility_rules == GrowProgramEligibilityRules()


def test_api_rejects_duplicate_ids_and_arbitrary_rule_fields() -> None:
    organization_id = uuid4()
    with pytest.raises(ValueError, match="duplicate_organization"):
        GrowProgramEligibilityRulesRequest.model_validate(
            {"eligible_organization_ids": [organization_id, organization_id]}
        )
    with pytest.raises(ValueError, match="Extra inputs are not permitted"):
        GrowProgramEligibilityRulesRequest.model_validate({"expression": "true"})


def test_public_catalogue_contract_does_not_return_cohort_ids() -> None:
    assert "eligibility_rules" in GrowProgramCatalogueCreateRequest.model_fields
    assert "eligibility_rules" not in GrowProgramCatalogueView.model_fields
    assert "eligible_organization_ids" not in GrowProgramCatalogueView.model_fields

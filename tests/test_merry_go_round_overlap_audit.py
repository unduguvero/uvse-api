"""Read-only MGR overlap audit behavior."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from runpy import run_path
from uuid import uuid4

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Membership, Organization


def test_overlap_audit_cli_requires_explicit_remote_read_only_flag() -> None:
    audit_module = run_path(
        str(Path(__file__).resolve().parents[1] / "scripts/audit_merry_go_round_overlaps.py")
    )
    audit_url = audit_module["_audit_url"]

    remote_url = "postgresql+psycopg://audit:test-only@audit.example.test/finance"
    with pytest.raises(ValueError, match="remote_database_requires_explicit_flag"):
        audit_url(remote_url, allow_remote_read_only=False)
    assert audit_url(remote_url, allow_remote_read_only=True).host == "audit.example.test"
    with pytest.raises(ValueError, match="postgresql_required"):
        audit_url("sqlite:///finance.db", allow_remote_read_only=True)


@pytest.mark.postgres
def test_overlap_audit_reports_distinct_active_programs_and_ignores_completed(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.finance.merry_go_round.audit import (
        find_active_merry_go_round_overlaps,
    )

    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="MGR Audit Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name="MGR Audit Branch",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo", name="MGR Audit CBO", parent_id=branch.id, parent_kind="branch"
        )
        session.add(cbo)
        session.flush()
        groups = [
            Organization(
                kind="group", name=f"MGR Audit Group {index}", parent_id=cbo.id, parent_kind="cbo"
            )
            for index in range(1, 4)
        ]
        session.add_all(groups)
        session.flush()
        shared, member_one, member_two, member_three = [
            create_identity(session, email=f"mgr-audit-{uuid4()}@example.com", request_id=uuid4())
            for _ in range(4)
        ]
        identities = (shared, member_one, member_two, member_three)
        for identity in identities:
            identity.status = "active"
            identity.activated_at = now - timedelta(days=30)
        memberships: dict[tuple[int, int], Membership] = {}
        for group_index, group in enumerate(groups):
            selected = (shared, identities[group_index + 1])
            for identity in selected:
                membership = Membership(
                    user_id=identity.id,
                    cbo_id=cbo.id,
                    group_id=group.id,
                    group_parent_id=cbo.id,
                    state="active",
                    starts_at=now - timedelta(days=30),
                )
                session.add(membership)
                memberships[(group_index, identities.index(identity))] = membership
        session.flush()

        programs: list[ContributionProgram] = []
        for index, group in enumerate(groups):
            program = ContributionProgram(
                owner_type="organization",
                owner_organization_id=group.id,
                scope_organization_id=group.id,
                initiator_identity_id=shared.id,
                program_type="merry_go_round",
                funding_mode="rotation",
                title=f"MGR overlap audit {index}",
                beneficiary_type="member",
                beneficiary_identity_id=shared.id,
                recurrence="weekly",
                state="proposed",
                version=2,
                approved_by=shared.id,
                approved_at=now,
            )
            session.add(program)
            programs.append(program)
            session.flush()
            first_identity = identities[index + 1]
            for position, identity in enumerate((shared, first_identity), start=1):
                session.add(
                    MerryGoRoundRecipient(
                        program_id=program.id,
                        rotation_number=1,
                        position=position,
                        membership_id=memberships[(index, identities.index(identity))].id,
                        identity_id=identity.id,
                        approved_by=shared.id,
                        approved_at=now,
                    )
                )
            session.flush()
            program.state = "active" if index == 0 else "paused" if index == 1 else "completed"
        session.flush()

        findings = find_active_merry_go_round_overlaps(session)
        assert len(findings) == 1
        assert findings[0].identity_id == shared.id
        assert findings[0].program_ids == tuple(sorted((programs[0].id, programs[1].id), key=str))

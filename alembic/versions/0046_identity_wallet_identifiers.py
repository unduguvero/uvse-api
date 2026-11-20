"""Add stable usernames and immutable wallet account numbers.

Revision ID: 0046_identity_wallet_identifiers
Revises: 0045_password_reset
"""

import re
import secrets
import string
from collections.abc import Sequence

import sqlalchemy as sa
from anyascii import anyascii

from alembic import op

revision: str = "0046_identity_wallet_identifiers"
down_revision: str | None = "0045_password_reset"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_USERNAME_SUFFIX_ALPHABET = string.ascii_lowercase + string.digits
_ACCOUNT_ALPHABET = string.ascii_uppercase + string.digits


def _username_base(first_name: str, last_name: str) -> str:
    transliterated = anyascii(f"{first_name}{last_name}").lower()
    normalized = re.sub(r"[^a-z0-9]+", "", transliterated)
    return normalized[:32] or "member"


def _new_username(base: str, used: set[str]) -> str:
    if base not in used:
        return base
    while True:
        suffix_length = secrets.randbelow(4) + 2
        suffix = "".join(secrets.choice(_USERNAME_SUFFIX_ALPHABET) for _ in range(suffix_length))
        candidate = f"{base[: 32 - suffix_length]}{suffix}"
        if candidate not in used:
            return candidate


def _new_account_number(used: set[str]) -> str:
    while True:
        groups = ["".join(secrets.choice(_ACCOUNT_ALPHABET) for _ in range(4)) for _ in range(4)]
        candidate = "-".join(groups)
        if candidate not in used:
            return candidate


def upgrade() -> None:
    op.add_column("uvse_identity", sa.Column("username", sa.String(length=32), nullable=True))
    op.add_column(
        "uvse_finance_wallet", sa.Column("account_number", sa.String(length=19), nullable=True)
    )

    connection = op.get_bind()
    active_without_profile = connection.scalar(
        sa.text(
            "SELECT count(*) FROM uvse_identity AS identity "
            "LEFT JOIN uvse_profile AS profile ON profile.user_id = identity.id "
            "WHERE identity.status = 'active' AND profile.user_id IS NULL"
        )
    )
    if active_without_profile:
        raise RuntimeError(
            "Cannot backfill active identities without profiles; resolve the missing legal names first"
        )

    used_usernames: set[str] = set()
    profiles = connection.execute(
        sa.text("SELECT user_id, first_name, last_name FROM uvse_profile ORDER BY user_id")
    )
    for user_id, first_name, last_name in profiles:
        username = _new_username(_username_base(first_name, last_name), used_usernames)
        connection.execute(
            sa.text("UPDATE uvse_identity SET username = :username WHERE id = :user_id"),
            {"username": username, "user_id": user_id},
        )
        used_usernames.add(username)

    used_account_numbers: set[str] = set()
    wallets = connection.execute(sa.text("SELECT id FROM uvse_finance_wallet ORDER BY id"))
    for (wallet_id,) in wallets:
        account_number = _new_account_number(used_account_numbers)
        connection.execute(
            sa.text(
                "UPDATE uvse_finance_wallet SET account_number = :account_number WHERE id = :wallet_id"
            ),
            {"account_number": account_number, "wallet_id": wallet_id},
        )
        used_account_numbers.add(account_number)

    op.create_check_constraint(
        op.f("ck_uvse_identity_username_format"),
        "uvse_identity",
        "username IS NULL OR username ~ '^[a-z0-9]+$'",
    )
    op.create_index(
        "uq_uvse_identity_username",
        "uvse_identity",
        ["username"],
        unique=True,
        postgresql_where=sa.text("username IS NOT NULL"),
    )
    op.create_check_constraint(
        op.f("ck_uvse_finance_wallet_account_number_format"),
        "uvse_finance_wallet",
        "account_number ~ '^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$'",
    )
    op.alter_column("uvse_finance_wallet", "account_number", nullable=False)
    op.create_index(
        "uq_finance_wallet_account_number",
        "uvse_finance_wallet",
        ["account_number"],
        unique=True,
    )
    op.execute(
        """
        CREATE FUNCTION uvse_identity_username_immutable_guard() RETURNS trigger AS $$
        BEGIN
          IF TG_OP = 'DELETE' THEN
            IF OLD.username IS NOT NULL THEN
              RAISE EXCEPTION 'Assigned identity usernames must remain reserved'
                USING ERRCODE = '23514';
            END IF;
            RETURN OLD;
          END IF;
          IF OLD.username IS NOT NULL AND NEW.username IS DISTINCT FROM OLD.username THEN
            RAISE EXCEPTION 'Identity usernames are immutable'
              USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_identity_username_immutable
        BEFORE UPDATE OF username OR DELETE ON uvse_identity
        FOR EACH ROW EXECUTE FUNCTION uvse_identity_username_immutable_guard()
        """
    )
    op.execute(
        """
        CREATE FUNCTION uvse_wallet_account_number_immutable_guard() RETURNS trigger AS $$
        BEGIN
          IF TG_OP = 'DELETE' THEN
            IF OLD.account_number IS NOT NULL THEN
              RAISE EXCEPTION 'Assigned wallet account numbers must remain reserved'
                USING ERRCODE = '23514';
            END IF;
            RETURN OLD;
          END IF;
          IF OLD.account_number IS NOT NULL
             AND NEW.account_number IS DISTINCT FROM OLD.account_number THEN
            RAISE EXCEPTION 'Wallet account numbers are immutable'
              USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER uvse_wallet_account_number_immutable
        BEFORE UPDATE OF account_number OR DELETE ON uvse_finance_wallet
        FOR EACH ROW EXECUTE FUNCTION uvse_wallet_account_number_immutable_guard()
        """
    )


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM uvse_identity WHERE username IS NOT NULL) "
        "OR EXISTS (SELECT 1 FROM uvse_finance_wallet WHERE account_number IS NOT NULL) THEN "
        "RAISE EXCEPTION 'Assigned usernames and wallet account numbers must remain reserved' "
        "USING ERRCODE = '23514'; END IF; END $$"
    )
    op.execute("DROP TRIGGER uvse_wallet_account_number_immutable ON uvse_finance_wallet")
    op.execute("DROP FUNCTION uvse_wallet_account_number_immutable_guard()")
    op.execute("DROP TRIGGER uvse_identity_username_immutable ON uvse_identity")
    op.execute("DROP FUNCTION uvse_identity_username_immutable_guard()")
    op.drop_index("uq_finance_wallet_account_number", table_name="uvse_finance_wallet")
    op.alter_column("uvse_finance_wallet", "account_number", nullable=True)
    op.drop_constraint(
        op.f("ck_uvse_finance_wallet_account_number_format"),
        "uvse_finance_wallet",
        type_="check",
    )
    op.drop_index("uq_uvse_identity_username", table_name="uvse_identity")
    op.drop_constraint(op.f("ck_uvse_identity_username_format"), "uvse_identity", type_="check")
    op.drop_column("uvse_finance_wallet", "account_number")
    op.drop_column("uvse_identity", "username")

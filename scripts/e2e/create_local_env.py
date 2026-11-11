"""Create persistent local-only API and database secrets for the E2E fixture."""

import base64
import json
import secrets
from pathlib import Path

from uvse_api.infrastructure.security.proofs import ProofProtector


def main() -> None:
    env_path = Path(__file__).with_name(".env")
    if env_path.exists():
        print("E2E local environment already exists; keeping its encryption keys.")
        return

    database_password = secrets.token_urlsafe(32)
    proof_encryption_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    proof_integrity_key = secrets.token_hex(32)
    asset_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    pin_pepper = secrets.token_hex(32)
    # Validate encryption key formats before persisting them.
    ProofProtector(proof_encryption_key, proof_integrity_key)
    values = {
        "DATABASE_URL": (
            f"postgresql+psycopg://uvse_e2e:{database_password}@127.0.0.1:5546/uvse_e2e"
        ),
        "ENVIRONMENT": "local",
        "REDIS_URL": "redis://127.0.0.1:6379/0",
        "PROOF_ENCRYPTION_KEY": proof_encryption_key,
        "PROOF_INTEGRITY_KEY": proof_integrity_key,
        "PRIVATE_ASSET_ENCRYPTION_KEY": asset_key,
        "WALLET_PIN_PEPPERS": json.dumps({"v1": pin_pepper}),
        "WALLET_PIN_ACTIVE_PEPPER_VERSION": "v1",
        "UVSE_E2E_POSTGRES_PASSWORD": database_password,
    }
    env_path.write_text("".join(f"{key}={json.dumps(value)}\n" for key, value in values.items()))
    env_path.chmod(0o600)
    print("Created private, local-only E2E secrets in scripts/e2e/.env.")


if __name__ == "__main__":
    main()

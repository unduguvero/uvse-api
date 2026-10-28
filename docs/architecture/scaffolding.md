# Safely scaffolding new UVSE API domains/features

The proposed domain/feature names are in `docs/architecture/planned-domains.json` (9 planned domains, 80 features). Actual runtime activation is managed separately in `src/uvse_api/domains/registry.py`.

Preview a feature without creating anything:

```sh
uv run python scripts/scaffold_feature.py iam identities
uv run python scripts/scaffold_feature.py finance wallets --layers schemas,service,repositories
```

The `--layers` options are: `router,schemas,models,service,repository,contracts,policies,events,handlers,tasks,workflows,rules,validators,exceptions`. Use `repository` (singular), not `repositories`.

Explicitly write only the requested empty source skeletons:

```sh
uv run python scripts/scaffold_feature.py iam identities --layers schemas,service,policies --write
```

The generator:
- Requires both the domain and feature to exist in the planned catalog and validates safe identifiers.
- Defaults to **dry run**, refuses existing features and overwrites, and creates only selected layer files plus `__init__.py` and a feature README.
- Never edits `domains/registry.py`, Alembic metadata, API routers, provider credentials, or another domain's business rules.
- Does **not** claim that any generated feature is implemented or secure. Add real tests, policies, model ownership and routes before activation.

Import boundaries can be checked independently:

```sh
uv run python scripts/check_architecture.py
```

Cross-domain imports of internal services/models/repositories are prohibited; consumers should import `domains.<other>.contracts` only. Direct `django` or `ninja` imports are rejected under `src/uvse_api`. The guard is static and does not replace review of dynamic imports, external service usage, or architectural contracts.

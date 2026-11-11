# Preview-first independent feature scaffolding

`docs/architecture/planned-domains.json` is design/scaffolding input. `src/uvse_api/domains/registry.py` controls actual runtime route activation. Neither entry nor generated skeleton means a capability works.

```sh
uv run python scripts/scaffold_feature.py notifications templates
uv run python scripts/scaffold_feature.py finance wallets --layers schemas,service,repository
```

Available layers: `router,schemas,models,service,repository,contracts,policies,events,handlers,tasks,workflows,rules,validators,exceptions`. Use singular `repository`.

After reviewing the preview, write selected new skeletons explicitly:

```sh
uv run python scripts/scaffold_feature.py notifications templates --layers schemas,service,policies --write
```

The generator validates catalog membership and safe identifiers, refuses existing features/overwrites, and creates only selected files plus package/README files. It does not activate routes, claim tables, register tasks or configure providers. All new persistence and contracts must follow [ADR 001](decisions-independent-platform.md); Django handovers, compatibility routes and gateway fallbacks are prohibited.

Before activation implement authenticated audience/purpose and actual resource scope, authoritative persistence, public contracts and meaningful denial/concurrency/failure tests. Review owned migrations on disposable PostgreSQL. Add only features needed for the current increment.

```sh
uv run python scripts/check_architecture.py
```

Cross-domain imports use `domains.<other>.contracts`, never private services/models/repositories. Static guards supplement source/runtime tests and do not prove arbitrary dynamic imports, raw SQL or HTTP fallback absence by themselves.

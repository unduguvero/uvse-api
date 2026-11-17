# UVSE production release decision

**Decision:** **NO-GO**
**Recorded:** 17 November 2026 (Africa/Nairobi)
**Scope:** FastAPI, Client/Admin mobile, database, providers and operational launch.

This is an explicit release decision, not a prediction. No production deploy, provider action, legal approval or operator approval was performed in this workspace.

## Gate summary

| Gate | Current state | Evidence required to close |
| --- | --- | --- |
| P0 legal/custody/privacy | BLOCKED | Written Kenyan legal/compliance review and data lifecycle policy |
| P0 hosting, TLS ingress, database recovery and secrets | BLOCKED | Named production environment/owners, secret manager, role separation, backup/PITR and successful restore rehearsal |
| P0 Daraja and Resend operations | BLOCKED | Approved sandbox rehearsal with correlated callback/delivery and alert evidence; production configuration remains separately approved |
| P0 worker, support and incident response | BLOCKED | Monitored bounded workers, dead-letter/alert path, staffed support and on-call incident rehearsal |
| P0 independent security review | BLOCKED | Completed scoped review, resolved or explicitly accepted findings, incident/key procedures |
| P0 audit and notification coverage | IN_PROGRESS | Resolve dynamic action/recipient mappings; verify persistence, delivery policy and production retention/alerts |
| P1 role/scope and organization operations | OPEN | Signed role matrix, required route contracts, wrong-scope/revocation tests and device flows |
| Client/Admin NativeKit cutover | IN_PROGRESS | Route-complete migration, old visual dependency removal, native font/CSS/accessibility evidence; 3 shared-runtime modules still import legacy visuals after the Client/Admin Community slice. Full mobile checks pass, while current-source physical-device and release review remain open. |
| API automated checks | PARTIAL_PASS | Lock, Ruff, format, mypy, Pyright and architecture checks passed; pytest: 212 passed / 662 skipped with guarded PostgreSQL URL unset. The local E2E fixture verifier passed eight-account auth/scoped-read journeys separately. |
| Release artifacts and device rehearsal | IN_PROGRESS | Earlier arm64 debug APKs were installed; fresh debug builds after the security-setup slice produced the same hashes and were not installed because ADB had no connected device. Later summary, invitation/onboarding, factor-recovery and invitation-management changes are JavaScript-only and have no fresh device run. Four-ABI `assembleRelease` APKs predate these slices. Client light Welcome/Login evidence is from the earlier APK; Admin could not be launched after ADB disconnected. Current-source release build, signing review and complete route evidence remain open. |

The detailed owner/status/test/evidence matrix is [uvse-readiness-traceability.md](uvse-readiness-traceability.md). The dated source audit and non-secret owner inputs remain in [the readiness audit](uvse-production-readiness-audit.md) and [inputs register](uvse-production-readiness-inputs-needed.md).

## Conditions before a new decision

The accountable Product, Finance Operations, Legal/Compliance, Security and Operations owners must review linked evidence and record approvals. The release owner must reconcile supported product scope, API contracts, tenant/role denial behavior, callback and outbox results, audit records, PostgreSQL recovery, mobile UI and rollback. No unresolved P0 may be represented as accepted through a local fixture, mocked test, source inspection, APK build or screenshot.

Any later `GO` must record the approved artifact/version/hash, deployment and rollback target, scope of supported roles/products, open non-blocking risks, approvers and decision date. Until that record exists, use **NO-GO**.

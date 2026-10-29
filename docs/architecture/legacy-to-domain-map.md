> **SUPERSEDED — HISTORICAL SOURCE INVENTORY ONLY (2026-10-29).** The table below records the former Django-derived decomposition. Its audiences, pilot, handover and gateway recommendations are not active policy. Use [current domain owners](domains.md), [the independent target map](target-file-map.md) and [ADR 001](decisions-independent-platform.md). No listed Django component supplies runtime authority or data to the new platform.

# Legacy Django ownership → UVSE API feature locations

This is a **source-derived mapping** and a **proposed target decomposition**, not a claim that the target features already exist. Audited against `undugufcms/main` on 2026-10-28. See `docs/migration/inventory.csv` for the concise 27-capability map.

| Django source | Target folder | Notes |
| --- | --- | --- |
| `users/models.py:CustomUser`, `users/api.py` | `domains/iam/identities` | Custom user identity; do not copy AbstractBaseUser directly |
| `users/models.py:Profile`, `users/api.py` | `domains/iam/profiles` | PII, document, contact and next-of-kin records |
| `users/authentication.py`, `users/token_views.py` | `domains/iam/authentication`, `sessions` | Session-bound JWT and refresh/revocation |
| `users/audiences.py`, `users/auth_policy.py` | `domains/iam/audiences`, `policies` | Client/Admin/Web/Onboarding audiences; server derives expected audience |
| `users/iam_security.py`, `users/security_onboarding.py`, `users/models.py:UserMFAFactor` | `domains/iam/mfa`, `devices` | Challenge expiry, passkeys, OTP/TOTP and device trust |
| `users/platform_admin_grants.py`, `users/permissions.py` | `domains/iam/grants`, `roles`, `policies` | Authenticated scoped administrator rights |
| `users/account_deletion.py` | `domains/iam/account_lifecycle` + `domains/compliance/privacy` | User request vs retention/privacy compliance |
| `communications/onboarding_invitations.py`, `onboarding_lifecycle.py` | `domains/iam/invitations`, `onboarding` | Token digest, single-use invitation and workflow |
| `users/consent.py`, `users/consent_mirror.py`, `users/legal_documents.py` | `domains/compliance/consent`, `legal_documents` | Approved legal versions and authoritative consent evidence |
| `users/onboarding_certificate.py`, `onboarding_assets.py` | `domains/compliance/certificates` | Signed/encrypted assets; legal acceptance and consent |
| `organization/models.py:Foundation`, `services/foundation.py` | `domains/organizations/foundation` | Singleton invariant |
| `organization/api/branches.py`, `cbos.py`, `groups.py` | `domains/organizations/branches`, `cbos`, `groups` | Parent-child scope hierarchy |
| `organization/services/membership.py`, `models.py:CboMembership` | `domains/organizations/memberships`, `approvals` | Approval and lifecycle history; CBO required, Group optional |
| `organization/api/roles.py`, `models.py:OrganizationalLeadership` | `domains/organizations/leadership` | Assignments owned by Organization, IAM evaluates authority |
| `organization/api/contributions.py`, `models.py:CboContribution` | `domains/organizations/contributions` | Obligation record; settled wallet movement is Finance-owned |
| `organization/services/referrals.py`, `models.py` | `domains/organizations/referrals` | Referral eligibility; Finance owns commission posting |
| `wallets/models.py:Wallet`, `api/profile.py`, `services/provisioning.py` | `domains/finance/wallets` | Owner/purpose policy and wallet provisioning |
| `users/models.py:WalletPIN`, `wallets/models.py:WalletSecurityState`, `WalletPinRecovery` | `domains/finance/wallet_security` | Finance owns wallet approval/security; IAM handles user step-up |
| `wallets/models.py:WalletMovement`, `services/ledger.py` | `domains/finance/ledger` | No unbalanced or partially committed movements |
| `wallets/models.py:Transaction`, `api/profile.py` | `domains/finance/transactions`, `transfers` | Idempotent intent, balance and authorization |
| `wallets/services/top_up.py`, `registration.py` | `domains/finance/deposits`, `registration_fees` | M-Pesa payment allocation and membership activation contract |
| `wallets/models.py:DarajaPaymentIntent` and provider evidence | `domains/finance/payment_intents` | Verified callbacks, evidence and retry state |
| `wallets/providers/daraja.py` | `integrations/daraja` | Replace Django settings with injected config; preserve provider protocol |
| `wallets/services/withdrawals.py`, `api/withdrawals.py` | `domains/finance/withdrawals` | Reservations, late callback and correct settlement |
| `wallets/models.py:TransactionReversalRequest` | `domains/finance/reversals` | Authorized compensating financial movements |
| `finance/models.py:SavingsAccount`, `FixedDeposit`, `SavingsGoal` | `domains/finance/savings`, `fixed_deposits` | Fees/interest, savings ledger, account lifecycle |
| `finance/models.py:ShareHolding` | `domains/finance/shares` | Share balances and audit |
| `finance/models.py:Loan`, `LoanRepayment`, `LoanInstallment`, `finance/api/loans.py` | `domains/finance/loans`, `loan_repayments` | Guarantors, installments, allocation |
| `finance/models.py:MerryGoRoundCycle`, `finance/api/mgr.py` | `domains/finance/merry_go_round` | 50/25/25 allocation and Group scope |
| `finance/services/reconciliation.py`, management commands | `domains/finance/reconciliation`, `scripts/` | Verification and safe operational CLI |
| `communications/models.py:NotificationPreference` | `domains/notifications/preferences` | User/tenant/audience/channel preferences |
| `communications/models.py:Announcement`, `AnnouncementRead` | `domains/communications/announcements` | Announcement creation and read receipts, Notifications delivers |
| `communications/models.py:Meeting`, `MeetingAttendee` | `domains/communications/meetings` | Meetings and RSVP |
| `communications/models.py:Message` | `domains/communications/messages` | Messaging permission and content; Notifications delivers events |
| `core/notification_email.py`, `email_backends.py`, `helpdesk/notifications.py` | `domains/notifications/templates`, `delivery` and `integrations/resend` | Fail-closed delivery; no OTP in logs |
| `helpdesk/models.py:TicketCategory`, `helpdesk/api/user.py` | `domains/support/categories` | Existing internal parity pilot; Django still owns schema |
| `helpdesk/models.py:Ticket`, `TicketUpdate` | `domains/support/tickets`, `replies`, `assignments` | Personal/agent access |
| `helpdesk/sla_monitoring.py`, `escalation.py`, `api/admin.py` | `domains/support/sla`, `escalations` | Timers, tasks, scoped admin |
| `helpdesk/models.py:TicketTemplate`, `CustomerSatisfactionSurvey` | `domains/support/templates`, `feedback` | Authorized templates and survey |
| `helpdesk/models.py:TicketMetrics` | `domains/support/reporting`, `domains/analytics/support_metrics` | Support owns metrics, Analytics reads projection |
| `analytics/api.py`, `analytics/schemas.py` | `domains/analytics/dashboards`, `registrations`, `security_activity` | Admin-scoped counts and sensitive login history |
| `analytics/consumers.py`, `analytics/routing.py` | `domains/notifications/realtime` or analytics-specific SSE | Check auth; historical open WebSocket is not a safe template |
| `core/idempotency.py`, `core/action_challenges.py` | `infrastructure/` + IAM/Finance feature adapters | Separate technical middleware from authorization decisions |
| `core/models.py`, audit bases in `users/`, `organization/` | `domains/audit/records` + infrastructure event outbox | Preserve immutable audit evidence and actor scope |
| `core/api.py`, `core/urls.py`, `api/api.py` | `api/`, `api/legacy/routes.py` | Composition and backward-compatible contracts |
| `core/settings.py`, `core/asgi.py`, `core/celery.py` | `core/config.py`, `main.py`, `infrastructure/workers` | Pydantic settings, ASGI, task setup |
| `geoip/*.mmdb` | `infrastructure/geoip/` | Review data licensing/freshness before reusing DB binaries |
| `pages/templates/*`, `pages/views.py` | `uvse-web` or docs | Django HTML pages are not FastAPI business modules |
| `core/pagination.py`, `core/redaction.py` | `shared/pagination.py`, `core/logging.py` | Small reusable infrastructure without business ownership |

## Ambiguities to decide before implementation

1. **Audit and Compliance domains:** these are proposed new boundaries; existing Django data may live in identity tables. Confirm ownership and avoid splitting writes until handover.
2. **Wallet PIN:** Finance owns wallet authorization inputs, but user MFA challenge handling remains in IAM. Both must be required where policy demands.
3. **Organization contributions and referrals:** Organization owns eligibility and obligations, Finance owns transfer/payment records. Cross-domain operations need explicit contracts/transaction handling.
4. **Device models:** IAM security devices and Notifications push installations are different records. Never infer a trusted device from a push token.
5. **Realtime dashboards:** Do not recreate the unauthenticated historical WebSocket path; authenticate and scope every consumer.
6. **Web/API routes:** preserve existing Django audience-specific behavior during migration. Changing URL prefixes does not grant rights.

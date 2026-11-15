# Expanded Internal Transfers Design

**Status:** Client source transfers, allocation legs and scoped Branch Admin source transfers are implemented; device acceptance remains open.
**Scope:** Client and Admin internal transfers, contributions, allocation splits, bulk payments and M-Pesa boundaries.

## Intent

Support real UVSE ledger transfers between members and authorized CBO, Group and Branch wallets. Deposits and withdrawals remain the only M-Pesa money movement. Every internal transfer remains KES, fee-free, journal-backed and auditable.

## Current source-backed gap

The Client API now supports same-CBO member transfers, a privacy-filtered CBO recipient directory, personal-wallet transfers to the member's CBO/Group/ancestor Branch, CBO/Group executive transfers to active members in the source scope, and related CBO/Group/Branch destination wallets. A single immutable quote/request can contain 2–100 destinations using exact minor amounts or basis points; one source hold and one balanced journal post every leg atomically. The Client Finance UI has single-recipient and multi-destination selection.

Branch Admins can read and initiate transfers from their exact assigned Branch wallet to eligible descendant Branch/CBO/Group wallets or active members within the authorized Branch subtree. These Admin transfers require recent Admin TOTP, use the shared hold, idempotency, journal, audit and notification path, and have zero transfer approvals. Foreign wallets, sibling Branch members and inactive assignments are rejected. Foundation Admin approval is not part of this rule. Group-to-member and CBO-to-member transfers continue through executive initiation and scoped approval rules. Contributions target one organization wallet per payment; a contribution obligation cannot use a multi-leg split. Automated API/mobile checks cover these paths; native Samsung verification has not been completed.

New contribution obligations require a timezone-aware deadline and are enrollment-required. Members can request to join or accept an Admin invitation; only after Admin approval and assignment can they pay. Partial payments are bounded by both their assigned remainder and the obligation's global remainder. Four durable reminder stages (72h, 24h, 6h, 1h) are dispatched by a bounded worker and target only active, approved, unpaid subscribers. Cleared members, pending/declined/unassigned members, closed or funded obligations and legacy aggregate obligations receive no reminders. The recurring scheduler must be configured and monitored before reminders are operational.

The quote/request/journal/hold paths already provide exact KES, source authorization, single-source holds, idempotency, recent MFA/Wallet PIN proofs, source approvals, audit, notices and transactional journal posting. New flows will extend those contracts through Finance-owned models and public Organizations authority contracts; no other domain's private ORM models will be imported.

## User-visible behavior

- A Client can send from their personal wallet to an eligible recipient who is an active member of the same CBO. Recipient search uses a privacy-filtered directory. A member identity cannot be a second administrative persona under UVSE's existing account-audience rule.
- A Client can send from their personal wallet to their current CBO, current Group, ancestor Branch wallet, or active member of the same CBO. Contribution obligations remain attached to one eligible organization destination.
- Current organization initiators can send from Group/CBO wallets to eligible member or organization destinations in the authorized hierarchy. A Branch Admin can initiate from the exact assigned Branch wallet into authorized descendants without approval. A destination never approves receipt.
- Group Leader, CBO Admin or Branch Admin approvals apply to the source wallet only. Existing separation-of-duties, fresh TOTP, amount-threshold and distinct-person rules remain in force.
- A split or bulk transfer has one source wallet and 2–100 destination legs. The Client can select multiple CBO members and organization wallets and set exact KES amounts or percentages. One source hold covers the exact total; the source-side approval decision covers the entire transfer; all legs post in one database transaction or none post. Rejections, expiration and cancellation release the single hold.
- A batch allocation uses exactly one mode: explicit KES minor-unit amounts summing to the source total, or basis-point percentages summing to 10,000. Percentage conversion uses largest remainder in descending fractional-remainder order, then destination stable key for ties. All legs must receive at least one minor unit. The immutable quote stores resolved per-leg KES amounts and the allocation mode.
- Batch posting creates one balanced journal with one source debit and one credit for each destination. No leg calls M-Pesa. A later external withdrawal must be created and approved as its own withdrawal request.

## Authorization and scope rules

| Source | Initiator | Allowed destinations | Required source approval |
| --- | --- | --- | --- |
| Personal member wallet | Authenticated Client member | Own active CBO, own Group, permitted Branch ancestor, same-CBO member personal wallet | None for personal outgoing funds; current MFA/PIN policy still applies |
| Group wallet | Assigned executive initiator; Admin operations remain policy-gated | Parent CBO; active members in that Group; permitted child-purpose wallet only if policy explicitly allows | Group Leader (plus configured additional distinct approvals) |
| CBO wallet | Assigned CBO executive initiator; Admin operations remain policy-gated | Child Groups; active CBO members; parent Branch only if expressly enabled | CBO Admin (plus configured additional distinct approvals) |
| Branch wallet | Exact active Branch Admin assignment | Descendant Branch/CBO/Group wallets and active members in authorized subtree | None; recent Admin TOTP and scoped policy checks apply |

The current executive appointment rule remains applicable to organization wallet initiators. Admin accounts and Client member accounts remain separate personas. A Client can never exercise staff CRUD or staff authority. No transfer crosses foundations or an unrelated organization subtree. Wallet purpose/account policy is checked on both ends. Destination balance/wallet existence is created only by the audited provisioning flow.

## Approaches considered

1. **Extend the existing single-destination FinanceRequest.** Lowest code volume but it cannot represent a source total and immutable multi-leg allocation without misleading destination fields or partial posting semantics.
2. **Add a separate transfer-batch request aggregate with immutable legs, sharing the proven source hold, approval and posting services.** Small additional schema, clear all-or-nothing semantics, and no change to existing single-transfer API contracts. **Chosen** because it preserves existing behavior and makes multi-leg integrity explicit.
3. **Represent each leg as an independent FinanceRequest.** Reuses most existing endpoints, but creates partial batch failure and independently expiring approvals/holds unless a second coordinator layer is added.

## API shape

The existing quote/request endpoints stay compatible. The quote body accepts either one wallet, one member ID, or an `allocations` list:

- `GET /api/v1/client/finance/transfer-destinations` returns authorized organization wallets; `GET /api/v1/client/finance/recipients` returns active same-CBO members with display name only.
- `POST /api/v1/client/finance/quotes` accepts `destination_wallet_id`, `destination_member_id`, or 2–100 `allocations` with destination plus amount or basis points. The quote response returns exact normalized legs, total, zero fee, approval count, expiry and policy snapshot digest.
- `POST /api/v1/client/finance/requests` requires quote ID, idempotency key, recent MFA and Wallet PIN; it creates one hold/request, applies source approval where required, and posts all legs atomically for zero-approval Client requests.
- Existing request list/detail/cancel and assigned Admin decision routes operate on the one aggregate request. Branch Admin transfer commands use the Admin audience and shared Finance ledger records; there is no approval step for those commands.

Responses never expose raw phone numbers, auth factors, callback capabilities, encrypted recipient values, other members' private account data or provider secrets. Invalid scope/destination returns a stable 404/409 result without disclosing another tenant's wallet existence.

## Persistence and ownership

FastAPI Finance owns: Branch purpose wallet provisioning; immutable `uvse_finance_quote_allocation` and `uvse_finance_request_allocation` rows; source hold; linked immutable journal batch and audit IDs; idempotency and lifecycle state. Tables are included in the ownership manifest/model registry and migration `0033_transfer_legs`. The aggregate retains one source, total, policy snapshot, hold, approval state, posting journal and ordered unique destination legs. Member references resolve to personal wallet IDs during quote creation; the stored leg never includes profile or contact data. PostgreSQL triggers reject update/delete and only allow inserts while the parent quote/request is in its allowed pre-settlement state.

Organization kind/ancestor/assignment facts are read only through the Organizations contracts. The wallet account key includes owner ID, organization kind and purpose; a Branch wallet cannot alias its child CBO ledger.

## State machine

```text
quoted -> pending_approval -> approved -> posted
       -> rejected / cancelled / expired
```

Insufficient funds, stale recipient membership, revoked source authority, changed approval policy, duplicate idempotency payload or any leg failure rejects the whole command and leaves no partial postings. A provider is never contacted from this state machine.

## Non-goals and release gates

- No M-Pesa person-to-person, organization-to-person or organization-to-organization payments. Provider APIs are reserved for personal STK deposits and approved external withdrawals.
- No cross-currency, overdraft, cash advance, split fees, partial batch settlement or destination-side approvals.
- Do not create a general Group pot for MGR. MGR must use its own purpose-segregated custody/accounting design before activation.
- Batch size, percentage rounding, account eligibility and threshold approval behavior must be unit/integration tested. Production activation still requires treasury, regulatory, incident and provider approvals.

## Contributions and reminder contract

- An Admin invitation is accepted by the member before an Admin approves and assigns an amount. A member may request to join; the Admin then approves and assigns an amount.
- Each enrolled member's partial payments reduce only their assigned remaining amount and the shared obligation remainder. A split transfer is rejected as a contribution payment.
- Reminder rows are created with the obligation; a bounded scheduled worker rechecks status, active membership, approved assignment and unpaid balance before enqueuing in-app and email notices transactionally. Resend delivery remains asynchronous.
- Legacy obligations without enrollment retain aggregate payment compatibility and do not receive individual reminders. Scheduler setup and monitoring remain an operational gate.

## Test acceptance

Test same-CBO member transfer, wrong-CBO and self-transfer denial; Client to Branch/CBO/Group; Group/CBO source approval and Branch Admin zero-approval descendant bounds; org-to-member and org-to-org; destination-side no-approval; exact amount and percentage split conservation; deterministic remainder; zero fee; insufficient balance; reservation; duplicate idempotency; concurrent competing batches; rejected/expired/cancelled hold release; mid-leg database failure rollback; append-only journal/audit; recipient privacy; audience isolation; bulk limits; and proof that no internal operation invokes a payment provider. Contribution coverage must also verify enrollment transitions, assigned/global caps, partial payments, split rejection, selective reminders and duplicate dispatch.

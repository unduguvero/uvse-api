# Contribution Programs, Grow and Merry-Go-Round Design

**Status:** Draft for product review; no implementation changes for this proposal yet.
**Owners:** `uvse-api` owns business rules, persistence, ledger movements, audit and notifications. `uvse-mobile` presents Client and Admin journeys. Contributions and MGR appear in Grow; ordinary transfers and transaction history remain in Finance.

## Intent

Expand the current one-off organization contribution obligation into member and organization goal programs, welfare causes, recurring cycles, and a distinct merry-go-round (MGR) rotation. Keep each collected shilling in a ledger-backed, purpose-segregated escrow until an approved release or refund. Provide traceable, private notifications and audit evidence for consequential actions across the full API, not only Finance.

## Current state from source

- `uvse_api.domains.finance.contributions` currently owns `ContributionObligation`, `ContributionPayment`, `ContributionSubscription`, and `ContributionReminder`. Obligations are scoped to CBOs/Groups; the API exposes Admin create/read/cancel, Client read/join/invitation acceptance, and Admin assignment. Payments are linked to posted Finance requests.
- The current API has no member goal proposal, goal beneficiary/payout, escrow account, recurring program/cycle, extension request, program closeout/refund, or MGR rotation/recipient model.
- Contribution interfaces currently appear inside the Finance shared screen in `uvse-mobile`; `grow` currently renders a “coming soon” state. The shared package already has API-backed navigation tests, but `uvse-mobile/e2e/README.md` documents that no complete native journey has been run.
- API-wide audit and notification primitives exist: `append_audit` requires the caller transaction and allowlisted metadata; `NotificationEvent`, inbox, encrypted email outbox, and delivery workers are available. Source inspection found many audited and notified mutations across IAM, Organizations, Finance and Compliance; the coverage is not uniform. A domain-by-domain action inventory and tests are required before claiming API-wide coverage.

## Product decisions supplied by the user

- Use separate contribution program and cycle models; do not overload the current aggregate obligation with MGR rotation state.
- If an approved goal is ended below target, or MGR is cancelled before a member receives a scheduled turn, refund each payer to the source wallet from which their payment was taken.
- Escrow release requires both the Branch Admin responsible for the escrow and the Admin responsible for the goal-owning organization.
- A participant invited by an Admin accepts first; an Admin then approves and assigns that participant's amount.
- Executives are member-side Client identities. They can initiate organization requests within their appointments. Admin identities approve those requests in the Admin audience; an identity never combines Client-member and Admin roles.
- Contributions use KES and internal ledger transfers only. Direct M-Pesa transfer is not a contribution or MGR settlement mechanism.

## Goals

1. Let a Client member propose a personal goal with amount, duration, cause/category and a beneficiary wallet owned by that initiator.
2. Let CBO/Group executives request organization-sponsored goals, projects and welfare programs; the scoped Admin approves or declines them.
3. Support two explicitly selected funding modes: a fixed total goal with an adjustable participant allocation, and per-participant matching where every approved participant's assigned amount increases the target by that amount.
4. Let initiators request member participation and invite eligible members. Let organizations invite eligible child organizations; the target organization Admin accepts before its members can enroll.
5. Support partial payments, deadline reminders, approved extensions, safe cancellation/refund, successful payout and recurring program cycles.
6. Run MGR as a separate Group-scoped program with approved participants, immutable round order, a defined per-cycle collection amount, one recipient per cycle and an explicit restart-or-stop decision after a complete rotation.
7. Display all member journeys in Grow. Display scoped setup/review, participant management and release actions in the Admin app.
8. Establish an API-wide, source-backed audit/notification coverage register for consequential IAM, Organizations, Finance and Compliance actions.
9. Verify behavior using disposable PostgreSQL integration tests, Client/Admin app workflow tests and native device journeys where the connected Android device and test build allow.

## Non-goals and safety boundaries

- No provider transfer for contributions, refunds, goal payouts or MGR cycles. Deposits into a member wallet and withdrawals through the existing external payout workflow remain separate capabilities.
- No direct arbitrary-amount payout from shared obligations, unbalanced journal posting, non-idempotent refund, implicit fund release, commingling with general Branch/CBO/Group wallets, or Admin bypass of tenant scope.
- No interest, yield, loan, savings, investment, member credit, or MGR promise of a legally reviewed financial product. Product/legal approval remains a release gate.
- No PII, health details, invitation proof, security factor or payment credentials in audit detail, notification copy, logs or generic email payloads.
- Historical `ContributionObligation` behavior remains readable and payable under its existing compatibility rules until an explicit migration path is reviewed. New programs use new tables and APIs.

## Approaches considered

1. **Expand `ContributionObligation` with type flags, beneficiary columns, recurrence and round fields.** Lowest initial migration cost, but fixed goals, personal beneficiaries, cross-organization invitations and rotating MGR payouts would share incompatible state transitions. Rejected for lifecycle and accounting risk.
2. **Create separate program and cycle aggregates, using existing Finance journal/hold primitives and a purpose-segregated escrow ledger.** More schema and service work; cleanly separates proposals, recurring cycles, subscriptions and MGR rounds while retaining one source of accounting truth. **Selected by the user.**
3. **Build MGR and goals as independent products with no shared contribution primitives.** Clear isolation but duplicates participant enrollment, deadlines, payment allocation, refunds, audit and notification behavior. Rejected unless later rules prove MGR accounting cannot share the approved program/cycle foundation.

## Proposed domain model

The following are design names, subject to repository naming review before migrations:

- `ContributionProgram`: program owner (member or organization), initiating identity/persona, organization scope where applicable, type (`personal_goal`, `organization_goal`, `welfare`, `merry_go_round`), title/description/category, funding mode (`fixed_total`, `matched_per_participant`, `rotation`), currency, recurrence rule, lifecycle state, version, approval evidence and immutable beneficiary descriptor.
- `ContributionCycle`: one independently accounted occurrence with target, start/due/end times, cycle number, participant/order snapshot, lifecycle state and program-version reference. Recurrence creates new cycles; a completed/refunded cycle is never reset in place and no funds silently carry into the next cycle.
- `ContributionParticipation`: invited/requested/accepted/approved/declined/removed states; member or invited child-organization target; assigned amount; approval actor; cycle/program linkage; versioned audit evidence. Member invitation acceptance precedes Admin approval and assignment.
- `ContributionPaymentCommand` and `ContributionPaymentAllocation`: an idempotent Finance-owned command plus immutable journal allocation to program, cycle, payer, exact source wallet, restricted Branch escrow and KES amount. This uses the Finance journal directly because the ordinary `FinanceRequest` contract only supports wallet-to-wallet transfers and cannot safely target a restricted ledger account. It is the basis for payer-specific refunds and reconciliation.
- `ContributionEscrowAccount`: Finance-owned restricted-purpose ledger wallet key and Branch custodian scope. The Branch Admin acts as custodian; they are not the beneficial owner of the money. Program/cycle sub-ledger allocations identify each beneficial balance. Ordinary transfer APIs cannot debit escrow.
- `ContributionPayout` / `ContributionRefund`: idempotent commands with immutable source, destination, amount, approvals, journal and audit references. A refund credits the original payment source wallet. A goal payout credits the approved member or organization wallet. MGR payout credits only the approved recipient for that round.
- `ContributionReminder`: durable due-stage delivery records attached to cycles and eligible unpaid approved participants. Prior 72h/24h/6h/1h reminder behavior can be reused through a compatible abstraction.
- MGR-specific round/recipient rows may be separate from generic `ContributionCycle` where rotation invariants require a distinct ordering/uniqueness constraint. The order locks before the first collection/payment.

All amounts use existing KES integer minor units. Escrow and payout journals remain the accounting authority; balance projections are reconciled from the immutable journal. Migrations remain FastAPI-owned and registered in the ownership manifest.

## Proposed state machines

### Goal, organization project and welfare program

```text
proposed -> pending_admin_approval -> approved/enrolling -> active
         -> extension_requested -> active | expired
active -> completion_requested -> release_pending -> completed
active -> end_requested -> release_pending -> completed (target met)
        -> refund_pending -> cancelled (target not met)
pending_admin_approval -> declined
```

- A member proposal is approved by the scoped CBO Admin or Group Leader responsible for that member's selected Community. An organization goal is initiated by an authorized Executive and approved by the Admin for the exact owning organization.
- Admin approval records the approved funding mode, target/per-participant amount, due date, beneficiary, participants or invitation policy, and allowed child-organization scope.
- A member who wants to invite another person submits an invite suggestion to the scoped Admin. The Admin approves/rejects the suggestion and may adjust program amount, duration, participant set or assignments before sending an invitation to the suggested member. The recipient accepts/declines; after acceptance, the Admin approves and assigns the amount. This preserves the existing accept-before-assignment rule and ensures unsolicited invitations do not bypass Admin review.
- An organization can request a descendant organization to join an approved goal. The target organization's Admin accepts before that organization's members are offered participant invitations. Executive authority cannot cross the approved organization subtree.
- Target, date, assignment or participant changes create a new audited version. Changes cannot reduce the remaining liability below funds already collected or erase a payment. A participant cannot be silently removed after payment; the Admin must settle/refund their amount or preserve its obligation.
- A fixed-total program keeps its approved total target. A matched-per-participant program computes the total target as the sum of approved participant assignments; enrolling an additional participant increases the target only when the Admin approves and assigns them. The member-facing UI must show the new total before that approval takes effect.
- An initiator may request an extension before or after expiry, but no new payout occurs while extension is pending. If rejected, the program becomes eligible for approved end/refund; expiry alone never releases escrow.
- Completion and early termination need an explicit scoped Admin decision. If the target is met, completion or early end releases funds to the initiator's approved beneficiary wallet. If early end occurs below target, refund each payer to their original source wallet. Release/refund remains pending until both the Branch custodian and goal-owning organization Admin approve. Each ledger command is idempotent and posts all required entries atomically.

### Recurring programs

- The recurring program stores a weekly/monthly rule and creates a new cycle with its own amount, participant snapshot, due date, reminders, escrow allocations and closeout.
- The proposed default is that approved participants carry forward but can opt out before a cycle starts; new participants must be approved. The program owner/Admin confirms the cycle configuration before it opens. No cycle reuses prior-cycle funds or payment rows.
- A failed cycle follows the approved extension or refund process; it does not automatically borrow from the next cycle.

### Merry-go-round

```text
draft -> pending_admin_approval -> enrolling -> scheduled -> collecting
      -> release_pending -> next_round (repeat) -> rotation_complete
      -> stop_requested -> completed | refund_pending -> cancelled
```

- A Group Executive initiates a scheme. The Group's Admin approves contribution amount, cadence, due time, participant list, recipient order, Branch escrow scope and restart/stop terms.
- Every approved participant has one position in an immutable rotation. Each round targets the sum of approved participant dues and has exactly one recipient. The next recipient cannot be paid until the current round's required dues are fully funded and reconciled.
- Mid-round joins, recipient reordering and target decreases are disabled. Participant changes take effect only before a new round opens and require Admin approval.
- If the round misses its deadline, it may receive an approved extension. If the scheme is cancelled before a participant's scheduled turn, every still-unsettled payer is refunded to their original wallet; already completed rounds remain settled. The UI shows this rule before consent.
- After every approved participant has received one cycle, the Admin and participants choose a new full rotation or stop; the system does not silently restart.

## Authorization matrix (proposed)

| Action | Client/member | Executive in Client | Scoped Admin in Admin | Branch Admin custodian |
|---|---|---|---|---|
| Propose personal goal | Submit proposal for own active Community scope | Same as member where eligible | Review/approve/decline; set initial terms | No proposal privilege by custody alone |
| Initiate CBO/Group program | No organization authority by membership alone | Initiate within active exact CBO/Group appointment | Review/approve exact owned scope | No proposal privilege by custody alone |
| Join/invite participant | Request to join; accept/decline own invitation | Same participant actions | Invite, accept child-organization requests, approve/assign, decline and guarded removal | No participation decision by custody alone |
| Invite child organization | None | Request/invite only where authorized by approved program | Owning/target organization Admin accepts within descendant scope | None |
| Pay or view own amount | Pay own approved assignment; see own Community-safe data | Same Client capabilities | No member impersonation or personal-wallet payment | No access to private participant details unless needed for documented release checks |
| Request extension/end | Initiator requests | Initiator requests | Approve/decline scoped request; authorize refund/release | Review escrow condition and approve/reject custody step |
| Release payout/refund | Cannot release | Cannot release | Approve beneficiary/program outcome | Approve custody/reconciliation step; neither party can bypass the other |
| MGR round setup/order | View own invitation/position | Initiate Group scheme if appointed Executive | Approve participants, amount, schedule, order and closeout | Approve escrow release/refund only |

All roles are evaluated against current audience, identity, session purpose, exact assignment and live organization hierarchy inside each mutation transaction. Member and Admin personas remain distinct. No source or destination outside the authorized foundation subtree is disclosed.

## Escrow, accounting and security invariants

1. Each payment is one balanced internal ledger posting from the payer's eligible wallet to the program/cycle escrow allocation. No provider is called.
2. The escrow ledger is Branch-scoped custody with a restricted purpose and program/cycle-level beneficial sub-ledger. It is not the Branch Admin's personal wallet or a general Branch wallet, and cannot be spent through regular Finance transfer routes.
3. Release requires exact reconciliation, no unresolved reversals/disputes, valid destination, all cycle conditions, and distinct approvals from the Branch custodian and goal-owning organization Admin. An organization beneficiary's destination is its approved organization wallet; a personal beneficiary is the initiator's approved active member wallet.
4. Refund rows are generated from immutable payment allocations and use the original payer/source wallet. Retries reuse an idempotency key and can never refund more than the unreversed payment amount. Refund all unsettled payers on approved cancellation; never refund a completed MGR round payout.
5. Concurrent payments, member enrollment, extensions, closeout, refund and payout serialize on the program/cycle and wallet/escrow rows. Unique constraints and journal balance checks enforce exactly-once outcomes.
6. Failure to create audit, state transition, journal or mandatory in-app notice/outbox intent rolls back the command. Provider email delivery is asynchronous and does not roll back committed finance.
7. Sensitive welfare details and private member data stay outside notification and audit metadata. Read access to sensitive case details is separately scoped and audited.

## API contract outline

Exact paths and schema names will be fixed in the implementation plan after repository contract review. The proposed resource family is:

- Client: create/read own proposals and programs, list Community invitations/participation, request/accept/decline participation, pay assigned cycle amount, request extension/end, view own payment/refund/payout state, and respond to MGR invitations.
- Admin: list scoped proposals/programs/cycles; approve/decline and version terms; invite/approve/assign/remove eligible participants; accept/reject descendant organization invitations; create cycle; approve extension/end; review reconciliation and separately approve the custodian step where a Branch Admin is the actor.
- Branch Admin: list only escrow batches in the assigned Branch, inspect reconciliation totals and approve/reject a release/refund custody step. Do not expose member contact details or unrestricted escrow transfers.
- System worker: create due reminders and recurrence cycles idempotently; process only bounded batches with row locks and audit/outbox. No worker may self-approve release.
- All mutating endpoints require idempotency keys, explicit state-version checks, stable conflict/blocker responses and exact-audience session authorization. Error responses must not reveal another tenant's program existence.

## Audit and notification coverage requirements

- Create a catalog of consequential actions per API area: IAM/authentication (security-sensitive sign-ins, MFA/PIN/session/recovery changes), invitation/onboarding, Organization create/archive/assignment/membership/executive changes, Finance quote/request/approval/journal/transfer/fee/payout/escrow/contribution, and Compliance consent/legal/KYC access/review/retention.
- Audit every successful and denied business mutation with actor, audience, action, resource, exact scope, request correlation, outcome, state version and allowlisted machine details. Audit reads only when privacy, legal or sensitive financial evidence policy requires it. Never audit passwords, TOTP, recovery codes, Wallet PIN, raw identity documents or payment credentials.
- For each action, specify which subjects receive in-app notices, which event classes also receive email, and which are intentionally silent. Outbox intent is written in the command transaction; email remains encrypted, redacted and asynchronous. Never email every refresh/read.
- Existing shared audit/notification contracts remain the writers. Add a source-backed audit/notification matrix and tests for missing events, failed command rollback, idempotency, recipient isolation and safe content. No generic middleware may emit duplicate or unscoped notices.

## Grow UI and journey requirements

- Member Grow tabs/cards: My goals; Community/organization causes; Welfare; Contributions to me; Invitations; MGR schemes; history/receipts. Finance remains the home for wallet, transaction, transfer, deposit and withdrawal actions.
- Guided creation flow: program type → beneficiary/scope → fixed or matched funding → amount/participant assignment → duration/recurrence → invite participants/child organization → review and submit → approval status. Show progress, clear required fields, KES formatting and a plain explanation of refunds/escrow before final submit.
- Admin review flow: queue → scoped details/breadcrumb → participant and amount changes → approve/reject with reason code → notifications. Release flow separately shows reconciliation and the two independent approval states.
- MGR setup flow: cadence/amount → Group → participant and member order → start/due dates → Branch escrow → refund and restart terms → review/submit; separate round cards show paid/owed totals, current recipient and audited release state.
- Empty/loading/error/conflict/offline states must be truthful. No fake success, hidden contribution mutation in Finance, or unavailable action presented as enabled.
- Welfare cause copy is privacy-safe. Show no diagnosis/health details in push/email previews or shared audience screens.

## Verification plan

- API/PostgreSQL: migration up/down/re-upgrade, ownership/metadata drift, role/scope denial, idempotent program proposals, fixed/matched target arithmetic, organization invitation, participant approval and assignments, partial/overpayment, concurrency, all reminder boundaries, expiry/extension, two-party release, exact-beneficiary payout, payer-specific refunds, MGR order/one-payout-per-round/restart/cancel/refunds, reconciliation and injected transaction failures.
- Notifications/audit: every catalogued action and its recipients, no event on failed transaction, no duplicate under retry, denied actions recorded without mutation, privacy and audience isolation, email outbox encryption and generic welfare copy.
- Mobile: Client/Admin API adapter contract tests and journey tests for goal creation, Admin approval, join/matching, partial payment, reminders, extension, completion, payout, refund and MGR rounds. Verify Grow owns all contribution actions and Finance remains unchanged.
- Native: on the available Samsung device, execute at least one full member goal and Admin approval/release, one cancellation/refund and one MGR round. Capture sanitized Client/Admin screenshots for light and dark themes; no secrets, personal documents or real money movement.
- E2E uses only the reusable Greek-themed disposable test database and isolated PostgreSQL schemas. Use sandbox/test evidence only. No live Daraja or production account action.

## Review decisions still needed in the design

The following are proposed defaults for approval; they change financial behavior and must be explicitly reviewed:

1. **Matched targets:** each newly approved participant adds their Admin-assigned amount to the target; the total is visible before the assignment becomes active. Existing payments remain credited after target growth.
2. **Payer source wallet:** each contribution payment must be funded by the payer's own personal wallet. Refunds return to that exact wallet, including after the member's Community membership ends.
3. **Recurring enrollment:** approved participants carry forward by default but can opt out before a cycle opens; additional members need Admin approval; no funds carry forward.
4. **MGR readiness:** every participant's assigned contribution for a round must be fully paid and reconciled before its one recipient is paid. A missed deadline can be extended by Admin; otherwise scheme cancellation refunds unsettled payers.
5. **Starting supported scope:** begin with member goal proposals, CBO/Group programs, participant invitations, matching/fixed modes, escrow, closeout/refund and reminders; implement MGR only after shared escrow, approval, refund and reconciliation invariants pass in production-like tests.
6. **API-wide audit/notification rollout:** inventory first, then close gaps by domain and severity. User/security/financial lifecycle actions receive in-app notices; email is limited to security alerts, required decisions, high-priority finance events and configured reminders; read-only APIs remain silent except audited sensitive access.

## External and production release gates

- The user selected Branch Admin plus goal-owner organization Admin as independent escrow release approvers; precise step-up/MFA, substitution, timeout and emergency recovery rules must be implemented and tested before custody is activated.
- Reusable test database and native evidence are test-only. Do not expose production escrow or create a production-held balance until ledger ownership, legal/regulatory treatment, segregation, reconciliation, disputes, dormant balances and incident procedures have qualified review.
- Reminder CLI scheduling, monitoring, retries, alerting and privacy-safe email delivery must be deployed as a supervised operational service before deadlines are relied on.
- No implementation or public promise should imply regulated custody, pooled investments or guaranteed returns without required legal and product approval.

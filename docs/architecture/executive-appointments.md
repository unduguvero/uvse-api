# Member executive appointments

Executive is a Client membership office, not an Admin assignment. A member
keeps the `member` audience and signs into the Client app. An Admin/Group
Leader identity cannot become a member under the exclusive audience rule; a
staff person who also needs member services uses a separately invited Client
identity. Executive appointments create no finance permission or action.

## Offices and scope

Each CBO and Group has three office slots: `chairperson`, `secretary`, and
`treasurer`. A current member can hold one office per organization, and an
office has one current holder per organization. A Group-placed member may hold
one office in the parent CBO and another in their Group. CBO Admin assigns
CBO offices; Group Leader assigns offices in the exact assigned Group. Branch,
Foundation, platform and Client actors cannot assign or demote these offices.

## Persistence and lifecycle

`uvse_executive_appointment` is FastAPI-owned and registered in the explicit
SQLAlchemy metadata and ownership manifest. It links a membership, member
identity and CBO/Group organization. It stores office, active/revoked state,
version, timestamps and assigning identity. Partial unique indexes protect the
one-office-per-member/org and one-holder-per-office/org rules. Revoked rows are
retained as history.

Only active, unexpired memberships with active, verified identities can be
appointed. Changing an office revokes the previous row and adds a new row in
one command. Demotion revokes the current appointment; it does not end
membership or delete history. Ending membership revokes every active office
attached to that membership in the same database transaction. Appointment,
demotion and membership-end changes write audit and outbox evidence atomically.

## API contracts

- `GET /api/v1/admin/community/people?organization_id=...` includes each
  membership's current `executive_appointment_id`, `executive_office`, and
  `executive_version` for that organization (all null when no current office).
- `PUT /api/v1/admin/community/organizations/{organization_id}/executives/{membership_id}`
  takes `{office, expected_version?}` and an `Idempotency-Key`. A missing
  version creates a first appointment; changing an existing office requires
  its current version. A repeated occupied office or stale revision returns
  `409`.
- `POST /api/v1/admin/community/executives/{appointment_id}/demote` takes
  `{expected_version}` and an `Idempotency-Key`. It returns the retained
  appointment in `revoked` state.
- `GET /api/v1/client/community` includes only the signed-in member's own
  `cbo_executive_office` and optional `group_executive_office`. Other members'
  office titles are not added to the Client directory.

## Mobile

Admin Community shows office controls only for CBO Admins in their CBO and
Group Leaders in their Group. Members must have active membership; the app
offers appointment/change/demotion controls with versioned API writes and
confirmed server results. Client Community shows the signed-in member's own
office or ordinary-member status on the CBO and optional Group cards.

Finance services may later consume this authoritative office data through a
separate finance design. No transaction, approval, signatory or spending
authority is implied by this feature.

# Phase 6 summary

## Test results

**None.** Nothing was built or run where the code was written. The last known result is from Phases 1 to 4: 276 of 277
backend tests passed, and the cause of the failure was fixed but not tested again.

## Completed

- **Authorization test:** every endpoint for every role, without a role, without a session, at another site, and from
  another organization. A new endpoint without an entry in the table fails the test.
- **Security review** of the code: 12 results, all corrected, with regression tests ([security-review.md](security-review.md)).
- **AI check** with the real model, and a **load test** with 2,000 devices. Both only run in development.
- **Backup** and **restore test** as scripts.
- **Page test:** opens every page in the menu of every role.
- **Guides** for users and administrators, a [test plan](testing.md) and a [pilot plan](pilot-plan.md) with rollback.

No database migration and no new library was needed.

## Changed behaviour

- Risk values are empty for people without `risk:read`.
- Evaluations of a site can be requested every two minutes.
- Administrators cannot change the permissions of a role that they have themselves.
- A remediation task needs evidence of its own device.
- Submitted evidence is cleaned more strictly.
- AI answers from before this version are hidden. Ask again.

## Not included

- **An adapter for a real system.** Production refuses synthetic data, so it contains only what people enter by hand until
  Q8 is answered and an adapter is written.
- **A penetration test** of the running system.
- **Results.** The tests, the scan of the libraries, the restore on another machine and the approval of the pilot are up to
  the owner.

## Check first

1. The backend tests ([testing.md](testing.md), section 1).
2. The six changes in behaviour above.
3. The conditions in the [pilot plan](pilot-plan.md).

## Questions

| # | Question | Needed for |
|---|---|---|
| Q2 | Which AI models are approved? | The pilot |
| Q5 | How long must audit logs and evidence be kept? | The pilot |
| Q7 | May guest accounts sign in? | The pilot |
| Q8 | Which system is connected first? | Automatic data |
| Q18 | Are the proposed speed limits right? | Accepting Phase 6 |
| Q19 | May the person who submitted evidence resolve the finding with it? | The pilot |

## Next

Build and test, enter the results in [testing.md](testing.md), and correct what fails. Then decide about the pilot.

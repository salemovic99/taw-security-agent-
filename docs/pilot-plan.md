# HQ pilot: deployment and rollback plan

A proposal. **The pilot starts only after written approval by the owner.** Names, dates and limits are still to be filled in.

## What is possible now

There is no adapter for a real system yet, and production refuses synthetic data. This leaves two ways:

| | Pilot A: by hand | Pilot B: with one real source |
|---|---|---|
| Data | Selected devices and zones, entered by people | One system at headquarters, read automatically |
| Shows | Roles, findings process, reports, AI, operation | Also inventory, detection and data age |
| Needs first | Nothing more | A decision on the system (Q8), its documentation, a read-only account, and a new adapter |

Recommendation: start with A for a short time to test operation and roles, then B. Only B shows whether the platform finds
real problems.

## Scope

- One site: headquarters. At most ten people, all from IT.
- No changes to any device by the platform. It has no function for that.
- Real findings are handled in the usual process. The platform is not yet the leading record.

## Conditions for the start

- [ ] All tests in [testing.md](testing.md) are recorded, and important results are fixed.
- [ ] The restore test succeeded on another machine.
- [ ] The code repository is private.
- [ ] Two administrators, a risk approver and an auditor are named.
- [ ] Entra ID requires assignment, and MFA applies.
- [ ] The server has encrypted disks, a TLS certificate, and is reachable only from the internal network.
- [ ] Backups run daily and go to another machine.
- [ ] Q2 (models), Q5 (retention) and Q7 (guest accounts) in [decisions.md](decisions.md) are answered.
- [ ] For B: the account was tested and cannot write. The owner has approved the integration.
- [ ] The people taking part know what is stored about them. Clarify with the responsible person whether employee data, such
      as names of computers and users, needs further approval.

Approved by: ____________  Date: ____________

## Steps

1. Install as described in [installation.md](installation.md), section 5. Set `TAW_VERSION` to the released version.
2. Check: every service is healthy, sign-in works, a person without a role sees nothing.
3. Make a backup and run the restore test with it.
4. Give the roles. Enter zones, or enable the one integration.
5. Compare 20 devices with reality. Correct the cause of every difference before continuing.
6. Publish two or three policies. Check a sample of the results by hand.
7. Work with it for the agreed time, with a short meeting every week.

## Measure

| Question | Proposed goal |
|---|---|
| Are the devices right? | At least 95 % of a sample of 20 |
| Are the findings real? | At most 20 % false positives |
| Are AI facts right? | No invented fact in 20 checked analyses |
| Is it available? | At least 99 % during working hours |
| Does access work? | Nobody saw data without permission |

## Stop at once when

- somebody sees data without permission,
- the platform disturbs a source system or the network,
- a secret appears in a page, report or log, or
- data is lost and cannot be restored.

## Rollback

**Stop the pilot.** Nothing in the network depends on the platform, so stopping it has no effect on operation:

1. `docker compose --profile ai stop`. This keeps all data.
2. Disable the read-only accounts in the source systems, and the application in Entra ID.
3. Make a last backup, and decide who keeps it for how long.
4. Delete the data only after written approval. `docker compose --profile ai down -v` deletes it permanently.

**Go back to the previous version** after a failed update: see [installation.md](installation.md), section 7. Everything
entered since the backup is lost if the database has to be restored, so write it down first.

## End of the pilot

The owner decides with the results: extend to other sites, change something and repeat, or stop.

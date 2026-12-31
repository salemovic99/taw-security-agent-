# Administrator guide

For the people who run the platform. Installation, backup, upgrade and common errors are in
[installation.md](installation.md). Run the commands in the project folder on the server.

## Regular work

| When | What |
|---|---|
| Daily | **Integrations**: is each one healthy? `docker compose ps`: is each service healthy? Was a backup made? |
| Weekly | Copy backups to another machine. Check free disk space with `df -h` and `docker system df` |
| Monthly | `sh scripts/restore-test.sh` with the newest backup. Update images and packages, and scan them (see [testing.md](testing.md)) |
| Every three months | Review **Users**: does everyone still need their roles? Have an auditor look at the audit log |
| Yearly, or earlier | Replace the client secret of Entra ID and the TLS certificate before they expire |

## Users and roles

- People appear under **Users** after their first sign-in, without a role.
- **Show access** adds and removes roles, for one site or for the organization, and optionally until a date. Changes
  apply at once.
- When somebody leaves, deactivate them here, and remove them from the application in Entra ID.
- You cannot give roles to yourself or change the permissions of a role that you have, and one permanent administrator must remain. Have at least two.
- For other needs, create a custom role under **Roles and permissions**. Custom roles always apply to one site and cannot
  manage users or roles.

Nobody left who can sign in as administrator? A person who signed in before can be appointed on the server:
`docker compose exec backend python -m app.cli grant-admin --user-id ID`. This is recorded in the audit log.

## Sites, zones and devices

Add sites under **Sites** and zones under **Network zones**. The zones decide to which part of the network a device
belongs, and thereby influence its risk. Enter the criticality of important devices: without it, their risk stays
provisional. An inactive site is no longer synchronized or analyzed.

## Integrations

**Only adapters with synthetic data exist now, and production refuses them.** Until the first real one is written,
production contains only what people enter by hand.

For real ones: use an account that can only read. Put its secret in a file, and enter only the name of the file. The
platform refuses settings that look like a password. Enabling an integration needs `integrations:manage` and is recorded.

States: *healthy*, *partial* (some records were rejected: see the history), *stale* (no success for too long), *failing*,
*pending* (never ran), *disabled*.

## Policies, documents and risk exceptions

- Each new policy version needs approval by a second person, and so does each document for the AI.
- Check a new policy under **Security evaluations** a few minutes after publishing. Many *unknown* results mean that a
  source does not deliver the information.
- Risk exceptions last at most 365 days. The platform reopens the finding afterwards.

## AI

- The models run on the server. After changing `AI_MODEL` in `.env`, download the model and start again
  ([installation.md](installation.md), section 4).
- Failed runs are listed on the page of the AI analyst. `docker compose logs ai-worker` has details.
- Text in a device name or an event could try to influence the AI. Such records are marked in the result. Look at them:
  they can be a sign of an attack.

## Logs

- `docker compose logs --since 1h backend` (or another service). In production each service keeps at most 200 MB.
- Every error on a page has a reference. Search for it in the log, and in the audit log.
- The audit log cannot be changed or deleted by the application. It is never cleaned up automatically, so watch its size.

## Removing a secret from evidence

Submitted texts are cleaned, but no rule recognizes every secret. Evidence cannot be changed in the application. If a
secret was stored anyway:

1. **Replace the secret in the source system.** Removing the copy is not enough: people may have read it, and backups and
   AI results may contain it.
2. With the approval of the owner, make a backup and overwrite the content on the server. Replace `EVIDENCE-ID`:

```sh
docker compose exec -T postgres psql -U taw_owner -d taw_guardian -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
ALTER TABLE evidence DISABLE TRIGGER evidence_append_only;
UPDATE evidence SET sanitized_payload = '{"removed": "Contained a secret"}' WHERE id = 'EVIDENCE-ID';
ALTER TABLE evidence ENABLE TRIGGER evidence_append_only;
COMMIT;
SQL
```

The audit log does not record this step. Write down who did it, when and why.

## In an emergency

| Situation | First step |
|---|---|
| An account was misused | Deactivate it under **Users**; its sessions end at once. Then block it in Entra ID |
| Everyone must be signed out | `docker compose restart redis` is not enough, because sessions are stored. Use the command below |
| The platform itself may be compromised | `docker compose stop nginx`. Keep everything else for the investigation, and save the logs |
| A secret became known | Replace it in the source system first, then in `secrets/`, then recreate the services that use it |
| Data is damaged | Stop `nginx` and the workers, then restore a backup ([installation.md](installation.md), section 6) |

Signing everybody out deletes the sessions (database 1 of Redis), not the queued jobs:

```sh
docker compose exec redis sh -c 'REDISCLI_AUTH="$(cat /run/secrets/redis_password)" redis-cli -n 1 flushdb'
```

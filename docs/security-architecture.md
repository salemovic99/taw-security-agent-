# Security architecture

## Sign-in

1. The browser opens `/api/v1/auth/login`. The backend stores a random state, nonce and PKCE verifier in Redis for ten
   minutes and gives the browser a cookie that ties the attempt to it.
2. Entra ID authenticates the user, including any Conditional Access and MFA rules, and returns a code.
3. The backend checks the state (single use) and the cookie, then exchanges the code using the client secret.
4. It verifies the ID token: RS256 signature, issuer, audience, tenant, expiry and nonce.
5. It creates a session in Redis. The browser receives a random identifier in a `__Host-` cookie that is `Secure`,
   `HttpOnly` and `SameSite=Lax`. Redis stores only a hash of it.

Sessions end after 30 minutes without activity and after 8 hours at most. Entra tokens are discarded after sign-in.

Development sign-in with synthetic users needs `AUTH_MODE=dev`. The application refuses to start with that setting
when `APP_ENV=production`, which is the default, and production sign-in ignores sessions of synthetic users.

## Authorization

- Permissions have the form `module:action`. Roles contain permissions. Assignments give a user a role, for one site or
  for all sites, optionally until a date.
- The backend reads the user and permissions from the database on every request, so changes apply immediately.
- `users:manage`, `roles:manage` and `role_assignments:manage` could be used to gain anything else. Only the built-in
  Administrator role has them.
- Nobody can give roles to themselves or change the permissions of a role that they have. They can give up a role. One
  permanent administrator must always remain; the check locks the role, so parallel requests cannot get around it.
- Refused requests are recorded in the audit log.

## Threats and controls

| Threat | Control in Phase 1 |
|---|---|
| Stolen or fixed session | HttpOnly `__Host-` cookie, new identifier at sign-in, short lifetime, sign-out on the server |
| Cross-site request forgery | `SameSite=Lax` and a token header on every change |
| Cross-site scripting | React escaping and a Content Security Policy with a nonce for each request |
| Open redirect after sign-in | Only local paths are accepted |
| Access to another site or organization | Checks on each record, 404 across organizations, composite foreign keys |
| Altered audit trail | Triggers block changes; the application account does not own the tables |
| Leaked secrets | Files outside Git and images; redaction in audit records; rejected input is not repeated in errors |
| Forged client address | Nginx overwrites `X-Forwarded-For` |
| Flooding and password guessing | Nginx rate limits; no passwords are stored |
| Compromised container | Unprivileged users, read-only file systems, no capabilities, database network without internet |

## Integrations and evidence

- Adapters can only check, read and translate. Only mock adapters exist, and production refuses them.
- New integrations are disabled. Enabling one needs `integrations:manage` and is recorded in the audit log.
- Settings that look like a credential are refused. `secret_reference` holds only the name of a secret file.
- Payloads and configurations are sanitized before storage. For evidence that people submit, the strict rules for
  device configurations apply to every text, so harmless words after "password" or "key" can disappear too. The
  sanitizer recognizes known patterns, so it can miss an unusual one. Test it with samples before importing real
  configurations.
- The content hash is calculated after sanitizing, so it cannot be used to guess a removed secret.
- Errors of a source are stored as short messages without the received data.
- Exports are limited to 10,000 rows, contain only permitted sites, are recorded, and cannot contain formulas.

## Findings, policies and risk

- Status changes follow a fixed table. Each one is stored in a history that cannot be changed.
- Resolving a finding needs `findings:validate`, a reason, and evidence of the same asset that is newer than the last
  detection.
- Nobody can approve their own policy version or risk exception, or verify their own task.
- Policies contain data only: no scripts, commands or regular expressions.
- Risk is calculated with a fixed formula and a stored version of the weights. No AI is involved.

## AI

| Threat | Control |
|---|---|
| Data leaves the company | The model runs in Ollama on a network without internet. LangSmith tracing is switched off. Only the separate download service has internet access, and it is not connected to any data |
| Instructions hidden in records or documents (prompt injection) | The model has no tools and cannot choose data. Records are passed as JSON and declared as data. Records that seem to address the AI are reported to the reader |
| Data of another site or without permission | Queries are limited by the permissions of the person who asked. These are read again before the result is stored. Document search applies them inside the query |
| Results reveal more than the reader may see | A reader needs the permission for every source of an analysis. Conversations are private, and old answers are hidden after losing a permission |
| Invented facts | Facts must cite supplied sources. Addresses, links, versions, scores with decimals and codes must occur in the cited source. Whole numbers are not checked. Otherwise the result is discarded |
| False certainty | Missing and old information is determined by the platform and always shown. It also limits the stated confidence |
| Overload | One run at a time, limits for size, steps, time and open requests |
| Unsuitable documents | Known secrets are removed, and a second person must approve each document |

No defense against prompt injection is complete. A manipulated record can still make an answer misleading, for example
by describing a problem as harmless. For this reason the AI changes nothing, and people review its results.

The checks compare details, not meaning. A sentence can cite the right source and still misunderstand it.

## Reports, notifications and audit log

- A report can be read only with the permission for each kind of record in it. The permissions of the requester are checked
  again when the report is created. Each download is recorded.
- After losing a permission, people no longer see notifications that depend on it.
- Audit records without a site, such as sign-ins, are visible only with an organization-wide permission.
- CSV files cannot run formulas. This also applies to reports and the audit log.
- `notifications:manage` has no effect yet. It is reserved for channels such as email.

## Later phases

- **Live integrations:** read-only accounts, explicit approval, and an outbound network limited to the source systems.

## Known limits

- A database administrator can change audit records. If that matters, export the log to a separate system.
- Traffic between containers on the same host is not encrypted.
- Signing out ends the platform session and redirects to the Entra sign-out page. It does not end sessions in other apps.
- The secret files must be readable by the container users. The private `secrets` directory protects them on the host.
- All workers and the backend share one Redis password. A compromised worker could create a session.
- One person can submit evidence and use it to resolve a finding (Q19 in `decisions.md`).
- Encrypt the server's disks and the backups. The platform does not do this.

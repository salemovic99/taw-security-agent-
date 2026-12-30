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
- Nobody can change their own roles. One permanent administrator must always remain; the check locks the role, so
  parallel requests cannot get around it.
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

## Later phases

- **Integrations (Phase 2):** read-only accounts, disabled by default, approval before activation, payloads sanitized
  before storage.
- **AI (Phase 4):** collected data and documents are treated as untrusted text. The model gets no tools that change
  anything, retrieval is filtered by permission before the search, output is validated against a schema, citations
  must refer to evidence that was supplied, and people review the results.

## Known limits

- A database administrator can change audit records. If that matters, export the log to a separate system.
- Traffic between containers on the same host is not encrypted.
- Signing out ends the platform session and redirects to the Entra sign-out page. It does not end sessions in other apps.
- The secret files must be readable by the container users. The private `secrets` directory protects them on the host.
- Encrypt the server's disks and the backups. The platform does not do this.

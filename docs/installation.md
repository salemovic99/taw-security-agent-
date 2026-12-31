# Installation

Run everything on the target machine, from the project folder.

**Requirements:** Docker Engine with Compose 2.24 or newer, and OpenSSL. About 4 CPU cores, 8 GB of memory and 40 GB of
disk without the AI. The production limits add up to roughly 8 GB. Plan at least 16 GB more, preferably on a GPU, for the
AI service; the exact amount depends on the model.

## 1. Test the backend

This uses a temporary database and needs no configuration.

```sh
docker compose -f compose.test.yaml run --rm --build backend-tests
docker compose -f compose.test.yaml down
```

## 2. Start the development environment

```sh
sh scripts/generate-secrets.sh
cp .env.example .env
docker compose up -d --build --wait
docker compose exec backend python -m app.cli seed-dev
```

Open http://localhost:8080 and choose a synthetic user. API documentation: http://localhost:8080/api/v1/docs.
The mock integrations fill the inventory about a minute after `seed-dev`. If it stays empty, look at the history on the
Integrations page and at `docker compose logs celery-worker celery-beat`. Findings appear up to two minutes later.

End-to-end tests and code checks need Node.js 24:

```sh
cd frontend
npm install
npx playwright install chromium
npm run typecheck && npm run lint && npm run test:e2e
```

## 3. Freeze dependencies

The project was written without running a package manager, so it has version ranges but no lock files. After the tests
pass, record the exact versions and commit them. Both Dockerfiles use these files when they exist.

```sh
docker compose run --rm --no-deps backend pip freeze --exclude taw-guardian-backend > backend/constraints.txt
(cd frontend && npm install --package-lock-only)
```

Check `backend/constraints.txt`: remove any line that is not `name==version`. Also replace the image tags in
`compose.yaml` and the Dockerfiles with current supported versions, and scan for known vulnerabilities:

```sh
(cd frontend && npm audit)
docker scout cves taw-guardian/backend:local   # or the scanner you use
```

## 4. Local AI

Optional. Without it everything else works. AI requests then wait, and fail after a little more than an hour with the
message that the AI worker is not running.

1. Give Docker enough memory. The proposed model needs about 6 GB for itself. In Docker Desktop: **Settings > Resources**,
   at least 12 GB for everything together. With less, set a smaller model in `.env`, such as `AI_MODEL=qwen2.5:1.5b`. Its
   answers are weaker and are rejected more often.
2. In `.env`, set `COMPOSE_PROFILES=ai`, and the models if you want others.
3. Download the models. This is the only step that needs internet access, about 6 GB:

   ```sh
   docker compose run --rm ollama-download
   ```

4. Start everything, and add the example documents in development:

   ```sh
   docker compose up -d --build --wait
   docker compose exec backend python -m app.cli seed-dev
   ```

5. Open a finding and choose **Analyze finding**, or open **AI security analyst**.

Docker on a Mac cannot use the graphics processor, so an analysis can take several minutes there. If answers end with "took
too long", use a smaller model or raise `AI_REQUEST_SECONDS`. A whole run still ends after 15 minutes. After changing a
model, repeat steps 3 and 4. Documents are prepared again automatically.

For a server with an NVIDIA graphics processor, install the NVIDIA Container Toolkit and give the `ollama` service access
to it in your own Compose file. This is not included.

## 5. Production

### Register the application in Entra ID

1. **App registrations > New registration.** Accounts in this directory only. Redirect URI, type **Web**:
   `https://YOUR-ADDRESS/api/v1/auth/callback`.
2. **Certificates & secrets:** create a client secret. Note its expiry date: sign-in stops working then.
3. **Token configuration:** add the optional ID token claim `email`.
4. **API permissions:** only delegated `openid`, `profile` and `email`.
5. **Enterprise applications > your app > Properties:** set **Assignment required** to Yes, then assign the IT staff.

### Configure and start

1. Run `sh scripts/generate-secrets.sh`.
2. Put the client secret in `secrets/entra_client_secret`, and the certificate chain and key in `secrets/tls.crt` and
   `secrets/tls.key`. Then run `chmod 644 secrets/*`. The directory itself stays private.
3. Copy `.env.example` to `.env` and set:

   ```sh
   COMPOSE_FILE=compose.yaml:compose.prod.yaml
   PUBLIC_URL=https://YOUR-ADDRESS
   ENTRA_TENANT_ID=...
   ENTRA_CLIENT_ID=...
   BIND_ADDRESS=...   # internal address of the server
   ```

4. Start the platform and create the organization:

   ```sh
   docker compose up -d --build --wait
   docker compose exec backend python -m app.cli init-org --name "Tawabel" --site-code HQ --site-name "Headquarters"
   ```

5. Sign in once. The page shows your user ID and says that you have no role. Make yourself administrator:

   ```sh
   docker compose exec backend python -m app.cli grant-admin --user-id YOUR-USER-ID
   ```

6. Appoint a second administrator in the application. Nobody can change their own roles.

Use a separate machine for development. Both environments share the project name and therefore the data volumes.

## 6. Backup and restore

```sh
mkdir -p backups && chmod 700 backups
docker compose exec -T postgres pg_dump -U taw_owner -Fc taw_guardian > "backups/taw-$(date +%Y%m%d-%H%M).dump"
```

Schedule this daily, and copy the encrypted result and the `secrets` directory to another machine. Redis needs no
backup: it holds sessions and queued jobs.

To restore, replacing the current data:

```sh
docker compose --profile ai stop nginx backend celery-worker celery-beat ai-worker
docker compose exec -T postgres dropdb -U taw_owner --force taw_guardian
docker compose exec -T postgres createdb -U taw_owner taw_guardian
docker compose exec -T postgres pg_restore -U taw_owner -d taw_guardian --exit-on-error < backups/FILE.dump
docker compose exec -T postgres psql -U taw_owner -d taw_guardian -c \
  "REVOKE ALL ON DATABASE taw_guardian FROM PUBLIC; GRANT CONNECT ON DATABASE taw_guardian TO taw_app;"
docker compose up -d --wait
```

On a new server, first start only PostgreSQL (`docker compose up -d --wait postgres`) so that the accounts exist.
Practise this before the pilot. A backup that was never restored is not proven.

## 7. Upgrade and rollback

Set `TAW_VERSION` in `.env` to a new value for each release, so that the images of the previous release remain.

1. Make a backup.
2. Get the new code, change `TAW_VERSION`, and run `docker compose up -d --build --wait`. Migrations run automatically.
3. Run `docker compose exec backend python -m app.cli sync-roles`.
4. Check sign-in, the user list and `docker compose ps`.

To roll back, return to the previous code and `TAW_VERSION`. If the release changed the database, restore the backup too.
Do not use `alembic downgrade` in production: it deletes data.

## 8. Problems

| Sign | Likely cause |
|---|---|
| `migrate` fails with "password authentication failed" | The secrets changed after the database was created. Change the password in PostgreSQL too. |
| `backend` is unhealthy and `docker compose logs postgres` says `Role "taw_app" does not exist` | The database setup was interrupted. In a new installation without data, run `docker compose down -v` (this deletes the database) and start again. |
| `backend` stops at start | `docker compose logs backend` names the missing setting |
| "The sign-in failed" | `docker compose logs backend`: the message has the Entra error code (AADSTS number) |
| `bind: address already in use` on port 8080 | Another program uses the port. In development, set `DEV_PORT` (for example `8090`) and the same port in `PUBLIC_URL` in `.env`, then run `docker compose up -d --wait` |
| "The AI worker is not running" | Set `COMPOSE_PROFILES=ai` in `.env` and start again |
| "The model … is not installed in Ollama" | `docker compose run --rm ollama-download` |
| "The AI service cannot be reached", or `ollama` restarts | Often too little memory: `docker compose logs ollama` |
| "The AI answer did not pass the checks" | Try again. If it happens often, use a larger model |
| A report stays "Queued" | `docker compose logs celery-worker`. After an hour it is marked as failed |
| No notifications arrive | Check `celery-beat` and `celery-worker`, and the choices under **Settings** |
| Microsoft reports a redirect URI mismatch | `PUBLIC_URL` and the registered URI differ |
| An error shows a reference | Search for it in the backend log and in `audit_logs.correlation_id` |

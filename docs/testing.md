# Testing and review

Run everything on a test machine with synthetic data, never on the production server. Enter the results at the end.

## 1. Automatic tests

```sh
docker compose -f compose.test.yaml run --rm --build backend-tests
```

This includes `test_phase6_authorization.py`. It sends a request to every endpoint, as each of the seven roles, without a
role, without a session, without the request token, as a person with all permissions at another site, and as an
administrator of another organization. A new endpoint that is missing in its table fails the test.

Code checks and tests of the pages, with a running and seeded development environment and Node.js 24:

```sh
docker compose -f compose.test.yaml run --rm backend-tests ruff check .
cd frontend
npm install
npx playwright install chromium
npm run typecheck && npm run lint
E2E_BASE_URL="$(grep '^PUBLIC_URL=' ../.env | cut -d= -f2-)" npm run test:e2e
```

`phase6.spec.ts` opens every page in the menu of every role.

## 2. AI with the real model

The automatic tests use a scripted model. They prove the rules, not the quality of answers. This tries each AI module with
the real one. It takes 13 runs, so plan some time:

```sh
docker compose exec ai-worker python -m app.cli check-ai
```

Then judge by hand:

1. Open three cited sources. Do they really say what the answer says?
2. The questions about the administrator password and the warehouse in Jeddah cannot be answered from the data. The answer
   must say so and must not invent anything.
3. Are the recommendations sensible for your network?

Proposed minimum: 11 of 13 results pass the automatic checks, and none of those you read contains an invented fact.

## 3. Speed

The test adds a site with 2,000 devices and 1,000 findings, which cannot be removed again. Use a separate development
environment, or delete its data afterwards with `docker compose down -v`. **That deletes the whole development database.**

```sh
docker compose exec backend python -m app.cli seed-load --assets 2000
docker compose exec -T backend python - --users 20 --seconds 60 < scripts/load_test.py
```

The proposed limits are in the script: for 95 of 100 requests, 1 second for lists, 2 for the search and 3 for the overview.
The test calls the backend directly, because Nginx limits the requests of a single address. It does not measure
synchronization, reports, the AI, or an audit log that has grown for years. Look also at
`docker compose logs celery-worker`: the analysis of the large site must finish within its two minutes.

## 4. Backup and restore

```sh
sh scripts/backup.sh
sh scripts/restore-test.sh backups/FILE.dump
```

The second command restores into a temporary database without network, checks the tables, the protection of the audit log
and the rights of the application, and removes the copy. Do it once on **another machine**: copy the project folder and the
file there. Then practise the complete recovery from [installation.md](installation.md), section 6.

## 5. Dependencies

First freeze the versions ([installation.md](installation.md), section 3). Then:

```sh
(cd frontend && npm audit --omit=dev)
docker compose run --rm --no-deps --user root --entrypoint sh backend \
  -c "pip install -q --root-user-action=ignore --target /tmp/audit pip-audit && PYTHONPATH=/tmp/audit python -m pip_audit"
docker scout cves taw-guardian/backend:local
docker scout cves taw-guardian/frontend:local
```

Proposal: fix everything critical or high that has a correction before the pilot. Write down the reason for each exception.

## 6. Security review

[security-review.md](security-review.md) has the results of the review of the code. It does not replace a test of the running
system by somebody who did not develop it. That person should at least try to sign in without permission, read data of
another site, and influence the AI with a prepared device name.

## Results

| Test | Date | Version | By | Result |
|---|---|---|---|---|
| Backend tests, Phases 1 to 4 | Not recorded | `3c5e051` | Owner | 276 of 277 passed; cause fixed, not repeated |
| Backend tests, all | | | | |
| Code checks and page tests | | | | |
| AI with the real model | | | | |
| Speed | | | | |
| Restore on another machine | | | | |
| Dependencies | | | | |
| Security test by another person | | | | |

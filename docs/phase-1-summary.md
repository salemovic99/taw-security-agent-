# Phase 1 summary

## Test results

**None.** At the owner's request nothing was installed, built or run on the development machine. The code was only
reviewed by reading. Expect to fix some problems during the first build. The steps are in `installation.md`.

## Completed

- Documentation: design, ERD, security, plan, traceability, decisions, installation and rollback.
- All 46 tables as SQLAlchemy models and a reversible migration, with indexes, constraints and append-only triggers.
- Entra ID sign-in, server-side sessions, CSRF protection and synthetic users for development.
- Seven default roles, custom roles, assignments per site or organization with expiry, and audit records.
- Pages: login, my access, users, roles and permissions.
- Compose files for development, production and tests; a Celery job that closes expired role assignments.
- Unit, integration, authorization and end-to-end tests.

## Not included

- Everything in Phases 2 to 6. Tables for these modules exist, but no features use them.
- Management of organizations and sites. `init-org` creates one organization and its first site.
- Deleting or renaming custom roles.
- A viewer for the audit log (Phase 5). Records are written from now on.
- Lock files. They are created during the first build.

## Check first

1. Dependency and image versions were chosen from memory. Confirm that they are current and supported.
2. `test_migration_matches_models` compares the two schema definitions. A failure there names the difference.
3. The Content Security Policy: look for blocked scripts in the browser console after the first production build.
4. Microsoft sign-in cannot be covered by automated tests. Try it with a test registration.

## Next step

Build, test and review Phase 1, and answer the questions in `decisions.md`. Phase 2 starts after acceptance.

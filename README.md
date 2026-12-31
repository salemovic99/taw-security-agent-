# TAW Guardian AI

Self-hosted network security posture management for Tawabel IT.

**Status: All six phases are written: 1 Foundation, 2 Infrastructure management, 3 Security intelligence, 4 AI
intelligence, 5 Operations, 6 Testing and deployment. Phases 1 to 3 have been built and started. The first run of the backend tests for Phases 1 to 4
passed 276 of 277; the cause of the failure was fixed, but the tests have not been repeated. Phases 5 and 6 have not been built. There is no adapter for a real system yet.**
Follow [docs/installation.md](docs/installation.md) to build it, run the tests and start it.

| Document | Content |
|---|---|
| [Phase 1 summary](docs/phase-1-summary.md), [Phase 2 summary](docs/phase-2-summary.md), [Phase 3 summary](docs/phase-3-summary.md), [Phase 4 summary](docs/phase-4-summary.md), [Phase 5 summary](docs/phase-5-summary.md), [Phase 6 summary](docs/phase-6-summary.md) | What is included, what is not, what to check |
| [Decisions and open questions](docs/decisions.md) | Where the specification was unclear, and what needs your answer |
| [Technical design](docs/technical-design.md) | Architecture, modules, data flow, API |
| [Database ERD](docs/database-erd.md) | All 46 tables and their relationships |
| [Security architecture](docs/security-architecture.md) | Sign-in, permissions, isolation, threats |
| [Implementation plan](docs/implementation-plan.md) | Six phases with acceptance criteria |
| [Traceability](docs/traceability.md) | Each requirement, its phase and its status |
| [Installation](docs/installation.md) | Development, testing, production, backup, rollback |
| [User guide](docs/user-guide.md), [Administrator guide](docs/administrator-guide.md) | Daily work with the platform |
| [Testing and review](docs/testing.md) | All tests, and a table for the results |
| [Security review](docs/security-review.md) | What was found in the code, and what was corrected |
| [Pilot plan](docs/pilot-plan.md) | Conditions, steps, goals and rollback |

```
backend/    FastAPI application, Celery worker, Alembic migrations, tests
frontend/   Next.js application, Playwright tests
infra/      Nginx and PostgreSQL configuration
scripts/    Secret generation, backup, restore test, load test
compose*.yaml   Shared, development, production and test environments
```

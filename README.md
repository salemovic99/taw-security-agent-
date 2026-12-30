# TAW Guardian AI

Self-hosted network security posture management for Tawabel IT.

**Status: Phases 1 (Foundation), 2 (Infrastructure management) and 3 (Security intelligence) are written. The code has
not been built or tested yet.**
Follow [docs/installation.md](docs/installation.md) to build it, run the tests and start it.

| Document | Content |
|---|---|
| [Phase 1 summary](docs/phase-1-summary.md), [Phase 2 summary](docs/phase-2-summary.md), [Phase 3 summary](docs/phase-3-summary.md) | What is included, what is not, what to check |
| [Decisions and open questions](docs/decisions.md) | Where the specification was unclear, and what needs your answer |
| [Technical design](docs/technical-design.md) | Architecture, modules, data flow, API |
| [Database ERD](docs/database-erd.md) | All 46 tables and their relationships |
| [Security architecture](docs/security-architecture.md) | Sign-in, permissions, isolation, threats |
| [Implementation plan](docs/implementation-plan.md) | Six phases with acceptance criteria |
| [Traceability](docs/traceability.md) | Each requirement, its phase and its status |
| [Installation](docs/installation.md) | Development, testing, production, backup, rollback |

```
backend/    FastAPI application, Celery worker, Alembic migrations, tests
frontend/   Next.js application, Playwright tests
infra/      Nginx and PostgreSQL configuration
scripts/    Secret generation
compose*.yaml   Shared, development, production and test environments
```

# Technical design

## System

A modular monolith with separate background workers and a local AI service. Only Nginx is reachable from the network.

```mermaid
flowchart LR
  user([IT staff browser]) -->|HTTPS| nginx
  subgraph edge network
    nginx --> frontend[frontend<br/>Next.js]
    nginx -->|/api| backend[backend<br/>FastAPI]
  end
  subgraph data network, no internet
    postgres[(postgres<br/>pgvector)]
    redis[(redis)]
    worker[celery-worker]
    beat[celery-beat]
    migrate[migrate<br/>one-off]
  end
  subgraph ai network, no internet
    ollama[ollama<br/>Phase 4]
  end
  backend --> postgres & redis
  beat --> redis --> worker --> postgres
  migrate --> postgres
  backend -->|sign-in| entra([Microsoft Entra ID])
  worker -.->|Phase 2, read-only| sources([UniFi, Zabbix, Intune, Defender])
  worker -.->|Phase 4| ollama
```

Dotted lines do not exist yet. From Phase 2 the worker needs a network with controlled outbound access.

## Backend layers

| Layer | Location | May depend on |
|---|---|---|
| Presentation: HTTP, schemas, dependencies | `app/api` | services, domain |
| Application services: use cases, transactions, audit | `app/services` | domain, models |
| Domain: rules without input or output | `app/domain` | nothing |
| Persistence | `app/models`, `app/db` | nothing |
| Infrastructure adapters | `app/services/oidc.py`, `sessions.py`; from Phase 2 `app/integrations` | core |
| Entry points | `main.py`, `worker.py`, `cli.py` | all |

## Module boundaries

| Module | Tables | Phase |
|---|---|---|
| A Identity | 01–07 | 1 |
| B Network | 08–14 | 2 |
| C Integrations and evidence | 15–19 | 2 |
| D Policies and evaluations | 20–23 | 3 |
| E Vulnerabilities | 24–25 | 3 |
| F Findings and risk | 26–32 | 3 |
| G Remediation | 33–34 | 3 |
| H AI and knowledge | 35–42 | 4 |
| I Notifications and reports | 43–45 | 5 |
| I Audit log | 46 | written from Phase 1, viewed from Phase 5 |

A module changes only its own tables. Other modules call its services.

## Rules for every module

- **Authorization.** Call `authorize(db, principal, "module:action", record.site_id)` for a record. Filter lists with
  `principal.access.sites_for("module:action")`. A record outside the caller's organization answers 404.
- **Transactions.** Services flush and record the audit entry; the endpoint commits both together.
- **Errors.** Raise `AppError`. Every error has the form
  `{"error": {"code", "message", "details", "correlation_id"}}`.
- **Lists** that can grow return `{"items", "total", "limit", "offset"}`, with at most 100 items per page.
- **Time.** UTC in the database and API, Asia/Riyadh in the interface.
- **Jobs** can run twice without harm, have a time limit, and retry a limited number of times.

## API in Phase 1

Prefix `/api/v1`. In development, interactive documentation is at `/api/v1/docs`.

| Method and path | Permission |
|---|---|
| `GET /health/live`, `/health/ready`, `/auth/config`, `/auth/login`, `/auth/callback` | none |
| `POST /auth/dev-login` | none; only registered when `AUTH_MODE=dev` |
| `GET /auth/me`, `POST /auth/logout` | signed in |
| `GET /users`, `/users/{id}`, `/users/{id}/role-assignments` | `users:read` |
| `PATCH /users/{id}` | `users:manage` |
| `POST /users/{id}/role-assignments`, `DELETE /role-assignments/{id}` | `role_assignments:manage` |
| `GET /roles`, `/permissions` | `roles:read` |
| `POST /roles`, `PUT /roles/{id}/permissions` | `roles:manage` |

## Frontend

Pages are client components that read the API. `SessionProvider` loads `/auth/me` once and sends users without a
session to the login page. Hidden buttons are a convenience; the API makes every decision. The components follow
shadcn/ui conventions and token names.

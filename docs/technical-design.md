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
    aiworker[ai-worker<br/>LangGraph]
    ollama[ollama]
  end
  backend --> postgres & redis
  beat --> redis --> worker --> postgres
  migrate --> postgres
  backend -->|sign-in| entra([Microsoft Entra ID])
  worker -.->|live adapters, read-only| sources([UniFi, Zabbix, Intune, Defender])
  redis --> aiworker --> postgres
  aiworker --> ollama
```

The AI worker is connected to both the data network and the AI network. Dotted lines do not exist yet. The mock adapters contact nothing. Live adapters will need a network with controlled
outbound access for the worker.

## Backend layers

| Layer | Location | May depend on |
|---|---|---|
| Presentation: HTTP, schemas, dependencies | `app/api` | services, domain |
| Application services: use cases, transactions, audit | `app/services` | domain, models |
| Domain: rules without input or output | `app/domain` | nothing |
| Persistence | `app/models`, `app/db` | nothing |
| Infrastructure adapters | `app/services/oidc.py`, `sessions.py`, `ai_model.py`, `app/integrations` | core, domain |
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

## API in Phase 2

Lists contain only records of sites for which the user has the permission. `GET` needs the `:read` permission.

| Path | Methods | Permission for changes |
|---|---|---|
| `/organizations`, `/organizations/{id}` | GET list; PATCH one | `organizations:manage` |
| `/sites`, `/sites/{id}` | GET list, POST; PATCH one | `sites:manage` |
| `/network-zones`, `/network-zones/{id}`, `/network-zones/export.csv` | GET list, POST; PATCH one; GET export | `network_zones:manage` |
| `/assets`, `/assets/{id}`, `/assets/export.csv` | GET list, POST; GET and PATCH one; GET export | `assets:manage` |
| `/asset-interfaces`, `/software-inventory` | GET (`assets:read`) | |
| `/endpoint-compliance`, `/security-events` | GET (`compliance:read`, `security_events:read`) | |
| `/evidence`, `/evidence/{id}`, `/configuration-snapshots` | GET, POST evidence | `evidence:submit` |
| `/topology?site_id=`, `/asset-relationships`, `/asset-relationships/{id}` | GET; PATCH one relationship | `topology:manage` |
| `/integrations`, `/integrations/{id}`, `/integration-types`, `/integration-runs` | GET lists, POST; PATCH one | `integrations:manage` |
| `/integrations/{id}/check`, `/integrations/{id}/sync` | POST | `integrations:sync` |

## Synchronization

1. Every minute a job looks for integrations that are due and starts one job for each.
2. The job reads the source, with at most three attempts, then locks the site so that two sources cannot create the same
   device at the same time.
3. Each record is translated, sanitized and stored on its own. An invalid record is counted and skipped.
4. The run, the health of the integration and an audit entry are stored. A run interrupted for 15 minutes is closed as
   failed.

To add a live adapter, implement `check`, `fetch` and `normalize` from `app/integrations/base.py` and register it. The
interface has no method that changes the source.

## API in Phase 3

`GET` needs the `:read` permission. Policies for the whole organization can be changed only with an organization-wide
role.

| Path | Methods | Permission for changes |
|---|---|---|
| `/security-policies`, `/security-policies/{id}` | GET list, POST; PATCH one | `policies:manage` |
| `/security-policies/{id}/versions` | POST | `policies:manage` |
| `/security-policies/{id}/retire`, `/policy-versions/{id}/publish`, `/policy-versions/{id}/reject` | POST | `policies:approve` |
| `/policy-versions?policy_id=` | GET (`policies:read`) | |
| `/security-evaluations`, `/security-evaluations/run` | GET; POST | `evaluations:run` |
| `/vulnerability-advisories` | GET (`vulnerabilities:read`) | |
| `/vulnerability-matches`, `/vulnerability-matches/{id}` | GET list; PATCH one | `vulnerabilities:review` |
| `/findings`, `/findings/{id}`, `/findings/export.csv` | GET; PATCH one | `findings:triage` |
| `/findings/{id}/status` | POST | Depends on the change, see `decisions.md` |
| `/findings/{id}/comments` | POST | `findings:comment` |
| `/risk-scoring` | GET (`risk:read`) | |
| `/risk-assessments` | GET with `finding_id`, POST | `risk:assess` |
| `/risk-exceptions`, `/risk-exceptions/{id}/decision` | GET list, POST; POST | `risk_exceptions:request`; `risk_exceptions:approve` |
| `/remediation-tasks`, `/remediation-tasks/{id}` | GET list, POST; PATCH one | `remediation:manage` |
| `/remediation-tasks/{id}/status` | POST | `remediation:work` (assigned person), `:manage` or `:verify` |
| `/remediation-assignees?site_id=` | GET (`remediation:manage`) | |

## Security analysis

Every two minutes, and on request, one job for each active site takes the same lock as synchronization and then:

1. compares advisories with installed software and device firmware;
2. evaluates every published policy for every asset, and turns failures into findings;
3. calculates the risk of all open findings.

A finding is identified by its asset and policy, or by its asset, advisory and product. A repeated detection therefore
updates the same finding. The counter rises only when the source has observed the problem again. Another job ends
expired risk exceptions every five minutes.

## API in Phase 4

| Path | Methods | Permission |
|---|---|---|
| `/ai/analyses` | GET list; POST starts one (202) | `ai:use`, and `findings:read` for a finding |
| `/ai/analyses/{id}` | GET | `ai:use`, and the permission for every source |
| `/ai/analyses/{id}/review` | POST | `ai:review` |
| `/ai/runs` | GET | Own runs: `ai:use`; runs of others: `ai:review` |
| `/ai/conversations`, `/ai/conversations/{id}` | GET list, POST; PATCH one | `ai:use`; only the owner |
| `/ai/messages` | GET with `conversation_id`; POST (202) | `ai:use`; only the owner |
| `/knowledge-documents`, `/knowledge-documents/{id}` | GET | `knowledge:read`; drafts and confidential documents: `:manage` or `:approve` |
| `/knowledge-documents` | POST | `knowledge:manage` |
| `/knowledge-documents/{id}/decision`, `/knowledge-documents/{id}/retire` | POST | `knowledge:approve` |

## API in Phase 5

| Path | Methods | Permission |
|---|---|---|
| `/dashboard` | GET, optional `site_id` | Signed in; contains only numbers whose list the person may read |
| `/search?q=` | GET | Signed in; finds only permitted records |
| `/notifications`, `/notifications/unread-count` | GET | `notifications:read`; only own ones |
| `/notifications/{id}/read`, `/notifications/read-all` | POST | `notifications:read`; only own ones |
| `/notification-settings` | GET, PUT | `notifications:read`; only own ones |
| `/report-types`, `/reports`, `/reports/{id}` | GET | `reports:read`, and the permissions for the contents |
| `/reports` | POST (202) | `reports:generate`, and the permissions for the contents |
| `/reports/{id}/pdf`, `/reports/{id}/csv` | GET | As for reading; recorded in the audit log |
| `/audit-logs`, `/audit-logs/export.csv` | GET | `audit_logs:read`; records without a site need it for the whole organization |
| `/platform-settings` | GET | `organizations:read` |

Existing lists have new filters for links from the overview, such as `assessed` for assets and `category` for evaluations.

## AI workflow

The API stores a request and answers at once. The AI worker then runs a fixed LangGraph graph (`services/ai_workflow.py`):

| Step of the specification | Node |
|---|---|
| 1 Receive the request | `receive_request` |
| 2 Validate permissions and scope | `validate_scope`; repeated in `store_history` |
| 3 Retrieve evidence | `retrieve_evidence`: database queries limited by the user's permissions, and document search |
| 4 Assess completeness | `assess_completeness`: size limit, missing and old information |
| 5 Generate the analysis | `generate_analysis` |
| 6 Validate the output | `validate_output` |
| 7 Risk explanations and recommendations | `generate_recommendations`, `validate_recommendations` |
| 8 Store history and citations | `store_history` |
| 9 Present for review | `present_for_review` |

The model answers in a fixed JSON structure. A rejected answer is corrected once; then the run fails. A run has at most
16 steps and 15 minutes, and a user has at most 3 unfinished runs. Runs whose worker stopped are closed automatically.

| Module | Subject |
|---|---|
| Security analysis, risk analysis, remediation advisor | One finding |
| Network policy, vulnerability analysis, reporting | One site |
| Assistant | One question in a conversation about one site |

## Frontend

Pages are client components that read the API. `SessionProvider` loads `/auth/me` once and sends users without a
session to the login page. Hidden buttons are a convenience; the API makes every decision. The components follow
shadcn/ui conventions and token names.

# Decisions and open questions

The specification asks for conflicts and gaps to be reported, not silently resolved.

## Questions that need an answer

| # | Question | Needed for | What the code does until then |
|---|---|---|---|
| Q1 | The Master PRD was not supplied. Does it add or change anything? | Accepting Phase 1 | The development prompt is the only source |
| Q2 | Which language model and embedding model are approved? | Accepting Phase 4 | Proposal: `qwen2.5:7b` for answers and `bge-m3` for search. Both are settings in `.env`, and changing them needs no migration |
| Q3 | Risk levels leave gaps: 84.50 is neither High (65–84) nor Critical (85–100). Proposal: Critical ≥ 85, High ≥ 65, Medium ≥ 40, otherwise Low. | Accepting Phase 3 | The proposal is used, because Phase 3 was started without an objection to it |
| Q4 | Which finding status changes are allowed, and by which role? The specification lists statuses but no transitions. | Accepting Phase 3 | The proposal in `backend/app/domain/lifecycle.py`, shown below |
| Q5 | How long must audit logs and each evidence type be kept? | Production | Audit logs are never deleted; evidence only after its own `retention_until` |
| Q6 | n8n is in the technology stack but not in the list of Docker services. Is there an existing n8n server? | Live n8n adapter | Not included; assumed to be external |
| Q7 | Should guest accounts of the Entra tenant be able to sign in? | Production | Controlled in Entra by requiring user assignment |
| Q8 | Which system should be connected first, and which version is it? | The first live adapter | Only mock data |
| Q9 | Is 72 hours the right limit for calling a device stale? | Accepting Phase 2 | `STALE_AFTER_HOURS=72` |
| Q10 | Which Microsoft licences are available? Intune and Defender may need separate ones for API access. | Live adapters | Only mock data |
| Q11 | How is each risk factor derived? The specification gives weights, but not how to obtain the values. | Accepting Phase 3 | The proposal below |
| Q12 | How long may a risk exception last? | Accepting Phase 3 | At most 365 days |
| Q13 | Who may read AI results? The roles have `ai:use` and `ai:review`, but no `ai:read`. | Accepting Phase 4 | People with `ai:use` who may also read every source of the result. Auditors cannot read AI results |
| Q14 | How long are AI conversations kept? | Production | They are archived, never deleted |
| Q15 | Should notifications also be sent by email or Teams? Which server or service may be used? | After Phase 5 | Only inside the application |
| Q16 | Should the daily, weekly and monthly reports be created automatically? For which sites? | After Phase 5 | Reports are created only on request |
| Q17 | How long are reports and notifications kept? | Production | They are never deleted |
| Q18 | How fast must the platform be, and for how many people and devices? The specification has no numbers. | Accepting Phase 6 | Proposal for 20 people and 2,000 devices: 95 of 100 requests within 1 second for lists, 2 for the search, 3 for the overview |
| Q19 | May the person who submitted evidence use it to resolve the finding? | The pilot | Yes. It is visible in the history. A second person would be safer, but small teams could get stuck |

## Proposal for Q4: status changes of findings

| From | To | Permission |
|---|---|---|
| New | In review | `findings:triage` |
| New, In review, Confirmed | False positive (with a reason) | `findings:validate` |
| In review | Confirmed | `findings:validate` |
| Confirmed | Remediation planned | `findings:triage`, or automatically with the first task |
| Remediation planned | In progress | `findings:triage`, or automatically when a task starts |
| In progress | Awaiting validation | `findings:triage`, or automatically when the last task is done |
| Awaiting validation | In progress | `findings:triage`, or automatically when a task is sent back |
| Awaiting validation | Resolved (with a reason and new evidence, no unfinished tasks) | `findings:validate` |
| Resolved, False positive | Reopened (with a reason) | `findings:triage` |
| Resolved | Reopened | Automatically, when the problem is observed again |
| Confirmed to Awaiting validation | Risk accepted | Only by approving a risk exception |
| Risk accepted | Reopened | Automatically, when the exception expires or is revoked |
| Reopened | In review | `findings:triage` |

By default, Security Analysts have both permissions and IT Managers have `findings:triage`. Administrators have both.

## Proposal for Q11: risk factors

Each factor is a number from 0 to 100. Without evidence it is unknown, never 0.

| Factor | Weight | Source |
|---|---|---|
| Technical severity | 30 | CVSS × 10 if the advisory has it; otherwise critical 100, high 80, medium 50, low 20, informational 0 |
| Asset criticality | 25 | The value that people enter on the asset |
| Network exposure | 20 | Gateway or firewall 100; otherwise by zone: guest 90, wireless 70, server 60, corporate 50, voice and CCTV 40, management 30 |
| Threat relevance | 15 | The most severe event of the asset in the last 30 days; unknown without events |
| Missing controls | 10 | Share of failed policies among the policies with a clear result |

The score is the weighted average of the known factors. If one is unknown, the score is provisional and is raised to at
least 40 (Medium). Analysts can enter the last three factors or adjust the score, with a justification. An adjusted
score is dropped when the calculated score changes.

## Proposal for Q2: models

| Purpose | Model | Reason |
|---|---|---|
| Analyses and answers | `qwen2.5:7b` | Apache 2.0 licence, supports Arabic and English, 4.7 GB |
| Search in documents | `bge-m3` | Multilingual, 1.2 GB |

The licence of `bge-m3` is not stated on its Ollama page. Check it on the publisher's page before production use. The 3b
and 72b versions of `qwen2.5` have a different, more restrictive licence.

The specification asks for vector dimensions that fit the approved model. The column accepts any number until the model
is approved. Search compares every permitted part exactly, so no approximate index is needed for some thousand parts.

## Schema: additions to the specification

The 46 tables and all their columns exist as specified. These things were added.

| Addition | Reason |
|---|---|
| `updated_at` on `roles`, `asset_interfaces`, `security_policies`, `remediation_tasks`, `risk_exceptions`, `ai_models`, `knowledge_documents` | Section 5.1 requires it for editable entities, but the table definitions omit it |
| `UNIQUE (site_id, id)` on `network_zones` and `assets` | Target for the composite foreign keys that enforce site isolation |
| One active assignment per user, role and site | Prevents duplicate grants |
| `knowledge_documents.created_by` (migration 0003), and `approved_by <> created_by` | Nobody approves their own document |
| Unique keys for policy codes, configuration versions, scoring versions, events, notifications, evidence links and knowledge chunks | Required for idempotent background jobs |
| CHECK constraints for scores, severities, statuses, evaluation results, periods and VLAN IDs | Rejects invalid data whatever its source |
| `approved_by <> requested_by` on `risk_exceptions` | Separation of duties |
| Triggers on `audit_logs`, `finding_history`, `remediation_task_history`, `evidence` | Append-only history |

## Schema: how unclear points were read

- **Nullable columns.** The specification marks some columns NN and some foreign keys "nullable", but leaves many
  unmarked. Unmarked foreign keys to a parent record are required. Unmarked references to people (`approved_by`,
  `reviewed_by`, `owner_id`, `granted_by`, `created_by`) are optional, because nobody has acted yet when the row
  is created. Optional too: `assets.zone_id`, interface zones and ends, and
  `vulnerability_matches.software_inventory_id`, since that information can be unknown. Other unmarked columns are
  nullable, except flags, state columns with a safe default, timestamps set by the database, and columns without
  which a row means nothing (such as `policy_versions.version`, `knowledge_chunks.content`,
  `security_findings.severity`).
- **Risk factors are nullable.** Missing evidence is stored as NULL, never 0, and such an assessment must be
  provisional. The database enforces this.
- **Links between sites.** `asset_relationships` and `zone_communication_policies` have one `site_id`. It is the
  site of the source. The destination may be elsewhere, for example over a branch VPN. The service layer must check
  that both sites belong to the same organization.
- **Evidence** can be linked to an asset once after collection, because it often arrives before the asset is
  identified. All other changes are rejected.
- **Organization-wide roles.** The schema has no column for this. The list is in
  `backend/app/domain/permissions.py`: Administrator, IT Manager, Risk Approver, Auditor and Management Viewer.
  Security Analyst, IT Technician and all custom roles need a site.

## Architecture decisions

| Decision | Reason | Consequence |
|---|---|---|
| Sign-in is handled by the backend; the browser gets only an opaque cookie | Tokens never reach JavaScript; access can be withdrawn immediately | Losing Redis data signs everyone out |
| Users are identified by issuer and `sub`, never by email | Email addresses change and can be reassigned | The first administrator is appointed with a command after signing in once |
| New users get a profile but no role | Safe default | An administrator must act for every new user |
| Administrators cannot approve risk exceptions or change their own roles | Separation of duties | At least two people are needed to run the platform |
| Built-in roles cannot be edited | Upgrades can update them; audits can rely on them | Variations need a custom role |
| Separate database accounts for owner and application | The application cannot disable audit triggers | An extra one-off `migrate` service, in addition to the eight specified |
| Initial migration in SQL, independent of the models | Later model changes cannot alter a released migration | Two definitions, compared by a test |
| Synchronous SQLAlchemy | Same code in API and Celery; simple transactions | Requests use threads, which suits an internal tool |
| The AI services are in an optional Compose profile | The platform works without them | Set `COMPOSE_PROFILES=ai` |
| A separate AI worker, in addition to the eight specified services | Answers take minutes and must not delay synchronization; only this worker can reach Ollama | One more container; one run at a time |
| The AI has no tools and does not choose its data | Text in a record cannot make it do anything | It cannot look up more on its own; people ask again |
| The AI may only cite what it was given, and addresses, links, versions and codes in facts must occur in the cited source | Language models invent such details convincingly | Some correct answers are rejected too |
| Rejected AI output is not stored, only the reason for the failure | Nobody should use it by mistake | Finding the cause needs another run |
| Dashboard numbers use the queries of the lists behind them | A number and its list cannot differ | More database queries for each view of the overview |
| A report is a stored snapshot in `reports.summary`; PDF and CSV are made from it when downloaded | Both formats always agree; no files to protect, back up or clean up | `storage_reference` stays empty, and `report_format` is always `pdf,csv` |
| Reading a report needs the permission for every kind of record in it | A report must not bypass the roles | Management Viewers see the executive, remediation and risk acceptance reports |
| Every report shows counts of assets, integrations and policy results | Coverage and data age are required in every report | Report readers see these totals even without access to the records |
| Notifications come from a job that looks for events every two minutes | A repeated job cannot deliver twice, and no other module has to know about it | A delay of up to two minutes; events missed for more than two days are not reported |
| The number of unread notifications is loaded with each page, not regularly | Regular requests would keep an unattended session alive | It can be out of date on a page that stays open |
| AI analyses start only on request | Each one takes minutes of computing time | No automatic analysis of new findings |
| Next.js 16 | Version 15 reached the end of its two-year support in October 2026 | `src/proxy.ts` replaces `middleware.ts` |
| Devices are matched by source id, serial number, MAC address, then hostname; never by IP address | Addresses are reassigned | Unclear cases become separate assets, so duplicates are possible |
| Newer observations replace technical details; older ones only fill gaps | Sources report at different times | The source with the latest observation wins |
| Technical details of a reported device cannot be edited by hand | The next synchronization would overwrite the change | Corrections are made in the source system |
| Evidence is stored only when its content changed; fields such as "last seen" are left out | Repeated runs would store the same record again and again | The time of the last confirmation is on the asset, not in the evidence |
| A person's decision on a connection is never overwritten | People know more than a guess from monitoring data | A rejected connection stays hidden even if it later becomes real |
| A policy contains one check from a fixed list, not a script or expression | Policies cannot run code | New kinds of checks need development |
| Old or missing information gives the result "unknown" | It proves neither compliance nor a problem | Many unknown results mean that a source needs attention |
| An advisory match is a candidate until a person confirms it | Names and versions alone can be misleading | Vulnerabilities become findings only after review |
| Nothing resolves a finding automatically | Required by the specification | Solved problems stay open until somebody checks them |
| Policy versions, exceptions and completed tasks need a second person | Separation of duties | Small teams must plan who approves |
| An unchanged evaluation only gets a new time | Results every two minutes would fill the database | The history shows changes, not every run |
| Risk values in finding lists need `risk:read` | The review found that `findings:read` was enough | People with a custom role may see findings with an empty risk |
| Submitted evidence is cleaned as strictly as device configurations | People paste configurations there, and evidence cannot be changed | Harmless words after "password" or "key" can disappear |
| An evaluation of a site can be requested every two minutes | Many requests would hold up all other jobs | The page shows a message in between |
| Load data and the AI check are commands that only run in development | They create synthetic records | Production speed is not measured directly |
| Mock adapters are refused in production | Synthetic data must not mix with the real inventory | Production has no integrations until live adapters exist |

# Decisions and open questions

The specification asks for conflicts and gaps to be reported, not silently resolved.

## Questions that need an answer

| # | Question | Needed for | What the code does until then |
|---|---|---|---|
| Q1 | The Master PRD was not supplied. Does it add or change anything? | Accepting Phase 1 | The development prompt is the only source |
| Q2 | Which embedding model is approved? | Phase 4 | `knowledge_chunks.embedding` has no fixed dimensions and no vector index |
| Q3 | Risk levels leave gaps: 84.50 is neither High (65–84) nor Critical (85–100). Proposal: Critical ≥ 85, High ≥ 65, Medium ≥ 40, otherwise Low. | Phase 3 | Nothing is calculated yet |
| Q4 | Which finding status changes are allowed, and by which role? The specification lists statuses but no transitions. | Phase 3 | Only the status names are enforced |
| Q5 | How long must audit logs and each evidence type be kept? | Phase 5 | Audit logs are never deleted; evidence only after its own `retention_until` |
| Q6 | n8n is in the technology stack but not in the list of Docker services. Is there an existing n8n server? | Live n8n adapter | Not included; assumed to be external |
| Q7 | Should guest accounts of the Entra tenant be able to sign in? | Production | Controlled in Entra by requiring user assignment |
| Q8 | Which system should be connected first, and which version is it? | The first live adapter | Only mock data |
| Q9 | Is 72 hours the right limit for calling a device stale? | Accepting Phase 2 | `STALE_AFTER_HOURS=72` |
| Q10 | Which Microsoft licences are available? Intune and Defender may need separate ones for API access. | Live adapters | Only mock data |

## Schema: additions to the specification

The 46 tables and all their columns exist as specified. These things were added.

| Addition | Reason |
|---|---|
| `updated_at` on `roles`, `asset_interfaces`, `security_policies`, `remediation_tasks`, `risk_exceptions`, `ai_models`, `knowledge_documents` | Section 5.1 requires it for editable entities, but the table definitions omit it |
| `UNIQUE (site_id, id)` on `network_zones` and `assets` | Target for the composite foreign keys that enforce site isolation |
| One active assignment per user, role and site | Prevents duplicate grants |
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
| Ollama is in an optional Compose profile | Nothing uses it before Phase 4 | Start it with `--profile ai` |
| Next.js 16 | Version 15 reached the end of its two-year support in October 2026 | `src/proxy.ts` replaces `middleware.ts` |
| Devices are matched by source id, serial number, MAC address, then hostname; never by IP address | Addresses are reassigned | Unclear cases become separate assets, so duplicates are possible |
| Newer observations replace technical details; older ones only fill gaps | Sources report at different times | The source with the latest observation wins |
| Technical details of a reported device cannot be edited by hand | The next synchronization would overwrite the change | Corrections are made in the source system |
| Evidence is stored only when its content changed; fields such as "last seen" are left out | Repeated runs would store the same record again and again | The time of the last confirmation is on the asset, not in the evidence |
| A person's decision on a connection is never overwritten | People know more than a guess from monitoring data | A rejected connection stays hidden even if it later becomes real |
| Advisories are stored only as evidence | Matching them belongs to Phase 3 | `vulnerability_advisories` stays empty until then |
| Mock adapters are refused in production | Synthetic data must not mix with the real inventory | Production has no integrations until live adapters exist |

# Database ERD

All 46 tables. The first diagram shows how the modules connect. The others show every foreign key; to keep them
readable, references to `users` for approvals and authorship are listed at the end. Column definitions are in
`backend/app/models`.

## Core

```mermaid
erDiagram
  organizations ||--o{ sites : has
  organizations ||--o{ users : has
  sites ||--o{ network_zones : has
  sites ||--o{ assets : has
  network_zones |o--o{ assets : contains
  sites ||--o{ integrations : has
  integrations |o--o{ evidence : collects
  assets |o--o{ evidence : "described by"
  assets |o--o{ security_findings : affects
  security_findings ||--o{ risk_assessments : "scored by"
  security_findings ||--o{ remediation_tasks : "fixed by"
  security_findings |o--o{ ai_analyses : "explained by"
```

## A. Organization and identity

```mermaid
erDiagram
  organizations ||--o{ sites : has
  organizations ||--o{ users : has
  organizations ||--o{ roles : defines
  roles ||--o{ role_permissions : contains
  permissions ||--o{ role_permissions : "granted by"
  users ||--o{ role_assignments : receives
  roles ||--o{ role_assignments : "assigned as"
  sites |o--o{ role_assignments : "limits (null = all sites)"

  organizations { uuid id PK
    varchar code UK }
  sites { uuid id PK
    uuid organization_id FK
    varchar code "unique per organization" }
  users { uuid id PK
    uuid organization_id FK
    varchar identity_issuer "unique with subject"
    varchar identity_subject
    boolean is_active }
  roles { uuid id PK
    uuid organization_id FK
    varchar code "unique per organization"
    boolean is_system_role }
  permissions { uuid id PK
    varchar code UK }
  role_permissions { uuid role_id PK, FK
    uuid permission_id PK, FK }
  role_assignments { uuid id PK
    uuid user_id FK
    uuid role_id FK
    uuid site_id FK "nullable"
    timestamptz expires_at
    boolean is_active }
```

## B and C. Network, integrations and evidence

```mermaid
erDiagram
  sites ||--o{ network_zones : has
  sites ||--o{ assets : has
  network_zones |o--o{ assets : "contains (same site)"
  users |o--o{ assets : owns
  assets ||--o{ asset_interfaces : has
  network_zones |o--o{ asset_interfaces : contains
  sites ||--o{ asset_relationships : has
  assets ||--o{ asset_relationships : "source (same site)"
  assets ||--o{ asset_relationships : destination
  asset_interfaces |o--o{ asset_relationships : "source port"
  asset_interfaces |o--o{ asset_relationships : "destination port"
  evidence ||--o{ asset_relationships : supports
  assets ||--o{ asset_source_records : "known as"
  integrations ||--o{ asset_source_records : reports
  evidence ||--o{ asset_source_records : supports
  assets ||--o{ software_inventory : runs
  evidence ||--o{ software_inventory : supports
  assets ||--o{ asset_compliance : has
  integrations ||--o{ asset_compliance : reports
  evidence ||--o{ asset_compliance : supports
  sites ||--o{ integrations : has
  integrations ||--o{ integration_runs : runs
  sites ||--o{ evidence : has
  integrations |o--o{ evidence : collects
  assets |o--o{ evidence : "described by (same site)"
  assets ||--o{ configuration_snapshots : has
  evidence ||--o{ configuration_snapshots : supports
  sites ||--o{ security_events : has
  integrations ||--o{ security_events : reports
  assets |o--o{ security_events : "involved in (same site)"
  evidence ||--o{ security_events : supports
```

## D and E. Policies and vulnerabilities

```mermaid
erDiagram
  organizations ||--o{ security_policies : has
  sites |o--o{ security_policies : limits
  security_policies ||--o{ policy_versions : has
  sites ||--o{ zone_communication_policies : has
  network_zones ||--o{ zone_communication_policies : "source (same site)"
  network_zones ||--o{ zone_communication_policies : destination
  policy_versions ||--o{ zone_communication_policies : defines
  sites ||--o{ security_evaluations : has
  assets ||--o{ security_evaluations : "evaluated in (same site)"
  policy_versions ||--o{ security_evaluations : "evaluated by"
  evidence |o--o{ security_evaluations : supports
  vulnerability_advisories ||--o{ vulnerability_matches : matches
  assets ||--o{ vulnerability_matches : has
  software_inventory |o--o{ vulnerability_matches : "affected product"
  evidence ||--o{ vulnerability_matches : supports
```

## F and G. Findings, risk and remediation

```mermaid
erDiagram
  sites ||--o{ security_findings : has
  assets |o--o{ security_findings : "affected (same site)"
  policy_versions |o--o{ security_findings : violated
  vulnerability_matches |o--o{ security_findings : causes
  users |o--o{ security_findings : owns
  security_findings ||--o{ finding_evidence : has
  evidence ||--o{ finding_evidence : supports
  security_evaluations |o--o{ finding_evidence : from
  security_findings ||--o{ finding_history : has
  security_findings ||--o{ finding_comments : has
  organizations ||--o{ risk_scoring_versions : has
  risk_scoring_versions ||--o{ risk_assessments : "calculated with"
  security_findings ||--o{ risk_assessments : has
  security_findings ||--o{ risk_exceptions : has
  security_findings ||--o{ remediation_tasks : has
  users |o--o{ remediation_tasks : "assigned to"
  evidence |o--o{ remediation_tasks : validates
  remediation_tasks ||--o{ remediation_task_history : has
```

## H. AI and knowledge

```mermaid
erDiagram
  sites ||--o{ ai_runs : has
  ai_models ||--o{ ai_runs : executes
  security_findings |o--o{ ai_runs : about
  ai_runs ||--o{ ai_analyses : produces
  security_findings |o--o{ ai_analyses : about
  ai_analyses ||--o{ ai_analysis_evidence : cites
  evidence ||--o{ ai_analysis_evidence : "cited in"
  sites ||--o{ ai_conversations : has
  users ||--o{ ai_conversations : has
  ai_conversations ||--o{ ai_messages : contains
  ai_runs |o--o{ ai_messages : generates
  organizations ||--o{ knowledge_documents : has
  sites |o--o{ knowledge_documents : limits
  knowledge_documents ||--o{ knowledge_chunks : "split into"
```

## I. Notifications, reports and auditing

```mermaid
erDiagram
  users ||--o{ notification_settings : has
  sites ||--o{ notification_settings : for
  sites ||--o{ notifications : has
  users ||--o{ notifications : receives
  security_findings |o--o{ notifications : about
  remediation_tasks |o--o{ notifications : about
  sites ||--o{ reports : has
  organizations ||--o{ audit_logs : has
  sites |o--o{ audit_logs : at
  users |o--o{ audit_logs : acted
```

## References to users not shown above

| Table | Columns |
|---|---|
| role_assignments | granted_by |
| integrations | created_by |
| evidence | submitted_by |
| security_policies | owner_id |
| policy_versions | created_by, approved_by |
| zone_communication_policies, risk_scoring_versions | approved_by |
| knowledge_documents | created_by, approved_by |
| vulnerability_matches, risk_assessments, ai_analyses | reviewed_by |
| finding_history, remediation_task_history, ai_runs | actor_id |
| finding_comments | user_id |
| risk_exceptions | requested_by, approved_by |
| remediation_tasks | created_by, reviewed_by |
| reports | requested_by |

"Same site" marks composite foreign keys: the database rejects a reference to a record of another site.

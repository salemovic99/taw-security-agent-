"""Initial schema: all 46 tables, indexes and append-only guards.

This file is deliberately independent of app.models. Later model changes must
not alter what an already released migration does. A test compares the two.

Revision ID: 0001
Revises:
"""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

ID = "id uuid CONSTRAINT {table}_pkey PRIMARY KEY DEFAULT gen_random_uuid()"
CREATED = "created_at timestamptz NOT NULL DEFAULT now()"
STAMPS = CREATED + ", updated_at timestamptz NOT NULL DEFAULT now()"

SEVERITY = "('critical', 'high', 'medium', 'low', 'informational')"
CONFIDENCE = "('high', 'medium', 'low', 'unknown')"


def uq(table: str, *columns: str) -> str:
    return f"CONSTRAINT uq_{table}_{'_'.join(columns)} UNIQUE ({', '.join(columns)})"


def ck(table: str, name: str, expression: str) -> str:
    return f"CONSTRAINT ck_{table}_{name} CHECK ({expression})"


def score(table: str, *columns: str) -> str:
    return ", ".join(ck(table, column, f"{column} BETWEEN 0 AND 100") for column in columns)


def same_site(column: str, target: str) -> str:
    return f"FOREIGN KEY (site_id, {column}) REFERENCES {target} (site_id, id)"


# Ordered so that every table is created after the tables it references.
TABLES: list[tuple[str, str]] = [
    # Module A: organization and identity
    (
        "organizations",
        f"""{ID}, name varchar(150) NOT NULL, code varchar(30) NOT NULL, description text,
        status varchar(20) NOT NULL DEFAULT 'active', settings jsonb, {STAMPS},
        {uq("organizations", "code")},
        {ck("organizations", "status", "status IN ('active', 'inactive')")}""",
    ),
    (
        "sites",
        f"""{ID}, organization_id uuid NOT NULL REFERENCES organizations (id),
        name varchar(150) NOT NULL, code varchar(30) NOT NULL, site_type varchar(30), address text,
        timezone varchar(50) DEFAULT 'Asia/Riyadh', status varchar(20) NOT NULL DEFAULT 'active', {STAMPS},
        {uq("sites", "organization_id", "code")},
        {ck("sites", "status", "status IN ('active', 'inactive')")}""",
    ),
    (
        "users",
        f"""{ID}, organization_id uuid NOT NULL REFERENCES organizations (id),
        identity_subject varchar(255) NOT NULL, identity_issuer varchar(255) NOT NULL,
        display_name varchar(150), email varchar(255) NOT NULL, department varchar(100),
        job_title varchar(100), is_active boolean NOT NULL DEFAULT true, last_login_at timestamptz, {STAMPS},
        {uq("users", "identity_issuer", "identity_subject")}""",
    ),
    (
        "roles",
        f"""{ID}, organization_id uuid NOT NULL REFERENCES organizations (id),
        name varchar(100) NOT NULL, code varchar(50) NOT NULL, description text,
        is_system_role boolean NOT NULL DEFAULT false, {STAMPS},
        {uq("roles", "organization_id", "code")}""",
    ),
    (
        "permissions",
        f"""{ID}, code varchar(100) NOT NULL, module varchar(100) NOT NULL, action varchar(50) NOT NULL,
        description text, {uq("permissions", "code")}""",
    ),
    (
        "role_permissions",
        f"""role_id uuid NOT NULL REFERENCES roles (id), permission_id uuid NOT NULL REFERENCES permissions (id),
        {CREATED}, CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission_id)""",
    ),
    (
        "role_assignments",
        f"""{ID}, user_id uuid NOT NULL REFERENCES users (id), role_id uuid NOT NULL REFERENCES roles (id),
        site_id uuid REFERENCES sites (id), granted_by uuid REFERENCES users (id),
        granted_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz,
        is_active boolean NOT NULL DEFAULT true""",
    ),
    # Modules B and C: network, integrations and evidence
    (
        "network_zones",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), name varchar(100) NOT NULL, vlan_id integer,
        subnet cidr, gateway inet, zone_type varchar(50), purpose text, trust_level varchar(30),
        status varchar(20), {STAMPS}, {uq("network_zones", "site_id", "id")},
        {ck("network_zones", "vlan_id", "vlan_id BETWEEN 1 AND 4094")}""",
    ),
    (
        "assets",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), zone_id uuid, asset_tag varchar(100),
        display_name varchar(150) NOT NULL, hostname varchar(255), asset_type varchar(50) NOT NULL,
        vendor varchar(100), model varchar(150), serial_number varchar(150), primary_ip inet,
        primary_mac macaddr, operating_system varchar(100), os_version varchar(100),
        firmware_version varchar(100), owner_id uuid REFERENCES users (id), physical_location varchar(150),
        criticality smallint, management_status varchar(30), lifecycle_status varchar(30),
        availability_status varchar(30), identity_confidence varchar(20), first_seen_at timestamptz,
        last_seen_at timestamptz, metadata jsonb, {STAMPS}, {uq("assets", "site_id", "id")},
        {same_site("zone_id", "network_zones")}, {score("assets", "criticality")},
        {ck("assets", "identity_confidence", f"identity_confidence IN {CONFIDENCE}")}""",
    ),
    (
        "asset_interfaces",
        f"""{ID}, asset_id uuid NOT NULL REFERENCES assets (id), zone_id uuid REFERENCES network_zones (id),
        interface_name varchar(100), interface_type varchar(30), mac_address macaddr, ip_address inet,
        link_status varchar(20), speed_mbps bigint, duplex varchar(20), description text,
        last_observed_at timestamptz, {STAMPS}""",
    ),
    (
        "integrations",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), name varchar(150) NOT NULL,
        integration_type varchar(50) NOT NULL, secret_reference varchar(255), configuration jsonb,
        sync_interval_minutes integer, status varchar(30), is_enabled boolean NOT NULL DEFAULT false,
        last_success_at timestamptz, next_sync_at timestamptz, created_by uuid REFERENCES users (id), {STAMPS},
        {ck("integrations", "sync_interval_minutes", "sync_interval_minutes > 0")}""",
    ),
    (
        "integration_runs",
        f"""{ID}, integration_id uuid NOT NULL REFERENCES integrations (id), job_reference varchar(100),
        status varchar(30) NOT NULL, records_received integer, records_processed integer,
        records_rejected integer, error_code varchar(100), error_message text, started_at timestamptz,
        completed_at timestamptz""",
    ),
    (
        "evidence",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), integration_id uuid REFERENCES integrations (id),
        asset_id uuid, submitted_by uuid REFERENCES users (id), source_record_reference varchar(255),
        evidence_type varchar(50), content_hash varchar(128) NOT NULL, sanitized_payload jsonb,
        storage_reference text, classification varchar(30), observed_at timestamptz,
        collected_at timestamptz NOT NULL DEFAULT now(), retention_until timestamptz,
        {same_site("asset_id", "assets")},
        {ck("evidence", "provenance", "integration_id IS NOT NULL OR submitted_by IS NOT NULL")}""",
    ),
    (
        "asset_relationships",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), source_asset_id uuid NOT NULL,
        destination_asset_id uuid NOT NULL REFERENCES assets (id),
        source_interface_id uuid REFERENCES asset_interfaces (id),
        destination_interface_id uuid REFERENCES asset_interfaces (id), relationship_type varchar(50),
        evidence_id uuid NOT NULL REFERENCES evidence (id), confidence varchar(20),
        verification_status varchar(30) NOT NULL, first_seen_at timestamptz, last_seen_at timestamptz,
        {same_site("source_asset_id", "assets")},
        {ck("asset_relationships", "distinct_assets", "source_asset_id <> destination_asset_id")},
        {ck("asset_relationships", "verification_status", "verification_status IN ('observed', 'inferred', 'verified', 'rejected')")},
        {ck("asset_relationships", "confidence", f"confidence IN {CONFIDENCE}")}""",
    ),
    (
        "asset_source_records",
        f"""{ID}, asset_id uuid NOT NULL REFERENCES assets (id),
        integration_id uuid NOT NULL REFERENCES integrations (id), external_id varchar(255) NOT NULL,
        external_name varchar(255), evidence_id uuid NOT NULL REFERENCES evidence (id), observed_at timestamptz,
        last_synced_at timestamptz, match_confidence varchar(20),
        {uq("asset_source_records", "integration_id", "external_id")},
        {ck("asset_source_records", "match_confidence", f"match_confidence IN {CONFIDENCE}")}""",
    ),
    (
        "software_inventory",
        f"""{ID}, asset_id uuid NOT NULL REFERENCES assets (id),
        evidence_id uuid NOT NULL REFERENCES evidence (id), product_name varchar(255) NOT NULL,
        vendor varchar(150), version varchar(100), software_type varchar(30), support_status varchar(30),
        installed_at timestamptz, first_observed_at timestamptz, last_observed_at timestamptz""",
    ),
    (
        "asset_compliance",
        f"""{ID}, asset_id uuid NOT NULL REFERENCES assets (id),
        integration_id uuid NOT NULL REFERENCES integrations (id),
        evidence_id uuid NOT NULL REFERENCES evidence (id), enrollment_status varchar(30),
        compliance_status varchar(30) NOT NULL DEFAULT 'unknown', protection_status varchar(30),
        firewall_status varchar(30), encryption_status varchar(30), update_status varchar(30),
        last_check_in timestamptz, observed_at timestamptz,
        {ck("asset_compliance", "compliance_status", "compliance_status IN ('compliant', 'noncompliant', 'unknown', 'stale', 'not_applicable')")}""",
    ),
    (
        "configuration_snapshots",
        f"""{ID}, asset_id uuid NOT NULL REFERENCES assets (id),
        evidence_id uuid NOT NULL REFERENCES evidence (id), snapshot_version integer,
        configuration_type varchar(50), configuration_hash varchar(128), sanitized_configuration jsonb,
        review_status varchar(30), captured_at timestamptz,
        CONSTRAINT uq_configuration_snapshots_version UNIQUE (asset_id, configuration_type, snapshot_version)""",
    ),
    (
        "security_events",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id),
        integration_id uuid NOT NULL REFERENCES integrations (id), asset_id uuid,
        evidence_id uuid NOT NULL REFERENCES evidence (id), external_event_id varchar(255),
        event_type varchar(100), category varchar(100), title varchar(255), severity varchar(20),
        status varchar(30), sanitized_details jsonb, observed_at timestamptz, received_at timestamptz,
        {uq("security_events", "integration_id", "external_event_id")}, {same_site("asset_id", "assets")},
        {ck("security_events", "severity", f"severity IN {SEVERITY}")}""",
    ),
    # Module D: policies and evaluations
    (
        "security_policies",
        f"""{ID}, organization_id uuid NOT NULL REFERENCES organizations (id), site_id uuid REFERENCES sites (id),
        code varchar(100) NOT NULL, name varchar(200) NOT NULL, category varchar(50), description text,
        owner_id uuid REFERENCES users (id), status varchar(30), framework_reference varchar(150), {STAMPS},
        CONSTRAINT uq_security_policies_scope_code UNIQUE NULLS NOT DISTINCT (organization_id, site_id, code)""",
    ),
    (
        "policy_versions",
        f"""{ID}, policy_id uuid NOT NULL REFERENCES security_policies (id), version integer NOT NULL,
        expected_state jsonb, applicability jsonb, default_severity varchar(20), change_summary text,
        status varchar(30), created_by uuid REFERENCES users (id), approved_by uuid REFERENCES users (id),
        {CREATED}, published_at timestamptz, {uq("policy_versions", "policy_id", "version")},
        {ck("policy_versions", "default_severity", f"default_severity IN {SEVERITY}")}""",
    ),
    (
        "zone_communication_policies",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), source_zone_id uuid NOT NULL,
        destination_zone_id uuid NOT NULL REFERENCES network_zones (id),
        policy_version_id uuid NOT NULL REFERENCES policy_versions (id), approved_purpose text,
        expected_state varchar(30), approval_reference varchar(150), approved_by uuid REFERENCES users (id),
        status varchar(30), effective_at timestamptz, expires_at timestamptz,
        {same_site("source_zone_id", "network_zones")}""",
    ),
    (
        "security_evaluations",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), asset_id uuid NOT NULL,
        policy_version_id uuid NOT NULL REFERENCES policy_versions (id), evidence_id uuid REFERENCES evidence (id),
        result varchar(30) NOT NULL, expected_value jsonb, observed_value jsonb, confidence varchar(20),
        evaluation_message text, evaluated_at timestamptz NOT NULL DEFAULT now(),
        {same_site("asset_id", "assets")},
        {ck("security_evaluations", "result", "result IN ('pass', 'fail', 'unknown', 'not_applicable')")},
        {ck("security_evaluations", "confidence", f"confidence IN {CONFIDENCE}")}""",
    ),
    # Module E: vulnerabilities
    (
        "vulnerability_advisories",
        f"""{ID}, advisory_identifier varchar(100) NOT NULL, source varchar(100) NOT NULL, title varchar(255),
        description text, vendor varchar(150), product varchar(150), affected_versions jsonb,
        severity varchar(20), cvss_score numeric(3, 1), reference_url text, remediation_summary text,
        published_at timestamptz, updated_at timestamptz,
        {uq("vulnerability_advisories", "source", "advisory_identifier")},
        {ck("vulnerability_advisories", "cvss_score", "cvss_score BETWEEN 0 AND 10")},
        {ck("vulnerability_advisories", "severity", f"severity IN {SEVERITY}")}""",
    ),
    (
        "vulnerability_matches",
        f"""{ID}, advisory_id uuid NOT NULL REFERENCES vulnerability_advisories (id),
        asset_id uuid NOT NULL REFERENCES assets (id),
        software_inventory_id uuid REFERENCES software_inventory (id),
        evidence_id uuid NOT NULL REFERENCES evidence (id), match_status varchar(30) NOT NULL DEFAULT 'candidate',
        confidence varchar(20), matching_reason text, review_status varchar(30),
        reviewed_by uuid REFERENCES users (id), first_observed_at timestamptz, last_observed_at timestamptz,
        {ck("vulnerability_matches", "match_status", "match_status IN ('candidate', 'confirmed', 'rejected', 'insufficient_evidence')")},
        {ck("vulnerability_matches", "confidence", f"confidence IN {CONFIDENCE}")}""",
    ),
    # Module F: findings and risk
    (
        "security_findings",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), asset_id uuid,
        policy_version_id uuid REFERENCES policy_versions (id),
        vulnerability_match_id uuid REFERENCES vulnerability_matches (id), fingerprint varchar(128) NOT NULL,
        finding_code varchar(50) NOT NULL, title varchar(255) NOT NULL, description text, category varchar(50),
        severity varchar(20) NOT NULL, confidence varchar(20), status varchar(30) NOT NULL DEFAULT 'new',
        source_type varchar(50), owner_id uuid REFERENCES users (id), occurrence_count integer NOT NULL DEFAULT 1,
        first_seen_at timestamptz, last_seen_at timestamptz, due_at timestamptz, resolved_at timestamptz, {STAMPS},
        {uq("security_findings", "site_id", "fingerprint")}, {uq("security_findings", "finding_code")},
        {same_site("asset_id", "assets")},
        {ck("security_findings", "severity", f"severity IN {SEVERITY}")},
        {ck("security_findings", "confidence", f"confidence IN {CONFIDENCE}")},
        {ck("security_findings", "status", "status IN ('new', 'in_review', 'confirmed', 'remediation_planned', 'in_progress', 'awaiting_validation', 'resolved', 'false_positive', 'risk_accepted', 'reopened')")}""",
    ),
    (
        "finding_evidence",
        f"""{ID}, finding_id uuid NOT NULL REFERENCES security_findings (id),
        evidence_id uuid NOT NULL REFERENCES evidence (id), evaluation_id uuid REFERENCES security_evaluations (id),
        relationship_type varchar(30), added_at timestamptz NOT NULL DEFAULT now(),
        {uq("finding_evidence", "finding_id", "evidence_id")}""",
    ),
    (
        "finding_history",
        f"""{ID}, finding_id uuid NOT NULL REFERENCES security_findings (id), actor_id uuid REFERENCES users (id),
        previous_status varchar(30), new_status varchar(30), action varchar(50), reason text,
        changed_at timestamptz NOT NULL DEFAULT now()""",
    ),
    (
        "finding_comments",
        f"""{ID}, finding_id uuid NOT NULL REFERENCES security_findings (id),
        user_id uuid NOT NULL REFERENCES users (id), comment text NOT NULL, {STAMPS}""",
    ),
    (
        "risk_scoring_versions",
        f"""{ID}, organization_id uuid NOT NULL REFERENCES organizations (id), version integer NOT NULL,
        name varchar(100), factor_weights jsonb NOT NULL, severity_thresholds jsonb NOT NULL, status varchar(30),
        approved_by uuid REFERENCES users (id), effective_at timestamptz, {CREATED},
        {uq("risk_scoring_versions", "organization_id", "version")}""",
    ),
    (
        "risk_assessments",
        f"""{ID}, finding_id uuid NOT NULL REFERENCES security_findings (id),
        scoring_version_id uuid NOT NULL REFERENCES risk_scoring_versions (id), technical_severity smallint,
        asset_criticality smallint, network_exposure smallint, threat_relevance smallint,
        missing_controls smallint, calculated_score numeric(5, 2), adjusted_score numeric(5, 2),
        confidence varchar(20), evidence_coverage numeric(5, 2), risk_level varchar(20),
        is_provisional boolean NOT NULL DEFAULT true, justification text, reviewed_by uuid REFERENCES users (id),
        assessed_at timestamptz NOT NULL DEFAULT now(),
        {score("risk_assessments", "technical_severity", "asset_criticality", "network_exposure", "threat_relevance", "missing_controls", "calculated_score", "adjusted_score", "evidence_coverage")},
        {ck("risk_assessments", "confidence", f"confidence IN {CONFIDENCE}")},
        {ck("risk_assessments", "risk_level", "risk_level IN ('critical', 'high', 'medium', 'low')")},
        {ck("risk_assessments", "complete_or_provisional", "is_provisional OR (technical_severity IS NOT NULL AND asset_criticality IS NOT NULL AND network_exposure IS NOT NULL AND threat_relevance IS NOT NULL AND missing_controls IS NOT NULL AND calculated_score IS NOT NULL)")}""",
    ),
    (
        "risk_exceptions",
        f"""{ID}, finding_id uuid NOT NULL REFERENCES security_findings (id),
        requested_by uuid NOT NULL REFERENCES users (id), approved_by uuid REFERENCES users (id),
        justification text NOT NULL, compensating_controls text, status varchar(30) NOT NULL DEFAULT 'requested',
        starts_at timestamptz, expires_at timestamptz NOT NULL, approved_at timestamptz, {STAMPS},
        {ck("risk_exceptions", "period", "expires_at > starts_at")},
        {ck("risk_exceptions", "separate_approver", "approved_by <> requested_by")},
        {ck("risk_exceptions", "status", "status IN ('requested', 'approved', 'rejected', 'expired', 'revoked')")}""",
    ),
    # Module G: remediation
    (
        "remediation_tasks",
        f"""{ID}, finding_id uuid NOT NULL REFERENCES security_findings (id), task_code varchar(50) NOT NULL,
        title varchar(255) NOT NULL, description text, recommended_action text,
        assigned_to uuid REFERENCES users (id), created_by uuid REFERENCES users (id),
        reviewed_by uuid REFERENCES users (id), priority varchar(20), status varchar(30),
        change_ticket_reference varchar(100), validation_evidence_id uuid REFERENCES evidence (id),
        due_at timestamptz, started_at timestamptz, completed_at timestamptz, verified_at timestamptz, {STAMPS},
        {uq("remediation_tasks", "task_code")},
        {ck("remediation_tasks", "priority", "priority IN ('critical', 'high', 'medium', 'low')")}""",
    ),
    (
        "remediation_task_history",
        f"""{ID}, task_id uuid NOT NULL REFERENCES remediation_tasks (id), actor_id uuid REFERENCES users (id),
        previous_status varchar(30), new_status varchar(30), comment text,
        occurred_at timestamptz NOT NULL DEFAULT now()""",
    ),
    # Module H: AI and knowledge base
    (
        "ai_models",
        f"""{ID}, name varchar(150), provider varchar(50), model_identifier varchar(150) NOT NULL,
        model_version varchar(100), configuration jsonb, is_active boolean NOT NULL DEFAULT false, {STAMPS}""",
    ),
    (
        "ai_runs",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), actor_id uuid REFERENCES users (id),
        model_id uuid NOT NULL REFERENCES ai_models (id), finding_id uuid REFERENCES security_findings (id),
        agent_type varchar(50), workflow_name varchar(100), workflow_version varchar(50),
        prompt_version varchar(50), status varchar(30), input_tokens integer, output_tokens integer,
        duration_ms bigint, error_message text, started_at timestamptz, completed_at timestamptz""",
    ),
    (
        "ai_analyses",
        f"""{ID}, ai_run_id uuid NOT NULL REFERENCES ai_runs (id), finding_id uuid REFERENCES security_findings (id),
        summary text, observed_facts jsonb, business_impact text, recommendations jsonb, unknowns jsonb,
        structured_output jsonb, confidence varchar(20), review_status varchar(30),
        reviewed_by uuid REFERENCES users (id), {CREATED},
        {ck("ai_analyses", "confidence", f"confidence IN {CONFIDENCE}")}""",
    ),
    (
        "ai_analysis_evidence",
        f"""{ID}, analysis_id uuid NOT NULL REFERENCES ai_analyses (id),
        evidence_id uuid NOT NULL REFERENCES evidence (id), reference_label varchar(100), {CREATED},
        {uq("ai_analysis_evidence", "analysis_id", "evidence_id")}""",
    ),
    (
        "ai_conversations",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), user_id uuid NOT NULL REFERENCES users (id),
        title varchar(255), status varchar(30), {STAMPS}""",
    ),
    (
        "ai_messages",
        f"""{ID}, conversation_id uuid NOT NULL REFERENCES ai_conversations (id),
        ai_run_id uuid REFERENCES ai_runs (id), message_role varchar(20) NOT NULL, content text,
        evidence_references jsonb, metadata jsonb, {CREATED},
        {ck("ai_messages", "message_role", "message_role IN ('user', 'assistant', 'system')")}""",
    ),
    (
        "knowledge_documents",
        f"""{ID}, organization_id uuid NOT NULL REFERENCES organizations (id), site_id uuid REFERENCES sites (id),
        title varchar(255), document_type varchar(50), source_reference text, content_hash varchar(128),
        classification varchar(30), version varchar(50), status varchar(30),
        approved_by uuid REFERENCES users (id), {STAMPS}""",
    ),
    (
        "knowledge_chunks",
        f"""{ID}, document_id uuid NOT NULL REFERENCES knowledge_documents (id), chunk_index integer NOT NULL,
        content text NOT NULL, embedding vector, embedding_model varchar(150), metadata jsonb, {CREATED},
        {uq("knowledge_chunks", "document_id", "chunk_index")}""",
    ),
    # Module I: notifications, reports and auditing
    (
        "notification_settings",
        f"""{ID}, user_id uuid NOT NULL REFERENCES users (id), site_id uuid NOT NULL REFERENCES sites (id),
        channel varchar(30) NOT NULL, minimum_severity varchar(20), event_preferences jsonb,
        is_enabled boolean NOT NULL DEFAULT true, {STAMPS},
        {uq("notification_settings", "user_id", "site_id", "channel")},
        {ck("notification_settings", "minimum_severity", f"minimum_severity IN {SEVERITY}")}""",
    ),
    (
        "notifications",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), recipient_id uuid NOT NULL REFERENCES users (id),
        finding_id uuid REFERENCES security_findings (id), task_id uuid REFERENCES remediation_tasks (id),
        notification_type varchar(50), channel varchar(30), title varchar(255), message text,
        deduplication_key varchar(128), delivery_status varchar(30), is_read boolean NOT NULL DEFAULT false,
        sent_at timestamptz, read_at timestamptz, {CREATED},
        {uq("notifications", "recipient_id", "channel", "deduplication_key")}""",
    ),
    (
        "reports",
        f"""{ID}, site_id uuid NOT NULL REFERENCES sites (id), requested_by uuid REFERENCES users (id),
        report_type varchar(50), report_title varchar(255), period_start timestamptz, period_end timestamptz,
        report_format varchar(20), summary jsonb, coverage_summary jsonb, storage_reference text,
        classification varchar(30), status varchar(30), generated_at timestamptz, {CREATED},
        {ck("reports", "period", "period_end >= period_start")}""",
    ),
    (
        "audit_logs",
        f"""{ID}, organization_id uuid NOT NULL REFERENCES organizations (id), site_id uuid REFERENCES sites (id),
        actor_id uuid REFERENCES users (id), action varchar(100) NOT NULL, resource_type varchar(100),
        resource_id uuid, result varchar(30), previous_values jsonb, new_values jsonb, source_ip inet,
        correlation_id varchar(100), occurred_at timestamptz NOT NULL DEFAULT now()""",
    ),
]

INDEXES: list[tuple[str, tuple[str, ...]]] = [
    ("users", ("organization_id",)),
    ("role_permissions", ("permission_id",)),
    ("role_assignments", ("user_id",)),
    ("role_assignments", ("role_id",)),
    ("role_assignments", ("site_id",)),
    ("assets", ("zone_id",)),
    ("assets", ("hostname",)),
    ("assets", ("primary_ip",)),
    ("assets", ("primary_mac",)),
    ("assets", ("owner_id",)),
    ("asset_interfaces", ("asset_id",)),
    ("asset_interfaces", ("zone_id",)),
    ("asset_relationships", ("site_id",)),
    ("asset_relationships", ("source_asset_id",)),
    ("asset_relationships", ("destination_asset_id",)),
    ("asset_source_records", ("asset_id",)),
    ("software_inventory", ("asset_id",)),
    ("asset_compliance", ("asset_id", "observed_at")),
    ("integrations", ("site_id",)),
    ("integration_runs", ("integration_id", "started_at")),
    ("evidence", ("site_id",)),
    ("evidence", ("integration_id",)),
    ("evidence", ("asset_id",)),
    ("evidence", ("content_hash",)),
    ("security_events", ("asset_id",)),
    ("security_events", ("site_id", "observed_at")),
    ("security_policies", ("site_id",)),
    ("zone_communication_policies", ("site_id",)),
    ("zone_communication_policies", ("source_zone_id",)),
    ("zone_communication_policies", ("destination_zone_id",)),
    ("zone_communication_policies", ("policy_version_id",)),
    ("security_evaluations", ("site_id",)),
    ("security_evaluations", ("policy_version_id",)),
    ("security_evaluations", ("asset_id", "evaluated_at")),
    ("vulnerability_matches", ("advisory_id",)),
    ("vulnerability_matches", ("asset_id",)),
    ("security_findings", ("asset_id",)),
    ("security_findings", ("policy_version_id",)),
    ("security_findings", ("vulnerability_match_id",)),
    ("security_findings", ("owner_id",)),
    ("security_findings", ("site_id", "status", "severity")),
    ("finding_evidence", ("evidence_id",)),
    ("finding_history", ("finding_id", "changed_at")),
    ("finding_comments", ("finding_id",)),
    ("risk_assessments", ("scoring_version_id",)),
    ("risk_assessments", ("finding_id", "assessed_at")),
    ("risk_exceptions", ("finding_id",)),
    ("risk_exceptions", ("status", "expires_at")),
    ("remediation_tasks", ("finding_id",)),
    ("remediation_tasks", ("assigned_to",)),
    ("remediation_tasks", ("status", "due_at")),
    ("remediation_task_history", ("task_id", "occurred_at")),
    ("ai_runs", ("site_id",)),
    ("ai_runs", ("model_id",)),
    ("ai_runs", ("finding_id",)),
    ("ai_analyses", ("ai_run_id",)),
    ("ai_analyses", ("finding_id",)),
    ("ai_analysis_evidence", ("evidence_id",)),
    ("ai_conversations", ("site_id",)),
    ("ai_conversations", ("user_id",)),
    ("ai_messages", ("conversation_id", "created_at")),
    ("knowledge_documents", ("organization_id",)),
    ("knowledge_documents", ("site_id",)),
    ("notification_settings", ("site_id",)),
    ("notifications", ("site_id",)),
    ("notifications", ("recipient_id", "is_read", "created_at")),
    ("reports", ("site_id",)),
    ("audit_logs", ("site_id",)),
    ("audit_logs", ("actor_id",)),
    ("audit_logs", ("organization_id", "occurred_at")),
    ("audit_logs", ("resource_type", "resource_id")),
]

HISTORY_TABLES = ("audit_logs", "finding_history", "remediation_task_history")

BLOCK_CHANGES = """
CREATE FUNCTION taw_block_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'table is append-only' USING ERRCODE = 'restrict_violation';
END $$
"""

# Two exceptions: linking evidence to an asset once reconciliation identifies it,
# and deleting evidence whose retention period has ended.
GUARD_EVIDENCE = """
CREATE FUNCTION taw_guard_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD.asset_id IS NULL AND to_jsonb(NEW) - 'asset_id' = to_jsonb(OLD) - 'asset_id' THEN
      RETURN NEW;
    END IF;
  ELSIF OLD.retention_until < now() THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'evidence is append-only' USING ERRCODE = 'restrict_violation';
END $$
"""


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    for table, body in TABLES:
        op.execute(f"CREATE TABLE {table} ({body.replace('{table}', table)})")
    for table, columns in INDEXES:
        op.execute(f"CREATE INDEX ix_{table}_{'_'.join(columns)} ON {table} ({', '.join(columns)})")
    op.execute(
        "CREATE UNIQUE INDEX uq_role_assignments_active ON role_assignments (user_id, role_id, site_id) "
        "NULLS NOT DISTINCT WHERE is_active"
    )

    op.execute(BLOCK_CHANGES)
    op.execute(GUARD_EVIDENCE)
    for table in HISTORY_TABLES:
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION taw_block_changes()"
        )
    op.execute(
        "CREATE TRIGGER evidence_append_only BEFORE UPDATE OR DELETE ON evidence "
        "FOR EACH ROW EXECUTE FUNCTION taw_guard_evidence()"
    )
    for table in (*HISTORY_TABLES, "evidence"):
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION taw_block_changes()"
        )


def downgrade() -> None:
    """Destroys all data. Production rollback restores a backup instead."""
    for table, _ in reversed(TABLES):
        op.execute(f"DROP TABLE {table}")
    op.execute("DROP FUNCTION taw_guard_evidence()")
    op.execute("DROP FUNCTION taw_block_changes()")

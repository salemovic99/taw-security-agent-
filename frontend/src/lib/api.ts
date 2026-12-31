"use client";

import { useCallback, useEffect, useState } from "react";

export type User = {
  id: string;
  display_name: string | null;
  email: string;
  department: string | null;
  job_title: string | null;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
};
export type Site = { id: string; code: string; name: string; timezone: string | null };
export type Me = {
  user: User;
  sites: Site[];
  organization_permissions: string[];
  site_permissions: { site_id: string; permissions: string[] }[];
  csrf_token: string;
};
export type Page<T> = { items: T[]; total: number; limit: number; offset: number };
export type Role = {
  id: string;
  code: string;
  name: string;
  description: string | null;
  is_system_role: boolean;
  organization_wide: boolean;
  permissions: string[];
};
export type Permission = { code: string; module: string; action: string; restricted: boolean };
export type Assignment = {
  id: string;
  role_id: string;
  role_name: string;
  site_id: string | null;
  site_name: string | null;
  granted_at: string;
  expires_at: string | null;
};

export type Freshness = "current" | "stale" | "unknown";
export type SiteDetail = Site & { site_type: string | null; address: string | null; status: string };
export type Zone = {
  id: string;
  site_id: string;
  name: string;
  vlan_id: number | null;
  subnet: string | null;
  gateway: string | null;
  zone_type: string | null;
  purpose: string | null;
  trust_level: string | null;
  status: string | null;
};
export type Asset = {
  id: string;
  site_id: string;
  zone_id: string | null;
  zone_name: string | null;
  asset_tag: string | null;
  display_name: string;
  hostname: string | null;
  asset_type: string;
  vendor: string | null;
  model: string | null;
  serial_number: string | null;
  primary_ip: string | null;
  primary_mac: string | null;
  operating_system: string | null;
  os_version: string | null;
  firmware_version: string | null;
  physical_location: string | null;
  criticality: number | null;
  management_status: string | null;
  lifecycle_status: string | null;
  availability_status: string | null;
  identity_confidence: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  freshness: Freshness;
};
export type AssetDetail = Asset & {
  sources: {
    integration_name: string;
    integration_type: string;
    external_id: string;
    match_confidence: string | null;
    observed_at: string | null;
    last_synced_at: string | null;
  }[];
};
export type Topology = {
  nodes: {
    id: string;
    display_name: string;
    asset_type: string;
    primary_ip: string | null;
    availability_status: string | null;
    zone_name: string | null;
    freshness: Freshness;
  }[];
  edges: {
    id: string;
    source_asset_id: string;
    destination_asset_id: string;
    relationship_type: string | null;
    confidence: string | null;
    verification_status: string;
    last_seen_at: string | null;
    source_port: string | null;
    destination_port: string | null;
    freshness: Freshness;
  }[];
  total_assets: number;
  hidden_edges: number;
};
export type Integration = {
  id: string;
  site_id: string;
  name: string;
  integration_type: string;
  sync_interval_minutes: number | null;
  is_enabled: boolean;
  last_success_at: string | null;
  next_sync_at: string | null;
  health: "disabled" | "pending" | "healthy" | "partial" | "stale" | "failing";
};
export type IntegrationType = { type: string; label: string; provides: string[] };
export type Run = {
  id: string;
  integration_id: string;
  integration_name: string;
  status: string;
  records_received: number | null;
  records_processed: number | null;
  records_rejected: number | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
};

export type Finding = {
  id: string;
  site_id: string;
  asset_id: string | null;
  asset_name: string | null;
  finding_code: string;
  title: string;
  category: string | null;
  severity: string;
  confidence: string | null;
  status: string;
  owner_id: string | null;
  occurrence_count: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  due_at: string | null;
  resolved_at: string | null;
  risk_score: number | null;
  risk_level: string | null;
  risk_is_provisional: boolean | null;
};
export type FindingDetail = Finding & {
  description: string | null;
  owner_name: string | null;
  allowed_changes: string[];
  evidence: {
    evidence_id: string;
    evidence_type: string | null;
    relationship_type: string | null;
    observed_at: string | null;
  }[];
  history: {
    id: string;
    previous_status: string | null;
    new_status: string | null;
    action: string | null;
    reason: string | null;
    changed_at: string;
    actor_name: string | null;
  }[];
  comments: { id: string; comment: string; created_at: string; author_name: string | null }[];
};
export type Assessment = {
  id: string;
  technical_severity: number | null;
  asset_criticality: number | null;
  network_exposure: number | null;
  threat_relevance: number | null;
  missing_controls: number | null;
  calculated_score: number | null;
  adjusted_score: number | null;
  confidence: string | null;
  evidence_coverage: number | null;
  risk_level: string | null;
  is_provisional: boolean;
  justification: string | null;
  assessed_at: string;
};
export type RiskException = {
  id: string;
  finding_id: string;
  finding_code: string;
  finding_title: string;
  site_id: string;
  requested_by: string;
  requested_by_name: string | null;
  justification: string;
  compensating_controls: string | null;
  status: string;
  expires_at: string;
};
export type Person = { id: string; display_name: string | null; email: string };
export type Task = {
  id: string;
  finding_id: string;
  finding_code: string;
  finding_title: string;
  site_id: string;
  task_code: string;
  title: string;
  description: string | null;
  recommended_action: string | null;
  assigned_to: string | null;
  assigned_name: string | null;
  priority: string | null;
  status: string | null;
  change_ticket_reference: string | null;
  due_at: string | null;
  allowed_changes: string[];
};
export type Policy = {
  id: string;
  site_id: string | null;
  code: string;
  name: string;
  category: string | null;
  description: string | null;
  status: string | null;
};
export type PolicyVersion = {
  id: string;
  version: number;
  expected_state: Record<string, unknown>;
  applicability: { asset_types?: string[]; zone_types?: string[] } | null;
  default_severity: string | null;
  change_summary: string | null;
  status: string | null;
  created_by: string | null;
  published_at: string | null;
};
export type Evaluation = {
  id: string;
  site_id: string;
  asset_id: string;
  asset_name: string;
  policy_name: string;
  policy_version: number;
  result: string;
  evaluation_message: string | null;
  evaluated_at: string;
};
export type Match = {
  id: string;
  site_id: string;
  asset_id: string;
  asset_name: string;
  match_status: string;
  confidence: string | null;
  matching_reason: string | null;
  last_observed_at: string | null;
  advisory: {
    advisory_identifier: string;
    title: string | null;
    severity: string | null;
    cvss_score: number | null;
    reference_url: string | null;
    remediation_summary: string | null;
  };
};
export type Compliance = {
  id: string;
  asset_id: string;
  asset_name: string;
  site_id: string;
  source_name: string;
  compliance_status: string;
  protection_status: string | null;
  firewall_status: string | null;
  encryption_status: string | null;
  update_status: string | null;
  observed_at: string | null;
  freshness: Freshness;
};

export type Statement = { text: string; sources: string[] };
export type SourceReference = {
  label: string;
  kind: string;
  title: string;
  record_id: string | null;
  evidence_id: string | null;
  observed_at: string | null;
};
export type AiRun = {
  id: string;
  site_id: string;
  finding_id: string | null;
  agent_type: string;
  status: "queued" | "running" | "completed" | "failed";
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  actor_name: string | null;
  analysis_id: string | null;
};
export type Analysis = {
  id: string;
  finding_id: string | null;
  summary: string | null;
  confidence: string | null;
  review_status: string | null;
  created_at: string;
  agent_type: string;
  site_id: string;
  requested_by_name: string | null;
};
export type AnalysisDetail = Analysis & {
  summary_sources: string[];
  observed_facts: Statement[] | null;
  inconsistencies: Statement[];
  business_impact: string | null;
  recommendations: { action: string; reason: string; priority: string; approval: string; verification: string }[] | null;
  unknowns: string[] | null;
  sources: SourceReference[];
  suspicious_sources: string[];
  model_name: string | null;
  reviewed_by_name: string | null;
};
export type Conversation = {
  id: string;
  site_id: string;
  title: string | null;
  status: string;
  updated_at: string;
};
export type Message = {
  id: string;
  message_role: "user" | "assistant";
  content: string | null;
  created_at: string;
  run_status: AiRun["status"] | null;
  run_error: string | null;
  statements: Statement[];
  recommendations: string[];
  unknowns: string[];
  confidence: string | null;
  suspicious_sources: string[];
  sources: SourceReference[];
};
export type KnowledgeDocument = {
  id: string;
  site_id: string | null;
  title: string;
  document_type: string;
  classification: string;
  version: string | null;
  status: string;
  source_reference: string | null;
  created_by: string | null;
  updated_at: string;
  is_searchable: boolean;
};

export type Metric = { group: string; key: string; value: number; resource: string; params: Record<string, string> };
export type SecurityEvent = {
  id: string;
  site_id: string;
  asset_id: string | null;
  title: string | null;
  severity: string | null;
  observed_at: string | null;
};
export type Dashboard = {
  generated_at: string;
  stale_after_hours: number;
  metrics: Metric[];
  recent_events: SecurityEvent[];
};
export type SearchGroup = {
  kind: "asset" | "finding" | "remediation_task" | "vulnerability" | "policy" | "document";
  total: number;
  hits: { id: string; title: string; detail: string | null }[];
};
export type Notification = {
  id: string;
  site_id: string;
  finding_id: string | null;
  task_id: string | null;
  notification_type: string;
  title: string;
  message: string | null;
  is_read: boolean;
  created_at: string;
};
export type NotificationSettings = {
  site_id: string;
  is_enabled: boolean;
  minimum_severity: string;
  events: Record<string, boolean>;
};
export type ReportType = { type: string; title: string; days: number; permissions: string[] };
export type Report = {
  id: string;
  site_id: string;
  report_type: string;
  report_title: string;
  period_start: string;
  period_end: string;
  status: "queued" | "running" | "completed" | "failed";
  created_at: string;
  requested_by_name: string | null;
};
export type AuditRecord = {
  id: string;
  site_id: string | null;
  actor_name: string | null;
  actor_id: string | null;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  result: string | null;
  previous_values: Record<string, unknown> | null;
  new_values: Record<string, unknown> | null;
  source_ip: string | null;
  correlation_id: string | null;
  occurred_at: string;
};
export type Platform = {
  environment: string;
  sign_in: string;
  session_idle_minutes: number;
  session_absolute_hours: number;
  stale_after_hours: number;
  ai_model: string;
  ai_embedding_model: string;
};

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly correlationId?: string,
  ) {
    super(message);
  }
}

let csrfToken = "";
export function setCsrfToken(token: string) {
  csrfToken = token;
}

export async function api<T>(path: string, method = "GET", body?: unknown, signal?: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      signal,
      cache: "no-store",
      headers: {
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(method === "GET" ? {} : { "X-CSRF-Token": csrfToken }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (cause) {
    if (signal?.aborted) throw cause;
    throw new ApiError(0, "network", "The server could not be reached. Check your connection and try again.");
  }
  if (!response.ok) {
    const error = (await response.json().catch(() => null))?.error;
    if (response.status === 401 && window.location.pathname !== "/login") {
      const next = window.location.pathname + window.location.search;
      window.location.assign(`/login?next=${encodeURIComponent(next)}`);
    }
    throw new ApiError(
      response.status,
      error?.code ?? "unknown",
      response.status === 429 ? "Too many requests. Wait a moment and try again." : (error?.message ?? "The request failed."),
      error?.correlation_id,
    );
  }
  return response.status === 204 ? (undefined as T) : response.json();
}

/** Sent in this browser window so that the number in the header is updated. */
export const NOTIFICATIONS_READ = "taw-notifications-read";

type Result<T> = { path: string; version: number; data?: T; error?: Error };

/** Repeats something every few seconds while it is needed, for example until a job is finished. */
export function usePolling(active: boolean, callback: () => void) {
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(callback, 4000);
    return () => clearInterval(timer);
  }, [active, callback]);
}

/** Loads a path. While reloading, the previous data for the same path stays visible. */
export function useApi<T>(path: string) {
  const [version, setVersion] = useState(0);
  const [result, setResult] = useState<Result<T> | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    api<T>(path, "GET", undefined, controller.signal).then(
      (data) => setResult({ path, version, data }),
      (error: Error) => {
        if (!controller.signal.aborted) setResult({ path, version, error });
      },
    );
    return () => controller.abort();
  }, [path, version]);

  const reload = useCallback(() => setVersion((value) => value + 1), []);
  const current = result?.path === path ? result : null;
  return {
    data: current?.data,
    error: current?.error,
    loading: current === null || current.version !== version,
    reload,
  };
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  size: number;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  job_title?: string | null;
  is_email_verified: boolean;
  is_platform_admin: boolean;
  mfa_enabled: boolean;
  created_at: string;
}

export interface Membership {
  organization_id: string;
  organization_name: string;
  organization_slug: string;
  role: string;
  plan_code: string;
}

export interface Me {
  user: User;
  memberships: Membership[];
  permissions: string[];
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  plan_code: string;
  role: string;
  member_count: number;
  created_at: string;
}

export interface Member {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: string;
  created_at: string;
}

export interface Project {
  id: string;
  name: string;
  key: string;
  description?: string | null;
  archived_at?: string | null;
  created_at: string;
  asset_count: number;
  assessment_count: number;
  open_findings: number;
  critical_findings: number;
}

export type AssetType = "website" | "domain" | "api" | "repository" | "android" | "ios" | "container";

export interface Asset {
  id: string;
  name: string;
  type: AssetType;
  identifier: string;
  project_id: string | null;
  project_name?: string | null;
  environment: string;
  criticality: string;
  verification_status: string;
  verified_at: string | null;
  data_classification: string;
  tags: string[];
  metadata: Record<string, unknown>;
  created_at: string;
  open_findings: number;
  critical_findings: number;
  assessment_count: number;
}

export interface Scope {
  kind: string;
  value: string;
}

export interface Authorization {
  id: string;
  asset_id: string;
  asset_name?: string | null;
  status: string;
  profile: string;
  attestation: string;
  requested_by: string;
  approved_by: string | null;
  expires_at: string | null;
  created_at: string;
  scopes: Scope[];
  limits: Record<string, unknown>;
}

export interface ScanJob {
  id: string;
  engine: string;
  state: string;
  progress: number;
  attempt: number;
  error_code: string | null;
  error_message: string | null;
  stats: Record<string, unknown>;
  started_at: string | null;
  finished_at: string | null;
}

export interface Assessment {
  id: string;
  name: string;
  asset_id: string;
  asset_name?: string | null;
  project_id: string | null;
  project_name?: string | null;
  profile: string;
  engines: string[];
  state: string;
  progress: number;
  attempt: number;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  queued_at: string | null;
  summary: Record<string, unknown>;
  finding_counts: Record<string, number>;
  jobs: ScanJob[];
}

export interface Finding {
  id: string;
  title: string;
  description: string;
  category: string;
  engine: string;
  severity: Severity;
  original_severity: string | null;
  confidence: number;
  cwe_id: string | null;
  owasp_category: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  location: string | null;
  line_start: number | null;
  line_end: number | null;
  parameter: string | null;
  evidence_summary: string | null;
  remediation_hint: string | null;
  status: string;
  risk_score: number;
  risk_priority: string;
  risk_explanation: string | null;
  assigned_to: string | null;
  assignee_name?: string | null;
  due_date: string | null;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  created_at: string;
  asset_id: string;
  asset_name?: string | null;
  asset_type?: string | null;
  project_id: string | null;
  project_name?: string | null;
  assessment_id: string | null;
  metadata: Record<string, unknown>;
}

export interface Evidence {
  id: string;
  kind: string;
  content: string;
  checksum: string;
  redacted: boolean;
  created_at: string;
}

export interface FindingEvent {
  id: string;
  event_type: string;
  actor_id: string | null;
  actor_name?: string | null;
  from_value: string | null;
  to_value: string | null;
  note: string | null;
  created_at: string;
}

export interface Comment {
  id: string;
  author_id: string;
  author_name: string;
  body: string;
  created_at: string;
}

export interface Remediation {
  id: string;
  finding_id: string;
  root_cause: string;
  guidance: string;
  code_example: string | null;
  regression_tests: string | null;
  checklist: string[];
  status: string;
  ai_generated: boolean;
  provider: string | null;
  model: string | null;
  created_by: string;
  approved_by: string | null;
  approved_at: string | null;
  created_at: string;
}

export interface RiskEntry {
  contextual_score: number;
  priority: string;
  factors: Record<string, unknown>;
  explanation: string;
  calculated_at: string;
}

export interface Report {
  id: string;
  assessment_id: string | null;
  format: string;
  state: string;
  filename: string;
  size_bytes: number;
  checksum: string | null;
  error: string | null;
  created_at: string;
}

export interface Notification {
  id: string;
  type: string;
  severity: string;
  title: string;
  body: string;
  link: string | null;
  read_at: string | null;
  created_at: string;
}

export interface Preferences {
  in_app: boolean;
  email: boolean;
  push: boolean;
  min_severity: Severity;
  event_types: string[];
}

export interface Plan {
  code: string;
  name: string;
  price_inr_monthly: number;
  scan_quota_monthly: number;
  seat_limit: number;
  features: string[];
}

export interface Subscription {
  plan_code: string;
  plan_name: string;
  status: string;
  provider: string;
  current_period_end: string | null;
  cancel_at_period_end: boolean;
  scans_used: number;
  scan_quota: number;
  seats_used: number;
  seat_limit: number;
}

export interface Invoice {
  id: string;
  provider_invoice_id: string;
  amount_inr: number;
  status: string;
  issued_at: string;
  hosted_url: string | null;
}

export interface AssistantAnswer {
  answer: string;
  evidence_refs: string[];
  suggested_actions: string[];
  confidence: number;
  grounded: boolean;
  provider: string;
  model: string | null;
  fallback: boolean;
  latency_ms: number;
  uncertainty: string | null;
}

export interface AiEvaluation {
  dataset_size: number;
  classification: Record<string, number>;
  deduplication: Record<string, number>;
  remediation_acceptance: Record<string, number>;
  notes: string[];
}

export interface DashboardData {
  metrics: {
    assets_total: number;
    assets_verified: number;
    assessments_total: number;
    assessments_running: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    resolved: number;
    open_total: number;
  };
  severity_distribution: Record<string, number>;
  posture_trend: {
    date: string;
    label: string;
    assessment_id: string;
    state: string;
    severity_counts: Record<string, number>;
  }[];
  recent_assessments: {
    id: string;
    name: string;
    state: string;
    profile: string;
    finished_at: string | null;
    severity_counts: Record<string, number>;
  }[];
  recent_findings: {
    id: string;
    title: string;
    severity: Severity;
    status: string;
    risk_score: number;
    risk_priority: string;
    created_at: string;
    asset_id: string;
    project_id: string | null;
  }[];
  recommended_actions: {
    id: string;
    title: string;
    severity: Severity;
    asset_id: string;
    risk_score: number;
    risk_priority: string;
    cwe_id: string | null;
  }[];
  team_activity: { id: string; action: string; entity_type: string; entity_id: string | null; actor: string; created_at: string }[];
  scanner_success: { engine: string; completed: number; failed: number; success_rate: number | null }[];
  data_quality: { basis: string; window: string; notes: string[] };
}

export interface GraphNode {
  id: string;
  label: string;
  type: "project" | "asset" | "dependency" | "finding" | "external" | string;
  meta: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kind: string;
  evidence: string;
}

export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated?: boolean;
  legend_basis?: string;
}

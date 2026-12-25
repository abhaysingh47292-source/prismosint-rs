export type EntityType =
  | 'username'
  | 'email'
  | 'phone'
  | 'domain'
  | 'full_name'
  | 'person_alias'
  | 'avatar_hash'
  | 'url'
  | 'document'
  | 'ip'
  | 'geo_place'
  | 'breach_flag'
  | 'metadata_leak';

export type Verdict =
  | 'confirmed'
  | 'candidate'
  | 'conflicting'
  | 'not_found'
  | 'rate_limited'
  | 'blocked'
  | 'error'
  | 'skipped';

export type TriageState = 'unreviewed' | 'accepted' | 'rejected' | 'pinned';

export type EdgeRelation =
  | 'owns'
  | 'pivots_to'
  | 'shares_avatar'
  | 'mentions'
  | 'registered_on'
  | 'conflicts_with';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type ScanStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled';

export interface Entity {
  id: string;
  entity_type: EntityType;
  value: string;
  normalized_value: string;
  depth: number;
  source_observation_id: string | null;
  attributes: Record<string, unknown>;
  triage_state: TriageState;
}

export interface Evidence {
  matched_marker: string | null;
  negative_marker_absent: boolean | null;
  http_status: number | null;
  final_url: string | null;
  title: string | null;
  display_name: string | null;
  bio: string | null;
  avatar_url: string | null;
  recovery_hint: string | null;
  source_location: string | null;
  extracted_links: string[];
  metadata: Record<string, unknown>;
  raw_snippet: string | null;
}

export interface Observation {
  id: string;
  scan_id: string;
  module: string;
  source_tool: string;
  input_entity_id: string;
  entity_type: EntityType;
  value: string;
  url: string | null;
  verdict: Verdict;
  confidence_score: number;
  evidence: Evidence;
  timestamp: string;
  diagnostic_reason: string;
}

export interface Edge {
  source_id: string;
  target_id: string;
  relation: EdgeRelation;
  weight: number;
  verified: boolean;
}

export interface CorrelationFinding {
  id: string;
  scan_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  confidence_score: number;
  description: string;
  matched_observation_ids: string[];
  matched_entity_ids: string[];
  suggested_pivot: string | null;
  timestamp: string;
}

export interface ScanSummary {
  scan_id: string;
  status: ScanStatus;
  started_at: string;
  finished_at: string | null;
  counts_by_verdict: Record<string, number>;
  entity_count: number;
  observation_count: number;
  edge_count: number;
  correlation_count: number;
  skipped_loud_modules: string[];
}

export interface ScanDetail {
  summary: ScanSummary;
  entities: Entity[];
  observations: Observation[];
  edges: Edge[];
  correlations: CorrelationFinding[];
}

export interface HealthResponse {
  status: string;
  service: string;
  bind_default: string;
  loud_modules: string[];
}

export interface DoctorCheck {
  name: string;
  category: string;
  status: string;
  detail: string;
  hint: string;
}

export interface StartScanRequest {
  seed_type?: string;
  seed_value?: string;
  username?: string;
  email?: string;
  phone?: string;
  name?: string;
  domain?: string;
  place?: string;
  region?: string;
  doc_path?: string;
  excludes: string[];
  max_depth: number;
  bridge_timeout: number;
  dry_run: boolean;
  allow_loud: false;
  include_bridges: boolean;
  bridges: string[];
}

export interface StartScanResponse {
  scan_id: string;
  status: string;
  allow_loud: boolean;
}

export interface TriageResponse {
  entity_id: string;
  state: TriageState;
  updated: number;
}

export interface UploadResponse {
  path: string;
  filename: string;
}

export interface OllamaSummaryResponse {
  enabled: boolean;
  model: string;
  summary: string;
  error: string | null;
}

export type ConsoleTab = 'scanner' | 'feed' | 'graph' | 'docs';

export type ExportFormat =
  | 'json'
  | 'csv'
  | 'html'
  | 'md'
  | 'gexf'
  | 'graphml'
  | 'cypher';

export type PhoneRegion = 'IN' | 'US' | 'GB' | 'DE' | 'FR';

export type BridgeName = 'maigret' | 'user-scanner' | 'sherlock' | 'phonsint';

export interface TauriInternals {
  invoke: <T = unknown>(
    cmd: string,
    args?: Record<string, unknown>
  ) => Promise<T>;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: TauriInternals;
  }
}

export type Coverage = {
  mode?: "official_delta" | "full_catalog" | "reviewed_window" | "nvd_modified" | "epss_inventory" | "modified_index" | "manual";
  coverage_complete?: boolean;
  count?: number;
  total?: number;
  read?: number;
  checked?: number;
  matched?: number;
  updated_from?: string;
  updated_through?: string;
};

export type Source = {
  key: string;
  enabled: boolean;
  last_success_at?: string | null;
  next_due_at?: string | null;
  auto_sync_enabled?: boolean;
  coverage?: Coverage;
  latest_job: SyncJob | null;
};

export type Snapshot = {
  id: string;
  source_key: string;
  external_key?: string;
  canonical_url?: string | null;
  fetched_at: string;
  upstream_updated_at?: string | null;
  sha256: string;
  upstream_sha256?: string | null;
  byte_size: number;
  disclosure_excerpts?: DisclosureExcerpt[];
  analyst_observations?: AnalystObservation[];
  reference_reviewed?: boolean | null;
  disclosure_review?: {
    requires_recheck?: boolean;
    parser_version: string;
    checked_at: string;
    observations: DisclosureObservation[];
  } | null;
};

export type Dashboard = {
  date: string;
  timezone: string;
  metrics: {
    new_cves: number | null;
    high_risk_cves: number | null;
    new_poc_disclosures: number | null;
    open_research_tasks: number;
  };
  new_poc_evidence: { source_key: string; external_key: string; snapshot_id: string }[];
  remediation_queue: {
    cve_id: string; title: string | null; priority: string;
    kev_status: string; cvss_score: number | null; watched_match: boolean;
    score_conflicted: boolean; open_task_id: string | null;
  }[];
  pending_reviews: number;
  latest_published_report?: { id: string; report_date: string; published_revision_id: string } | null;
  window_start: string;
  window_end: string;
  new_cves: number;
  updated_cves: number;
  watched_matches: number;
  watch_configured: boolean;
  kev_listed: number;
  recent: Vulnerability[];
  sources: Source[];
};

export type DisclosureCheck = { total: number; reviewed: number; references_checked: number; snapshot_id?: string };

export type DisclosureObservation = {
  reference_platforms?: string[];
  kind: string;
  status: string;
  evidence_location?: string | null;
};

export type DisclosureExcerpt = {
  id: string;
  field: "disclosure_excerpt";
  value: string;
  locator: string;
  snapshot_id: string;
  source_key: string;
};

export type AnalystObservation = DisclosureObservation & {
  attribution: "analyst_review";
  review_id: string;
  run_id: string;
  reviewed_by: string;
  checked_at: string;
};

export type DisclosureEvidence = DisclosureObservation & {
  source_key: string;
  source_url: string | null;
  snapshot_id?: string | null;
  fetched_at?: string | null;
  upstream_updated_at?: string | null;
  checked_at?: string | null;
  parser_version?: string | null;
} & (AnalystObservation | { attribution?: "source" });

export type DisclosureReviewCoverage = {
  source_key: string;
  total_snapshots: number;
  reviewed_snapshots: number;
  with_evidence: number;
  without_evidence: number;
  pending_snapshots: number;
  last_reviewed_at: string | null;
  parser_version: string;
};

export type Vulnerability = {
  disclosure_check?: DisclosureCheck;
  disclosure_evidence?: DisclosureEvidence[];
  cve_id: string;
  title?: string | null;
  description?: string | null;
  severity?: string | null;
  priority?: "P1" | "P2" | "P3" | "pending";
  cvss_score?: number | null;
  cvss_version?: string | null;
  cvss_vector?: string | null;
  lifecycle_status?: string | null;
  kev_status?: string | null;
  published_at?: string | null;
  first_seen_at?: string | null;
  effective_at?: string | null;
};

export type Revision = Omit<Vulnerability, "cve_id" | "priority"> & { id: string; revision_no: number };
export type Component = {
  id: string;
  ecosystem: string;
  namespace: string;
  name: string;
  purl?: string | null;
  status?: string;
  watched?: boolean;
};
export type ComponentDetail = Component & {
  aliases: { id?: string; alias_kind: string; normalized_value: string; status: string; evidence_snapshot_id?: string | null }[];
};
export type Artifact = {
  id: string;
  kind: string;
  disclosure_status: string;
  visibility?: string | null;
  effective_at?: string | null;
};
export type ArtifactRevision = {
  id: string;
  revision_no: number;
  disclosure_status: string;
  visibility?: string | null;
  effective_at: string;
};
export type ArtifactDetail = Artifact & { claims?: Claim[] };
export type Claim = {
  id: string;
  field: string;
  action: string;
  snapshot_id: string;
  source_key: string;
  evidence_locator?: string | null;
  fetched_at?: string | null;
  value?: unknown;
};
export type Range = {
  component_id: string;
  ecosystem: string;
  name: string;
  namespace: string;
  raw_range: string;
  parse_status: string;
  status: string;
};
export type FieldProvenance = {
  fields?: Record<string, string>;
  epss?: { probability: number; percentile: number; date: string };
  conflicts?: Record<string, string[]>;
  coverage?: { kev_snapshot_id?: string };
};

export type PendingReportReview = { run_id: string; snapshot_id: string };

export type VulnerabilityDetail = Vulnerability & {
  pending_report_review?: PendingReportReview | null;
  research_report_available: boolean;
  ranges: Range[];
  artifacts: Artifact[];
  claims: Claim[];
  field_provenance: FieldProvenance;
};
export type Job = {
  id: string;
  state: string;
  attempt_count: number;
  last_error_code?: string | null;
  run_after?: string | null;
  finished_at?: string | null;
  result_ref?: { pages: number; records: number; complete: boolean; saved_at?: string; stale?: boolean } | null;
};

export type SyncJob = Omit<Job, "attempt_count">;

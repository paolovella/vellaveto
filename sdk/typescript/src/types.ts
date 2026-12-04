/**
 * Vellaveto SDK type definitions.
 *
 * Mirrors the Python SDK types for API parity.
 */

/** Policy evaluation verdict. */
export enum Verdict {
  Allow = "allow",
  Deny = "deny",
  RequireApproval = "require_approval",
}

/** An action to be evaluated by Vellaveto. */
export interface Action {
  tool: string;
  function?: string;
  parameters?: Record<string, unknown>;
  target_paths?: string[];
  target_domains?: string[];
  /** Pre-resolved IP addresses for DNS rebinding defense (FIND-R58-CFG-003). */
  resolved_ips?: string[];
}

/** Result of a policy evaluation. */
export interface EvaluationResult {
  verdict: Verdict;
  reason?: string;
  policy_id?: string;
  policy_name?: string;
  approval_id?: string;
  trace?: Record<string, unknown>;
}

/** Context for evaluation (session, agent, etc.). */
/**
 * Identity context for policy evaluation.
 *
 * The server's evaluate and simulate endpoints are stateless. Their
 * EvaluationContext is deny_unknown_fields and keeps only `agent_id` from a
 * client; `tenant_id` is sent, but the server takes the tenant from its own
 * middleware.
 */
export interface EvaluationContext {
  /**
   * @deprecated Not sent. The server has no session tracking and its
   * EvaluationContext refuses a `session_id` field. Setting this warns once.
   */
  session_id?: string;
  agent_id?: string;
  tenant_id?: string;
  /**
   * @deprecated Not sent. The server's `call_chain` holds structured entries,
   * not strings, and it discards any client-supplied chain regardless.
   */
  call_chain?: string[];
  /**
   * @deprecated Not sent. The server's EvaluationContext has no `metadata`
   * field and refuses one. Setting this warns once.
   */
  metadata?: Record<string, unknown>;
}

/** Summary of a single policy. */
export interface PolicySummary {
  id: string;
  name: string;
  policy_type: string;
  priority: number;
}

/** Options for the simulate endpoint. */
export interface SimulateOptions {
  trace?: boolean;
  policy_config?: string;
  context?: EvaluationContext;
}

/** Response from the simulate endpoint. */
export interface SimulateResponse {
  verdict: Verdict;
  /** Deny or RequireApproval reason carried inside the server's verdict. */
  reason?: string;
  trace: Record<string, unknown>;
  policies_checked: number;
  duration_us: number;
}

/** Per-action result in a batch. */
export interface BatchResult {
  action_index: number;
  verdict: Verdict;
  /** Deny or RequireApproval reason carried inside the server's verdict. */
  reason?: string;
  trace?: Record<string, unknown>;
  error?: string;
}

/** Summary statistics for a batch. */
export interface BatchSummary {
  total: number;
  allowed: number;
  denied: number;
  errors: number;
  duration_us: number;
}

/** Response from the batch endpoint. */
export interface BatchResponse {
  results: BatchResult[];
  summary: BatchSummary;
}

/** A single validation finding. */
export interface ValidationFinding {
  severity: string;
  category: string;
  code: string;
  message: string;
  location?: string;
  suggestion?: string;
}

/** Summary of validation results. */
export interface ValidationSummary {
  total_policies: number;
  errors: number;
  warnings: number;
  infos: number;
  valid: boolean;
}

/** Response from the validate endpoint. */
export interface ValidateResponse {
  valid: boolean;
  findings: ValidationFinding[];
  summary: ValidationSummary;
  policy_count: number;
}

/** A modified policy in a diff. */
export interface PolicyDiff {
  id: string;
  name: string;
  changes: string[];
}

/** Response from the diff endpoint. */
export interface DiffResponse {
  added: PolicySummary[];
  removed: PolicySummary[];
  modified: PolicyDiff[];
  unchanged: number;
}

/** A pending approval. */
export interface Approval {
  id: string;
  action: Action;
  reason: string;
  created_at: string;
  expires_at: string;
}

/** Health check response. */
export interface HealthResponse {
  status: string;
}

/** Request body for the discovery search endpoint. */
export interface DiscoverySearchRequest {
  /** Natural language description of the desired tool. */
  query: string;
  /** Maximum number of results (default: 5, max: 20). */
  max_results?: number;
  /** Optional token budget for returned schemas. */
  token_budget?: number;
}

/** A discovered tool with its relevance score. */
export interface DiscoveredTool {
  metadata: ToolMetadata;
  relevance_score: number;
  ttl_secs: number;
}

/** Metadata about a tool in the discovery index. */
export interface ToolMetadata {
  tool_id: string;
  name: string;
  description: string;
  server_id: string;
  input_schema: Record<string, unknown>;
  schema_hash: string;
  sensitivity: string;
  domain_tags: string[];
  token_cost: number;
}

/** Result of a discovery search query. */
export interface DiscoveryResult {
  tools: DiscoveredTool[];
  query: string;
  total_candidates: number;
  policy_filtered: number;
}

/** Statistics about the discovery index. */
export interface DiscoveryIndexStats {
  total_tools: number;
  max_capacity: number;
  config_enabled: boolean;
}

/** Response from the discovery tools list endpoint. */
export interface DiscoveryToolsResponse {
  tools: ToolMetadata[];
  total: number;
}

/** Response from the discovery reindex endpoint. */
export interface DiscoveryReindexResponse {
  status: string;
  total_tools: number;
}

/** Canonical tool schema (model-agnostic). */
export interface CanonicalToolSchema {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_schema?: Record<string, unknown> | null;
}

/** Response from the projector models list endpoint. */
export interface ProjectorModelsResponse {
  model_families: string[];
}

/** Response from the projector transform endpoint. */
export interface ProjectorTransformResponse {
  projected_schema: Record<string, unknown>;
  token_estimate: number;
  model_family: string;
}

// ── ZK Audit (Phase 37) ────────────────────────────────────

/** Status of the ZK audit scheduler. */
export interface ZkSchedulerStatus {
  /** Whether the batch prover is active. */
  active: boolean;
  /** Number of pending witnesses awaiting batch proof. */
  pending_witnesses: number;
  /** Number of completed batch proofs. */
  completed_proofs: number;
  /** Sequence number of the last proved entry. */
  last_proved_sequence?: number;
  /** ISO 8601 timestamp of the last batch proof. */
  last_proof_at?: string;
}

/** A stored ZK batch proof. */
export interface ZkBatchProof {
  /** Hex-encoded Groth16 proof bytes. */
  proof: string;
  /** Unique batch identifier (UUID). */
  batch_id: string;
  /** Inclusive range of entry sequence numbers [start, end]. */
  entry_range: [number, number];
  /** Hex-encoded Merkle root at the end of the batch. */
  merkle_root: string;
  /** Hex-encoded prev_hash of the first entry. */
  first_prev_hash: string;
  /** Hex-encoded entry_hash of the last entry. */
  final_entry_hash: string;
  /** ISO 8601 timestamp when the proof was created. */
  created_at: string;
  /** Number of entries in the batch. */
  entry_count: number;
}

/** Result of verifying a ZK batch proof. */
export interface ZkVerifyResult {
  /** Whether the proof is valid. */
  valid: boolean;
  /** The batch ID that was verified. */
  batch_id: string;
  /** The entry range that was verified. */
  entry_range: [number, number];
  /** ISO 8601 timestamp when verification was performed. */
  verified_at: string;
  /** Error message if verification failed. */
  error?: string;
}

/** Response from the ZK commitments endpoint. */
export interface ZkCommitmentsResponse {
  commitments: Record<string, unknown>[];
  total: number;
  range: [number, number];
}

/** Response from the ZK proofs list endpoint. */
export interface ZkProofsResponse {
  proofs: ZkBatchProof[];
  total: number;
  offset: number;
  limit: number;
}

// ── Phase 38: SOC 2 Type II Access Review Types ─────────────────────────────

/** Reviewer attestation on an access review report. */
export interface ReviewerAttestation {
  reviewer_name: string;
  reviewer_title: string;
  reviewed_at?: string;
  notes: string;
  status: "pending" | "approved" | "findings_noted" | "rejected";
}

/** Per-agent access review entry. */
export interface AccessReviewEntry {
  agent_id: string;
  session_ids: string[];
  first_access: string;
  last_access: string;
  total_evaluations: number;
  allow_count: number;
  deny_count: number;
  require_approval_count: number;
  tools_accessed: string[];
  functions_called: string[];
  permissions_granted: number;
  permissions_used: number;
  usage_ratio: number;
  unused_permissions: string[];
  agency_recommendation: string;
}

/** CC6 evidence summary. */
export interface Cc6Evidence {
  cc6_1_evidence: string;
  cc6_2_evidence: string;
  cc6_3_evidence: string;
  optimal_count: number;
  review_grants_count: number;
  narrow_scope_count: number;
  critical_count: number;
}

/** SOC 2 Type II access review report. */
export interface AccessReviewReport {
  generated_at: string;
  organization_name: string;
  period_start: string;
  period_end: string;
  total_agents: number;
  total_evaluations: number;
  entries: AccessReviewEntry[];
  cc6_evidence: Cc6Evidence;
  attestation: ReviewerAttestation;
}

// ── Phase 39: Federation Types ──────────────────────────────────────

/** Federation status response. */
export interface FederationStatusResponse {
  enabled: boolean;
  trust_anchor_count: number;
  anchors: FederationAnchorStatus[];
}

/** Status of a single federation trust anchor. */
export interface FederationAnchorStatus {
  org_id: string;
  display_name: string;
  trust_level: string;
  successful_validations: number;
  failed_validations: number;
}

/** Federation trust anchors list response. */
export interface FederationTrustAnchorsResponse {
  anchors: FederationTrustAnchor[];
  total: number;
}

/** A federation trust anchor. */
export interface FederationTrustAnchor {
  org_id: string;
  display_name: string;
  trust_level: string;
}

// ── Phase 41: OWASP ASI Types ──────────────────────────────────────

/** Per-category coverage breakdown for OWASP ASI. */
export interface AsiCategoryCoverage {
  category: string;
  category_name: string;
  total_controls: number;
  covered_controls: number;
  coverage_percent: number;
}

/** A single row in the OWASP ASI control coverage matrix. */
export interface AsiControlMatrixRow {
  id: string;
  category: string;
  name: string;
  covered: boolean;
  mitigations: string[];
}

/** OWASP Agentic Security Index coverage report. */
export interface OwaspAsiCoverageResponse {
  generated_at: string;
  total_categories: number;
  covered_categories: number;
  total_controls: number;
  covered_controls: number;
  coverage_percent: number;
  category_coverage: AsiCategoryCoverage[];
  control_matrix: AsiControlMatrixRow[];
}

/** Evidence pack for a compliance framework (Phase 48). */
export interface EvidencePack {
  framework: string;
  framework_name: string;
  generated_at: string;
  organization_name: string;
  system_id: string;
  period_start?: string;
  period_end?: string;
  sections: EvidenceSection[];
  overall_coverage_percent: number;
  total_requirements: number;
  covered_requirements: number;
  partial_requirements: number;
  uncovered_requirements: number;
  critical_gaps: string[];
  recommendations: string[];
}

/** Section within an evidence pack. */
export interface EvidenceSection {
  section_id: string;
  title: string;
  description: string;
  items: EvidenceItem[];
  section_coverage_percent: number;
}

/** Individual evidence item mapping a requirement to a capability. */
export interface EvidenceItem {
  requirement_id: string;
  requirement_title: string;
  article_ref: string;
  vellaveto_capability: string;
  evidence_description: string;
  confidence: string;
  gaps: string[];
}

/** Evidence pack status — which frameworks are available. */
export interface EvidencePackStatus {
  available_frameworks: string[];
  dora_enabled: boolean;
  nis2_enabled: boolean;
}

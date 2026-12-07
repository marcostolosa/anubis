export type Role = "consultor" | "admin";

export interface User {
  id: string;
  username: string;
  role: Role;
  created_at: string;
}

export interface RoE {
  client: string;
  in_scope: string[];
  out_of_scope: string[];
  window: string | null;
  timezone: string;
  authorized_by: string | null;
  expand_on_pivot: boolean;
}

export interface Engagement {
  id: string;
  name: string;
  roe: RoE;
  objective: string;
  created_by: string;
  created_at: string;
}

export type ScanStatus = "queued" | "running" | "completed" | "failed" | "refused";
export type ScanMode = "quick" | "balanced" | "deep";

export interface ScanRun {
  id: string;
  engagement_id: string;
  target: string;
  scan_mode: ScanMode;
  source_path: string | null;
  resumed_from: string | null;
  status: ScanStatus;
  exit_code: number | null;
  refused_reason: string | null;
  turns: number;
  finding_count: number;
  tokens_in: number;
  tokens_out: number;
  cached_tokens: number;
  cost_usd: number;
  run_dir: string | null;
  created_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  cvss: number | null;
  cvss_vector: string | null;
  owasp: string | null;
  status: string;
  description: string;
  recommendation: string;
  poc: string;
  affected_components: string[];
  evidence_ids: string[];
  references: string[];
}

export type NodeKind = "orchestrator" | "agent" | "target" | "finding";
export type NodeStatus = "pending" | "running" | "done" | "failed";

export interface GraphNode {
  id: string;
  label: string;
  kind: NodeKind;
  status: NodeStatus;
  role: string | null;
  severity: Severity | null;
  agent: string | null;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
}

export interface GraphView {
  run_id: string;
  target: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  coverage: { covered: number; pending: number; total: number };
  live: boolean;
}

export const REPORT_FORMATS = ["md", "json", "csv", "sarif", "html", "pdf"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

export type LLMProvider =
  | "openrouter"
  | "anthropic"
  | "openai"
  | "google"
  | "local"
  | "codex"
  | "claude";

export interface LLMConfigView {
  provider: LLMProvider;
  model: string;
  fallback_models: string[];
  api_base: string | null;
  language: string;
  configured: boolean;
  api_key_set: boolean;
  token_set: boolean;
  updated_at: string | null;
}

export interface LLMConfigInput {
  provider: LLMProvider;
  model: string;
  fallback_models: string[];
  api_base: string | null;
  api_key: string | null;
  subscription_token: string | null;
  language: string;
}

export interface LLMTestResult {
  ok: boolean;
  message: string;
}

export interface AssetDiscovery {
  kind: string;
  value: string;
  attributes: Record<string, string>;
}

export interface Discoveries {
  assets: AssetDiscovery[];
  notes: string[];
}

export interface SourceUpload {
  source_path: string;
  files: number;
}

export interface SkillSummary {
  name: string;
  family: string;
  description: string;
}

export interface SkillValidateResult {
  ok: boolean;
  error: string | null;
}

export interface FindingBrief {
  title: string;
  severity: string;
  status: string;
}

export interface ScanMemory {
  previous_scan_id: string | null;
  previous_date: string | null;
  fixed: FindingBrief[];
  still_open: FindingBrief[];
  new: FindingBrief[];
}

export interface SysReptorConfigView {
  base_url: string;
  design_id: string;
  finding_template_id: string;
  configured: boolean;
  token_set: boolean;
  updated_at: string | null;
}

export interface SysReptorConfigInput {
  base_url: string;
  token: string | null;
  design_id: string;
  finding_template_id?: string;
}

export interface SysReptorDesign {
  id: string;
  name: string;
  scope: string;
}

export interface SysReptorTemplate {
  id: string;
  name: string;
  tags: string;
}

export interface SysReptorOptions {
  designs: SysReptorDesign[];
  templates: SysReptorTemplate[];
}

export interface TranscriptEvent {
  ts: string;
  agent: string;
  kind:
    | "scan_start"
    | "scan_end"
    | "agent_spawn"
    | "agent_fail"
    | "phase_changed"
    | "message"
    | "tool_call"
    | "tool_output"
    | "analyst"
    | "llm_usage"
    | "ask_operator"
    | "hitl_interrupt"
    | "source_loaded"
    | "skill_coverage"
    | "finish"
    | "standby"
    | "stopped"
    | "refused"
    | "error";
  text?: string;
  tool?: string;
  args?: string;
  output?: string;
  role?: string;
  task?: string;
  target?: string;
  mode?: string;
  status?: string;
  turns?: number;
  findings?: number;
  reason?: string;
  // HITL / ask_operator / agent_fail / skill_coverage
  question?: string;
  command?: string;
  risk?: string;
  summary?: string;
  skills?: string[];
  // llm_usage
  model?: string;
  input_tokens?: number;
  output_tokens?: number;
  cached_tokens?: number;
  // phase_changed
  phase?: string;
}

export interface ArtifactScreenshot {
  name: string;
  bytes: number;
}

export interface Artifacts {
  screenshots: ArtifactScreenshot[];
  flows: { count: number; bytes: number };
}

export interface FlowSummary {
  index: number;
  method: string;
  url: string;
  status: number | null;
  req_len: number;
  resp_len: number;
  content_type: string;
}

export interface FlowList {
  flows: FlowSummary[];
  has_detail: boolean;
}

export interface FlowMessageSide {
  headers: [string, string][];
  body: string;
  body_truncated: boolean;
}

export interface FlowRequest extends FlowMessageSide {
  method: string;
  url: string;
  http_version: string;
}

export interface FlowResponse extends FlowMessageSide {
  status: number;
  reason: string;
}

export interface FlowDetail {
  index: number;
  request: FlowRequest;
  response: FlowResponse | null;
}

export interface CaidoConfigView {
  enabled: boolean;
  configured: boolean;
  key_set: boolean;
  pat_set: boolean;
  updated_at: string | null;
}

export interface CaidoConfigInput {
  enabled: boolean;
  registration_key: string | null;
  pat: string | null;
}

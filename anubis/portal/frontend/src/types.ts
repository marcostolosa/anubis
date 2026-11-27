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
}

export interface Engagement {
  id: string;
  name: string;
  roe: RoE;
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
  status: ScanStatus;
  exit_code: number | null;
  refused_reason: string | null;
  turns: number;
  finding_count: number;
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
  owasp: string | null;
  status: string;
  description: string;
  poc: string;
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
  updated_at: string | null;
}

export interface LLMConfigInput {
  provider: LLMProvider;
  model: string;
  fallback_models: string[];
  api_base: string | null;
  api_key: string | null;
  language: string;
}

export interface LLMTestResult {
  ok: boolean;
  message: string;
}

export interface TranscriptEvent {
  ts: string;
  agent: string;
  kind:
    | "scan_start"
    | "scan_end"
    | "agent_spawn"
    | "message"
    | "tool_call"
    | "tool_output"
    | "analyst"
    | "finish"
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
}

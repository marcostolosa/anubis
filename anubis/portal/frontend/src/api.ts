import type {
  Artifacts,
  CaidoConfigInput,
  CaidoConfigView,
  Discoveries,
  Engagement,
  Finding,
  FlowDetail,
  FlowList,
  GraphView,
  LLMConfigInput,
  LLMConfigView,
  LLMTestResult,
  RoE,
  Role,
  ScanMemory,
  ScanMode,
  ScanRun,
  SourceUpload,
  SkillSummary,
  SkillValidateResult,
  SysReptorConfigInput,
  SysReptorConfigView,
  SysReptorOptions,
  TranscriptEvent,
  User,
} from "./types";

export interface TokenResponse {
  token: string;
  user: User;
}

const TOKEN_KEY = "anubis.portal.token";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}
export function setToken(token: string): void {
  localStorage.setItem(TOKEN_KEY, token);
}
export function clearToken(): void {
  localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  if (init?.body) headers.set("Content-Type", "application/json");
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const resp = await fetch(`/api${path}`, { ...init, headers });
  if (!resp.ok) {
    let detail = `${resp.status} ${resp.statusText}`;
    try {
      const data = await resp.json();
      if (data && typeof data.detail === "string") detail = data.detail;
      else if (Array.isArray(data?.detail)) detail = data.detail.map((d: { msg: string }) => d.msg).join("; ");
    } catch {
      /* resposta sem corpo JSON */
    }
    throw new ApiError(resp.status, detail);
  }
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

// Busca um artefato (imagem) com o Bearer e devolve um object URL (img src direto
// daria 401, pois a auth e por header, nao cookie). Lembre de revogar o URL depois.
export async function fetchArtifactBlobUrl(id: string, name: string): Promise<string> {
  const headers = new Headers();
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const resp = await fetch(`/api/scans/${id}/artifacts/${encodeURIComponent(name)}`, { headers });
  if (!resp.ok) throw new ApiError(resp.status, "falha ao carregar artefato");
  return URL.createObjectURL(await resp.blob());
}

export interface RoEInput {
  client: string;
  in_scope: string[];
  out_of_scope: string[];
  window: string | null;
  timezone: string;
  authorized_by: string;
  expand_on_pivot: boolean;
}

export const api = {
  me: () => request<User>("/auth/me"),
  login: (username: string, password: string) =>
    request<TokenResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  register: (username: string, password: string, role: Role = "consultor") =>
    request<User>("/auth/register", {
      method: "POST",
      body: JSON.stringify({ username, password, role }),
    }),

  listEngagements: () => request<Engagement[]>("/engagements"),
  getEngagement: (id: string) => request<Engagement>(`/engagements/${id}`),
  createEngagement: (name: string, roe: RoEInput, objective: string) =>
    request<Engagement>("/engagements", {
      method: "POST",
      body: JSON.stringify({ name, roe, objective }),
    }),
  updateEngagement: (id: string, name: string, roe: RoEInput, objective: string) =>
    request<Engagement>(`/engagements/${id}`, {
      method: "PUT",
      body: JSON.stringify({ name, roe, objective }),
    }),
  deleteEngagement: (id: string) =>
    request<void>(`/engagements/${id}`, { method: "DELETE" }),

  listScans: (engagementId: string) =>
    request<ScanRun[]>(`/engagements/${engagementId}/scans`),
  launchScan: (
    engagementId: string,
    target: string,
    scanMode: ScanMode,
    sourcePath: string | null = null,
  ) =>
    request<ScanRun>(`/engagements/${engagementId}/scans`, {
      method: "POST",
      body: JSON.stringify({ target, scan_mode: scanMode, source_path: sourcePath }),
    }),
  resumeScan: (scanId: string) =>
    request<ScanRun>(`/scans/${scanId}/resume`, { method: "POST" }),
  async uploadSource(file: File): Promise<SourceUpload> {
    const token = getToken();
    const form = new FormData();
    form.append("file", file);
    const resp = await fetch(`/api/source/upload`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: form,
    });
    if (!resp.ok) {
      let detail = `${resp.status}`;
      try {
        const d = await resp.json();
        if (typeof d?.detail === "string") detail = d.detail;
      } catch {
        /* sem corpo */
      }
      throw new ApiError(resp.status, detail);
    }
    return (await resp.json()) as SourceUpload;
  },
  getScan: (id: string) => request<ScanRun>(`/scans/${id}`),
  getGraph: (id: string) => request<GraphView>(`/scans/${id}/graph`),
  getFindings: (id: string) => request<Finding[]>(`/scans/${id}/findings`),
  getDiscoveries: (id: string) => request<Discoveries>(`/scans/${id}/discoveries`),
  getArtifacts: (id: string) => request<Artifacts>(`/scans/${id}/artifacts`),
  getScanMemory: (id: string) => request<ScanMemory>(`/scans/${id}/memory`),
  getFlows: (id: string) => request<FlowList>(`/scans/${id}/flows`),
  getFlowDetail: (id: string, index: number) =>
    request<FlowDetail>(`/scans/${id}/flows/${index}`),
  pushToSysreptor: (id: string) =>
    request<{ url: string; count: number }>(`/scans/${id}/sysreptor`, { method: "POST" }),

  listSkills: () => request<SkillSummary[]>("/skills"),
  getSkillSource: (name: string) =>
    request<{ name: string; content: string }>(`/skills/${encodeURIComponent(name)}/source`),
  validateSkill: (content: string) =>
    request<SkillValidateResult>("/skills/validate", {
      method: "POST",
      body: JSON.stringify({ content }),
    }),
  saveSkill: (name: string, content: string) =>
    request<SkillValidateResult>(`/skills/${encodeURIComponent(name)}/source`, {
      method: "PUT",
      body: JSON.stringify({ content }),
    }),

  getSysreptorSettings: () => request<SysReptorConfigView>("/settings/sysreptor"),
  putSysreptorSettings: (body: SysReptorConfigInput) =>
    request<SysReptorConfigView>("/settings/sysreptor", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  listSysreptorOptions: (body: SysReptorConfigInput) =>
    request<SysReptorOptions>("/settings/sysreptor/options", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getCaidoSettings: () => request<CaidoConfigView>("/settings/caido"),
  putCaidoSettings: (body: CaidoConfigInput) =>
    request<CaidoConfigView>("/settings/caido", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  getTranscript: (id: string, after: number) =>
    request<{ events: TranscriptEvent[]; cursor: number }>(
      `/scans/${id}/transcript?after=${after}`,
    ),
  interruptScan: (id: string) =>
    request<{ ok: boolean }>(`/scans/${id}/interrupt`, { method: "POST" }),
  sendMessage: (id: string, text: string, to = "master") =>
    request<{ ok: boolean }>(`/scans/${id}/message`, {
      method: "POST",
      body: JSON.stringify({ text, to }),
    }),

  getLLMSettings: () => request<LLMConfigView>("/settings/llm"),
  putLLMSettings: (body: LLMConfigInput) =>
    request<LLMConfigView>("/settings/llm", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  testLLMSettings: (body: LLMConfigInput) =>
    request<LLMTestResult>("/settings/llm/test", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  async downloadReport(scanId: string, format: string): Promise<void> {
    const token = getToken();
    const resp = await fetch(`/api/scans/${scanId}/report?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!resp.ok) throw new ApiError(resp.status, `falha ao gerar relatorio (${resp.status})`);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `anubis-${scanId}.${format === "sarif" ? "sarif" : format}`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  },
};

export type { RoE };

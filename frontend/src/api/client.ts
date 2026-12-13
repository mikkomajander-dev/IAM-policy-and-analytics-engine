const API_BASE = '/api/v1';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = localStorage.getItem('iam_auth_token');
  const headers: Record<string, string> = {};
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  if (!(init?.body instanceof FormData) && init?.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const resp = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: { ...headers, ...(init?.headers as Record<string, string> | undefined) },
  });
  if (!resp.ok) {
    const text = await resp.text();
    let msg = text;
    try {
      const parsed = JSON.parse(text);
      msg = parsed.detail || text;
    } catch {
      // keep raw text
    }
    throw new Error(msg || `Request failed (${resp.status})`);
  }
  return resp.json() as Promise<T>;
}

export interface WorkspaceItem {
  id: string;
  name: string;
  slug: string;
  description: string;
  counts: {
    systems: number;
    identities: number;
    accounts: number;
    open_findings: number;
  };
}

export interface PathStep {
  node_type: string;
  entity_id: string;
  label: string;
  kind: string;
  system_name?: string | null;
  is_privileged?: boolean;
  edge_id?: string;
  edge_type?: string;
  access_level?: string | null;
}

export interface DerivationPath {
  hops: number;
  via_escalation: boolean;
  effective_level: string | null;
  steps: PathStep[];
}

export interface EffectiveAccessEntry {
  access_element_id: string;
  name: string;
  kind: string;
  system_name: string | null;
  system_kind: string | null;
  sensitivity: string;
  is_privileged: boolean;
  business_domain: string | null;
  tags: string[];
  effective_level: string | null;
  min_hops: number;
  via_escalation: boolean;
  total_paths: number;
  paths: DerivationPath[];
}

export const api = {
  health: () => request<{ status: string; auth_enabled: boolean; llm_provider: string }>('/health'),
  listWorkspaces: () => request<WorkspaceItem[]>('/workspaces'),
  createWorkspace: (name: string, description = '') =>
    request<{ id: string; name: string; slug: string }>('/workspaces', {
      method: 'POST',
      body: JSON.stringify({ name, description }),
    }),
  seedDemo: (workspaceId?: string) =>
    request<any>(workspaceId ? `/demo/seed?workspace_id=${workspaceId}` : '/demo/seed', {
      method: 'POST',
    }),

  overview: (wsId: string) => request<any>(`/workspaces/${wsId}/overview`),
  auditLog: (wsId: string) => request<any[]>(`/workspaces/${wsId}/audit-log`),

  // Systems & Ingestion
  listSystems: (wsId: string) => request<any[]>(`/workspaces/${wsId}/systems`),
  createSystem: (wsId: string, body: any) =>
    request<any>(`/workspaces/${wsId}/systems`, { method: 'POST', body: JSON.stringify(body) }),
  analyzeFile: (wsId: string, formData: FormData) =>
    request<any>(`/workspaces/${wsId}/ingestion/analyze-file`, { method: 'POST', body: formData }),
  runIngestion: (wsId: string, formData: FormData) =>
    request<any>(`/workspaces/${wsId}/ingestion/run`, { method: 'POST', body: formData }),
  saveProfile: (wsId: string, body: any) =>
    request<any>(`/workspaces/${wsId}/ingestion/profiles`, { method: 'POST', body: JSON.stringify(body) }),
  listProfiles: (wsId: string) => request<any[]>(`/workspaces/${wsId}/ingestion/profiles`),
  listRuns: (wsId: string) => request<any[]>(`/workspaces/${wsId}/ingestion/runs`),

  // Correlation
  listCorrRules: (wsId: string) => request<any[]>(`/workspaces/${wsId}/correlation/rules`),
  createCorrRule: (wsId: string, body: any) =>
    request<any>(`/workspaces/${wsId}/correlation/rules`, { method: 'POST', body: JSON.stringify(body) }),
  runCorrelation: (wsId: string) =>
    request<any>(`/workspaces/${wsId}/correlation/run`, { method: 'POST' }),
  listCandidates: (wsId: string, status = 'pending') =>
    request<any[]>(`/workspaces/${wsId}/correlation/candidates?status=${status}`),
  decideCandidate: (wsId: string, candId: string, decision: 'approve' | 'reject', reason = '') =>
    request<any>(`/workspaces/${wsId}/correlation/candidates/${candId}/decide`, {
      method: 'POST',
      body: JSON.stringify({ decision, reason }),
    }),
  listOverrides: (wsId: string) => request<any[]>(`/workspaces/${wsId}/correlation/overrides`),
  saveOverride: (wsId: string, body: any) =>
    request<any>(`/workspaces/${wsId}/correlation/overrides`, { method: 'POST', body: JSON.stringify(body) }),
  deleteOverride: (wsId: string, overrideId: string) =>
    request<any>(`/workspaces/${wsId}/correlation/overrides/${overrideId}`, { method: 'DELETE' }),

  // Identities, Accounts, Graph
  listIdentities: (wsId: string, q = '') =>
    request<any[]>(`/workspaces/${wsId}/identities?q=${encodeURIComponent(q)}&limit=150`),
  effectiveAccess: (wsId: string, identityId: string, includeEscalation = true) =>
    request<any>(
      `/workspaces/${wsId}/identities/${identityId}/effective-access?include_escalation=${includeEscalation}`
    ),
  listAccounts: (wsId: string, orphansOnly = false, q = '') =>
    request<any[]>(
      `/workspaces/${wsId}/accounts?orphans_only=${orphansOnly}&q=${encodeURIComponent(q)}&limit=250`
    ),
  listAccessElements: (wsId: string, q = '') =>
    request<any[]>(`/workspaces/${wsId}/access-elements?q=${encodeURIComponent(q)}&limit=250`),
  graphNeighborhood: (wsId: string, nodeType: string, entityId: string, depth = 6) =>
    request<any>(
      `/workspaces/${wsId}/graph/neighborhood?node_type=${nodeType}&entity_id=${entityId}&direction=out&depth=${depth}`
    ),
  listGraphEdges: (wsId: string) => request<any[]>(`/workspaces/${wsId}/graph/edges?limit=300`),

  // Policies
  listPolicyDocs: (wsId: string) => request<any[]>(`/workspaces/${wsId}/policy-documents`),
  uploadPolicyInline: (wsId: string, body: any) =>
    request<any>(`/workspaces/${wsId}/policy-documents/inline`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  uploadPolicyFile: (wsId: string, formData: FormData) =>
    request<any>(`/workspaces/${wsId}/policy-documents/upload`, { method: 'POST', body: formData }),
  compilePolicyDoc: (wsId: string, docId: string, autoActivate = false) =>
    request<any>(`/workspaces/${wsId}/policy-documents/${docId}/compile?auto_activate=${autoActivate}`, {
      method: 'POST',
    }),
  attestClause: (wsId: string, clauseId: string, attestation_status: string, attestation_note: string) =>
    request<any>(`/workspaces/${wsId}/policy-clauses/${clauseId}/attest`, {
      method: 'POST',
      body: JSON.stringify({ attestation_status, attestation_note }),
    }),
  listPolicyRules: (wsId: string) => request<any[]>(`/workspaces/${wsId}/policy-rules`),
  createPolicyRule: (wsId: string, body: any) =>
    request<any>(`/workspaces/${wsId}/policy-rules`, { method: 'POST', body: JSON.stringify(body) }),
  updatePolicyRule: (wsId: string, ruleId: string, body: any) =>
    request<any>(`/workspaces/${wsId}/policy-rules/${ruleId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  runPolicyAssessment: (wsId: string) =>
    request<any>(`/workspaces/${wsId}/policy-assessment/run`, { method: 'POST' }),
  policyScorecard: (wsId: string) => request<any>(`/workspaces/${wsId}/policy-assessment/scorecard`),

  // Anomalies
  runAnomalies: (wsId: string) =>
    request<any>(`/workspaces/${wsId}/analytics/anomalies/run`, { method: 'POST' }),
  peerGroupComparison: (wsId: string, identityId: string) =>
    request<any>(`/workspaces/${wsId}/analytics/peer-groups/${identityId}`),
  blastRadius: (wsId: string) => request<any>(`/workspaces/${wsId}/analytics/blast-radius`),

  // Findings, Triage, Waivers & What-If
  listFindings: (wsId: string, params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request<any[]>(`/workspaces/${wsId}/findings${qs ? `?${qs}` : ''}`);
  },
  triageFinding: (wsId: string, findingId: string, status: string, note = '') =>
    request<any>(`/workspaces/${wsId}/findings/${findingId}/triage`, {
      method: 'POST',
      body: JSON.stringify({ status, note }),
    }),
  waiveFinding: (wsId: string, findingId: string, reason: string, approved_by: string, expires_in_days: number) =>
    request<any>(`/workspaces/${wsId}/findings/${findingId}/waive`, {
      method: 'POST',
      body: JSON.stringify({ reason, approved_by, expires_in_days }),
    }),
  simulateWhatIf: (wsId: string, actions: any[]) =>
    request<any>(`/workspaces/${wsId}/simulate/what-if`, {
      method: 'POST',
      body: JSON.stringify({ actions }),
    }),
  exportUrl: (wsId: string, format: 'csv' | 'json' | 'html') =>
    `${API_BASE}/workspaces/${wsId}/reports/export?format=${format}`,

  // Statistical Dashboard & Conversational IAM Assistant
  statistics: (
    wsId: string,
    filters: { department?: string; system_id?: string; severity?: string; status?: string } = {}
  ) => {
    const clean: Record<string, string> = {};
    Object.entries(filters).forEach(([k, v]) => {
      if (v) clean[k] = v;
    });
    const qs = new URLSearchParams(clean).toString();
    return request<any>(`/workspaces/${wsId}/analytics/statistics${qs ? `?${qs}` : ''}`);
  },
  assistantSuggestions: (wsId: string) =>
    request<{ label: string; question: string }[]>(`/workspaces/${wsId}/assistant/suggestions`),
  assistantQuery: (wsId: string, question: string) =>
    request<any>(`/workspaces/${wsId}/assistant/query`, {
      method: 'POST',
      body: JSON.stringify({ question }),
    }),
};

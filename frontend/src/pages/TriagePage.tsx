import React, { useEffect, useState } from 'react';
import { FlaskConical, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import { PathTrace, SeverityBadge, StatusBadge } from '../components/PathTrace';

interface Props {
  workspaceId: string;
  initialEdgeId?: string;
}

export const TriagePage: React.FC<Props> = ({ workspaceId, initialEdgeId }) => {
  const [findings, setFindings] = useState<any[]>([]);
  const [edges, setEdges] = useState<any[]>([]);
  const [accounts, setAccounts] = useState<any[]>([]);
  const [statusFilter, setStatusFilter] = useState('open');
  const [kindFilter, setKindFilter] = useState('');

  // Waiver form state
  const [waiveTarget, setWaiveTarget] = useState<any>(null);
  const [waiveReason, setWaiveReason] = useState('');
  const [waiveDays, setWaiveDays] = useState(90);

  // What-If Simulator state
  const [simActionType, setSimActionType] = useState<'remove_edge' | 'disable_account'>('remove_edge');
  const [simEdgeId, setSimEdgeId] = useState(initialEdgeId || '');
  const [simAccountId, setSimAccountId] = useState('');
  const [simResult, setSimResult] = useState<any>(null);
  const [msg, setMsg] = useState('');

  const load = async () => {
    const params: Record<string, string> = {};
    if (statusFilter) params.status = statusFilter;
    if (kindFilter) params.finding_kind = kindFilter;
    const [f, e, a] = await Promise.all([
      api.listFindings(workspaceId, params),
      api.listGraphEdges(workspaceId),
      api.listAccounts(workspaceId, false),
    ]);
    setFindings(f);
    setEdges(e);
    setAccounts(a);
    if (!simEdgeId && e.length > 0) {
      const interesting = e.find((x: any) => x.source_label.includes('GRP-FIN-AP-L1')) || e[0];
      setSimEdgeId(interesting.id);
    }
    if (!simAccountId && a.length > 0) {
      setSimAccountId(a[0].id);
    }
  };

  useEffect(() => {
    load();
  }, [workspaceId, statusFilter, kindFilter]);

  useEffect(() => {
    if (initialEdgeId) {
      setSimActionType('remove_edge');
      setSimEdgeId(initialEdgeId);
      api
        .simulateWhatIf(workspaceId, [{ action: 'remove_edge', edge_id: initialEdgeId }])
        .then(setSimResult);
    }
  }, [initialEdgeId, workspaceId]);

  const handleTriage = async (id: string, status: string) => {
    await api.triageFinding(workspaceId, id, status);
    setMsg(`Finding transitioned to ${status}.`);
    await load();
  };

  const handleWaiveSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!waiveTarget || !waiveReason.trim()) return;
    await api.waiveFinding(workspaceId, waiveTarget.id, waiveReason.trim(), 'iam-reviewer', waiveDays);
    setMsg(`Waiver recorded for "${waiveTarget.title}" (${waiveDays} days).`);
    setWaiveTarget(null);
    setWaiveReason('');
    await load();
  };

  const handleRunSimulation = async () => {
    const action =
      simActionType === 'remove_edge'
        ? { action: 'remove_edge', edge_id: simEdgeId }
        : { action: 'disable_account', account_id: simAccountId };
    const res = await api.simulateWhatIf(workspaceId, [action]);
    setSimResult(res);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Findings Triage & What-If Impact Simulator</h1>
          <p>
            Triage violations, record time-bound risk waivers, and simulate removing group memberships or accounts in memory before touching production.
          </p>
        </div>
      </div>

      {msg && <div className="banner">{msg}</div>}

      {/* What-If Simulator Panel */}
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <h2 className="panel-title">
            <FlaskConical size={15} style={{ verticalAlign: -2, marginRight: 6 }} />
            In-Memory What-If Impact Simulator (Zero Production Mutation)
          </h2>
        </div>

        <div className="row-inline" style={{ marginBottom: 14 }}>
          <select
            className="select"
            style={{ maxWidth: 265 }}
            value={simActionType}
            onChange={(e) => setSimActionType(e.target.value as 'remove_edge' | 'disable_account')}
          >
            <option value="remove_edge">Simulate Removing Access Edge</option>
            <option value="disable_account">Simulate Disabling Account</option>
          </select>

          {simActionType === 'remove_edge' ? (
            <select
              id="whatif-edge-select"
              className="select"
              style={{ flex: 1, minWidth: 320 }}
              value={simEdgeId}
              onChange={(e) => setSimEdgeId(e.target.value)}
            >
              {edges.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.source_label} —[{e.edge_type}]→ {e.target_label}
                </option>
              ))}
            </select>
          ) : (
            <select
              className="select"
              style={{ flex: 1, minWidth: 320 }}
              value={simAccountId}
              onChange={(e) => setSimAccountId(e.target.value)}
            >
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.system_name}:{a.username} ({a.identity_name || 'Orphan'})
                </option>
              ))}
            </select>
          )}

          <button id="whatif-run-btn" className="btn btn-primary" onClick={handleRunSimulation}>
            Run What-If Simulation
          </button>
        </div>

        {simResult && (
          <div style={{ borderTop: '1px solid #e2e8f0', paddingTop: 14 }}>
            <div className="kpi-grid" style={{ marginBottom: 12 }}>
              <div className="kpi-card">
                <div className="kpi-label">Identities Impacted</div>
                <div className="kpi-value">{simResult.summary.identities_impacted}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Effective Access Lost</div>
                <div className="kpi-value">{simResult.summary.effective_access_lost}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Violations Resolved</div>
                <div className="kpi-value" style={{ color: '#15803d' }}>
                  -{simResult.summary.violations_resolved}
                </div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Policy Violations After</div>
                <div className="kpi-value">
                  {simResult.summary.policy_violations_before} → {simResult.summary.policy_violations_after}
                </div>
              </div>
            </div>

            <div className="grid-2" style={{ marginBottom: 0 }}>
              <div>
                <strong style={{ fontSize: 13 }}>Resolved Policy Violations ({simResult.resolved_violations.length})</strong>
                {simResult.resolved_violations.length === 0 ? (
                  <p style={{ fontSize: 12.5, color: '#64748b' }}>
                    No policy violations resolved by this change (alternate paths may still grant the access).
                  </p>
                ) : (
                  <ul style={{ paddingLeft: 18, fontSize: 13 }}>
                    {simResult.resolved_violations.map((v: any, idx: number) => (
                      <li key={idx} style={{ marginBottom: 4 }}>
                        <SeverityBadge severity={v.severity} /> {v.title}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div>
                <strong style={{ fontSize: 13 }}>Impacted Identities & Lost Access ({simResult.impacted_identities.length})</strong>
                <ul style={{ paddingLeft: 18, fontSize: 12.5 }}>
                  {simResult.impacted_identities.slice(0, 6).map((imp: any) => (
                    <li key={imp.identity_id} style={{ marginBottom: 4 }}>
                      <strong>{imp.display_name}</strong> ({imp.department}): loses{' '}
                      {imp.access_lost.map((x: any) => x.name).join(', ')}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Waiver Inline Form */}
      {waiveTarget && (
        <div className="panel" style={{ marginBottom: 18, borderColor: '#0f4c81' }}>
          <h3 className="panel-title" style={{ marginBottom: 10 }}>
            <ShieldCheck size={15} style={{ verticalAlign: -2, marginRight: 6 }} />
            Record Time-Bound Waiver: {waiveTarget.title}
          </h3>
          <form onSubmit={handleWaiveSubmit} className="row-inline">
            <input
              className="input"
              style={{ flex: 2 }}
              placeholder="Compensating control & risk acceptance justification…"
              value={waiveReason}
              onChange={(e) => setWaiveReason(e.target.value)}
            />
            <input
              className="input"
              type="number"
              min={1}
              max={365}
              style={{ width: 110 }}
              value={waiveDays}
              onChange={(e) => setWaiveDays(Number(e.target.value))}
            />
            <span style={{ fontSize: 12, color: '#64748b' }}>days</span>
            <button type="submit" className="btn btn-primary">
              Confirm Waiver
            </button>
            <button type="button" className="btn" onClick={() => setWaiveTarget(null)}>
              Cancel
            </button>
          </form>
        </div>
      )}

      {/* Findings Table */}
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Findings Register ({findings.length})</h2>
          <div className="row-inline">
            <select className="select" style={{ width: 150 }} value={kindFilter} onChange={(e) => setKindFilter(e.target.value)}>
              <option value="">All Kinds</option>
              <option value="policy_violation">Policy Violations</option>
              <option value="anomaly">Anomalies</option>
            </select>
            <select className="select" style={{ width: 140 }} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="">All Statuses</option>
              <option value="open">Open</option>
              <option value="in_review">In Review</option>
              <option value="waived">Waived</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Status</th>
                <th>Finding & Provenance</th>
                <th>Risk</th>
                <th>Triage Actions</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td>
                    <StatusBadge status={f.status} />
                  </td>
                  <td>
                    <strong>{f.title}</strong>
                    <div style={{ fontSize: 12.5, color: '#475569', marginTop: 2 }}>{f.explanation}</div>
                    {f.evidence?.conflicting_sets?.map((cs: any, idx: number) =>
                      cs.paths?.[0] ? (
                        <div key={idx} style={{ marginTop: 4 }}>
                          <div style={{ fontSize: 11, fontWeight: 600, color: '#0f4c81' }}>
                            {cs.conflict_side} ({cs.system}):
                          </div>
                          <PathTrace
                            path={cs.paths[0]}
                            onSimulateRemoveEdge={(eid) => {
                              setSimActionType('remove_edge');
                              setSimEdgeId(eid);
                              api
                                .simulateWhatIf(workspaceId, [{ action: 'remove_edge', edge_id: eid }])
                                .then(setSimResult);
                            }}
                          />
                        </div>
                      ) : null
                    )}
                  </td>
                  <td>
                    <strong>{f.risk_score}</strong>
                  </td>
                  <td>
                    <div className="row-inline">
                      {f.status !== 'in_review' && f.status !== 'resolved' && (
                        <button className="btn btn-sm" onClick={() => handleTriage(f.id, 'in_review')}>
                          Review
                        </button>
                      )}
                      {f.status !== 'waived' && f.status !== 'resolved' && (
                        <button className="btn btn-sm" onClick={() => setWaiveTarget(f)}>
                          Waive
                        </button>
                      )}
                      {f.status !== 'resolved' && (
                        <button className="btn btn-sm" onClick={() => handleTriage(f.id, 'resolved')}>
                          Resolve
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

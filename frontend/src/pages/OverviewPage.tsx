import React, { useEffect, useState } from 'react';
import { Download, Play, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';
import { SeverityBadge, StatusBadge } from '../components/PathTrace';

interface Props {
  workspaceId: string;
  onNavigate: (tab: string, focusId?: string) => void;
}

export const OverviewPage: React.FC<Props> = ({ workspaceId, onNavigate }) => {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busyMsg, setBusyMsg] = useState('');

  const load = async () => {
    setLoading(true);
    try {
      setData(await api.overview(workspaceId));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [workspaceId]);

  const runFullReassessment = async () => {
    setBusyMsg('Re-running correlation, policy assessment, and anomaly detectors…');
    try {
      await api.runCorrelation(workspaceId);
      await api.runPolicyAssessment(workspaceId);
      await api.runAnomalies(workspaceId);
      await load();
    } finally {
      setBusyMsg('');
    }
  };

  if (loading || !data) {
    return <div className="panel">Loading workspace overview…</div>;
  }

  const k = data.kpis;
  const sev = data.severity_breakdown;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>{data.workspace.name}</h1>
          <p>{data.workspace.description || 'Unified identity, access graph, policy compliance, and anomaly posture.'}</p>
        </div>
        <div className="row-inline">
          <button className="btn btn-primary" onClick={runFullReassessment} disabled={!!busyMsg}>
            <Play size={14} /> {busyMsg ? 'Assessing…' : 'Run Full Assessment'}
          </button>
          <a className="btn" href={api.exportUrl(workspaceId, 'html')} target="_blank" rel="noreferrer">
            <Download size={14} /> Executive HTML
          </a>
          <a className="btn" href={api.exportUrl(workspaceId, 'csv')}>
            <Download size={14} /> Findings CSV
          </a>
          <a className="btn" href={api.exportUrl(workspaceId, 'json')}>
            JSON
          </a>
        </div>
      </div>

      {busyMsg && <div className="banner">{busyMsg}</div>}

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Policy Compliance</div>
          <div className="kpi-value" style={{ color: k.compliance_pct >= 80 ? '#15803d' : '#b91c1c' }}>
            {k.compliance_pct}%
          </div>
          <div className="kpi-sub">{k.active_rules} active rules evaluated</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Open Findings</div>
          <div className="kpi-value" style={{ color: sev.critical > 0 ? '#b91c1c' : '#0f172a' }}>
            {k.open_findings}
          </div>
          <div className="kpi-sub">
            {sev.critical} critical · {sev.high} high · {k.waived_findings} waived
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Identities</div>
          <div className="kpi-value">{k.identities}</div>
          <div className="kpi-sub">
            {k.active_identities} active · {k.terminated_identities} terminated
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Accounts & Orphans</div>
          <div className="kpi-value">{k.accounts}</div>
          <div className="kpi-sub">
            {k.correlated_accounts} linked · <strong style={{ color: k.orphan_accounts ? '#b91c1c' : undefined }}>{k.orphan_accounts} orphans</strong>
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Access Graph</div>
          <div className="kpi-value">{k.access_edges}</div>
          <div className="kpi-sub">{k.access_elements} groups, roles & resources</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Policy Document Compliance Scorecard</h2>
            <button className="btn btn-sm" onClick={() => onNavigate('policies')}>
              Open Policy Studio
            </button>
          </div>
          {data.policy_documents.length === 0 ? (
            <p style={{ color: '#64748b' }}>No policy documents uploaded yet.</p>
          ) : (
            data.policy_documents.map((doc: any) => (
              <div key={doc.document_id} style={{ marginBottom: 14 }}>
                <div className="space-between" style={{ marginBottom: 5 }}>
                  <strong>{doc.title}</strong>
                  <span className="mono">
                    {doc.compliance_pct}% ({doc.clauses_violated} violated / {doc.clauses_assessed} assessed)
                  </span>
                </div>
                <div className="progress-track">
                  <div
                    className={`progress-fill ${doc.compliance_pct >= 85 ? 'ok' : doc.compliance_pct >= 50 ? 'warn' : 'crit'}`}
                    style={{ width: `${doc.compliance_pct}%` }}
                  />
                </div>
              </div>
            ))
          )}
          <div style={{ marginTop: 18, paddingTop: 12, borderTop: '1px solid #e2e8f0' }} className="row-inline">
            <SeverityBadge severity="critical" /> <span>{sev.critical}</span>
            <SeverityBadge severity="high" /> <span>{sev.high}</span>
            <SeverityBadge severity="medium" /> <span>{sev.medium}</span>
            <SeverityBadge severity="low" /> <span>{sev.low}</span>
            <span style={{ marginLeft: 'auto', fontSize: 12, color: '#64748b' }}>
              {data.finding_kind_breakdown.policy_violation} policy · {data.finding_kind_breakdown.anomaly} anomalies
            </span>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Target Systems Inventory</h2>
            <button className="btn btn-sm" onClick={() => onNavigate('ingestion')}>
              Ingest Data
            </button>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>System</th>
                  <th>Type</th>
                  <th>Accounts</th>
                  <th>Orphans</th>
                  <th>Access Elements</th>
                </tr>
              </thead>
              <tbody>
                {data.systems.map((s: any) => (
                  <tr key={s.id}>
                    <td>
                      <strong>{s.name}</strong>
                    </td>
                    <td className="mono">{s.kind}</td>
                    <td>{s.accounts}</td>
                    <td style={{ color: s.orphans > 0 ? '#b91c1c' : undefined, fontWeight: s.orphans ? 600 : 400 }}>
                      {s.orphans}
                    </td>
                    <td>{s.access_elements}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Highest-Risk Identities</h2>
            <button className="btn btn-sm" onClick={() => onNavigate('explorer')}>
              Inspect Access Paths
            </button>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Identity</th>
                  <th>Department</th>
                  <th>Status</th>
                  <th>Risk Score</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {data.top_risk_identities.map((id: any) => (
                  <tr key={id.id}>
                    <td>
                      <strong>{id.display_name}</strong>
                      <div style={{ fontSize: 12, color: '#64748b' }}>
                        {id.title} · {id.employment_type}
                      </div>
                    </td>
                    <td>{id.department || '—'}</td>
                    <td>
                      <StatusBadge status={id.status} />
                    </td>
                    <td>
                      <strong style={{ color: id.risk_score >= 70 ? '#b91c1c' : '#c2410c' }}>{id.risk_score}</strong>
                    </td>
                    <td>
                      <button className="btn btn-sm" onClick={() => onNavigate('explorer', id.id)}>
                        Trace
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">
              <ShieldAlert size={15} style={{ verticalAlign: -2, marginRight: 6 }} />
              High Blast-Radius Groups & Roles
            </h2>
            <button className="btn btn-sm" onClick={() => onNavigate('anomalies')}>
              Full Analytics
            </button>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Group / Role</th>
                  <th>System</th>
                  <th>Holders</th>
                  <th>Privileged Targets Unlocked</th>
                </tr>
              </thead>
              <tbody>
                {(data.blast_radius?.top_groups || []).map((g: any) => (
                  <tr key={g.access_element_id}>
                    <td>
                      <strong>{g.name}</strong>
                    </td>
                    <td>{g.system_name}</td>
                    <td>{g.holder_count}</td>
                    <td>
                      <span className="badge badge-high">
                        {g.downstream_privileged_count} {g.downstream_privileged_count === 1 ? 'target' : 'targets'}
                      </span>{' '}
                      <span style={{ fontSize: 12, color: '#475569' }}>
                        {g.downstream_targets.slice(0, 2).join(', ')}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};

import React, { useEffect, useState } from 'react';
import { Play, Radar } from 'lucide-react';
import { api } from '../api/client';
import { SeverityBadge, StatusBadge } from '../components/PathTrace';

interface Props {
  workspaceId: string;
  onInspectIdentity: (identityId: string) => void;
}

export const AnomaliesPage: React.FC<Props> = ({ workspaceId, onInspectIdentity }) => {
  const [anomalies, setAnomalies] = useState<any[]>([]);
  const [identities, setIdentities] = useState<any[]>([]);
  const [blast, setBlast] = useState<any>(null);
  const [filterType, setFilterType] = useState('');
  const [selectedPeerId, setSelectedPeerId] = useState('');
  const [peerData, setPeerData] = useState<any>(null);
  const [msg, setMsg] = useState('');

  const load = async () => {
    const [an, idents, br] = await Promise.all([
      api.listFindings(workspaceId, { finding_kind: 'anomaly' }),
      api.listIdentities(workspaceId),
      api.blastRadius(workspaceId),
    ]);
    setAnomalies(an);
    setIdentities(idents);
    setBlast(br);
    if (!selectedPeerId && idents.length > 0) {
      const david = idents.find((i) => i.display_name.includes('David')) || idents[0];
      setSelectedPeerId(david.id);
    }
  };

  useEffect(() => {
    load();
  }, [workspaceId]);

  useEffect(() => {
    if (!selectedPeerId) return;
    api.peerGroupComparison(workspaceId, selectedPeerId).then(setPeerData);
  }, [workspaceId, selectedPeerId]);

  const handleRunSuite = async () => {
    const stats = await api.runAnomalies(workspaceId);
    setMsg(`Anomaly detection suite finished: ${stats.total_detected} anomalies scored.`);
    await load();
  };

  const types = Array.from(new Set(anomalies.map((a) => a.anomaly_type).filter(Boolean)));
  const visible = filterType ? anomalies.filter((a) => a.anomaly_type === filterType) : anomalies;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Anomaly & Outlier Analytics Explorer</h1>
          <p>
            Explainable peer-group divergence, rare singleton privileges, privilege creep, hygiene drift, and graph-topology risks.
          </p>
        </div>
        <button className="btn btn-primary" onClick={handleRunSuite}>
          <Play size={14} /> Run Anomaly Suite
        </button>
      </div>

      {msg && <div className="banner">{msg}</div>}

      <div className="tab-bar">
        <button className={`tab-btn ${filterType === '' ? 'active' : ''}`} onClick={() => setFilterType('')}>
          All Anomalies ({anomalies.length})
        </button>
        {types.map((t) => (
          <button
            key={t}
            className={`tab-btn ${filterType === t ? 'active' : ''}`}
            onClick={() => setFilterType(t)}
          >
            {t.replace(/_/g, ' ')} ({anomalies.filter((a) => a.anomaly_type === t).length})
          </button>
        ))}
      </div>

      <div className="panel" style={{ marginBottom: 18 }}>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Category</th>
                <th>Subject</th>
                <th>Explanation</th>
                <th>Risk</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {visible.map((a) => (
                <tr key={a.id}>
                  <td>
                    <SeverityBadge severity={a.severity} />
                  </td>
                  <td className="mono">{a.anomaly_type}</td>
                  <td>
                    <strong>{a.subject_label}</strong>
                    <div style={{ fontSize: 11.5, color: '#64748b' }}>
                      <StatusBadge status={a.status} />
                    </div>
                  </td>
                  <td>
                    <strong>{a.title}</strong>
                    <div style={{ fontSize: 12.5, color: '#475569', marginTop: 2 }}>{a.explanation}</div>
                  </td>
                  <td>
                    <strong>{a.risk_score}</strong>
                  </td>
                  <td>
                    {a.subject_type === 'identity' && (
                      <div className="row-inline">
                        <button className="btn btn-sm" onClick={() => setSelectedPeerId(a.subject_id)}>
                          Peer Compare
                        </button>
                        <button className="btn btn-sm" onClick={() => onInspectIdentity(a.subject_id)}>
                          Graph
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">
              <Radar size={15} style={{ verticalAlign: -2, marginRight: 6 }} />
              HR Peer-Group Access Inspector
            </h2>
            <select
              className="select"
              style={{ maxWidth: 260 }}
              value={selectedPeerId}
              onChange={(e) => setSelectedPeerId(e.target.value)}
            >
              {identities.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.display_name} ({i.department})
                </option>
              ))}
            </select>
          </div>
          {peerData && !peerData.error && (
            <div>
              <div className="row-inline" style={{ marginBottom: 12 }}>
                <span className="badge badge-neutral">Cohort: {peerData.cohort_label}</span>
                <span className="badge badge-neutral">{peerData.peer_count} Peers</span>
                <span className={`badge ${peerData.divergence_score >= 0.45 ? 'badge-high' : 'badge-ok'}`}>
                  Jaccard Divergence: {peerData.divergence_score}
                </span>
                <span className={`badge ${peerData.outlier_count > 0 ? 'badge-critical' : 'badge-ok'}`}>
                  {peerData.outlier_count} Rare Outlier(s)
                </span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Effective Access</th>
                      <th>System</th>
                      <th>Peer Prevalence</th>
                      <th>Flag</th>
                    </tr>
                  </thead>
                  <tbody>
                    {peerData.entitlements.slice(0, 12).map((e: any) => (
                      <tr key={e.access_element_id}>
                        <td>
                          <strong>{e.name}</strong>
                        </td>
                        <td>{e.system_name}</td>
                        <td className="mono">
                          {Math.round(e.peer_prevalence * 100)}% ({e.peer_holders}/{e.peer_total})
                        </td>
                        <td>
                          {e.is_outlier ? (
                            <span className="badge badge-critical">OUTLIER</span>
                          ) : (
                            <span className="badge badge-ok">Normal</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Identity Blast-Radius Leaderboard</h2>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Identity</th>
                  <th>Privileged</th>
                  <th>Critical</th>
                  <th>Systems</th>
                  <th>Blast Score</th>
                </tr>
              </thead>
              <tbody>
                {(blast?.top_identities || []).slice(0, 10).map((b: any) => (
                  <tr key={b.identity_id}>
                    <td>
                      <strong>{b.display_name}</strong>
                      <div style={{ fontSize: 12, color: '#64748b' }}>{b.department}</div>
                    </td>
                    <td>{b.privileged_count}</td>
                    <td style={{ color: b.critical_count > 0 ? '#b91c1c' : undefined, fontWeight: 600 }}>
                      {b.critical_count}
                    </td>
                    <td>{b.systems_reached.length}</td>
                    <td>
                      <strong>{b.blast_score}</strong>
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

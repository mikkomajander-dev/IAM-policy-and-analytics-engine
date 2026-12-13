import React, { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { api, type EffectiveAccessEntry } from '../api/client';
import { GraphCanvas } from '../components/GraphCanvas';
import { PathTrace, SeverityBadge, StatusBadge } from '../components/PathTrace';

interface Props {
  workspaceId: string;
  initialIdentityId?: string;
  onLaunchWhatIfEdge: (edgeId: string) => void;
}

export const ExplorerPage: React.FC<Props> = ({ workspaceId, initialIdentityId, onLaunchWhatIfEdge }) => {
  const [identities, setIdentities] = useState<any[]>([]);
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string>(initialIdentityId || '');
  const [includeEscalation, setIncludeEscalation] = useState(true);
  const [effData, setEffData] = useState<any>(null);
  const [graphData, setGraphData] = useState<any>(null);
  const [expandedAe, setExpandedAe] = useState<string | null>(null);

  useEffect(() => {
    api.listIdentities(workspaceId, query).then((rows) => {
      setIdentities(rows);
      if (!selectedId && rows.length > 0) {
        setSelectedId(rows[0].id);
      }
    });
  }, [workspaceId, query]);

  useEffect(() => {
    if (initialIdentityId) setSelectedId(initialIdentityId);
  }, [initialIdentityId]);

  useEffect(() => {
    if (!selectedId) return;
    Promise.all([
      api.effectiveAccess(workspaceId, selectedId, includeEscalation),
      api.graphNeighborhood(workspaceId, 'identity', selectedId, 7),
    ]).then(([eff, hood]) => {
      setEffData(eff);
      setGraphData(hood);
      setExpandedAe(null);
    });
  }, [workspaceId, selectedId, includeEscalation]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Interactive Access Path Explorer</h1>
          <p>
            Trace multi-hop effective access across HR, Active Directory nested groups, Entra ID, Mainframe RACF, and legacy apps.
          </p>
        </div>
        <label className="row-inline" style={{ fontSize: 13 }}>
          <input
            type="checkbox"
            checked={includeEscalation}
            onChange={(e) => setIncludeEscalation(e.target.checked)}
          />
          Include Escalation / Impersonation Paths (PIM, WriteDacl)
        </label>
      </div>

      <div className="grid-sidebar-split">
        <div className="panel">
          <div className="field-group" style={{ position: 'relative' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 11, color: '#64748b' }} />
            <input
              id="explorer-identity-search"
              className="input"
              style={{ paddingLeft: 30 }}
              placeholder="Search identities by name, dept, ID…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="selectable-list">
            {identities.map((ident) => (
              <button
                key={ident.id}
                type="button"
                className={`selectable-item ${selectedId === ident.id ? 'active' : ''}`}
                onClick={() => setSelectedId(ident.id)}
              >
                <div className="space-between">
                  <strong>{ident.display_name}</strong>
                  {ident.risk_score > 0 && (
                    <span className={`badge ${ident.risk_score >= 70 ? 'badge-critical' : 'badge-high'}`}>
                      Risk {ident.risk_score}
                    </span>
                  )}
                </div>
                <div style={{ fontSize: 12, color: '#64748b', marginTop: 2 }}>
                  {ident.department || 'No Dept'} · {ident.title || ident.employment_type} · {ident.account_count} accts
                </div>
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {effData && (
            <div className="panel">
              <div className="space-between" style={{ flexWrap: 'wrap' }}>
                <div>
                  <h2 className="panel-title" style={{ fontSize: 17 }}>
                    {effData.identity.display_name}
                  </h2>
                  <div style={{ color: '#475569', fontSize: 13 }}>
                    {effData.identity.email} · {effData.identity.department} · {effData.identity.title} ({effData.identity.employment_type})
                  </div>
                </div>
                <div className="row-inline">
                  <StatusBadge status={effData.identity.status} />
                  <span className="badge badge-neutral">{effData.accounts.length} Correlated Accounts</span>
                  <span className="badge badge-neutral">{effData.effective_access_count} Effective Entitlements</span>
                </div>
              </div>

              <div className="row-inline" style={{ marginTop: 12 }}>
                {effData.accounts.map((acc: any) => (
                  <span key={acc.id} className="path-node" title={`Correlation: ${acc.correlation_method}`}>
                    <strong>{acc.system_name}</strong>: <span className="mono">{acc.username}</span>
                    {acc.is_privileged && <span style={{ color: '#b91c1c', marginLeft: 5 }}>[PRIV]</span>}
                  </span>
                ))}
              </div>
            </div>
          )}

          {graphData && (
            <GraphCanvas
              nodes={graphData.nodes}
              edges={graphData.edges}
              onSimulateRemoveEdge={onLaunchWhatIfEdge}
            />
          )}

          {effData && (
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Effective Access & Derivation Provenance</h2>
                <span style={{ fontSize: 12, color: '#64748b' }}>
                  Click any row to inspect hop-by-hop derivation paths or run What-If edge removal
                </span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Access Element</th>
                      <th>System</th>
                      <th>Kind</th>
                      <th>Sensitivity</th>
                      <th>Level</th>
                      <th>Min Hops</th>
                      <th>Paths</th>
                    </tr>
                  </thead>
                  <tbody>
                    {effData.effective_access.map((item: EffectiveAccessEntry) => (
                      <React.Fragment key={item.access_element_id}>
                        <tr
                          style={{ cursor: 'pointer' }}
                          onClick={() =>
                            setExpandedAe(expandedAe === item.access_element_id ? null : item.access_element_id)
                          }
                        >
                          <td>
                            <strong>{item.name}</strong>
                            {item.via_escalation && (
                              <span className="badge badge-critical" style={{ marginLeft: 6 }}>
                                VIA ESCALATION
                              </span>
                            )}
                          </td>
                          <td>{item.system_name}</td>
                          <td className="mono">{item.kind}</td>
                          <td>
                            <SeverityBadge severity={item.sensitivity} />
                          </td>
                          <td className="mono">{item.effective_level || '—'}</td>
                          <td>
                            <strong style={{ color: item.min_hops > 5 ? '#c2410c' : undefined }}>
                              {item.min_hops}
                            </strong>
                          </td>
                          <td>{item.total_paths}</td>
                        </tr>
                        {expandedAe === item.access_element_id && (
                          <tr>
                            <td colSpan={7} style={{ background: '#f8fafc' }}>
                              <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
                                Derivation Path(s) to {item.name}:
                              </div>
                              {item.paths.map((p, idx) => (
                                <PathTrace key={idx} path={p} onSimulateRemoveEdge={onLaunchWhatIfEdge} />
                              ))}
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

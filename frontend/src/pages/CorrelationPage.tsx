import React, { useEffect, useState } from 'react';
import { Check, Link2, Lock, Play, Trash2, X } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/PathTrace';

interface Props {
  workspaceId: string;
}

export const CorrelationPage: React.FC<Props> = ({ workspaceId }) => {
  const [rules, setRules] = useState<any[]>([]);
  const [candidates, setCandidates] = useState<any[]>([]);
  const [orphans, setOrphans] = useState<any[]>([]);
  const [overrides, setOverrides] = useState<any[]>([]);
  const [identities, setIdentities] = useState<any[]>([]);
  const [pinAccountId, setPinAccountId] = useState('');
  const [pinType, setPinType] = useState<'pin_link' | 'pin_unlinked'>('pin_link');
  const [pinIdentityId, setPinIdentityId] = useState('');
  const [pinAccountType, setPinAccountType] = useState('personal');
  const [pinReason, setPinReason] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const load = async () => {
    const [r, c, orph, ov, idents] = await Promise.all([
      api.listCorrRules(workspaceId),
      api.listCandidates(workspaceId, 'pending'),
      api.listAccounts(workspaceId, true),
      api.listOverrides(workspaceId),
      api.listIdentities(workspaceId),
    ]);
    setRules(r);
    setCandidates(c);
    setOrphans(orph);
    setOverrides(ov);
    setIdentities(idents);
  };

  useEffect(() => {
    load();
  }, [workspaceId]);

  const handleRunCorrelation = async () => {
    setErr('');
    const stats = await api.runCorrelation(workspaceId);
    setMsg(
      `Correlation complete: ${stats.auto_linked} auto-linked, ${stats.manual_overrides_applied} manual overrides honored, ${stats.candidates_queued} candidates queued, ${stats.orphans_flagged} orphans.`
    );
    await load();
  };

  const handleCandidate = async (candId: string, decision: 'approve' | 'reject') => {
    await api.decideCandidate(workspaceId, candId, decision);
    setMsg(decision === 'approve' ? 'Candidate approved and locked as a manual override.' : 'Candidate rejected.');
    await load();
  };

  const handleSaveOverride = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pinAccountId) return;
    setErr('');
    try {
      await api.saveOverride(workspaceId, {
        account_id: pinAccountId,
        override_type: pinType,
        identity_id: pinType === 'pin_link' ? pinIdentityId || null : null,
        account_type_override: pinType === 'pin_unlinked' ? pinAccountType : null,
        reason: pinReason || 'Manual correlation override via Workbench',
      });
      setPinAccountId('');
      setPinIdentityId('');
      setPinReason('');
      setMsg('Manual correlation override saved and locked (persists across future re-ingestions).');
      await load();
    } catch (e2: any) {
      setErr(e2.message);
    }
  };

  const handleDeleteOverride = async (id: string) => {
    await api.deleteOverride(workspaceId, id);
    setMsg('Manual override removed. Re-run correlation to apply standard rules.');
    await load();
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Account Correlation & Manual Override Workbench</h1>
          <p>
            Configure ordered multi-stage correlation rules, review fuzzy match candidates, triage orphan accounts, and lock manual overrides.
          </p>
        </div>
        <button className="btn btn-primary" onClick={handleRunCorrelation}>
          <Play size={14} /> Run Correlation Engine
        </button>
      </div>

      {msg && <div className="banner">{msg}</div>}
      {err && <div className="banner error">{err}</div>}

      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Pending Fuzzy Match Review Queue ({candidates.length})</h2>
          </div>
          {candidates.length === 0 ? (
            <p style={{ color: '#64748b' }}>No medium-confidence candidates awaiting review.</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Account</th>
                    <th>Proposed Identity</th>
                    <th>Confidence</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {candidates.map((c) => (
                    <tr key={c.id}>
                      <td>
                        <strong>{c.account_username}</strong>
                        <div style={{ fontSize: 12, color: '#64748b' }}>{c.system_name}</div>
                      </td>
                      <td>
                        <strong>{c.identity_name}</strong>
                        <div style={{ fontSize: 12, color: '#64748b' }}>{c.explanation}</div>
                      </td>
                      <td>
                        <span className="badge badge-medium">{Math.round(c.confidence * 100)}%</span>
                      </td>
                      <td>
                        <div className="row-inline">
                          <button
                            className="btn btn-sm btn-primary"
                            onClick={() => handleCandidate(c.id, 'approve')}
                          >
                            <Check size={12} /> Approve
                          </button>
                          <button className="btn btn-sm" onClick={() => handleCandidate(c.id, 'reject')}>
                            <X size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">
              <Lock size={14} style={{ verticalAlign: -2, marginRight: 6 }} />
              Manual Link / Override Account
            </h2>
          </div>
          <form onSubmit={handleSaveOverride}>
            <div className="field-group">
              <label className="field-label">Orphan / Unlinked Account</label>
              <select
                className="select"
                value={pinAccountId}
                onChange={(e) => setPinAccountId(e.target.value)}
              >
                <option value="">Select an account to override…</option>
                {orphans.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.system_name}:{a.username} ({a.display_name || a.native_id})
                  </option>
                ))}
              </select>
            </div>
            <div className="field-group">
              <label className="field-label">Override Action</label>
              <select
                className="select"
                value={pinType}
                onChange={(e) => setPinType(e.target.value as 'pin_link' | 'pin_unlinked')}
              >
                <option value="pin_link">Pin Link to HR Identity (survives re-ingestion)</option>
                <option value="pin_unlinked">Mark as Non-Human / Unlinked (Service/Shared)</option>
              </select>
            </div>
            {pinType === 'pin_link' ? (
              <div className="field-group">
                <label className="field-label">Target Identity</label>
                <select
                  className="select"
                  value={pinIdentityId}
                  onChange={(e) => setPinIdentityId(e.target.value)}
                >
                  <option value="">Select HR Identity…</option>
                  {identities.map((i) => (
                    <option key={i.id} value={i.id}>
                      {i.display_name} ({i.employee_id} · {i.department})
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <div className="field-group">
                <label className="field-label">Account Classification</label>
                <select
                  className="select"
                  value={pinAccountType}
                  onChange={(e) => setPinAccountType(e.target.value)}
                >
                  <option value="service">service</option>
                  <option value="shared">shared</option>
                  <option value="break_glass">break_glass</option>
                </select>
              </div>
            )}
            <div className="field-group">
              <label className="field-label">Audit Justification</label>
              <input
                className="input"
                placeholder="e.g., Confirmed contractor mapping via ticket IAM-204"
                value={pinReason}
                onChange={(e) => setPinReason(e.target.value)}
              />
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!pinAccountId || (pinType === 'pin_link' && !pinIdentityId)}
            >
              <Link2 size={14} /> Lock Manual Override
            </button>
          </form>
        </div>
      </div>

      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Unmatched / Orphan Accounts ({orphans.length})</h2>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>System</th>
                  <th>Username</th>
                  <th>Status</th>
                  <th>Method</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {orphans.map((a) => (
                  <tr key={a.id}>
                    <td>{a.system_name}</td>
                    <td>
                      <strong className="mono">{a.username}</strong>
                      {a.is_privileged && (
                        <span className="badge badge-critical" style={{ marginLeft: 6 }}>
                          PRIV
                        </span>
                      )}
                    </td>
                    <td>
                      <StatusBadge status={a.status} />
                    </td>
                    <td className="mono">{a.correlation_method}</td>
                    <td>
                      <button className="btn btn-sm" onClick={() => setPinAccountId(a.id)}>
                        Override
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
            <h2 className="panel-title">Locked Manual Overrides ({overrides.length})</h2>
          </div>
          {overrides.length === 0 ? (
            <p style={{ color: '#64748b' }}>No manual correlation overrides configured yet.</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Account</th>
                    <th>Override</th>
                    <th>Target / Reason</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {overrides.map((ov) => (
                    <tr key={ov.id}>
                      <td className="mono">{ov.account_label}</td>
                      <td>
                        <span className="badge badge-ok">{ov.override_type}</span>
                      </td>
                      <td>
                        <div>{ov.identity_name || ov.account_type_override || 'Unlinked'}</div>
                        <small style={{ color: '#64748b' }}>{ov.reason}</small>
                      </td>
                      <td>
                        <button className="btn btn-sm btn-danger" onClick={() => handleDeleteOverride(ov.id)}>
                          <Trash2 size={12} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Ordered Multi-Stage Correlation Rules ({rules.length})</h2>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Priority</th>
                <th>Rule Name</th>
                <th>Stage</th>
                <th>Mapping</th>
                <th>Transform</th>
                <th>Thresholds</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.priority}</td>
                  <td>
                    <strong>{r.name}</strong>
                  </td>
                  <td>
                    <span className="badge badge-neutral">{r.match_type}</span>
                  </td>
                  <td className="mono">
                    {r.account_field} → {r.identity_field}
                  </td>
                  <td className="mono">{r.transform_expr || '—'}</td>
                  <td className="mono">
                    auto ≥ {r.auto_link_threshold} / review ≥ {r.review_threshold}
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

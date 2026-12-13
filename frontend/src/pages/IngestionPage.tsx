import React, { useEffect, useState } from 'react';
import { FileUp, Plus, Sparkles } from 'lucide-react';
import { api } from '../api/client';
import { StatusBadge } from '../components/PathTrace';

interface Props {
  workspaceId: string;
}

export const IngestionPage: React.FC<Props> = ({ workspaceId }) => {
  const [systems, setSystems] = useState<any[]>([]);
  const [profiles, setProfiles] = useState<any[]>([]);
  const [runs, setRuns] = useState<any[]>([]);
  const [selectedSystemId, setSelectedSystemId] = useState('');
  const [systemKind, setSystemKind] = useState('legacy_app');
  const [reportFile, setReportFile] = useState<File | null>(null);
  const [docFile, setDocFile] = useState<File | null>(null);
  const [docNotes, setDocNotes] = useState('');
  const [proposal, setProposal] = useState<any>(null);
  const [mappingJson, setMappingJson] = useState('');
  const [profileName, setProfileName] = useState('');
  const [newSysName, setNewSysName] = useState('');
  const [newSysKind, setNewSysKind] = useState('legacy_app');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [syss, profs, r] = await Promise.all([
      api.listSystems(workspaceId),
      api.listProfiles(workspaceId),
      api.listRuns(workspaceId),
    ]);
    setSystems(syss);
    setProfiles(profs);
    setRuns(r);
    if (!selectedSystemId && syss.length > 0) {
      setSelectedSystemId(syss[0].id);
      setSystemKind(syss[0].kind);
    }
  };

  useEffect(() => {
    load();
  }, [workspaceId]);

  const handleAddSystem = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSysName.trim()) return;
    setError('');
    try {
      const created = await api.createSystem(workspaceId, {
        name: newSysName.trim(),
        kind: newSysKind,
        criticality: 'high',
        is_authoritative_hr: newSysKind === 'hr',
      });
      setNewSysName('');
      await load();
      setSelectedSystemId(created.id);
      setSystemKind(created.kind);
      setMessage(`Registered target system "${created.name}".`);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleAnalyze = async () => {
    if (!reportFile) {
      setError('Select a sample report file (CSV, XLSX, JSON, LDIF, or RACF TXT) first.');
      return;
    }
    setError('');
    setMessage('Analyzing schema (with local PII redaction) and extracting documentation enrichments…');
    try {
      const fd = new FormData();
      fd.append('file', reportFile);
      if (docFile) fd.append('doc_file', docFile);
      fd.append('doc_text', docNotes);
      fd.append('system_kind', systemKind);
      const res = await api.analyzeFile(workspaceId, fd);
      setProposal(res);
      setMappingJson(JSON.stringify(res.proposed_mapping, null, 2));
      setProfileName(`${reportFile.name.replace(/\.[^.]+$/, '')} Mapping Profile`);
      setMessage(`Schema analyzed via ${res.provider_used}. Review the proposed mapping below before executing.`);
    } catch (err: any) {
      setError(err.message);
      setMessage('');
    }
  };

  const handleExecute = async () => {
    if (!reportFile || !selectedSystemId) {
      setError('Select both a target system and a report file.');
      return;
    }
    setError('');
    try {
      let savedProfId: string | null = null;
      if (profileName.trim() && mappingJson.trim()) {
        const saved = await api.saveProfile(workspaceId, {
          name: profileName.trim(),
          system_id: selectedSystemId,
          source_format: proposal?.source_format || 'csv',
          template_kind: proposal?.template_kind || systemKind,
          mapping_spec: JSON.parse(mappingJson),
          doc_notes: docNotes,
        });
        savedProfId = saved.id;
      }
      const fd = new FormData();
      fd.append('system_id', selectedSystemId);
      fd.append('file', reportFile);
      if (mappingJson.trim()) fd.append('mapping_spec_json', mappingJson);
      if (savedProfId) fd.append('profile_id', savedProfId);
      const run = await api.runIngestion(workspaceId, fd);
      setMessage(
        `Ingested ${run.filename}: ${run.stats.identities_upserted || 0} identities, ${run.stats.accounts_upserted || 0} accounts, ${run.stats.access_elements_upserted || 0} access elements, ${run.stats.edges_upserted || 0} edges.`
      );
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Ingestion & Documentation-Assisted Mapping Studio</h1>
          <p>
            Import HR, Active Directory, Entra ID, IBM RACF text extracts, or messy legacy CSV/Excel exports alongside application access guides.
          </p>
        </div>
      </div>

      {message && <div className="banner">{message}</div>}
      {error && <div className="banner error">{error}</div>}

      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">1. Upload Report & Optional Application Documentation</h2>
          </div>

          <div className="field-group">
            <label className="field-label">Target System</label>
            <select
              className="select"
              value={selectedSystemId}
              onChange={(e) => {
                setSelectedSystemId(e.target.value);
                const found = systems.find((s) => s.id === e.target.value);
                if (found) setSystemKind(found.kind);
              }}
            >
              {systems.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.kind})
                </option>
              ))}
            </select>
          </div>

          <div className="field-group">
            <label className="field-label">Access / Roster Report (CSV, XLSX, JSON, LDIF, RACF TXT)</label>
            <input
              id="ingest-report-file"
              className="input"
              type="file"
              onChange={(e) => setReportFile(e.target.files?.[0] || null)}
            />
          </div>

          <div className="field-group">
            <label className="field-label">Application Access Guide / Role Table Doc (Optional PDF, DOCX, MD, TXT)</label>
            <input
              id="ingest-doc-file"
              className="input"
              type="file"
              onChange={(e) => setDocFile(e.target.files?.[0] || null)}
            />
          </div>

          <div className="field-group">
            <label className="field-label">Or Paste Role Documentation / Reconciliation Notes</label>
            <textarea
              className="textarea mono"
              placeholder="| Code | Role Name | Description | Sensitivity |&#10;| PY04 | Payment Release | Approves bank wires (Privileged) | Critical |"
              value={docNotes}
              onChange={(e) => setDocNotes(e.target.value)}
            />
          </div>

          <div className="row-inline">
            <button className="btn btn-primary" onClick={handleAnalyze}>
              <Sparkles size={14} /> Analyze Schema & Propose Mapping
            </button>
            <button className="btn" onClick={handleExecute} disabled={!reportFile || !selectedSystemId}>
              <FileUp size={14} /> Save Profile & Ingest Now
            </button>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Register New Target System</h2>
          </div>
          <form onSubmit={handleAddSystem} className="row-inline" style={{ marginBottom: 18 }}>
            <input
              className="input"
              style={{ flex: 2 }}
              placeholder="e.g., SAP ERP, Legacy Billing App"
              value={newSysName}
              onChange={(e) => setNewSysName(e.target.value)}
            />
            <select
              className="select"
              style={{ flex: 1 }}
              value={newSysKind}
              onChange={(e) => setNewSysKind(e.target.value)}
            >
              <option value="legacy_app">legacy_app</option>
              <option value="hr">hr</option>
              <option value="ad">ad</option>
              <option value="entra_id">entra_id</option>
              <option value="mainframe_racf">mainframe_racf</option>
              <option value="erp">erp</option>
              <option value="saas">saas</option>
              <option value="database">database</option>
            </select>
            <button type="submit" className="btn btn-primary">
              <Plus size={14} /> Add
            </button>
          </form>

          <h3 className="panel-title" style={{ marginBottom: 10 }}>
            Saved Reusable Mapping Profiles ({profiles.length})
          </h3>
          {profiles.length === 0 ? (
            <p style={{ color: '#64748b', fontSize: 13 }}>No custom mapping profiles saved yet.</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Profile</th>
                    <th>Format</th>
                    <th>Mode</th>
                  </tr>
                </thead>
                <tbody>
                  {profiles.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <strong>{p.name}</strong>
                      </td>
                      <td className="mono">{p.source_format}</td>
                      <td className="mono">{p.mapping_spec?.entity_mode || p.template_kind}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {proposal && (
        <div className="panel" style={{ marginBottom: 18 }}>
          <div className="panel-header">
            <h2 className="panel-title">
              2. Proposed Mapping & Privacy-Safe Schema Preview ({proposal.provider_used})
            </h2>
            <span className="badge badge-ok">
              PII Redacted · {proposal.preview_counts?.rows ?? proposal.preview_counts?.users ?? 0} records detected
            </span>
          </div>
          <div className="grid-2">
            <div>
              <div className="field-group">
                <label className="field-label">Reusable Profile Name</label>
                <input
                  className="input"
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                />
              </div>
              <div className="field-group">
                <label className="field-label">Editable Canonical Mapping Spec (JSON)</label>
                <textarea
                  className="textarea mono"
                  style={{ minHeight: 220 }}
                  value={mappingJson}
                  onChange={(e) => setMappingJson(e.target.value)}
                />
              </div>
            </div>
            <div>
              <div className="field-label">Redacted Sample Rows (Safe for AI Schema Inference)</div>
              <pre className="code-block" style={{ maxHeight: 200 }}>
                {JSON.stringify(proposal.redacted_sample, null, 2)}
              </pre>
              {proposal.suggested_correlation_rule && (
                <div style={{ marginTop: 12 }}>
                  <div className="field-label">Suggested Correlation Rule (from App Docs)</div>
                  <pre className="code-block">
                    {JSON.stringify(proposal.suggested_correlation_rule, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Recent Ingestion Runs</h2>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>System</th>
                <th>Filename</th>
                <th>Status</th>
                <th>Identities</th>
                <th>Accounts</th>
                <th>Access Elements</th>
                <th>Edges</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.id}>
                  <td>
                    <strong>{r.system_name}</strong>
                  </td>
                  <td className="mono">{r.filename}</td>
                  <td>
                    <StatusBadge status={r.status} />
                  </td>
                  <td>{r.stats?.identities_upserted || 0}</td>
                  <td>{r.stats?.accounts_upserted || 0}</td>
                  <td>{r.stats?.access_elements_upserted || 0}</td>
                  <td>{r.stats?.edges_upserted || 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

import React, { useEffect, useState } from 'react';
import { BookOpen, Play, Plus, Upload } from 'lucide-react';
import { api } from '../api/client';
import { SeverityBadge, StatusBadge } from '../components/PathTrace';

interface Props {
  workspaceId: string;
}

const DEFAULT_SOD_DSL = JSON.stringify(
  {
    scope: { include_escalation_paths: false, active_accounts_only: true },
    spec: {
      conflict_sets: [
        { label: 'Side A', selector: { name_regex: '(?i)vendor.*create' } },
        { label: 'Side B', selector: { name_regex: '(?i)payment.*release' } },
      ],
    },
  },
  null,
  2
);

export const PolicyPage: React.FC<Props> = ({ workspaceId }) => {
  const [scorecard, setScorecard] = useState<any>(null);
  const [rules, setRules] = useState<any[]>([]);
  const [tab, setTab] = useState<'scorecard' | 'rules' | 'upload'>('scorecard');
  const [docTitle, setDocTitle] = useState('');
  const [docText, setDocText] = useState('');
  const [docFile, setDocFile] = useState<File | null>(null);
  const [autoActivate, setAutoActivate] = useState(false);

  // Custom Rule form
  const [ruleCode, setRuleCode] = useState('CUSTOM-SOD-01');
  const [ruleName, setRuleName] = useState('');
  const [ruleType, setRuleType] = useState('sod');
  const [ruleSev, setRuleSev] = useState('high');
  const [ruleDsl, setRuleDsl] = useState(DEFAULT_SOD_DSL);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const load = async () => {
    const [sc, rl] = await Promise.all([
      api.policyScorecard(workspaceId),
      api.listPolicyRules(workspaceId),
    ]);
    setScorecard(sc);
    setRules(rl);
  };

  useEffect(() => {
    load();
  }, [workspaceId]);

  const handleRunAssessment = async () => {
    setErr('');
    const stats = await api.runPolicyAssessment(workspaceId);
    setMsg(
      `Policy assessment completed: ${stats.total_detected} violations detected (${stats.created} new, ${stats.resolved} resolved).`
    );
    await load();
  };

  const handleToggleRule = async (rule: any) => {
    const next = rule.status === 'active' ? 'disabled' : 'active';
    await api.updatePolicyRule(workspaceId, rule.id, { status: next });
    setMsg(`Rule ${rule.code} set to ${next}.`);
    await load();
  };

  const handleAttest = async (clauseId: string, status: string) => {
    await api.attestClause(workspaceId, clauseId, status, `Attested as ${status} via Policy Studio`);
    setMsg('Manual policy clause attestation updated.');
    await load();
  };

  const handleUploadPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    if (!docTitle.trim()) {
      setErr('Provide a policy document title.');
      return;
    }
    try {
      let res: any;
      if (docFile) {
        const fd = new FormData();
        fd.append('title', docTitle.trim());
        fd.append('file', docFile);
        fd.append('auto_compile', 'true');
        fd.append('auto_activate', String(autoActivate));
        res = await api.uploadPolicyFile(workspaceId, fd);
      } else {
        res = await api.uploadPolicyInline(workspaceId, {
          title: docTitle.trim(),
          source_type: 'inline',
          raw_text: docText,
          auto_compile: true,
          auto_activate: autoActivate,
        });
      }
      setDocTitle('');
      setDocText('');
      setDocFile(null);
      setMsg(
        `Uploaded "${res.title}" — compiled ${res.compilation?.rules_generated || 0} deterministic rules and flagged ${res.compilation?.manual_attestation_clauses || 0} manual attestation clauses.`
      );
      setTab('scorecard');
      await load();
    } catch (e2: any) {
      setErr(e2.message);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      await api.createPolicyRule(workspaceId, {
        code: ruleCode.trim(),
        name: ruleName.trim() || ruleCode.trim(),
        rule_type: ruleType,
        severity: ruleSev,
        status: 'active',
        dsl_spec: JSON.parse(ruleDsl),
      });
      setRuleName('');
      setMsg(`Created custom rule ${ruleCode}.`);
      await load();
    } catch (e2: any) {
      setErr(e2.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Policy Studio & Document Compliance</h1>
          <p>
            Upload human-readable IAM policies, compile clauses into auditable deterministic DSL rules, attest manual controls, and score compliance.
          </p>
        </div>
        <button className="btn btn-primary" onClick={handleRunAssessment}>
          <Play size={14} /> Run Policy Assessment
        </button>
      </div>

      {msg && <div className="banner">{msg}</div>}
      {err && <div className="banner error">{err}</div>}

      <div className="tab-bar">
        <button className={`tab-btn ${tab === 'scorecard' ? 'active' : ''}`} onClick={() => setTab('scorecard')}>
          <BookOpen size={14} style={{ verticalAlign: -2, marginRight: 5 }} />
          Document Compliance Scorecard ({scorecard?.overall_compliance_pct ?? 100}%)
        </button>
        <button className={`tab-btn ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>
          Deterministic Policy Rules ({rules.length})
        </button>
        <button className={`tab-btn ${tab === 'upload' ? 'active' : ''}`} onClick={() => setTab('upload')}>
          <Upload size={14} style={{ verticalAlign: -2, marginRight: 5 }} />
          Upload / Compile Policy Document
        </button>
      </div>

      {tab === 'scorecard' && scorecard && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {scorecard.documents.map((doc: any) => (
            <div key={doc.document_id} className="panel">
              <div className="space-between" style={{ marginBottom: 12 }}>
                <div>
                  <h2 className="panel-title" style={{ fontSize: 16 }}>
                    {doc.title} <span className="mono" style={{ color: '#64748b' }}>v{doc.version}</span>
                  </h2>
                  <div style={{ fontSize: 12.5, color: '#475569' }}>
                    {doc.clauses_compliant} compliant · {doc.clauses_violated} violated · {doc.clauses_pending} pending attestation/activation
                  </div>
                </div>
                <strong style={{ fontSize: 22, color: doc.compliance_pct >= 80 ? '#15803d' : '#b91c1c' }}>
                  {doc.compliance_pct}%
                </strong>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Clause</th>
                      <th>Policy Requirement</th>
                      <th>Enforcement Mode</th>
                      <th>Status</th>
                      <th>Linked Rule / Attestation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {doc.clauses.map((cl: any) => (
                      <tr key={cl.clause_id}>
                        <td className="mono" style={{ fontWeight: 600 }}>
                          {cl.clause_ref}
                        </td>
                        <td>
                          <strong>{cl.heading}</strong>
                          <div style={{ fontSize: 12, color: '#475569', marginTop: 2 }}>{cl.text}</div>
                        </td>
                        <td>
                          <span className="badge badge-neutral">{cl.automation_status.replace(/_/g, ' ')}</span>
                        </td>
                        <td>
                          <StatusBadge status={cl.compliance_status} />
                          {cl.open_findings > 0 && (
                            <div style={{ fontSize: 11.5, color: '#b91c1c', marginTop: 3 }}>
                              {cl.open_findings} open violation(s)
                            </div>
                          )}
                        </td>
                        <td>
                          {cl.automation_status === 'manual_attestation' ? (
                            <div className="row-inline">
                              <button
                                className="btn btn-sm"
                                onClick={() => handleAttest(cl.clause_id, 'compliant')}
                              >
                                Mark Compliant
                              </button>
                              <button
                                className="btn btn-sm btn-danger"
                                onClick={() => handleAttest(cl.clause_id, 'non_compliant')}
                              >
                                Non-Compliant
                              </button>
                            </div>
                          ) : (
                            cl.rules.map((r: any) => (
                              <div key={r.id} className="mono" style={{ fontSize: 11.5 }}>
                                {r.code} ({r.rule_type}) [{r.status}]
                              </div>
                            ))
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === 'rules' && (
        <div className="grid-2">
          <div className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Configured Policy Rules</h2>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Code</th>
                    <th>Rule</th>
                    <th>Type</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td className="mono">{r.code}</td>
                      <td>
                        <strong>{r.name}</strong>
                      </td>
                      <td className="mono">{r.rule_type}</td>
                      <td>
                        <SeverityBadge severity={r.severity} />
                      </td>
                      <td>
                        <StatusBadge status={r.status} />
                      </td>
                      <td>
                        <button className="btn btn-sm" onClick={() => handleToggleRule(r)}>
                          {r.status === 'active' ? 'Disable' : 'Activate'}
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
                <Plus size={14} style={{ verticalAlign: -2, marginRight: 5 }} />
                Author Custom Deterministic Rule (Policy DSL)
              </h2>
            </div>
            <form onSubmit={handleCreateRule}>
              <div className="grid-2" style={{ marginBottom: 0 }}>
                <div className="field-group">
                  <label className="field-label">Rule Code</label>
                  <input className="input mono" value={ruleCode} onChange={(e) => setRuleCode(e.target.value)} />
                </div>
                <div className="field-group">
                  <label className="field-label">Severity</label>
                  <select className="select" value={ruleSev} onChange={(e) => setRuleSev(e.target.value)}>
                    <option value="critical">critical</option>
                    <option value="high">high</option>
                    <option value="medium">medium</option>
                    <option value="low">low</option>
                  </select>
                </div>
              </div>
              <div className="field-group">
                <label className="field-label">Rule Name</label>
                <input
                  className="input"
                  placeholder="e.g., Finance Wire Approval SoD"
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                />
              </div>
              <div className="field-group">
                <label className="field-label">Rule Type</label>
                <select className="select" value={ruleType} onChange={(e) => setRuleType(e.target.value)}>
                  <option value="sod">sod (Segregation of Duties)</option>
                  <option value="abac_constraint">abac_constraint (Allowed / Forbidden Access)</option>
                  <option value="lifecycle_hygiene">lifecycle_hygiene (JML / Leaver)</option>
                  <option value="account_hygiene">account_hygiene (Orphan / Dormant / Unowned)</option>
                  <option value="path_constraint">path_constraint (Nesting / Cycles / Escalation)</option>
                  <option value="cardinality_limit">cardinality_limit (Privilege Cap)</option>
                </select>
              </div>
              <div className="field-group">
                <label className="field-label">DSL Spec (JSON)</label>
                <textarea
                  className="textarea mono"
                  style={{ minHeight: 190 }}
                  value={ruleDsl}
                  onChange={(e) => setRuleDsl(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary">
                Save & Activate Rule
              </button>
            </form>
          </div>
        </div>
      )}

      {tab === 'upload' && (
        <div className="panel" style={{ maxWidth: 820 }}>
          <div className="panel-header">
            <h2 className="panel-title">Upload or Paste Human-Readable Policy Document</h2>
          </div>
          <form onSubmit={handleUploadPolicy}>
            <div className="field-group">
              <label className="field-label">Policy Title</label>
              <input
                className="input"
                placeholder="e.g., Privileged Access Management Standard v2.0"
                value={docTitle}
                onChange={(e) => setDocTitle(e.target.value)}
              />
            </div>
            <div className="field-group">
              <label className="field-label">Upload File (PDF, DOCX, Markdown, TXT)</label>
              <input
                className="input"
                type="file"
                onChange={(e) => setDocFile(e.target.files?.[0] || null)}
              />
            </div>
            <div className="field-group">
              <label className="field-label">Or Paste Policy Clauses Directly</label>
              <textarea
                className="textarea"
                style={{ minHeight: 170 }}
                placeholder="## §1.1 Segregation of Duties&#10;No user may hold both Vendor Creation and Payment Release access...&#10;&#10;## §1.2 Leaver Revocation&#10;Terminated employee accounts must be revoked within 24 hours."
                value={docText}
                onChange={(e) => setDocText(e.target.value)}
              />
            </div>
            <label className="row-inline" style={{ marginBottom: 14, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={autoActivate}
                onChange={(e) => setAutoActivate(e.target.checked)}
              />
              Auto-activate compiled rules immediately (leave unchecked to review as drafts first)
            </label>
            <button type="submit" className="btn btn-primary">
              Segment Clauses & Compile to Policy DSL
            </button>
          </form>
        </div>
      )}
    </div>
  );
};

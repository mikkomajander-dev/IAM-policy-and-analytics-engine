import React, { useEffect, useState } from 'react';
import { BarChart3, MessageSquareText, RotateCcw, Send, Sparkles } from 'lucide-react';
import { api } from '../api/client';
import { ChartCard, type ChartDatum, type ChartSpec } from '../components/AnalyticsCharts';
import { PathTrace, SeverityBadge, StatusBadge } from '../components/PathTrace';

interface Props {
  workspaceId: string;
  onInspectIdentity: (identityId: string) => void;
  onLaunchWhatIfEdge: (edgeId: string) => void;
}

interface Filters {
  department?: string;
  system_id?: string;
  severity?: string;
  status?: string;
}

export const AnalyticsCopilotPage: React.FC<Props> = ({
  workspaceId,
  onInspectIdentity,
  onLaunchWhatIfEdge,
}) => {
  const [mode, setMode] = useState<'copilot' | 'dashboard'>('copilot');
  const [suggestions, setSuggestions] = useState<{ label: string; question: string }[]>([]);
  const [input, setInput] = useState('');
  const [turns, setTurns] = useState<any[]>([]);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState('');

  // Statistical Dashboard state
  const [filters, setFilters] = useState<Filters>({});
  const [stats, setStats] = useState<any>(null);
  const [pinnedCharts, setPinnedCharts] = useState<ChartSpec[]>([]);

  const loadStats = async (nextFilters: Filters) => {
    const res = await api.statistics(workspaceId, nextFilters);
    setStats(res);
  };

  useEffect(() => {
    setTurns([]);
    setFilters({});
    setPinnedCharts([]);
    api.assistantSuggestions(workspaceId).then(setSuggestions);
    loadStats({});
  }, [workspaceId]);

  useEffect(() => {
    loadStats(filters);
  }, [workspaceId, filters.department, filters.system_id, filters.severity, filters.status]);

  const askQuestion = async (q: string) => {
    const trimmed = q.trim();
    if (!trimmed || asking) return;
    setAsking(true);
    setError('');
    setInput('');
    setMode('copilot');
    try {
      const answer = await api.assistantQuery(workspaceId, trimmed);
      setTurns((prev) => [answer, ...prev]);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setAsking(false);
    }
  };

  const handleFilterClick = (datum: ChartDatum, dimension: string | null | undefined) => {
    if (!dimension || !datum.filter_value) return;
    setFilters((prev) => {
      const key = dimension as keyof Filters;
      const current = prev[key];
      const nextVal = current && current.toLowerCase() === datum.filter_value!.toLowerCase() ? undefined : datum.filter_value;
      return { ...prev, [key]: nextVal };
    });
    setMode('dashboard');
  };

  const togglePinChart = (chart: ChartSpec) => {
    setPinnedCharts((prev) =>
      prev.some((c) => c.id === chart.id) ? prev.filter((c) => c.id !== chart.id) : [chart, ...prev]
    );
  };

  const activeFilterEntries = Object.entries(filters).filter(([, v]) => Boolean(v));

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>IAM Analyst Copilot & Statistical Dashboard</h1>
          <p>
            Ask natural-language questions across all identities, accounts, access paths, policies, and anomalies—or cross-filter live statistical charts to drill into raw records.
          </p>
        </div>
        <div className="row-inline">
          <button
            id="tab-copilot"
            className={`btn ${mode === 'copilot' ? 'btn-primary' : ''}`}
            onClick={() => setMode('copilot')}
          >
            <MessageSquareText size={14} /> Conversational Inquiry ({turns.length})
          </button>
          <button
            id="tab-stats-dashboard"
            className={`btn ${mode === 'dashboard' ? 'btn-primary' : ''}`}
            onClick={() => setMode('dashboard')}
          >
            <BarChart3 size={14} /> Statistical Dashboard
            {pinnedCharts.length > 0 ? ` (+${pinnedCharts.length} pinned)` : ''}
          </button>
        </div>
      </div>

      {error && <div className="banner error">{error}</div>}

      {/* Always-accessible Conversational Inquiry Bar */}
      <div className="panel" style={{ marginBottom: 18 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            askQuestion(input);
          }}
          className="row-inline"
        >
          <input
            id="copilot-question-input"
            className="input"
            style={{ flex: 1 }}
            placeholder="Ask anything about your IAM data… e.g., 'Who has access to ERP Vendor Master Create?', 'Compare departments', 'What happens if we remove GRP-FIN-AP-L1 to GRP-FIN-AP-L2?'"
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
          <button id="copilot-ask-btn" type="submit" className="btn btn-primary" disabled={asking || !input.trim()}>
            <Send size={14} /> {asking ? 'Analyzing…' : 'Ask'}
          </button>
        </form>

        <div className="chip-row" style={{ marginTop: 10 }}>
          {suggestions.map((s) => (
            <button
              key={s.label}
              type="button"
              className="suggestion-chip"
              onClick={() => askQuestion(s.question)}
              disabled={asking}
            >
              <Sparkles size={11} /> {s.label}
            </button>
          ))}
        </div>
      </div>

      {mode === 'copilot' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {turns.length === 0 ? (
            <div className="empty-state">
              <h2>Start a Grounded IAM Investigation</h2>
              <p>
                Pick any quick-start inquiry above or type your own question. Every answer executes deterministic queries against the live access graph, policy engine, and anomaly suite—returning a verbose analytical briefing, inline charts, hop-by-hop derivation paths, and drill-down rows.
              </p>
              <button
                id="btn-run-briefing"
                className="btn btn-primary"
                onClick={() =>
                  askQuestion(
                    'Give me an executive security & compliance summary of this workspace with breakdowns by department and system.'
                  )
                }
              >
                <Sparkles size={14} /> Generate Executive Security Briefing
              </button>
            </div>
          ) : (
            turns.map((turn, tIdx) => (
              <article key={`${turn.intent}-${tIdx}`} className="panel copilot-answer">
                <div className="copilot-question-header">
                  <span className="badge badge-neutral">INQUIRY</span>
                  <strong>{turn.question}</strong>
                  <span className="mono" style={{ marginLeft: 'auto', fontSize: 11, color: '#64748b' }}>
                    {turn.provider_used} · tools: {(turn.tools_executed || []).join(', ')}
                  </span>
                </div>

                <h2 style={{ margin: '12px 0 10px', fontSize: 18, letterSpacing: '-0.01em' }}>
                  {turn.headline}
                </h2>

                {/* KPI Strip */}
                {turn.kpis?.length > 0 && (
                  <div className="kpi-grid" style={{ marginBottom: 14 }}>
                    {turn.kpis.map((k: any, kIdx: number) => (
                      <div key={kIdx} className="kpi-card" style={{ padding: '12px 14px' }}>
                        <div className="kpi-label">{k.label}</div>
                        <div
                          className="kpi-value"
                          style={{
                            fontSize: 22,
                            color:
                              k.tone === 'critical'
                                ? '#b91c1c'
                                : k.tone === 'high'
                                  ? '#c2410c'
                                  : k.tone === 'ok'
                                    ? '#15803d'
                                    : '#0f172a',
                          }}
                        >
                          {k.value}
                        </div>
                        <div className="kpi-sub">{k.sub}</div>
                      </div>
                    ))}
                  </div>
                )}

                {/* Verbose Analytical Narrative */}
                <div className="narrative-box">
                  {(turn.narrative_sections || []).map((sec: any, sIdx: number) => (
                    <div key={sIdx} style={{ marginBottom: sIdx < turn.narrative_sections.length - 1 ? 14 : 0 }}>
                      <h3 style={{ margin: '0 0 6px', fontSize: 14, fontWeight: 600 }}>{sec.heading}</h3>
                      <p style={{ margin: '0 0 8px', color: '#1e293b', lineHeight: 1.6 }}>{sec.body}</p>
                      {sec.bullets?.length > 0 && (
                        <ul style={{ margin: 0, paddingLeft: 18, color: '#334155', fontSize: 13 }}>
                          {sec.bullets.map((b: string, bIdx: number) => (
                            <li key={bIdx} style={{ marginBottom: 4 }}>
                              {b}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  ))}
                </div>

                {/* Inline Graphical Charts */}
                {turn.charts?.length > 0 && (
                  <div className={turn.charts.length > 1 ? 'grid-2' : ''} style={{ marginTop: 14, marginBottom: 14 }}>
                    {turn.charts.map((ch: ChartSpec) => (
                      <ChartCard
                        key={ch.id}
                        chart={ch}
                        onSelectDatum={handleFilterClick}
                        onPinToggle={togglePinChart}
                        isPinned={pinnedCharts.some((p) => p.id === ch.id)}
                      />
                    ))}
                  </div>
                )}

                {/* Inline Derivation Paths */}
                {turn.paths?.length > 0 && (
                  <div style={{ marginTop: 12, marginBottom: 14 }}>
                    <div className="field-label">Access Derivation & Escalation Paths</div>
                    {turn.paths.map((item: any, pIdx: number) => (
                      <div key={pIdx} style={{ marginBottom: 8 }}>
                        <div style={{ fontSize: 12, fontWeight: 600, color: '#0f4c81' }}>{item.label}</div>
                        <PathTrace path={item.path} onSimulateRemoveEdge={onLaunchWhatIfEdge} />
                      </div>
                    ))}
                  </div>
                )}

                {/* Drill-Down Data Table */}
                {turn.table?.rows?.length > 0 && (
                  <div style={{ marginTop: 12 }}>
                    <div className="space-between" style={{ marginBottom: 6 }}>
                      <strong style={{ fontSize: 13.5 }}>{turn.table.title}</strong>
                      <span style={{ fontSize: 12, color: '#64748b' }}>
                        {turn.table.rows.length} row(s) — click an identity to inspect or trace
                      </span>
                    </div>
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            {turn.table.columns.map((c: any) => (
                              <th key={c.key}>{c.label}</th>
                            ))}
                            <th>Drill Down</th>
                          </tr>
                        </thead>
                        <tbody>
                          {turn.table.rows.map((row: any, rIdx: number) => (
                            <tr key={rIdx}>
                              {turn.table.columns.map((c: any) => (
                                <td key={c.key}>{String(row[c.key] ?? '—')}</td>
                              ))}
                              <td>
                                {row._drill_identity_id ? (
                                  <div className="row-inline">
                                    <button
                                      className="btn btn-sm"
                                      onClick={() => onInspectIdentity(row._drill_identity_id)}
                                    >
                                      Graph
                                    </button>
                                    <button
                                      className="btn btn-sm"
                                      onClick={() =>
                                        askQuestion(`Explain ${row.display_name || row.subject_label}'s risk and effective access.`)
                                      }
                                    >
                                      Deep-Dive
                                    </button>
                                  </div>
                                ) : (
                                  '—'
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Follow-up Question Chips */}
                {turn.follow_ups?.length > 0 && (
                  <div className="chip-row" style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid #e2e8f0' }}>
                    <span style={{ fontSize: 11.5, fontWeight: 600, color: '#64748b', alignSelf: 'center' }}>
                      DRILL FURTHER:
                    </span>
                    {turn.follow_ups.map((fu: string, fIdx: number) => (
                      <button
                        key={fIdx}
                        type="button"
                        className="suggestion-chip"
                        onClick={() => askQuestion(fu)}
                        disabled={asking}
                      >
                        {fu}
                      </button>
                    ))}
                  </div>
                )}
              </article>
            ))
          )}
        </div>
      )}

      {mode === 'dashboard' && stats && (
        <div>
          {/* Active Cross-Filters Bar */}
          <div className="panel" style={{ marginBottom: 16, padding: '12px 16px' }}>
            <div className="space-between" style={{ flexWrap: 'wrap' }}>
              <div className="row-inline">
                <strong style={{ fontSize: 12.5, color: '#475569' }}>INTERACTIVE CROSS-FILTERS:</strong>
                {activeFilterEntries.length === 0 ? (
                  <span style={{ fontSize: 12.5, color: '#64748b' }}>
                    None (showing entire workspace — click any bar below to slice & drill down)
                  </span>
                ) : (
                  activeFilterEntries.map(([k, v]) => (
                    <span key={k} className="badge badge-low">
                      {k}: {v}
                    </span>
                  ))
                )}
              </div>
              {activeFilterEntries.length > 0 && (
                <button className="btn btn-sm" onClick={() => setFilters({})}>
                  <RotateCcw size={12} /> Clear All Filters
                </button>
              )}
            </div>
          </div>

          {/* Filtered Summary KPIs */}
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Identities in Scope</div>
              <div className="kpi-value">{stats.summary_kpis.identities_in_scope}</div>
              <div className="kpi-sub">of {stats.summary_kpis.total_identities} total</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Privileged Holders</div>
              <div className="kpi-value">{stats.summary_kpis.privileged_holders}</div>
              <div className="kpi-sub">avg {stats.summary_kpis.avg_effective_access} entitlements/user</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Max Hop Depth</div>
              <div
                className="kpi-value"
                style={{ color: stats.summary_kpis.max_hop_depth > 5 ? '#c2410c' : '#0f172a' }}
              >
                {stats.summary_kpis.max_hop_depth}
              </div>
              <div className="kpi-sub">deepest effective access chain</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Open Findings (Scope)</div>
              <div
                className="kpi-value"
                style={{ color: stats.summary_kpis.open_findings_in_scope > 0 ? '#b91c1c' : '#15803d' }}
              >
                {stats.summary_kpis.open_findings_in_scope}
              </div>
              <div className="kpi-sub">Compliance: {stats.summary_kpis.compliance_pct}%</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Correlation Rate</div>
              <div className="kpi-value">{stats.summary_kpis.correlation_rate_pct}%</div>
              <div className="kpi-sub">{stats.summary_kpis.orphan_accounts} active orphans</div>
            </div>
          </div>

          {/* Pinned Charts from Conversational Copilot */}
          {pinnedCharts.length > 0 && (
            <div style={{ marginBottom: 18 }}>
              <h2 className="panel-title" style={{ marginBottom: 10 }}>
                Pinned Conversational Charts ({pinnedCharts.length})
              </h2>
              <div className="grid-2">
                {pinnedCharts.map((ch) => (
                  <ChartCard
                    key={ch.id}
                    chart={ch}
                    onSelectDatum={handleFilterClick}
                    onPinToggle={togglePinChart}
                    isPinned={true}
                  />
                ))}
              </div>
            </div>
          )}

          {/* Core Cross-Filterable Charts */}
          <div className="grid-2">
            <ChartCard
              chart={{
                id: 'dash-dept-priv',
                title: 'Privileged Identities by Department (Click to Filter)',
                subtitle: 'Bars show privileged identity counts with open finding & outlier hints',
                chart_type: 'horizontal_bar',
                filter_dimension: 'department',
                data: stats.department_privilege_matrix.map((d: any) => ({
                  label: d.department,
                  value: d.privileged_identities,
                  filter_value: d.department,
                  color: '#0f4c81',
                  hint: `${d.identities} users · ${d.open_findings} findings · ${d.outliers} outliers`,
                })),
              }}
              activeFilterValue={filters.department}
              onSelectDatum={handleFilterClick}
            />

            <ChartCard
              chart={{
                id: 'dash-sys-corr',
                title: 'Target System Reconciliation Rate % (Click to Filter)',
                subtitle: 'Linked + classified accounts vs unmatched orphans per system',
                chart_type: 'horizontal_bar',
                filter_dimension: 'system_id',
                value_suffix: '%',
                data: stats.system_correlation_health.map((s: any) => ({
                  label: s.system_name,
                  value: s.correlation_rate_pct,
                  filter_value: s.system_id,
                  color: s.correlation_rate_pct >= 95 ? '#15803d' : '#c2410c',
                  hint: `${s.linked_accounts}/${s.total_accounts} linked · ${s.orphan_accounts} orphan(s)`,
                })),
              }}
              activeFilterValue={filters.system_id}
              onSelectDatum={handleFilterClick}
            />

            <ChartCard
              chart={{
                id: 'dash-sev-stack',
                title: 'Open Findings by Severity: Policy vs Anomaly (Click to Filter)',
                subtitle: 'Click any severity row to filter identities and findings below',
                chart_type: 'stacked_bar',
                filter_dimension: 'severity',
                data: stats.findings_by_severity.map((r: any) => ({
                  label: r.severity.toUpperCase(),
                  value: r.policy_violation,
                  secondary: r.anomaly,
                  filter_value: r.severity,
                  color:
                    r.severity === 'critical'
                      ? '#b91c1c'
                      : r.severity === 'high'
                        ? '#c2410c'
                        : r.severity === 'medium'
                          ? '#a16207'
                          : '#1d4ed8',
                })),
              }}
              activeFilterValue={filters.severity}
              onSelectDatum={handleFilterClick}
            />

            <ChartCard
              chart={{
                id: 'dash-hop-dist',
                title: 'Effective Access Hop-Depth Histogram',
                subtitle: 'Direct grants vs deeply nested multi-hop inheritance in current scope',
                chart_type: 'bar',
                filter_dimension: null,
                data: stats.hop_depth_distribution.map((h: any) => ({
                  label: h.bucket,
                  value: h.grants,
                  color: h.bucket.includes('6+') ? '#b91c1c' : h.bucket.includes('5') ? '#c2410c' : '#0f4c81',
                  hint: `${h.identities} identities`,
                })),
              }}
            />

            <ChartCard
              chart={{
                id: 'dash-risk-dist',
                title: 'Identity Risk Score Distribution',
                subtitle: 'Histogram of composite identity risk scores in scope',
                chart_type: 'bar',
                filter_dimension: null,
                data: stats.risk_score_distribution.map((r: any) => ({
                  label: r.bucket,
                  value: r.identities,
                  color: r.bucket.includes('Critical')
                    ? '#b91c1c'
                    : r.bucket.includes('High')
                      ? '#c2410c'
                      : r.bucket.includes('Medium')
                        ? '#a16207'
                        : '#15803d',
                })),
              }}
            />

            <ChartCard
              chart={{
                id: 'dash-top-cats',
                title: 'Top Finding Categories in Scope',
                subtitle: 'Most frequent policy violations and anomaly families',
                chart_type: 'horizontal_bar',
                filter_dimension: null,
                data: stats.findings_by_category.map((c: any) => ({
                  label: c.category.replace(/_/g, ' '),
                  value: c.count,
                  color: '#0f4c81',
                })),
              }}
            />
          </div>

          {/* Live Filtered Drill-Down Tables */}
          <div className="grid-2">
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">
                  Drill-Down Identities ({stats.drilldown_identities.length})
                </h2>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Identity</th>
                      <th>Dept</th>
                      <th>Status</th>
                      <th>Entitl.</th>
                      <th>Max Hops</th>
                      <th>Risk</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.drilldown_identities.slice(0, 20).map((id: any) => (
                      <tr key={id.id}>
                        <td>
                          <strong>{id.display_name}</strong>
                          <div style={{ fontSize: 11.5, color: '#64748b' }}>{id.title}</div>
                        </td>
                        <td>{id.department}</td>
                        <td>
                          <StatusBadge status={id.status} />
                        </td>
                        <td>
                          {id.effective_access_count} ({id.privileged_count} priv)
                        </td>
                        <td className="mono">{id.max_hops}</td>
                        <td>
                          <strong style={{ color: id.risk_score >= 70 ? '#b91c1c' : undefined }}>
                            {id.risk_score}
                          </strong>
                        </td>
                        <td>
                          <div className="row-inline">
                            <button className="btn btn-sm" onClick={() => onInspectIdentity(id.id)}>
                              Graph
                            </button>
                            <button
                              className="btn btn-sm"
                              onClick={() => askQuestion(`Explain ${id.display_name}'s risk and effective access.`)}
                            >
                              Ask
                            </button>
                          </div>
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
                  Drill-Down Findings ({stats.drilldown_findings.length})
                </h2>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Subject</th>
                      <th>Finding</th>
                      <th>Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.drilldown_findings.slice(0, 20).map((f: any) => (
                      <tr key={f.id}>
                        <td>
                          <SeverityBadge severity={f.severity} />
                        </td>
                        <td>
                          <strong>{f.subject_label}</strong>
                        </td>
                        <td>
                          <div>{f.title}</div>
                          <div style={{ fontSize: 11.5, color: '#64748b' }}>{f.explanation}</div>
                        </td>
                        <td>
                          <strong>{f.risk_score}</strong>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

import React, { useEffect, useState } from 'react';
import {
  Activity,
  Database,
  FileText,
  FlaskConical,
  GitBranch,
  LayoutDashboard,
  Link2,
  MessageSquareText,
  Plus,
  Sparkles,
} from 'lucide-react';
import { api, type WorkspaceItem } from './api/client';
import { OverviewPage } from './pages/OverviewPage';
import { AnalyticsCopilotPage } from './pages/AnalyticsCopilotPage';
import { ExplorerPage } from './pages/ExplorerPage';
import { IngestionPage } from './pages/IngestionPage';
import { CorrelationPage } from './pages/CorrelationPage';
import { PolicyPage } from './pages/PolicyPage';
import { AnomaliesPage } from './pages/AnomaliesPage';
import { TriagePage } from './pages/TriagePage';

type NavKey = 'overview' | 'copilot' | 'explorer' | 'ingestion' | 'correlation' | 'policies' | 'anomalies' | 'triage';

export function App() {
  const [workspaces, setWorkspaces] = useState<WorkspaceItem[]>([]);
  const [activeWsId, setActiveWsId] = useState<string>('');
  const [nav, setNav] = useState<NavKey>('overview');
  const [focusIdentityId, setFocusIdentityId] = useState<string | undefined>(undefined);
  const [focusWhatIfEdgeId, setFocusWhatIfEdgeId] = useState<string | undefined>(undefined);
  const [seeding, setSeeding] = useState(false);
  const [creatingWs, setCreatingWs] = useState(false);
  const [newWsName, setNewWsName] = useState('');
  const [llmProvider, setLlmProvider] = useState('none');
  const [error, setError] = useState('');

  const refreshWorkspaces = async (selectId?: string) => {
    try {
      const [h, list] = await Promise.all([api.health(), api.listWorkspaces()]);
      setLlmProvider(h.llm_provider);
      setWorkspaces(list);
      if (selectId) {
        setActiveWsId(selectId);
      } else if (!activeWsId && list.length > 0) {
        setActiveWsId(list[0].id);
      }
    } catch (e: any) {
      setError(`Backend unavailable: ${e.message}`);
    }
  };

  useEffect(() => {
    refreshWorkspaces();
  }, []);

  const handleSeedDemo = async () => {
    setSeeding(true);
    setError('');
    try {
      const res = await api.seedDemo();
      await refreshWorkspaces(res.workspace_id);
      setNav('overview');
    } catch (e: any) {
      setError(e.message);
    } finally {
      setSeeding(false);
    }
  };

  const handleCreateWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newWsName.trim()) return;
    const created = await api.createWorkspace(newWsName.trim());
    setNewWsName('');
    setCreatingWs(false);
    await refreshWorkspaces(created.id);
    setNav('ingestion');
  };

  const navItems: { key: NavKey; label: string; icon: React.ReactNode }[] = [
    { key: 'overview', label: 'Executive Overview', icon: <LayoutDashboard size={16} /> },
    { key: 'copilot', label: 'AI Analyst & Stats', icon: <MessageSquareText size={16} /> },
    { key: 'explorer', label: 'Access Path Explorer', icon: <GitBranch size={16} /> },
    { key: 'ingestion', label: 'Ingestion & Mapping', icon: <Database size={16} /> },
    { key: 'correlation', label: 'Correlation & Overrides', icon: <Link2 size={16} /> },
    { key: 'policies', label: 'Policy Studio & Docs', icon: <FileText size={16} /> },
    { key: 'anomalies', label: 'Anomalies & Outliers', icon: <Activity size={16} /> },
    { key: 'triage', label: 'Triage & What-If', icon: <FlaskConical size={16} /> },
  ];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">IA</div>
          <div>
            <div className="brand-title">AegisIAM</div>
            <div className="brand-sub">Policy & Access Analytics</div>
          </div>
        </div>

        <div className="nav-section-label">Governance Workbench</div>
        <nav className="nav-list" aria-label="Main navigation">
          {navItems.map((item) => (
            <button
              key={item.key}
              id={`nav-${item.key}`}
              type="button"
              className={`nav-btn ${nav === item.key ? 'active' : ''}`}
              onClick={() => setNav(item.key)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div style={{ fontSize: 11.5, color: '#94a3b8' }}>
            AI Compiler:{' '}
            <strong style={{ color: '#e2e8f0' }}>
              {llmProvider === 'none' ? 'Offline Heuristic' : llmProvider}
            </strong>
          </div>
          <button
            id="btn-seed-demo-sidebar"
            className="btn btn-sm btn-primary"
            style={{ justifyContent: 'center' }}
            onClick={handleSeedDemo}
            disabled={seeding}
          >
            <Sparkles size={13} /> {seeding ? 'Seeding Demo…' : 'Load Enterprise Demo'}
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <label htmlFor="workspace-select" style={{ fontSize: 12, fontWeight: 600, color: '#64748b' }}>
              WORKSPACE
            </label>
            <select
              id="workspace-select"
              className="select"
              style={{ width: 360 }}
              value={activeWsId}
              onChange={(e) => setActiveWsId(e.target.value)}
            >
              {workspaces.length === 0 && <option value="">No workspaces yet</option>}
              {workspaces.map((ws) => (
                <option key={ws.id} value={ws.id}>
                  {ws.name} ({ws.counts.identities} IDs · {ws.counts.open_findings} open)
                </option>
              ))}
            </select>
            <button className="btn btn-sm" onClick={() => setCreatingWs(!creatingWs)}>
              <Plus size={13} /> New Workspace
            </button>
          </div>

          {creatingWs && (
            <form onSubmit={handleCreateWorkspace} className="row-inline">
              <input
                className="input"
                style={{ width: 220 }}
                placeholder="Engagement / Org name…"
                value={newWsName}
                onChange={(e) => setNewWsName(e.target.value)}
              />
              <button type="submit" className="btn btn-sm btn-primary">
                Create
              </button>
            </form>
          )}
        </header>

        <main className="content-wrap">
          {error && <div className="banner error">{error}</div>}

          {!activeWsId ? (
            <div className="empty-state">
              <h1>Welcome to AegisIAM Workbench</h1>
              <p>
                Model identities, accounts, and deeply nested access paths across HR, Active Directory, Entra ID, Mainframe RACF, and legacy apps—then assess compliance against human-readable policies and uncover outliers.
              </p>
              <div className="row-inline" style={{ justifyContent: 'center' }}>
                <button
                  id="btn-seed-demo-hero"
                  className="btn btn-primary"
                  onClick={handleSeedDemo}
                  disabled={seeding}
                >
                  <Sparkles size={15} /> {seeding ? 'Seeding Enterprise Demo…' : 'Launch Enterprise IAM Demo Pack'}
                </button>
                <button className="btn" onClick={() => setCreatingWs(true)}>
                  <Plus size={15} /> Start Blank Engagement
                </button>
              </div>
            </div>
          ) : (
            <>
              {nav === 'overview' && (
                <OverviewPage
                  workspaceId={activeWsId}
                  onNavigate={(target, focusId) => {
                    if (focusId) setFocusIdentityId(focusId);
                    setNav(target as NavKey);
                  }}
                />
              )}
              {nav === 'copilot' && (
                <AnalyticsCopilotPage
                  workspaceId={activeWsId}
                  onInspectIdentity={(iid) => {
                    setFocusIdentityId(iid);
                    setNav('explorer');
                  }}
                  onLaunchWhatIfEdge={(eid) => {
                    setFocusWhatIfEdgeId(eid);
                    setNav('triage');
                  }}
                />
              )}
              {nav === 'explorer' && (
                <ExplorerPage
                  workspaceId={activeWsId}
                  initialIdentityId={focusIdentityId}
                  onLaunchWhatIfEdge={(eid) => {
                    setFocusWhatIfEdgeId(eid);
                    setNav('triage');
                  }}
                />
              )}
              {nav === 'ingestion' && <IngestionPage workspaceId={activeWsId} />}
              {nav === 'correlation' && <CorrelationPage workspaceId={activeWsId} />}
              {nav === 'policies' && <PolicyPage workspaceId={activeWsId} />}
              {nav === 'anomalies' && (
                <AnomaliesPage
                  workspaceId={activeWsId}
                  onInspectIdentity={(iid) => {
                    setFocusIdentityId(iid);
                    setNav('explorer');
                  }}
                />
              )}
              {nav === 'triage' && (
                <TriagePage workspaceId={activeWsId} initialEdgeId={focusWhatIfEdgeId} />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;

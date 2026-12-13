# AegisIAM — IAM Policy & Data Analytics Engine

Self-hosted Identity Governance, Policy Assessment, and Access Analytics Workbench for modeling identities, accounts, and deeply nested access paths across HR, Active Directory, Microsoft Entra ID, Mainframe (IBM RACF), and disconnected legacy applications.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete architecture specification, relational & graph schema, Policy DSL reference, and anomaly scoring formulas.

## Key Capabilities

- **Canonical Multi-Hop Access Graph (`rustworkx`)**: Models `Identity`, `Account`, `System`, and typed `AccessElement` nodes (`group`, `role`, `profile`, `entitlement`, `permission`, `dataset`, `resource`) with typed edges (`HAS_ACCOUNT`, `MEMBER_OF`, `ASSIGNED_TO`, `GRANTS`, `INHERITS`, `CAN_ACCESS`, `IMPERSONATES`, `CAN_DELEGATE`, `OWNS`, `MANAGES`), cycle detection (Tarjan SCC), and hop-by-hop effective-access derivation provenance.
- **Documentation-Assisted Ingestion & Mapping Studio**: Built-in parsers for CSV, TSV, Excel (`.xlsx`), JSON, LDIF, IBM RACF text reports (`LISTUSER`/`LISTGRP`/`LISTDSD`), plus PDF/DOCX/Markdown documentation extraction to enrich cryptic legacy role codes and propose reusable `IngestionProfile` specs.
- **Multi-Stage Correlation Engine & Persistent Manual Overrides**: Ordered correlation stages (`Locked Manual Overrides` → `Exact` → `Normalized/Pattern` including 7-char mainframe IDs → `Fuzzy` review queue via RapidFuzz → `Service/Shared/Orphan` classification). Manual links and unlinks persist across future re-ingestions.
- **Deterministic Policy DSL & Human-Readable Policy Compiler**: Upload PDF/DOCX/Markdown/TXT policies or link URLs → segment numbered clauses → compile into auditable deterministic rules (`sod`, `abac_constraint`, `lifecycle_hygiene`, `account_hygiene`, `path_constraint`, `cardinality_limit`), plus manual attestation tracking for procedural clauses and a per-document Compliance Scorecard.
- **Explainable IAM Anomaly & Outlier Suite**: Hierarchical HR peer-group outlier detection (Jaccard divergence & peer prevalence), singleton privileged access, privilege creep & cross-department sprawl, orphan/dormant/leaver hygiene, circular groups, deep nesting, escalation paths, and blast-radius leaderboards.
- **Conversational IAM Analyst & Cross-Filterable Statistical Dashboard**: Ask natural-language questions about any identity, access path, SoD violation, leaver, contractor, orphan rate, or What-If remediation; get verbose tool-grounded briefings with inline interactive bar/stacked charts, hop-by-hop derivation paths, clickable drill-down tables, chart pinning, and a live cross-filterable Statistical Dashboard.
- **Findings Triage, Time-Bound Waivers & In-Memory What-If Simulator**: Simulate removing a group link or disabling an account in memory to see exact Effective Access Lost and Policy Violations Resolved/Remaining before touching production. Export compliance packs as CSV, JSON, or self-contained executive HTML.
- **Privacy-First AI Gateway**: Works 100% offline with zero API keys via deterministic heuristics. Optionally configure `LLM_PROVIDER` (`openai`, `anthropic`, `gemini`, `ollama`, `openai_compatible`); only pseudonymized schema samples and policy prose are ever sent externally—never raw HR or user dumps.

## Quick Start (Local Single-Command Workbench)

```bash
# 1. Install backend & frontend dependencies
make setup

# 2. Build the frontend bundle (served automatically by FastAPI on :8000)
make build

# 3. Start the workbench server (SQLite zero-config DB by default)
make backend
```

Open `http://localhost:8000` and click **Launch Enterprise IAM Demo Pack** to explore a complete synthetic enterprise (`Workday HR`, `Active Directory` with 6-hop nesting & circular loop, `Microsoft Entra ID`, `Mainframe RACF`, `Legacy Payroll` CSV + docs, and `Corporate Access Control Policy`).

For hot-reload frontend development alongside the backend:
```bash
make backend   # Terminal 1 (port 8000)
make frontend  # Terminal 2 (port 5173, proxies /api -> 8000)
```

## Docker Compose (PostgreSQL + Backend + Frontend)

```bash
docker compose up --build
```
Access the UI at `http://localhost:3000` (API on `http://localhost:8000/docs`).

## Configuration Environment Variables

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./data/iam_engine.db` | SQLAlchemy URL (`postgresql+psycopg://...` for PostgreSQL) |
| `AUTH_ENABLED` | `false` | Set `true` to enforce local JWT login + `admin`/`analyst`/`viewer` RBAC |
| `AUTH_SECRET` | *(dev default)* | JWT signing secret when `AUTH_ENABLED=true` |
| `LLM_PROVIDER` | `none` | `none` (offline heuristic) \| `openai` \| `anthropic` \| `gemini` \| `ollama` \| `openai_compatible` |
| `LLM_MODEL` | *(provider default)* | Model override |
| `LLM_BASE_URL` | *(provider default)* | Base URL for Ollama (`http://localhost:11434`) or OpenAI-compatible gateway |
| `LLM_API_KEY` | *(empty)* | Provider API key |

## Testing & Linting

```bash
make test
make lint
```

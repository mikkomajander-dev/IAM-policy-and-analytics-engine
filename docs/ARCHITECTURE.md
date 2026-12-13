# IAM Policy & Data Analytics Engine — Architecture & Implementation Plan

## 1. Executive Summary & Confirmed Decisions

This document defines the architecture, data model, Policy DSL, analytics algorithms, ingestion/reconciliation pipeline, and implementation blueprint for a **self-hosted Identity Governance, Policy Assessment, and Access Analytics Workbench**.

| Dimension | Confirmed Decision |
|---|---|
| **Product Form & Scale** | Self-hosted workbench & web app for IAM teams and consultants; multi-workspace isolation (organizations or engagements); target scale **1k–50k identities** and **100k–1M edges**; runnable locally via single command or Docker Compose with optional production scaling. |
| **Core Domain Model** | Canonical typed property graph: `Identity`, `Account`, `System`, and typed `AccessElement` nodes (`Group`, `Role`, `Profile`, `Entitlement`, `Permission`, `Resource`/`Dataset`, `Application`) with typed edges (`HAS_ACCOUNT`, `MEMBER_OF`, `ASSIGNED_TO`, `GRANTS`, `INHERITS`, `CAN_ACCESS`, `IMPERSONATES`, `CAN_DELEGATE`, `OWNS`, `MANAGES`), arbitrary nesting depth, cycle detection, and full effective-access derivation provenance. |
| **Temporal Model** | Live mutable state per workspace with an append-only `audit_log` of ingestion, correlation, rule, and triage mutations. |
| **Ingestion & Reconciliation** | File/report-first ingestion (CSV, XLSX, JSON, LDIF, RACF text) plus optional application docs (PDF, DOCX, MD, TXT); built-in templates for HR, AD, Entra ID, and Mainframe RACF; AI-assisted Schema & Mapping Studio for legacy/disconnected apps; pluggable connector interface for future live APIs (MS Graph, LDAP, Workday). |
| **Account Correlation** | Configurable multi-stage engine (exact → normalized/pattern → fuzzy with confidence scoring), auto-link high-confidence matches, review queue for medium-confidence candidates, orphan/service/shared classification, **plus manual linking and locked overrides** that persist across re-ingestion. |
| **Policy Engine & Policy Docs** | Deterministic Policy DSL + AI Policy-to-Rule Compiler with full clause-to-finding traceability. Upload/link human-readable policies → numbered clauses → AI proposes structured rules for human review & activation; non-automatable clauses tracked via manual attestation. |
| **Anomaly & Outlier Suite** | Full explainable IAM anomaly suite: HR peer-group outliers, rare/singleton entitlements, privilege creep, lifecycle/orphan/dormant hygiene, and graph-path anomalies (deep nesting, cycles, escalation/impersonation paths, high blast-radius nodes). |
| **Governance & Triage** | Findings workflow (`open` → `in_review` → `waived` with expiry/justification → `resolved`), in-memory **What-If Impact Simulator**, and exportable compliance reports (CSV, JSON, HTML). No direct target-system provisioning. |
| **Tech Stack** | **Python (FastAPI)** backend + **React / TypeScript (Vite)** frontend + **PostgreSQL** (with zero-config **SQLite** local dev mode) + fast in-memory graph engine (**Rustworkx / NetworkX**). |
| **AI / LLM & Privacy** | Pluggable LLM gateway (OpenAI, Anthropic, Gemini, local Ollama / OpenAI-compatible) + **zero-API-key deterministic heuristic fallback**. Privacy boundary sends only schema samples/anonymized headers and policy prose to external LLMs—never raw HR or user access dumps. |
| **Auth & Workspaces** | Multi-workspace isolation; friction-free local single-user mode by default; optional env-flagged local JWT auth with `admin` / `analyst` / `viewer` roles (OIDC/SSO pluggable later). |

---

## 2. System Architecture

```mermaid
flowchart TB
    subgraph Client["Web UI (React + TypeScript + Vite)"]
        UI_Dash["Executive Dashboard"]
        UI_Graph["Interactive Access Path Explorer"]
        UI_Ingest["Ingestion & Mapping Studio"]
        UI_Corr["Correlation Workbench"]
        UI_Policy["Policy Studio & Doc Assessment"]
        UI_Anom["Anomaly & Outlier Explorer"]
        UI_Triage["Findings Triage & What-If Simulator"]
    end

    subgraph API["FastAPI Backend & Auth Middleware"]
        REST["Versioned REST API (/api/v1)"]
        Auth["Optional JWT / RBAC Middleware"]
    end

    subgraph Ingestion["Ingestion & Reconciliation Pipeline"]
        Parsers["Format Parsers (CSV/XLSX/JSON/LDIF/RACF/PDF/DOCX/MD)"]
        MapStudio["Schema & Mapping Engine (Built-in Templates + AI Mapper)"]
        CorrEng["Multi-Stage Correlation Engine + Manual Overrides"]
    end

    subgraph Core["In-Memory Graph & Analytics Core (Per-Workspace Cache)"]
        GraphEng["Directed Multigraph Engine (Rustworkx / NetworkX)"]
        EffAccess["Effective Access & Derivation Path Resolver"]
        PolicyEval["Deterministic Policy DSL Evaluator"]
        AnomSuite["Explainable IAM Anomaly Suite"]
        WhatIf["Overlay What-If Impact Simulator"]
    end

    subgraph AI["AI Gateway & Privacy Boundary"]
        Redactor["PII Redactor & Schema Sampler"]
        PolicyComp["Policy-to-Rule Compiler"]
        LLM["Pluggable LLM Provider (OpenAI / Anthropic / Gemini / Ollama / Heuristic Fallback)"]
    end

    subgraph Storage["Persistence Layer (SQLAlchemy + Alembic)"]
        DB[("PostgreSQL (Prod) / SQLite (Local Dev)")]
        FileStore["Local Artifact Store (Uploaded Reports & Policy Docs)"]
    end

    Client --> REST
    REST --> Auth
    REST --> Ingestion
    REST --> Core
    REST --> AI

    Parsers --> MapStudio --> CorrEng --> DB
    DB <--> GraphEng
    GraphEng --> EffAccess
    EffAccess --> PolicyEval
    EffAccess --> AnomSuite
    GraphEng --> WhatIf
    PolicyEval --> DB
    AnomSuite --> DB

    MapStudio -. "Headers + Redacted Sample + App Docs" .-> Redactor
    PolicyComp -. "Policy Clauses + Canonical Catalog" .-> Redactor
    Redactor --> LLM
    Parsers --> FileStore
```

### Key Architectural Principles
1. **Single-Database Simplicity with Graph-Speed Analytics**: Relational persistence (PostgreSQL/SQLite) holds canonical truth, mappings, overrides, policies, waivers, and audit logs. Each active workspace hydrates a compact in-memory directed multigraph (`rustworkx` preferred for Rust-backed speed on 1M edges, with clean adapter abstraction) that refreshes incrementally on ingestion/override mutations.
2. **Deterministic Auditability**: AI assists *authoring* (mapping unknown legacy reports, drafting structured policy rules from prose) and *explaining*, while all access resolution, SoD detection, policy evaluation, and anomaly scoring execute deterministically and reproducibly.
3. **Strict Privacy Boundary**: No full identity tables, account lists, or raw PII ever leave the host to an external LLM. Mapping assistance receives only column headers, inferred types, 3–5 pseudonymized sample rows, and application documentation.

---

## 3. Canonical Access Graph & Relational Schema

### 3.1 Canonical Graph Ontology

#### Node Types
| Node Type | Subtypes (`kind`) | Key Canonical Attributes |
|---|---|---|
| `Identity` | `employee`, `contractor`, `vendor`, `external`, `non_human_owner` | `employee_id`, `display_name`, `email`, `status` (`active`, `terminated`, `leave`, `pre_hire`), `department`, `title`, `cost_center`, `location`, `manager_id`, `hire_date`, `termination_date`, `risk_score`, `attributes` (JSON) |
| `Account` | `personal`, `privileged`, `service`, `shared`, `break_glass`, `unknown` | `system_id`, `native_id`, `username`, `upn`, `email`, `status` (`active`, `disabled`, `locked`, `expired`), `is_privileged`, `is_orphan`, `last_login_at`, `created_at`, `password_last_set`, `attributes` (JSON) |
| `AccessElement` | `group`, `role`, `profile`, `entitlement`, `permission`, `transaction`, `dataset`, `application`, `resource`, `policy_object` | `system_id`, `native_id`, `name`, `description`, `kind`, `sensitivity` (`low`, `medium`, `high`, `critical`), `is_privileged`, `owner_identity_id`, `business_domain`, `tags` (JSON list), `attributes` (JSON) |
| `System` | `hr`, `ad`, `entra_id`, `mainframe_racf`, `erp`, `legacy_app`, `saas`, `database` | `name`, `kind`, `criticality`, `is_authoritative_hr`, `metadata` (JSON) |

#### Edge Types (Directed)
| Edge Type | Source → Target | Traversal Semantics |
|---|---|---|
| `HAS_ACCOUNT` | `Identity → Account` | Links human identity to target account; carries `correlation_method`, `confidence`, `is_manual_override`. |
| `MEMBER_OF` | `Account → AccessElement` or `AccessElement → AccessElement` | Supports arbitrary nested AD/Entra groups, RACF group connections, and role hierarchies. |
| `ASSIGNED_TO` | `Account → AccessElement` or `Identity → AccessElement` | Direct role/entitlement/profile assignment (e.g., Entra App Role, SAP Profile, Legacy App Role). |
| `GRANTS` | `AccessElement → AccessElement` | Role/Group/Profile grants a lower-level Permission, Transaction, or Dataset access (carries `access_level`, e.g., `READ`, `UPDATE`, `ALTER`, `CONTROL`, `ADMIN`). |
| `INHERITS` | `AccessElement → AccessElement` | Structural hierarchy inheritance (e.g., OU/Management Group/Parent Role inheritance). |
| `CAN_ACCESS` | `Account` or `AccessElement` → `AccessElement(resource/dataset/application)` | Direct resource/dataset access (e.g., RACF dataset profile `PAYROLL.**` with `ALTER`). |
| `IMPERSONATES` | `Account` or `AccessElement` → `Account` or `AccessElement` | Privilege escalation / `sudo` / `RunAs` / Entra PIM eligible elevation / AD `WriteDacl` / `GenericAll` paths. |
| `CAN_DELEGATE` | `Account` or `AccessElement` → `AccessElement` | Ability to grant or approve access to another element. |
| `OWNS` / `MANAGES` | `Identity → Account` or `Identity → AccessElement` or `Identity → Identity` | Governance ownership and HR reporting line (not traversed for *effective access*, used for governance/peer/SoD checks). |

### 3.2 Relational Database Schema

```mermaid
erDiagram
    WORKSPACES ||--o{ SYSTEMS : contains
    WORKSPACES ||--o{ IDENTITIES : contains
    WORKSPACES ||--o{ ACCOUNTS : contains
    WORKSPACES ||--o{ ACCESS_ELEMENTS : contains
    WORKSPACES ||--o{ ACCESS_EDGES : contains
    WORKSPACES ||--o{ INGESTION_PROFILES : defines
    WORKSPACES ||--o{ POLICY_DOCUMENTS : stores
    WORKSPACES ||--o{ POLICY_RULES : evaluates
    WORKSPACES ||--o{ FINDINGS : tracks
    WORKSPACES ||--o{ AUDIT_LOG : records

    SYSTEMS ||--o{ ACCOUNTS : hosts
    SYSTEMS ||--o{ ACCESS_ELEMENTS : defines
    SYSTEMS ||--o{ INGESTION_PROFILES : targets
    INGESTION_PROFILES ||--o{ INGESTION_RUNS : executes

    IDENTITIES ||--o{ ACCOUNTS : correlated_to
    IDENTITIES ||--o{ CORRELATION_OVERRIDES : pinned_to
    ACCOUNTS ||--o| CORRELATION_OVERRIDES : overridden_by
    ACCOUNTS ||--o{ CORRELATION_CANDIDATES : has_candidates

    POLICY_DOCUMENTS ||--o{ POLICY_CLAUSES : segmented_into
    POLICY_CLAUSES ||--o{ POLICY_RULES : compiled_to
    POLICY_RULES ||--o{ FINDINGS : produces
    FINDINGS ||--o{ WAIVERS : mitigated_by
```

#### Core Table Highlights
- **`workspaces`**: `id`, `name`, `slug`, `description`, `settings` (JSON: dormant threshold days, peer group keys, risk weights), `created_at`.
- **`identities`**: `id`, `workspace_id`, `external_key`, `employee_id`, `display_name`, `email`, `status`, `department`, `title`, `location`, `cost_center`, `manager_external_key`, `hire_date`, `termination_date`, `attributes` (JSON), unique `(workspace_id, external_key)`.
- **`accounts`**: `id`, `workspace_id`, `system_id`, `native_id`, `username`, `upn`, `email`, `account_type`, `status`, `is_privileged`, `identity_id` (nullable FK), `correlation_method`, `correlation_confidence`, `last_login_at`, `attributes` (JSON), unique `(workspace_id, system_id, native_id)`.
- **`correlation_rules`**: `id`, `workspace_id`, `system_id` (nullable = global), `priority`, `name`, `match_type` (`exact`, `normalized`, `pattern`, `fuzzy`), `account_field`, `identity_field`, `transform_expr`, `auto_link_threshold`, `review_threshold`, `enabled`.
- **`correlation_overrides`**: `id`, `workspace_id`, `account_id` (unique), `identity_id` (nullable if explicitly pinned as `unlinked/orphan/service`), `override_type` (`pin_link`, `pin_unlinked`, `classify_account`), `account_type_override`, `reason`, `created_by`, `created_at`.
- **`correlation_candidates`**: `id`, `workspace_id`, `account_id`, `identity_id`, `rule_id`, `confidence`, `explanation`, `status` (`pending`, `approved`, `rejected`).
- **`access_elements`**: `id`, `workspace_id`, `system_id`, `native_id`, `name`, `kind`, `description`, `sensitivity`, `is_privileged`, `business_domain`, `tags` (JSON), `owner_identity_id`, `attributes` (JSON), unique `(workspace_id, system_id, kind, native_id)`.
- **`access_edges`**: `id`, `workspace_id`, `source_type` (`identity`, `account`, `access_element`), `source_id`, `target_type`, `target_id`, `edge_type`, `access_level`, `is_active`, `valid_from`, `valid_until`, `source_run_id`, `attributes` (JSON). Indexed on `(workspace_id, source_id)`, `(workspace_id, target_id)`, `(workspace_id, edge_type)`.
- **`policy_documents`**: `id`, `workspace_id`, `title`, `source_type` (`upload`, `url`, `inline`), `source_uri`, `file_path`, `content_hash`, `raw_text`, `version`, `created_at`.
- **`policy_clauses`**: `id`, `document_id`, `clause_ref` (e.g., `§3.2.1`), `heading`, `text`, `automation_status` (`automatable`, `partial`, `manual_attestation`, `informational`), `attestation_status` (`unreviewed`, `compliant`, `non_compliant`, `not_applicable`), `attestation_note`.
- **`policy_rules`**: `id`, `workspace_id`, `clause_id` (nullable FK), `code`, `name`, `description`, `rule_type`, `severity`, `status` (`draft`, `active`, `disabled`), `dsl_spec` (JSON), `origin` (`manual`, `ai_compiled`, `builtin_pack`), `version`, `updated_at`.
- **`findings`**: `id`, `workspace_id`, `finding_kind` (`policy_violation`, `anomaly`), `rule_id` (nullable), `anomaly_type` (nullable), `fingerprint` (stable deterministic hash for deduplication across re-runs!), `severity`, `risk_score`, `status` (`open`, `in_review`, `waived`, `resolved`), `subject_type`, `subject_id`, `title`, `explanation`, `evidence` (JSON: derivation paths, peer stats, conflicting entitlements), `first_seen_at`, `last_seen_at`, `resolved_at`.
- **`waivers`**: `id`, `finding_id`, `reason`, `approved_by`, `expires_at`, `created_at`, `revoked_at`.
- **`audit_log`**: `id`, `workspace_id`, `actor`, `action`, `entity_type`, `entity_id`, `details` (JSON), `created_at`.

### 3.3 Effective Access & Derivation Path Engine

Effective access answers: *"What access elements can Identity `I` (or Account `A`) actually reach, at what effective access level, and via which exact hop-by-hop paths?"*

#### Traversal Algorithm
1. **Effective Access Edge Set**: Traverse `HAS_ACCOUNT` (filtered by active/included account status per query options), `MEMBER_OF`, `ASSIGNED_TO`, `GRANTS`, `INHERITS`, `CAN_ACCESS`, and optionally `IMPERSONATES` / `CAN_DELEGATE` (flagged separately as `via_escalation: true` so analysts distinguish normal vs escalation-derived access).
2. **Cycle-Safe Multi-Path BFS/DFS**:
   - Track `visited_on_path` per branch to break cycles without missing valid alternative paths into a cycle.
   - Record all detected cycles (`SCC` / Tarjan's algorithm) as structural anomalies.
   - Maintain a configurable `max_depth` (default `16`) and `max_paths_per_target` (default `5` shortest/distinct paths stored for UI provenance, plus total path count) to keep memory bounded even on densely nested AD topologies.
3. **Derivation Path Payload** (stored in findings and returned by `/effective-access`):
   ```json
   {
     "identity_id": "id_alice",
     "target_element_id": "ae_racf_payroll_alter",
     "effective_level": "ALTER",
     "min_hops": 4,
     "via_escalation": false,
     "paths": [
       [
         {"node": "Identity:Alice Smith", "edge": "HAS_ACCOUNT", "meta": {"confidence": 1.0}},
         {"node": "Account:AD\\asmith", "edge": "MEMBER_OF"},
         {"node": "Group:FIN-AP-CLERKS", "edge": "MEMBER_OF"},
         {"node": "Group:FIN-LEGACY-BRIDGE", "edge": "GRANTS", "meta": {"access_level": "ALTER"}},
         {"node": "Dataset:RACF/PAYROLL.MASTER.**"}
       ]
     ]
   }
   ```
4. **Performance Target (50k Identities / 1M Edges)**:
   - Graph hydration from SQLite/Postgres into `rustworkx.PyDiGraph` takes `< 1.5s`.
   - Single-identity effective access resolution: `< 2ms`.
   - Full-workspace materialized effective-access index (sparse bitmap / adjacency cache of `(identity_idx → set[access_element_idx])` with lazy path reconstruction on demand for matching violations): `< 3s` for 50k identities, enabling sub-second SoD evaluation across the entire enterprise.

---

## 4. Data Ingestion, Assisted Mapping & Reconciliation

### 4.1 Supported Input Formats & Built-In Templates

| Target Source | Supported Input Formats | Built-In Template Coverage |
|---|---|---|
| **HR Authoritative Source** | CSV, XLSX, JSON | Workday / SAP SuccessFactors / generic HR roster → `Identity` nodes + `MANAGES` edges (manager hierarchy). |
| **Active Directory (AD)** | CSV (PowerShell `Get-ADUser`/`Get-ADGroupMember`), JSON, LDIF | User accounts, nested Security/Distribution Groups (`MEMBER_OF` group→group & account→group), privileged groups (`Domain Admins`, `Enterprise Admins`), optional ACL edges (`WriteDacl`/`GenericAll` → `IMPERSONATES`). |
| **Microsoft Entra ID** | JSON / CSV (Graph exports) | Users, Security/M365 Groups, Directory Roles, App Role Assignments, Enterprise Apps, Service Principals, PIM eligible roles (`IMPERSONATES`). |
| **Mainframe (IBM RACF)** | Structured text reports (`LISTUSER`, `LISTGRP`, `RLIST`, `SEARCH`), IRRDBU00 flattened CSV | User IDs (`Account`), `SPECIAL`/`OPERATIONS`/`AUDITOR` flags, Group connections (`MEMBER_OF`), General Resource & Dataset profiles (`GRANTS` / `CAN_ACCESS` with UACC/ID(*) and `READ`/`UPDATE`/`CONTROL`/`ALTER` levels). |
| **Legacy / Disconnected Apps** | Arbitrary CSV, XLSX, TSV, JSON, semi-structured TXT/PDF reports + App Documentation | Handled via the **AI-Assisted Schema & Mapping Studio**, saved as reusable `IngestionProfile` definitions. |

### 4.2 AI-Assisted Schema & Mapping Studio (Legacy Reports + Docs)

To help IAM analysts build repeatable reconciliation pipelines from messy application exports and documentation:

```mermaid
flowchart LR
    A["Upload Sample Report (CSV/XLSX/TXT) + Optional App Docs (PDF/MD/TXT)"] --> B["Local Structural Profiler (Columns, Types, Patterns, Delimiters, Redacted Sample)"]
    B --> C["Mapping Proposer (LLM Gateway OR Heuristic Fallback)"]
    C --> D["Draft Declarative IngestionProfile (Entities, Edges, Transforms, Sensitivity Tags)"]
    D --> E["Dry-Run Preview (Counts, Sample Nodes/Edges, Warnings, Unmapped Columns)"]
    E -->|Human Edits & Approves| F["Save Reusable Profile & Execute Ingestion Run"]
```

- **Documentation Context**: When the user uploads an application's access management manual (e.g., *"Legacy Payroll Admin Guide.pdf"* explaining that Role Code `PY04` grants *"Approve Wire Transfers"* and is privileged, or that `EMP_NO` maps to HR Employee ID prefixed with `P`), the studio extracts text chunks and passes them alongside the *redacted* column schema to propose:
  1. Which columns map to `Account`, `AccessElement`, and `AccessEdge` fields.
  2. Multi-value delimiter splits (e.g., `roles: "VIEWER;APPROVER"` → multiple `ASSIGNED_TO` edges).
  3. Value enrichment lookups from the documentation (code `PY04` → human-readable name, description, `is_privileged: true`, `sensitivity: "high"`).
  4. Suggested correlation rule (e.g., strip leading `P` from `native_id` to match `Identity.employee_id`).
- **Declarative `IngestionProfile` Spec (JSON/YAML)**: Editable in both a visual field-mapper UI and raw YAML/JSON editor; reusable on every future report drop from that application.
- **Pluggable Live Connectors (Future-Ready)**: Every source emits the same internal `CanonicalImportBatch` (`identities`, `accounts`, `access_elements`, `access_edges`, `sync_mode: full | delta`). Live connectors (MS Graph, LDAP, Workday) simply implement `BaseConnector.fetch() -> CanonicalImportBatch`.

### 4.3 Multi-Stage Correlation Engine & Manual Overrides

Correlation runs after ingestion (or on demand) in strict precedence order:

1. **Stage 0 — Locked Manual Overrides (Highest Priority)**:
   - `pin_link`: Account is permanently bound to the specified `Identity` (`confidence = 1.0`, `correlation_method = "manual_override"`).
   - `pin_unlinked`: Account is explicitly marked as not belonging to a human identity (e.g., `service` or `shared` account with optional `owner_identity_id`), suppressing false orphan alerts while still evaluating service-account policies.
   - Overrides persist across all future full or delta re-ingestions unless explicitly removed.
2. **Stage 1 — Exact Key Rules** (e.g., `account.employee_id == identity.employee_id`, `lower(account.email) == lower(identity.email)`, `lower(account.upn) == lower(identity.email)`).
3. **Stage 2 — Normalized & Pattern Rules** (configurable per system):
   - Mainframe / legacy patterns such as `first_initial + last_name[:7]`, `strip_prefix("T", account.native_id) == identity.employee_id`, domain stripping (`CORP\asmith` → `asmith`), or diacritic folding (`Mäkinen` → `makinen`).
4. **Stage 3 — Fuzzy Matching**:
   - Weighted similarity (Jaro-Winkler / token-set ratio on `display_name`, email prefix, department hint).
   - Score ≥ `auto_link_threshold` (default `0.95`) → auto-linked with audit note.
   - `review_threshold` (default `0.75`) ≤ Score < `0.95` → queued into `correlation_candidates` for the **Correlation Workbench** (Approve / Reject / Pick Different Identity).
5. **Stage 4 — Unmatched Classification**:
   - Pattern heuristics (e.g., `svc_*`, `*_admin`, `batch_*`, `shared_*`) propose `service`/`shared`/`privileged` tags; remaining unmatched active accounts are flagged `is_orphan = true`.

---

## 5. Deterministic Policy DSL & Human-Readable Policy Compiler

### 5.1 Policy DSL Specification

Every automated rule—whether authored in the UI, loaded from a built-in compliance pack, or compiled from an uploaded policy document—is stored as a validated Pydantic/JSON schema (`dsl_spec`).

#### Common Rule Envelope
```yaml
code: "SOD-FIN-001"
name: "Vendor Creation vs Payment Approval SoD"
description: "No identity may hold both Vendor Master Create and Payment Release effective access."
severity: "critical"          # low | medium | high | critical
rule_type: "sod"              # sod | abac_constraint | lifecycle_hygiene | account_hygiene | path_constraint | cardinality_limit
clause_ref: "POL-IAM-2026 §4.2"
scope:
  include_escalation_paths: false   # true to also catch PIM/impersonation paths
  active_accounts_only: true
spec:
  ...
```

#### Supported Rule Types & Examples

1. **`sod` (Segregation of Duties / Toxic Combinations)** — supports N-way conflicts (`min_conflict_sets: 2`) across different systems using **effective access** (nested groups, inherited profiles, cross-system accounts):
   ```yaml
   rule_type: "sod"
   spec:
     conflict_sets:
       - label: "Vendor Maintenance"
         selector:
           any_of:
             - system_kind: "erp"
               name_regex: "(?i)vendor.*(create|maint)"
             - tags_contains: ["vendor_create"]
       - label: "Payment Approval"
         selector:
           any_of:
             - system_name: "Legacy Payroll"
               native_id_in: ["PY04", "PY_APPROVE"]
             - system_kind: "mainframe_racf"
               name_regex: "^PAYROLL\\.RELEASE"
               access_level_in: ["UPDATE", "ALTER", "CONTROL"]
     exempt_identities:
       department_in: []
   ```

2. **`abac_constraint` (Allowed / Forbidden Access by Identity or Account Attributes)**:
   ```yaml
   rule_type: "abac_constraint"
   spec:
     target_access:
       any_of:
         - is_privileged: true
           system_kind: "mainframe_racf"
     mode: "forbid_when"   # forbid_when | require_all
     identity_condition:
       any_of:
         - field: "employment_type"
           op: "in"
           value: ["contractor", "vendor"]
         - field: "department"
           op: "not_in"
           value: ["IT Infrastructure", "Mainframe Operations"]
   ```

3. **`lifecycle_hygiene` (Joiner / Mover / Leaver Enforcement)**:
   ```yaml
   rule_type: "lifecycle_hygiene"
   spec:
     check: "terminated_with_active_access"   # terminated_with_active_access | terminated_with_active_account | pre_hire_active_account
     grace_period_hours: 24
   ```

4. **`account_hygiene` (Orphan, Dormant, Unowned Service/Shared Accounts)**:
   ```yaml
   rule_type: "account_hygiene"
   spec:
     check: "dormant_privileged_account"      # orphan_active_account | dormant_account | dormant_privileged_account | unowned_service_account
     dormant_days: 90
     privileged_only: true
   ```

5. **`path_constraint` (Structural & Escalation Graph Rules)**:
   ```yaml
   rule_type: "path_constraint"
   spec:
     check: "max_nesting_depth"               # max_nesting_depth | no_circular_groups | forbid_escalation_to_critical
     max_hops: 5
   ```

6. **`cardinality_limit` (Blast Radius & Privilege Caps)**:
   ```yaml
   rule_type: "cardinality_limit"
   spec:
     target_access:
       name_in: ["Domain Admins", "Global Administrator"]
     max_identities: 5
   ```

### 5.2 Human-Readable Policy Document Ingestion & Compilation

```mermaid
sequenceDiagram
    participant Analyst
    participant PolicyAPI as Policy Studio API
    participant Segmenter as Doc Parser & Clause Segmenter
    participant Compiler as Policy-to-Rule Compiler (LLM / Heuristic)
    participant Engine as Deterministic Policy Engine

    Analyst->>PolicyAPI: Upload Policy Doc (PDF/DOCX/MD/TXT) or Link URL
    PolicyAPI->>Segmenter: Extract clean text & numbered clauses (§1.1, §4.2...)
    Segmenter-->>PolicyAPI: Persisted PolicyClauses
    Analyst->>PolicyAPI: Click "Compile Clauses to Rules"
    PolicyAPI->>Compiler: Send Clauses + Workspace Catalog Summary (Systems, Tags, Roles — NO PII)
    Compiler-->>PolicyAPI: Candidate Draft Rules + Confidence + Non-Automatable Flags
    Analyst->>PolicyAPI: Review, Edit, Approve Rules / Attest Manual Clauses
    Analyst->>Engine: Run Policy Assessment
    Engine-->>Analyst: Compliance Scorecard by Document & Clause + Provenance Findings
```

- **Clause Classification**: Each extracted clause is classified into:
  - `automatable`: Compiled into 1+ draft `PolicyRule` objects validated against the DSL JSON schema.
  - `partial`: Automated rule covers part of the clause; analyst can add supplemental manual attestation.
  - `manual_attestation`: Procedural policy (e.g., *"Access reviews must be signed off by CISO annually"*) tracked in the Compliance Scorecard with analyst attestation status and notes.
  - `informational`: Scope/definitions/headers ignored during scoring.
- **Compliance Scorecard**: Roll up compliance `%` per Policy Document and per Clause (`Compliant`, `Violated (N findings)`, `Waived`, `Pending Attestation`, `Draft/Unconfigured`).

---

## 6. Explainable Outlier & Anomaly Detection Suite

All detectors produce structured `Finding` records (`finding_kind = "anomaly"`) with human-readable explanations, quantitative evidence, and a normalized `risk_score` (`0–100`).

### 6.1 Peer-Group Outlier Detection
- **Hierarchical Peer Grouping**: Group active identities by configurable HR tuples with automatic fallback when a cohort is smaller than `min_peer_group_size` (default `5`):
  1. `(department, title, location)`
  2. `(department, title)`
  3. `(manager_id)`
  4. `(department)`
- **Effective Access Vector**: Compute each identity's binary vector over effective `AccessElement` nodes (configurable: leaf entitlements/roles/groups).
- **Scoring & Explainability**:
  - **Entitlement Rarity in Peer Group**: For each effective access `e` held by identity `i` in peer group `G`, compute peer prevalence $p(e \mid G) = \frac{|\{u \in G : e \in E(u)\}|}{|G|}$. Flag when $p(e \mid G) \le \tau$ (default `0.10`, i.e., held by ≤10% of peers).
  - **Identity Divergence Score**: Mean Jaccard distance from peer-group centroid / k-nearest peers:
    $$\text{divergence}(i, G) = 1 - \frac{1}{|G|-1}\sum_{j \in G \setminus \{i\}} \frac{|E(i) \cap E(j)|}{|E(i) \cup E(j)|}$$
  - **Explanation Example**: *"Alice Smith (Finance / Senior Accountant, n=18 peers) holds `RACF:SYSPROG.PARMLIB (UPDATE)` held by 0% of peers (0/18). Overall peer divergence: 0.78."*

### 6.2 Rare & Singleton Entitlements
- Identify entitlements assigned to only `1–2` identities across the entire workspace (especially when `sensitivity >= high` or `is_privileged = true`), highlighting shadow/legacy custom grants and bus-factor risks.

### 6.3 Privilege Creep & Excessive Access
- Compute z-score / IQR outlier score on effective access count and privileged access count relative to peer group and workspace median.
- Detect **cross-department entitlement sprawl**: identities holding effective access tagged with ≥2 distinct business domains outside their HR department (a classic signature of unrevoked Mover access).

### 6.4 Hygiene Anomalies
- Active accounts owned by `terminated` identities (Ghost/Leaver access).
- Active accounts with no linked HR identity and no `pin_unlinked` service classification (Orphan accounts).
- Dormant accounts (`last_login_at` older than workspace threshold, weighted higher if privileged).
- Service or shared accounts missing an `owner_identity_id`.

### 6.5 Graph-Path & Structural Anomalies
- **Circular Group Nesting**: Strongly Connected Components with `size > 1` or self-loops in `MEMBER_OF` / `INHERITS`.
- **Excessive Nesting Depth**: Effective access paths exceeding configurable hop depth (default `> 5`), which obscures governance and causes accidental inheritance.
- **Unexpected Escalation / Impersonation Paths**: Non-privileged identities or standard accounts that can reach `critical` or `privileged` targets via `IMPERSONATES` / `CAN_DELEGATE` edges.
- **High Blast-Radius Nodes**: Identities or intermediate groups whose degree / downstream reachable privileged targets sit in the top percentile (e.g., a seemingly low-level AD group that transitively unlocks 14 critical resources across 3 systems).

### 6.6 Composite Risk Scoring
Each finding receives a deterministic `risk_score` (`0–100`) calculated from configurable workspace weights:
- Base severity (`critical=85`, `high=65`, `medium=40`, `low=20`)
- Modifiers: `+15` if target is `privileged`/`critical`, `+10` if identity is `terminated` or `orphan`, `+10` if cross-system escalation is involved, capped at `100`.
- Identity & System Risk Rollups aggregate active (non-waived, non-resolved) finding scores so dashboards highlight the highest-risk identities, groups, and systems immediately.

---

## 7. Governance Triage, What-If Simulator & Reporting

### 7.1 Finding Lifecycle & Time-Bound Waivers
- **Stable Fingerprinting**: Every finding computes a deterministic `fingerprint` (e.g., `sha256(workspace_id + rule_id + subject_id + sorted_conflict_targets)`). Re-running assessments updates `last_seen_at` and refreshes evidence *without* resetting triage status or duplicating findings. Findings that no longer trigger are automatically transitioned to `resolved` (with audit trail).
- **Waivers**: Transitioning a finding to `waived` creates a `Waiver` record with `reason`, `approved_by`, and mandatory `expires_at`. Expired waivers automatically resurface findings back to `open`.

### 7.2 In-Memory What-If Impact Simulator
Analysts can simulate remediation actions *before* touching AD, Entra ID, or Mainframe production:
- **Supported Hypothetical Actions** (combinable in a single scenario):
  - `remove_edge(edge_id)` — e.g., remove Alice from `FIN-LEGACY-BRIDGE`, or break nested group link `GroupA → GroupB`.
  - `disable_account(account_id)` — e.g., disable an orphan or leaver's AD account.
  - `add_edge(source, target, edge_type)` — e.g., pre-check a requested group membership for SoD violations *before* approving it!
- **Execution**: Applies a lightweight edge/node mask over the cached in-memory graph (zero DB writes, `< 200ms` latency) and returns:
  1. **Effective Access Delta**: Exactly which access elements are lost or gained (and for which identities—critical when removing a nested group link that affects 40 other users!).
  2. **Policy Finding Delta**: Which SoD/policy violations are resolved, which remain (e.g., because an alternate hidden nested path still grants the same access!), and any newly introduced violations.

### 7.3 Exportable Reports
- **CSV / JSON Exports**: Findings register, effective access matrix, orphan/leaver register, policy clause compliance matrix.
- **Self-Contained HTML Executive Compliance Report**: Summary KPIs, Policy Document Compliance Scorecard, Top High-Risk Identities/Systems, Critical SoD Violations with visual path traces, and active Waivers register.

---

## 8. Pluggable LLM Gateway & Privacy Strategy

### 8.1 Provider Configuration
Configured via environment variables or Workspace Settings:
- `LLM_PROVIDER`: `none` (default, zero-key offline mode) | `openai` | `anthropic` | `gemini` | `ollama` | `openai_compatible`
- `LLM_MODEL`, `LLM_BASE_URL`, `LLM_API_KEY` (never returned in API responses or logs).

### 8.2 Strict Privacy Boundary
| Feature | Data Sent to External LLM (when enabled) | Never Sent |
|---|---|---|
| **Mapping Studio** | Column headers, inferred data types, up to 5 **pseudonymized** sample rows (names/emails/IDs replaced with synthetic tokens like `user_1@example.test`), uploaded app documentation text | Full CSV/Excel files, real employee names/emails/SSNs, real account rosters |
| **Policy Compiler** | Policy document clause text, system names & kinds, anonymized catalog of access-element names/tags/business domains | Individual user identities, account assignments, or finding lists |

### 8.3 Zero-Key Heuristic Fallback
When `LLM_PROVIDER=none` (or offline):
- **Mapping Studio Fallback**: Column-name synonym dictionary + regex type sniffing (email, UPN, DN, employee ID, date, boolean, delimited list) + keyword matcher against uploaded app doc tables.
- **Policy Compiler Fallback**: Structured rule-template pattern matcher (detects *"cannot hold both X and Y"* → `sod`; *"terminated/leaver... within N hours"* → `lifecycle_hygiene`; *"dormant/inactive... N days"* → `account_hygiene`; *"contractors/external... must not"* → `abac_constraint`; *"no more than N members"* → `cardinality_limit`; *"nesting depth"* → `path_constraint`) with full manual editing in the UI.

---

## 9. REST API Contract & Web UI Architecture

### 9.1 Core FastAPI Endpoint Groups (`/api/v1`)
- **Workspaces & Auth**: `/auth/login`, `/auth/me`, `/workspaces`, `/workspaces/{ws}/seed-demo`, `/workspaces/{ws}/audit-log`
- **Ingestion & Mapping**: `/workspaces/{ws}/systems`, `/workspaces/{ws}/ingestion/analyze-file` (uploads sample report + optional app doc → proposed `IngestionProfile`), `/workspaces/{ws}/ingestion/profiles`, `/workspaces/{ws}/ingestion/run`
- **Correlation**: `/workspaces/{ws}/correlation/rules`, `/workspaces/{ws}/correlation/run`, `/workspaces/{ws}/correlation/candidates`, `/workspaces/{ws}/correlation/overrides` (manual link / unlink / classify)
- **Graph & Effective Access**: `/workspaces/{ws}/identities`, `/workspaces/{ws}/identities/{id}/effective-access`, `/workspaces/{ws}/accounts`, `/workspaces/{ws}/access-elements`, `/workspaces/{ws}/graph/neighborhood` (for interactive explorer), `/workspaces/{ws}/graph/paths` (all paths between any two nodes)
- **Policies & Documents**: `/workspaces/{ws}/policy-documents` (upload/link + clause extraction), `/workspaces/{ws}/policy-documents/{doc}/compile`, `/workspaces/{ws}/policy-clauses/{clause}/attest`, `/workspaces/{ws}/policy-rules`, `/workspaces/{ws}/policy-assessment/run`, `/workspaces/{ws}/policy-assessment/scorecard`
- **Anomalies**: `/workspaces/{ws}/analytics/anomalies/run`, `/workspaces/{ws}/analytics/peer-groups/{identity_id}`, `/workspaces/{ws}/analytics/blast-radius`
- **Triage, What-If & Reports**: `/workspaces/{ws}/findings`, `/workspaces/{ws}/findings/{id}/triage`, `/workspaces/{ws}/findings/{id}/waive`, `/workspaces/{ws}/simulate/what-if`, `/workspaces/{ws}/reports/export?format=csv|json|html`

### 9.2 Web UI Views (React + TypeScript + Vite + Tailwind)
1. **Executive Overview**: Risk KPIs, Policy Compliance Scorecard, Findings by Severity/System, Top Blast-Radius Identities & Groups, Quick-Action Demo Seeder.
2. **Interactive Access Path Explorer** (React Flow / Cytoscape): Search any Identity, Account, Group, or Resource; visually trace multi-hop paths across HR → AD → Entra → Mainframe → Legacy Apps; highlight cycles, escalation edges, and SoD-conflicting branches; click any edge to launch **What-If Removal**.
3. **Ingestion & Mapping Studio**: Drag-and-drop report + app documentation upload, template selector (HR/AD/Entra/RACF/Custom), interactive column-to-canonical mapper, dry-run diff preview, run history.
4. **Correlation Workbench**: Multi-stage rule editor, side-by-side candidate review queue (Approve/Reject with confidence breakdown), Orphan & Service Account triage, and **Manual Override Lock Manager**.
5. **Policy Studio & Document Compliance**: Upload/link policy docs, split-pane Clause-to-Rule review (approve/edit AI-compiled DSL rules, attest manual clauses), visual Rule Builder + YAML/JSON DSL editor, per-document compliance scorecard.
6. **Anomaly & Outlier Explorer**: Interactive tabs for Peer-Group Outliers (with side-by-side peer comparison matrix), Rare Entitlements, Privilege Creep, Hygiene, and Graph Structure/Escalation Risks.
7. **Findings Triage & What-If Simulator**: Filterable findings table with inline derivation path traces, status/waiver controls, and interactive scenario builder showing exact before/after access & violation deltas.

---

## 10. Repository Blueprint & Phased Implementation Roadmap

### 10.1 Proposed Repository Structure

```text
IAM-policy-and-analytics-engine/
├── docker-compose.yml              # Optional Postgres + Backend + Frontend prod stack
├── Makefile                        # Single-command dev, test, lint, seed-demo targets
├── README.md
├── backend/
│   ├── pyproject.toml
│   ├── alembic.ini
│   ├── migrations/                 # Alembic DB migrations (SQLite & PostgreSQL compatible)
│   ├── app/
│   │   ├── main.py                 # FastAPI entrypoint
│   │   ├── config.py               # Settings (DB URL, Auth toggle, LLM provider)
│   │   ├── auth/                   # Optional JWT + RBAC middleware
│   │   ├── db/                     # SQLAlchemy models & session management
│   │   ├── schemas/                # Pydantic request/response & Policy DSL schemas
│   │   ├── graph/
│   │   │   ├── engine.py           # Rustworkx/NetworkX workspace graph cache
│   │   │   ├── effective_access.py # Cycle-safe multi-hop resolver & path provenance
│   │   │   └── simulator.py        # Overlay What-If impact simulator
│   │   ├── ingestion/
│   │   │   ├── parsers/            # csv_xlsx, json, ldif, racf_text, doc_extractor
│   │   │   ├── templates/          # Built-in HR, AD, Entra ID, RACF mapping profiles
│   │   │   ├── mapper.py           # Profile execution + AI/heuristic mapping proposer
│   │   │   └── correlation.py      # Multi-stage correlator + manual override resolver
│   │   ├── policy/
│   │   │   ├── dsl.py              # Validated Policy DSL definitions
│   │   │   ├── evaluator.py        # Deterministic graph & attribute policy engine
│   │   │   ├── compiler.py         # Policy doc clause segmenter + LLM/heuristic compiler
│   │   │   └── scorecard.py        # Document & clause compliance aggregation
│   │   ├── analytics/
│   │   │   ├── peer_outliers.py    # Hierarchical HR peer-group outlier detector
│   │   │   ├── hygiene.py          # Leaver, orphan, dormant, unowned service detectors
│   │   │   ├── structural.py       # Cycles, deep nesting, escalation & blast radius
│   │   │   └── risk.py             # Composite risk scoring & rollups
│   │   ├── ai/
│   │   │   ├── gateway.py          # Pluggable LLM interface + heuristic fallback
│   │   │   └── redactor.py         # PII redaction & schema sampling guardrails
│   │   ├── reporting/              # CSV, JSON, HTML compliance report generators
│   │   ├── demo/                   # Seedable "Enterprise IAM Demo Pack" generator
│   │   └── api/v1/                 # FastAPI routers
│   └── tests/
│       ├── unit/                   # Graph, cycles, DSL evaluator, correlation, anomalies
│       └── integration/            # End-to-end API & demo-pack compliance tests
└── frontend/
    ├── package.json
    ├── vite.config.ts
    └── src/
        ├── api/                    # Typed API client
        ├── components/             # Shared UI primitives, graph canvas, path trace pills
        └── pages/                  # Dashboard, Explorer, Ingestion, Correlation, Policy, Anomalies, Triage
```

### 10.2 Planned "Enterprise IAM Demo Pack" (Validation & Demo Fixture)

To validate every capability immediately on startup without needing real production exports, we will include a deterministic, one-click seedable demo workspace representing a mid-sized enterprise (~250 identities, ~600 accounts, ~2,500 access edges across 5 systems):
1. **HR (`Workday Export CSV`)**: 250 identities across Finance, Engineering, IT Ops, HR, and Contractors—including 4 terminated leavers, 3 recent department movers, and realistic manager hierarchies.
2. **Active Directory (`AD Export + Nested Groups`)**: Deep 6-level nested security group chains, 1 intentional circular group loop (`GRP-LEGACY-A ↔ GRP-LEGACY-B`), a hidden escalation path (`WriteDacl` on a privileged group), and dormant accounts.
3. **Microsoft Entra ID (`Entra JSON`)**: App roles, Global Admin assignments, and PIM-eligible elevation edges (`IMPERSONATES`).
4. **Mainframe (`IBM RACF Text Extract`)**: 7-character user IDs (testing pattern correlation!), `SPECIAL`/`AUDITOR` attributes, group connections, and `PAYROLL.**` / `SYS1.PARMLIB` dataset profiles.
5. **Legacy Application (`Legacy Payroll CSV` + `Payroll_Access_Guide.md`)**: Messy disconnected CSV with cryptic role codes (`PY01`–`PY05`) documented in Markdown—demonstrating the AI/heuristic Mapping Studio, hidden cross-system SoD (`AD → ERP Vendor Create` + `Legacy Payroll → PY04 Payment Release`), orphan accounts, and peer-group outliers.
6. **Human-Readable Policy Document (`Corporate_Access_Control_Policy.md`)**: 10 numbered clauses covering SoD, 24h leaver revocation, 90-day privileged dormancy, contractor mainframe ban, max 5-hop nesting, max 5 Global Admins, plus 2 procedural clauses requiring manual attestation.

### 10.3 Phased Implementation Roadmap

| Phase | Scope | Key Exit Criteria |
|---|---|---|
| **Phase 1: Foundation & Graph Core** | Repo scaffolding, SQLAlchemy/Alembic schema (SQLite + Postgres), Workspace & optional JWT auth, In-Memory Graph Engine (`rustworkx`/`networkx`), Effective Access & Cycle-Safe Derivation Path API. | Unit tests prove multi-hop nesting, cycle safety, path provenance, and `<3s` hydration benchmark on synthetic 10k-identity / 200k-edge graph. |
| **Phase 2: Ingestion, Mapping & Correlation** | Parsers (CSV/XLSX/JSON/LDIF/RACF/PDF/DOCX/MD), built-in HR/AD/Entra/RACF templates, AI/Heuristic Mapping Studio with PII redactor, Multi-Stage Correlation Engine + Manual Override Locks, Enterprise Demo Pack seeder. | End-to-end ingestion of all 5 demo sources + manual correlation override surviving re-ingestion verified by integration tests. |
| **Phase 3: Policy Engine & Document Compiler** | Deterministic Policy DSL (all 6 rule types), Policy Document uploader & clause segmenter, LLM + heuristic Policy-to-Rule Compiler, Document/Clause Compliance Scorecard, Finding fingerprinting & deduplication. | Uploading `Corporate_Access_Control_Policy.md` produces draft rules, evaluates deterministically against the demo graph, and traces every SoD/leaver/contractor violation to its exact clause & derivation path. |
| **Phase 4: Explainable Anomaly Suite & What-If Simulator** | Peer-group outlier detector, rare entitlements, privilege creep, hygiene checks, structural/escalation/blast-radius detectors, composite risk scoring, overlay What-If Simulator, CSV/JSON/HTML report export. | All anomaly families trigger accurately with human-readable explanations on demo pack; What-If edge removal accurately calculates effective access & SoD deltas without mutating DB. |
| **Phase 5: Web UI Workbench** | React/TypeScript/Vite frontend implementing all 7 workbench views (including interactive graph explorer, mapping studio, correlation workbench, policy studio, anomaly explorer, triage/what-if UI). | Full visual walkthrough in browser against seeded demo workspace covering upload → correlate → compile policy → inspect path → simulate fix → export report. |
| **Phase 6: Packaging, Hardening & Docs** | `docker-compose.yml` (Postgres + API + UI), single-command local launch, RBAC/auth tests, performance tuning, comprehensive `README.md` & operator guide. | Clean startup via both local single-command dev mode and Docker Compose; full CI test suite green. |

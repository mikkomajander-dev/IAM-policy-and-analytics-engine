from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from threading import RLock
from typing import Any

import rustworkx as rx
from sqlalchemy.orm import Session

from app.db.models import AccessEdge, AccessElement, Account, Identity, System

ACCESS_TRAVERSAL_EDGES = frozenset(
    {"HAS_ACCOUNT", "MEMBER_OF", "ASSIGNED_TO", "GRANTS", "INHERITS", "CAN_ACCESS"}
)
ESCALATION_EDGES = frozenset({"IMPERSONATES", "CAN_DELEGATE"})
ALL_EFFECTIVE_EDGES = ACCESS_TRAVERSAL_EDGES | ESCALATION_EDGES
GROUP_HIERARCHY_EDGES = frozenset({"MEMBER_OF", "INHERITS"})

ACCESS_LEVEL_RANK = {
    None: 0,
    "": 0,
    "READ": 1,
    "EXECUTE": 2,
    "WRITE": 3,
    "UPDATE": 3,
    "CONTROL": 4,
    "ALTER": 5,
    "ADMIN": 6,
    "OWNER": 6,
}


@dataclass(slots=True)
class SystemSnap:
    id: str
    name: str
    kind: str
    criticality: str


@dataclass(slots=True)
class IdentitySnap:
    id: str
    external_key: str
    employee_id: str | None
    display_name: str
    email: str | None
    status: str
    employment_type: str
    department: str | None
    title: str | None
    location: str | None
    cost_center: str | None
    manager_external_key: str | None
    termination_date: datetime | None
    risk_score: float
    attributes: dict[str, Any]


@dataclass(slots=True)
class AccountSnap:
    id: str
    system_id: str
    native_id: str
    username: str
    upn: str | None
    email: str | None
    display_name: str | None
    account_type: str
    status: str
    is_privileged: bool
    is_orphan: bool
    identity_id: str | None
    owner_identity_id: str | None
    correlation_method: str | None
    correlation_confidence: float | None
    last_login_at: datetime | None
    attributes: dict[str, Any]


@dataclass(slots=True)
class AccessElementSnap:
    id: str
    system_id: str
    native_id: str
    name: str
    kind: str
    description: str
    sensitivity: str
    is_privileged: bool
    business_domain: str | None
    owner_identity_id: str | None
    tags: list[str]
    attributes: dict[str, Any]


@dataclass(slots=True)
class GraphNode:
    node_type: str  # identity | account | access_element
    entity_id: str
    label: str
    kind: str = ""
    system_id: str | None = None
    system_name: str | None = None
    system_kind: str | None = None
    status: str = "active"
    is_privileged: bool = False
    sensitivity: str = "low"
    tags: list[str] = field(default_factory=list)
    business_domain: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class GraphEdge:
    edge_id: str
    edge_type: str
    source_key: tuple[str, str]
    target_key: tuple[str, str]
    access_level: str | None = None
    is_active: bool = True
    attributes: dict[str, Any] = field(default_factory=dict)


class WorkspaceGraph:
    """In-memory directed multigraph over detached snapshots of a workspace's canonical IAM state."""

    def __init__(self, workspace_id: str) -> None:
        self.workspace_id = workspace_id
        self.graph: rx.PyDiGraph = rx.PyDiGraph(multigraph=True)
        self.key_to_idx: dict[tuple[str, str], int] = {}
        self.idx_to_key: dict[int, tuple[str, str]] = {}
        self.edge_id_to_rx: dict[str, int] = {}

        # Detached entity snapshot maps (session-independent, thread-safe)
        self.systems: dict[str, SystemSnap] = {}
        self.identities: dict[str, IdentitySnap] = {}
        self.accounts: dict[str, AccountSnap] = {}
        self.access_elements: dict[str, AccessElementSnap] = {}
        self.edges_by_id: dict[str, GraphEdge] = {}

        # Cached materialized effective access (cleared on rebuild)
        self._effective_cache: dict[tuple[bool, bool], dict[str, dict[str, dict[str, Any]]]] = {}
        self.built_at: datetime | None = None

    def add_node(self, node: GraphNode) -> int:
        key = (node.node_type, node.entity_id)
        if key in self.key_to_idx:
            return self.key_to_idx[key]
        idx = self.graph.add_node(node)
        self.key_to_idx[key] = idx
        self.idx_to_key[idx] = key
        return idx

    def add_edge(self, edge: GraphEdge) -> int | None:
        src_idx = self.key_to_idx.get(edge.source_key)
        tgt_idx = self.key_to_idx.get(edge.target_key)
        if src_idx is None or tgt_idx is None:
            return None
        rx_edge_idx = self.graph.add_edge(src_idx, tgt_idx, edge)
        self.edge_id_to_rx[edge.edge_id] = rx_edge_idx
        self.edges_by_id[edge.edge_id] = edge
        return rx_edge_idx

    def get_node(self, node_type: str, entity_id: str) -> GraphNode | None:
        idx = self.key_to_idx.get((node_type, entity_id))
        return self.graph[idx] if idx is not None else None

    @classmethod
    def from_db(cls, db: Session, workspace_id: str) -> WorkspaceGraph:
        wg = cls(workspace_id)

        systems = db.query(System).filter(System.workspace_id == workspace_id).all()
        for sys in systems:
            wg.systems[sys.id] = SystemSnap(
                id=sys.id, name=sys.name, kind=sys.kind, criticality=sys.criticality
            )

        identities = db.query(Identity).filter(Identity.workspace_id == workspace_id).all()
        for ident in identities:
            snap_i = IdentitySnap(
                id=ident.id,
                external_key=ident.external_key,
                employee_id=ident.employee_id,
                display_name=ident.display_name,
                email=ident.email,
                status=ident.status,
                employment_type=ident.employment_type,
                department=ident.department,
                title=ident.title,
                location=ident.location,
                cost_center=ident.cost_center,
                manager_external_key=ident.manager_external_key,
                termination_date=ident.termination_date,
                risk_score=float(ident.risk_score or 0.0),
                attributes=dict(ident.attributes or {}),
            )
            wg.identities[ident.id] = snap_i
            wg.add_node(
                GraphNode(
                    node_type="identity",
                    entity_id=snap_i.id,
                    label=snap_i.display_name,
                    kind=snap_i.employment_type,
                    status=snap_i.status,
                    attributes={
                        "employee_id": snap_i.employee_id,
                        "email": snap_i.email,
                        "department": snap_i.department,
                        "title": snap_i.title,
                        "location": snap_i.location,
                        "cost_center": snap_i.cost_center,
                        "employment_type": snap_i.employment_type,
                        "external_key": snap_i.external_key,
                        "manager_external_key": snap_i.manager_external_key,
                        **snap_i.attributes,
                    },
                )
            )

        accounts = db.query(Account).filter(Account.workspace_id == workspace_id).all()
        for acc in accounts:
            snap_a = AccountSnap(
                id=acc.id,
                system_id=acc.system_id,
                native_id=acc.native_id,
                username=acc.username,
                upn=acc.upn,
                email=acc.email,
                display_name=acc.display_name,
                account_type=acc.account_type,
                status=acc.status,
                is_privileged=bool(acc.is_privileged),
                is_orphan=bool(acc.is_orphan),
                identity_id=acc.identity_id,
                owner_identity_id=acc.owner_identity_id,
                correlation_method=acc.correlation_method,
                correlation_confidence=acc.correlation_confidence,
                last_login_at=acc.last_login_at,
                attributes=dict(acc.attributes or {}),
            )
            wg.accounts[acc.id] = snap_a
            sys = wg.systems.get(snap_a.system_id)
            wg.add_node(
                GraphNode(
                    node_type="account",
                    entity_id=snap_a.id,
                    label=f"{sys.name if sys else 'System'}:{snap_a.username}",
                    kind=snap_a.account_type,
                    system_id=snap_a.system_id,
                    system_name=sys.name if sys else None,
                    system_kind=sys.kind if sys else None,
                    status=snap_a.status,
                    is_privileged=snap_a.is_privileged,
                    attributes={
                        "native_id": snap_a.native_id,
                        "username": snap_a.username,
                        "upn": snap_a.upn,
                        "email": snap_a.email,
                        "is_orphan": snap_a.is_orphan,
                        "identity_id": snap_a.identity_id,
                        "owner_identity_id": snap_a.owner_identity_id,
                        "correlation_method": snap_a.correlation_method,
                        "correlation_confidence": snap_a.correlation_confidence,
                        **snap_a.attributes,
                    },
                )
            )
            if snap_a.identity_id and ("identity", snap_a.identity_id) in wg.key_to_idx:
                wg.add_edge(
                    GraphEdge(
                        edge_id=f"corr:{snap_a.identity_id}:{snap_a.id}",
                        edge_type="HAS_ACCOUNT",
                        source_key=("identity", snap_a.identity_id),
                        target_key=("account", snap_a.id),
                        is_active=True,
                        attributes={
                            "correlation_method": snap_a.correlation_method,
                            "confidence": snap_a.correlation_confidence,
                        },
                    )
                )

        elements = db.query(AccessElement).filter(AccessElement.workspace_id == workspace_id).all()
        for ae in elements:
            snap_ae = AccessElementSnap(
                id=ae.id,
                system_id=ae.system_id,
                native_id=ae.native_id,
                name=ae.name,
                kind=ae.kind,
                description=ae.description or "",
                sensitivity=ae.sensitivity,
                is_privileged=bool(ae.is_privileged),
                business_domain=ae.business_domain,
                owner_identity_id=ae.owner_identity_id,
                tags=list(ae.tags or []),
                attributes=dict(ae.attributes or {}),
            )
            wg.access_elements[ae.id] = snap_ae
            sys = wg.systems.get(snap_ae.system_id)
            wg.add_node(
                GraphNode(
                    node_type="access_element",
                    entity_id=snap_ae.id,
                    label=snap_ae.name,
                    kind=snap_ae.kind,
                    system_id=snap_ae.system_id,
                    system_name=sys.name if sys else None,
                    system_kind=sys.kind if sys else None,
                    status="active",
                    is_privileged=snap_ae.is_privileged,
                    sensitivity=snap_ae.sensitivity,
                    tags=list(snap_ae.tags),
                    business_domain=snap_ae.business_domain,
                    attributes={
                        "native_id": snap_ae.native_id,
                        "description": snap_ae.description,
                        "owner_identity_id": snap_ae.owner_identity_id,
                        **snap_ae.attributes,
                    },
                )
            )

        db_edges = (
            db.query(AccessEdge)
            .filter(AccessEdge.workspace_id == workspace_id, AccessEdge.is_active.is_(True))
            .all()
        )
        for e in db_edges:
            if e.edge_type == "HAS_ACCOUNT":
                synth_id = f"corr:{e.source_id}:{e.target_id}"
                if synth_id in wg.edges_by_id:
                    continue
            wg.add_edge(
                GraphEdge(
                    edge_id=e.id,
                    edge_type=e.edge_type,
                    source_key=(e.source_type, e.source_id),
                    target_key=(e.target_type, e.target_id),
                    access_level=e.access_level,
                    is_active=bool(e.is_active),
                    attributes=dict(e.attributes or {}),
                )
            )

        wg.built_at = datetime.now()
        return wg


class WorkspaceGraphManager:
    """Thread-safe per-workspace in-memory graph cache."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._cache: dict[str, WorkspaceGraph] = {}

    def get(self, db: Session, workspace_id: str, force_rebuild: bool = False) -> WorkspaceGraph:
        with self._lock:
            if force_rebuild or workspace_id not in self._cache:
                self._cache[workspace_id] = WorkspaceGraph.from_db(db, workspace_id)
            return self._cache[workspace_id]

    def invalidate(self, workspace_id: str) -> None:
        with self._lock:
            self._cache.pop(workspace_id, None)

    def clear_all(self) -> None:
        with self._lock:
            self._cache.clear()


graph_manager = WorkspaceGraphManager()

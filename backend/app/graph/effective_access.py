from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

import rustworkx as rx

from app.graph.engine import (
    ACCESS_LEVEL_RANK,
    ACCESS_TRAVERSAL_EDGES,
    ESCALATION_EDGES,
    GROUP_HIERARCHY_EDGES,
    GraphEdge,
    GraphNode,
    WorkspaceGraph,
)


@dataclass
class GraphOverlay:
    """Lightweight hypothetical mutation overlay for in-memory What-If simulations."""

    removed_edge_ids: set[str] = field(default_factory=set)
    disabled_account_ids: set[str] = field(default_factory=set)
    added_edges: list[GraphEdge] = field(default_factory=list)


def _max_access_level(a: str | None, b: str | None) -> str | None:
    return a if ACCESS_LEVEL_RANK.get(a, 0) >= ACCESS_LEVEL_RANK.get(b, 0) else b


def _iter_outgoing_edges(
    wg: WorkspaceGraph,
    node_idx: int,
    overlay: GraphOverlay | None = None,
) -> list[tuple[int, GraphEdge]]:
    result: list[tuple[int, GraphEdge]] = []
    for _src, tgt_idx, edge in wg.graph.out_edges(node_idx):
        if not edge.is_active:
            continue
        if overlay and edge.edge_id in overlay.removed_edge_ids:
            continue
        result.append((tgt_idx, edge))

    if overlay and overlay.added_edges:
        src_key = wg.idx_to_key[node_idx]
        for added in overlay.added_edges:
            if added.source_key == src_key and added.is_active:
                tgt_idx = wg.key_to_idx.get(added.target_key)
                if tgt_idx is not None:
                    result.append((tgt_idx, added))
    return result


def _is_account_traversable(
    node: GraphNode,
    active_accounts_only: bool,
    overlay: GraphOverlay | None = None,
) -> bool:
    if node.node_type != "account":
        return True
    if overlay and node.entity_id in overlay.disabled_account_ids:
        return False
    if active_accounts_only and node.status != "active":
        return False
    return True


def _format_step(node: GraphNode, edge: GraphEdge | None = None) -> dict[str, Any]:
    step: dict[str, Any] = {
        "node_type": node.node_type,
        "entity_id": node.entity_id,
        "label": node.label,
        "kind": node.kind,
        "system_name": node.system_name,
        "is_privileged": node.is_privileged,
    }
    if edge is not None:
        step["edge_id"] = edge.edge_id
        step["edge_type"] = edge.edge_type
        step["access_level"] = edge.access_level
    return step


def resolve_effective_access(
    wg: WorkspaceGraph,
    source_type: str,
    source_id: str,
    *,
    include_escalation: bool = False,
    active_accounts_only: bool = True,
    max_depth: int = 16,
    max_paths_per_target: int = 5,
    overlay: GraphOverlay | None = None,
) -> dict[str, dict[str, Any]]:
    """Resolve all effective AccessElement targets reachable from an identity or account.

    Returns dict keyed by access_element_id with full hop-by-hop derivation paths,
    minimum hop count, highest effective access level, and escalation flag.
    """
    start_idx = wg.key_to_idx.get((source_type, source_id))
    if start_idx is None:
        return {}

    start_node: GraphNode = wg.graph[start_idx]
    if not _is_account_traversable(start_node, active_accounts_only, overlay):
        return {}

    allowed_edge_types = ACCESS_TRAVERSAL_EDGES | (ESCALATION_EDGES if include_escalation else set())

    # BFS queue entries: (curr_idx, path_node_indices, path_edges, via_escalation, path_access_level)
    queue: deque[tuple[int, tuple[int, ...], tuple[GraphEdge, ...], bool, str | None]] = deque()
    queue.append((start_idx, (start_idx,), (), False, None))

    # Track per-target collected results
    results: dict[str, dict[str, Any]] = {}
    # Guard against path explosion in super-dense graphs: limit visits per node
    visit_budget: dict[int, int] = {}
    max_visits_per_node = max(max_paths_per_target * 4, 24)

    while queue:
        curr_idx, path_nodes, path_edges, via_esc, curr_level = queue.popleft()
        depth = len(path_edges)
        if depth >= max_depth:
            continue

        for tgt_idx, edge in _iter_outgoing_edges(wg, curr_idx, overlay):
            if edge.edge_type not in allowed_edge_types:
                continue
            if tgt_idx in path_nodes:
                # Cycle on current branch — skip cleanly
                continue

            tgt_node: GraphNode = wg.graph[tgt_idx]
            if not _is_account_traversable(tgt_node, active_accounts_only, overlay):
                continue

            next_esc = via_esc or (edge.edge_type in ESCALATION_EDGES)
            next_level = _max_access_level(curr_level, edge.access_level)
            next_nodes = path_nodes + (tgt_idx,)
            next_edges = path_edges + (edge,)

            if tgt_node.node_type == "access_element":
                hops = len(next_edges)
                ae_id = tgt_node.entity_id
                entry = results.get(ae_id)
                if entry is None:
                    entry = {
                        "access_element_id": ae_id,
                        "name": tgt_node.label,
                        "kind": tgt_node.kind,
                        "system_id": tgt_node.system_id,
                        "system_name": tgt_node.system_name,
                        "system_kind": tgt_node.system_kind,
                        "sensitivity": tgt_node.sensitivity,
                        "is_privileged": tgt_node.is_privileged,
                        "business_domain": tgt_node.business_domain,
                        "tags": list(tgt_node.tags),
                        "effective_level": next_level,
                        "min_hops": hops,
                        "max_hops": hops,
                        "via_escalation": next_esc,
                        "direct_only": hops <= 2,
                        "total_paths": 0,
                        "paths": [],
                    }
                    results[ae_id] = entry
                else:
                    entry["effective_level"] = _max_access_level(entry["effective_level"], next_level)
                    entry["min_hops"] = min(entry["min_hops"], hops)
                    entry["max_hops"] = max(entry["max_hops"], hops)
                    # Only mark via_escalation=True if ALL paths require escalation; keep flag if any path does too
                    if not next_esc:
                        entry["via_escalation"] = False
                    if hops <= 2:
                        entry["direct_only"] = True

                entry["total_paths"] += 1
                if len(entry["paths"]) < max_paths_per_target:
                    formatted_path: list[dict[str, Any]] = []
                    for i, n_idx in enumerate(next_nodes):
                        edge_out = next_edges[i] if i < len(next_edges) else None
                        formatted_path.append(_format_step(wg.graph[n_idx], edge_out))
                    entry["paths"].append(
                        {
                            "hops": hops,
                            "via_escalation": next_esc,
                            "effective_level": next_level,
                            "steps": formatted_path,
                        }
                    )

            seen_count = visit_budget.get(tgt_idx, 0)
            if seen_count < max_visits_per_node:
                visit_budget[tgt_idx] = seen_count + 1
                queue.append((tgt_idx, next_nodes, next_edges, next_esc, next_level))

    return results


def materialize_all_identity_access(
    wg: WorkspaceGraph,
    *,
    include_escalation: bool = False,
    active_accounts_only: bool = True,
    overlay: GraphOverlay | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Compute effective access map for every identity in the workspace.

    Uses cached result on the base WorkspaceGraph when no overlay is supplied.
    """
    cache_key = (include_escalation, active_accounts_only)
    if overlay is None and cache_key in wg._effective_cache:
        return wg._effective_cache[cache_key]

    all_access: dict[str, dict[str, dict[str, Any]]] = {}
    for ident_id in wg.identities:
        all_access[ident_id] = resolve_effective_access(
            wg,
            "identity",
            ident_id,
            include_escalation=include_escalation,
            active_accounts_only=active_accounts_only,
            max_paths_per_target=3,
            overlay=overlay,
        )

    if overlay is None:
        wg._effective_cache[cache_key] = all_access
    return all_access


def find_paths_between(
    wg: WorkspaceGraph,
    source_type: str,
    source_id: str,
    target_type: str,
    target_id: str,
    *,
    include_escalation: bool = True,
    max_depth: int = 12,
    max_paths: int = 10,
    overlay: GraphOverlay | None = None,
) -> list[dict[str, Any]]:
    """Return shortest/distinct derivation paths between any two nodes."""
    src_idx = wg.key_to_idx.get((source_type, source_id))
    tgt_idx = wg.key_to_idx.get((target_type, target_id))
    if src_idx is None or tgt_idx is None:
        return []

    allowed_edge_types = ACCESS_TRAVERSAL_EDGES | (ESCALATION_EDGES if include_escalation else set())
    queue: deque[tuple[int, tuple[int, ...], tuple[GraphEdge, ...], bool, str | None]] = deque()
    queue.append((src_idx, (src_idx,), (), False, None))
    found: list[dict[str, Any]] = []

    while queue and len(found) < max_paths:
        curr_idx, path_nodes, path_edges, via_esc, curr_level = queue.popleft()
        if len(path_edges) >= max_depth:
            continue

        for next_idx, edge in _iter_outgoing_edges(wg, curr_idx, overlay):
            if edge.edge_type not in allowed_edge_types:
                continue
            if next_idx in path_nodes:
                continue
            next_nodes = path_nodes + (next_idx,)
            next_edges = path_edges + (edge,)
            next_esc = via_esc or (edge.edge_type in ESCALATION_EDGES)
            next_level = _max_access_level(curr_level, edge.access_level)

            if next_idx == tgt_idx:
                steps = [
                    _format_step(wg.graph[n_idx], next_edges[i] if i < len(next_edges) else None)
                    for i, n_idx in enumerate(next_nodes)
                ]
                found.append(
                    {
                        "hops": len(next_edges),
                        "via_escalation": next_esc,
                        "effective_level": next_level,
                        "steps": steps,
                    }
                )
                if len(found) >= max_paths:
                    break
            else:
                queue.append((next_idx, next_nodes, next_edges, next_esc, next_level))

    return found


def detect_hierarchy_cycles(wg: WorkspaceGraph) -> list[list[dict[str, Any]]]:
    """Find circular nesting cycles in MEMBER_OF / INHERITS edges using Tarjan SCC."""
    sub = rx.PyDiGraph()
    node_map: dict[int, int] = {}
    rev_map: dict[int, int] = {}

    for idx in wg.graph.node_indices():
        node: GraphNode = wg.graph[idx]
        if node.node_type == "access_element":
            sub_idx = sub.add_node(idx)
            node_map[idx] = sub_idx
            rev_map[sub_idx] = idx

    self_loops: list[list[dict[str, Any]]] = []
    for src, tgt, edge in wg.graph.weighted_edge_list():
        if edge.edge_type in GROUP_HIERARCHY_EDGES and src in node_map and tgt in node_map:
            if src == tgt:
                n = wg.graph[src]
                self_loops.append(
                    [{"entity_id": n.entity_id, "label": n.label, "kind": n.kind, "system_name": n.system_name}]
                )
            else:
                sub.add_edge(node_map[src], node_map[tgt], edge.edge_id)

    cycles: list[list[dict[str, Any]]] = list(self_loops)
    for comp in rx.strongly_connected_components(sub):
        if len(comp) > 1:
            cycle_nodes = []
            for s_idx in comp:
                orig_idx = rev_map[s_idx]
                n: GraphNode = wg.graph[orig_idx]
                cycle_nodes.append(
                    {
                        "entity_id": n.entity_id,
                        "label": n.label,
                        "kind": n.kind,
                        "system_name": n.system_name,
                    }
                )
            cycles.append(cycle_nodes)
    return cycles


def get_neighborhood(
    wg: WorkspaceGraph,
    center_type: str,
    center_id: str,
    *,
    direction: str = "both",  # out | in | both
    depth: int = 4,
    max_nodes: int = 120,
    include_escalation: bool = True,
) -> dict[str, Any]:
    """Extract a bounded subgraph around a focal node for the Interactive Path Explorer."""
    start_idx = wg.key_to_idx.get((center_type, center_id))
    if start_idx is None:
        return {"nodes": [], "edges": [], "center_key": f"{center_type}:{center_id}"}

    allowed = ACCESS_TRAVERSAL_EDGES | (ESCALATION_EDGES if include_escalation else set()) | {"OWNS"}
    visited: dict[int, int] = {start_idx: 0}
    queue: deque[tuple[int, int]] = deque([(start_idx, 0)])
    collected_edges: dict[str, dict[str, Any]] = {}

    while queue and len(visited) < max_nodes:
        curr, dist = queue.popleft()
        if dist >= depth:
            continue

        if direction in ("out", "both"):
            for _src, tgt, edge in wg.graph.out_edges(curr):
                if edge.edge_type not in allowed or not edge.is_active:
                    continue
                if tgt not in visited and len(visited) < max_nodes:
                    visited[tgt] = dist + 1
                    queue.append((tgt, dist + 1))
                if tgt in visited:
                    src_n: GraphNode = wg.graph[curr]
                    tgt_n: GraphNode = wg.graph[tgt]
                    collected_edges[edge.edge_id] = {
                        "id": edge.edge_id,
                        "source": f"{src_n.node_type}:{src_n.entity_id}",
                        "target": f"{tgt_n.node_type}:{tgt_n.entity_id}",
                        "edge_type": edge.edge_type,
                        "access_level": edge.access_level,
                        "is_escalation": edge.edge_type in ESCALATION_EDGES,
                    }

        if direction in ("in", "both"):
            for src, _tgt, edge in wg.graph.in_edges(curr):
                if edge.edge_type not in allowed or not edge.is_active:
                    continue
                if src not in visited and len(visited) < max_nodes:
                    visited[src] = dist + 1
                    queue.append((src, dist + 1))
                if src in visited:
                    src_n = wg.graph[src]
                    tgt_n = wg.graph[curr]
                    collected_edges[edge.edge_id] = {
                        "id": edge.edge_id,
                        "source": f"{src_n.node_type}:{src_n.entity_id}",
                        "target": f"{tgt_n.node_type}:{tgt_n.entity_id}",
                        "edge_type": edge.edge_type,
                        "access_level": edge.access_level,
                        "is_escalation": edge.edge_type in ESCALATION_EDGES,
                    }

    nodes_out: list[dict[str, Any]] = []
    for idx, dist in visited.items():
        n: GraphNode = wg.graph[idx]
        nodes_out.append(
            {
                "id": f"{n.node_type}:{n.entity_id}",
                "node_type": n.node_type,
                "entity_id": n.entity_id,
                "label": n.label,
                "kind": n.kind,
                "system_name": n.system_name,
                "system_kind": n.system_kind,
                "status": n.status,
                "is_privileged": n.is_privileged,
                "sensitivity": n.sensitivity,
                "depth": dist,
                "is_center": idx == start_idx,
            }
        )

    return {
        "center_key": f"{center_type}:{center_id}",
        "nodes": nodes_out,
        "edges": list(collected_edges.values()),
    }

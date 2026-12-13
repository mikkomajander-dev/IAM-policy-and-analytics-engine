import React, { useMemo } from 'react';

interface GraphNodeDTO {
  id: string;
  node_type: string;
  entity_id: string;
  label: string;
  kind: string;
  system_name?: string | null;
  is_privileged: boolean;
  sensitivity: string;
  depth: number;
  is_center: boolean;
}

interface GraphEdgeDTO {
  id: string;
  source: string;
  target: string;
  edge_type: string;
  access_level?: string | null;
  is_escalation: boolean;
}

interface Props {
  nodes: GraphNodeDTO[];
  edges: GraphEdgeDTO[];
  onSimulateRemoveEdge?: (edgeId: string) => void;
}

const NODE_W = 184;
const NODE_H = 54;
const COL_GAP = 286;
const ROW_GAP = 76;

export const GraphCanvas: React.FC<Props> = ({ nodes, edges, onSimulateRemoveEdge }) => {
  const layout = useMemo(() => {
    const byDepth = new Map<number, GraphNodeDTO[]>();
    for (const n of nodes) {
      const list = byDepth.get(n.depth) || [];
      list.push(n);
      byDepth.set(n.depth, list);
    }
    const depths = Array.from(byDepth.keys()).sort((a, b) => a - b);
    const positions = new Map<string, { x: number; y: number }>();
    let maxRows = 1;

    depths.forEach((d, colIdx) => {
      const colNodes = byDepth.get(d) || [];
      colNodes.sort((a, b) => Number(b.is_privileged) - Number(a.is_privileged) || a.label.localeCompare(b.label));
      maxRows = Math.max(maxRows, colNodes.length);
      colNodes.forEach((n, rowIdx) => {
        positions.set(n.id, {
          x: 28 + colIdx * COL_GAP,
          y: 34 + rowIdx * ROW_GAP,
        });
      });
    });

    const width = Math.max(760, 60 + depths.length * COL_GAP);
    const height = Math.max(360, 70 + maxRows * ROW_GAP);
    return { positions, width, height };
  }, [nodes]);

  if (!nodes.length) {
    return (
      <div className="graph-canvas-wrap" style={{ display: 'grid', placeItems: 'center', color: '#64748b' }}>
        Select an identity on the left to visualize multi-hop effective access paths.
      </div>
    );
  }

  const nodeStyle = (n: GraphNodeDTO) => {
    if (n.node_type === 'identity') return { fill: '#0f4c81', stroke: '#0b3a63', text: '#ffffff', sub: '#cbd5e1' };
    if (n.node_type === 'account') return { fill: '#f1f5f9', stroke: '#64748b', text: '#0f172a', sub: '#475569' };
    if (n.is_privileged || n.sensitivity === 'critical')
      return { fill: '#fef2f2', stroke: '#b91c1c', text: '#7f1d1d', sub: '#b91c1c' };
    return { fill: '#ffffff', stroke: '#cbd5e1', text: '#0f172a', sub: '#64748b' };
  };

  return (
    <div className="graph-canvas-wrap">
      <div
        style={{
          padding: '8px 14px',
          borderBottom: '1px solid #e2e8f0',
          display: 'flex',
          gap: 16,
          fontSize: 12,
          color: '#475569',
          flexWrap: 'wrap',
        }}
      >
        <span>
          <strong>Layered Access Graph</strong> ({nodes.length} nodes, {edges.length} edges)
        </span>
        <span>Solid line: standard inheritance</span>
        <span style={{ color: '#b91c1c', fontWeight: 600 }}>Dashed crimson: escalation / impersonation</span>
        {onSimulateRemoveEdge && <span>Click any non-correlation edge label to test What-If removal</span>}
      </div>
      <svg width={layout.width} height={layout.height} style={{ display: 'block' }}>
        <defs>
          <marker id="arrow-std" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" />
          </marker>
          <marker id="arrow-esc" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#b91c1c" />
          </marker>
        </defs>

        {edges.map((e) => {
          const sp = layout.positions.get(e.source);
          const tp = layout.positions.get(e.target);
          if (!sp || !tp) return null;
          const x1 = sp.x + NODE_W;
          const y1 = sp.y + NODE_H / 2;
          const x2 = tp.x;
          const y2 = tp.y + NODE_H / 2;
          const isBackEdge = tp.x <= sp.x;
          const d = isBackEdge
            ? `M ${sp.x + NODE_W / 2} ${sp.y} C ${sp.x + NODE_W / 2} ${sp.y - 36}, ${tp.x + NODE_W / 2} ${tp.y - 36}, ${tp.x + NODE_W / 2} ${tp.y}`
            : `M ${x1} ${y1} C ${x1 + 48} ${y1}, ${x2 - 48} ${y2}, ${x2} ${y2}`;
          const midX = (x1 + x2) / 2;
          const midY = isBackEdge ? Math.min(sp.y, tp.y) - 22 : (y1 + y2) / 2 - 5;
          const canCut = onSimulateRemoveEdge && !e.id.startsWith('corr:');

          return (
            <g key={e.id}>
              <path
                d={d}
                fill="none"
                stroke={e.is_escalation ? '#b91c1c' : isBackEdge ? '#c2410c' : '#94a3b8'}
                strokeWidth={e.is_escalation ? 2.2 : 1.5}
                strokeDasharray={e.is_escalation || isBackEdge ? '5 4' : undefined}
                markerEnd={e.is_escalation ? 'url(#arrow-esc)' : 'url(#arrow-std)'}
              />
              <text
                x={midX}
                y={midY}
                textAnchor="middle"
                fontSize={10}
                fontFamily="IBM Plex Mono, monospace"
                fill={e.is_escalation ? '#b91c1c' : '#475569'}
                style={{ cursor: canCut ? 'pointer' : 'default' }}
                onClick={() => canCut && onSimulateRemoveEdge?.(e.id)}
              >
                {e.edge_type}
                {e.access_level ? `:${e.access_level}` : ''}
              </text>
            </g>
          );
        })}

        {nodes.map((n) => {
          const pos = layout.positions.get(n.id);
          if (!pos) return null;
          const st = nodeStyle(n);
          const shortLabel = n.label.length > 24 ? n.label.slice(0, 23) + '…' : n.label;
          const subtitle = `${n.kind || n.node_type}${n.system_name ? ' · ' + n.system_name : ''}`;
          const shortSub = subtitle.length > 28 ? subtitle.slice(0, 27) + '…' : subtitle;
          return (
            <g key={n.id} transform={`translate(${pos.x}, ${pos.y})`}>
              <rect
                width={NODE_W}
                height={NODE_H}
                rx={8}
                fill={st.fill}
                stroke={st.stroke}
                strokeWidth={n.is_center || n.is_privileged ? 1.8 : 1.1}
              />
              <text x={11} y={22} fontSize={12} fontWeight={600} fill={st.text}>
                {shortLabel}
              </text>
              <text x={11} y={40} fontSize={10.5} fill={st.sub}>
                {shortSub}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};

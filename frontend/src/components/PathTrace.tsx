import React from 'react';
import type { DerivationPath } from '../api/client';

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || 'low').toLowerCase();
  const cls =
    s === 'critical'
      ? 'badge-critical'
      : s === 'high'
        ? 'badge-high'
        : s === 'medium'
          ? 'badge-medium'
          : 'badge-low';
  return <span className={`badge ${cls}`}>{s.toUpperCase()}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  const s = (status || '').toLowerCase();
  const cls =
    s === 'compliant' || s === 'active' || s === 'resolved' || s === 'approved'
      ? 'badge-ok'
      : s === 'violated' || s === 'terminated' || s === 'non_compliant' || s === 'open'
        ? 'badge-critical'
        : s === 'waived' || s === 'in_review' || s === 'draft' || s === 'pending_attestation'
          ? 'badge-medium'
          : 'badge-neutral';
  return <span className={`badge ${cls}`}>{s.replace(/_/g, ' ')}</span>;
}

export function PathTrace({
  path,
  onSimulateRemoveEdge,
}: {
  path: DerivationPath;
  onSimulateRemoveEdge?: (edgeId: string) => void;
}) {
  return (
    <div className="path-chain">
      {path.steps.map((step, idx) => (
        <React.Fragment key={`${step.entity_id}-${idx}`}>
          <span
            className={`path-node ${step.is_privileged ? 'priv' : ''}`}
            title={`${step.node_type} (${step.kind})${step.system_name ? ' · ' + step.system_name : ''}`}
          >
            {step.label}
          </span>
          {step.edge_type && (
            <span
              className={`path-edge ${
                step.edge_type === 'IMPERSONATES' || step.edge_type === 'CAN_DELEGATE' ? 'esc' : ''
              }`}
            >
              —{step.edge_type}
              {step.access_level ? `(${step.access_level})` : ''}→
              {onSimulateRemoveEdge && step.edge_id && !step.edge_id.startsWith('corr:') && (
                <button
                  type="button"
                  className="btn btn-sm"
                  style={{ marginLeft: 4, padding: '1px 6px', fontSize: 10.5 }}
                  title="Simulate removing this edge in What-If Simulator"
                  onClick={() => onSimulateRemoveEdge(step.edge_id!)}
                >
                  What-If Cut
                </button>
              )}
            </span>
          )}
        </React.Fragment>
      ))}
    </div>
  );
}

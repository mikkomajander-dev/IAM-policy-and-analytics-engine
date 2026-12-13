import React from 'react';
import { Pin, PinOff } from 'lucide-react';

export interface ChartDatum {
  label: string;
  value: number;
  secondary?: number;
  color?: string;
  filter_value?: string;
  hint?: string;
}

export interface ChartSpec {
  id: string;
  title: string;
  subtitle?: string;
  chart_type: 'bar' | 'horizontal_bar' | 'stacked_bar' | string;
  filter_dimension?: string | null;
  value_suffix?: string;
  data: ChartDatum[];
}

interface ChartCardProps {
  chart: ChartSpec;
  activeFilterValue?: string | null;
  onSelectDatum?: (datum: ChartDatum, dimension: string | null | undefined) => void;
  onPinToggle?: (chart: ChartSpec) => void;
  isPinned?: boolean;
  primaryLegend?: string;
  secondaryLegend?: string;
}

export const ChartCard: React.FC<ChartCardProps> = ({
  chart,
  activeFilterValue,
  onSelectDatum,
  onPinToggle,
  isPinned,
  primaryLegend = 'Policy Violations',
  secondaryLegend = 'Anomalies',
}) => {
  const data = chart.data || [];
  const maxVal = Math.max(
    1,
    ...data.map((d) =>
      chart.chart_type === 'stacked_bar' ? (d.value || 0) + (d.secondary || 0) : d.value || 0
    )
  );
  const clickable = Boolean(onSelectDatum && chart.filter_dimension);

  return (
    <div className="panel chart-card">
      <div className="panel-header" style={{ marginBottom: 10 }}>
        <div>
          <h3 className="panel-title">{chart.title}</h3>
          {chart.subtitle && (
            <div style={{ fontSize: 12, color: '#64748b', marginTop: 2 }}>{chart.subtitle}</div>
          )}
        </div>
        {onPinToggle && (
          <button
            type="button"
            className="btn btn-sm"
            title={isPinned ? 'Unpin from Statistical Dashboard' : 'Pin chart to Statistical Dashboard'}
            onClick={() => onPinToggle(chart)}
          >
            {isPinned ? <PinOff size={12} /> : <Pin size={12} />}
            {isPinned ? 'Pinned' : 'Pin'}
          </button>
        )}
      </div>

      {data.length === 0 ? (
        <div style={{ color: '#64748b', fontSize: 13, padding: '16px 0' }}>No data points in current scope.</div>
      ) : chart.chart_type === 'bar' ? (
        <div className="vbar-chart">
          {data.map((d, idx) => {
            const pct = Math.max(4, Math.round(((d.value || 0) / maxVal) * 100));
            const selected =
              activeFilterValue &&
              d.filter_value &&
              activeFilterValue.toLowerCase() === d.filter_value.toLowerCase();
            return (
              <button
                key={`${d.label}-${idx}`}
                type="button"
                className={`vbar-col ${clickable ? 'clickable' : ''} ${selected ? 'selected' : ''}`}
                disabled={!clickable}
                onClick={() => clickable && onSelectDatum?.(d, chart.filter_dimension)}
                title={d.hint || `${d.label}: ${d.value}`}
              >
                <span className="vbar-val mono">{d.value}</span>
                <div className="vbar-track">
                  <div
                    className="vbar-fill"
                    style={{
                      height: `${pct}%`,
                      background: d.color || '#0f4c81',
                    }}
                  />
                </div>
                <span className="vbar-label">{d.label}</span>
              </button>
            );
          })}
        </div>
      ) : chart.chart_type === 'stacked_bar' ? (
        <div>
          <div className="row-inline" style={{ fontSize: 11.5, color: '#475569', marginBottom: 10 }}>
            <span className="legend-dot" style={{ background: '#0f4c81' }} /> {primaryLegend}
            <span className="legend-dot" style={{ background: '#94a3b8', marginLeft: 10 }} /> {secondaryLegend}
          </div>
          <div className="hbar-list">
            {data.map((d, idx) => {
              const total = (d.value || 0) + (d.secondary || 0);
              const p1 = Math.round(((d.value || 0) / maxVal) * 100);
              const p2 = Math.round(((d.secondary || 0) / maxVal) * 100);
              const selected =
                activeFilterValue &&
                d.filter_value &&
                activeFilterValue.toLowerCase() === d.filter_value.toLowerCase();
              return (
                <button
                  key={`${d.label}-${idx}`}
                  type="button"
                  className={`hbar-row ${clickable ? 'clickable' : ''} ${selected ? 'selected' : ''}`}
                  disabled={!clickable}
                  onClick={() => clickable && onSelectDatum?.(d, chart.filter_dimension)}
                >
                  <div className="space-between" style={{ marginBottom: 4 }}>
                    <span className="hbar-label">{d.label}</span>
                    <span className="mono" style={{ fontSize: 11.5, color: '#475569' }}>
                      {total} ({d.value} / {d.secondary || 0})
                    </span>
                  </div>
                  <div className="hbar-track">
                    <div
                      className="hbar-seg"
                      style={{ width: `${p1}%`, background: d.color || '#0f4c81' }}
                    />
                    <div
                      className="hbar-seg"
                      style={{ width: `${p2}%`, background: '#94a3b8' }}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      ) : (
        <div className="hbar-list">
          {data.map((d, idx) => {
            const pct = Math.max(d.value > 0 ? 3 : 0, Math.round(((d.value || 0) / maxVal) * 100));
            const selected =
              activeFilterValue &&
              d.filter_value &&
              activeFilterValue.toLowerCase() === d.filter_value.toLowerCase();
            return (
              <button
                key={`${d.label}-${idx}`}
                type="button"
                className={`hbar-row ${clickable ? 'clickable' : ''} ${selected ? 'selected' : ''}`}
                disabled={!clickable}
                onClick={() => clickable && onSelectDatum?.(d, chart.filter_dimension)}
              >
                <div className="space-between" style={{ marginBottom: 4 }}>
                  <span className="hbar-label">{d.label}</span>
                  <span className="mono" style={{ fontSize: 11.5, color: '#475569' }}>
                    <strong>
                      {d.value}
                      {chart.value_suffix || ''}
                    </strong>
                    {d.hint ? ` · ${d.hint}` : ''}
                  </span>
                </div>
                <div className="hbar-track">
                  <div
                    className="hbar-seg"
                    style={{ width: `${pct}%`, background: d.color || '#0f4c81' }}
                  />
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
};

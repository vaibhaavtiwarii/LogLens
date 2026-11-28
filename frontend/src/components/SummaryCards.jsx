import { FileText, AlertTriangle, Users, Clock } from 'lucide-react';

function formatTimeRange(timeRange) {
  if (!timeRange?.start || !timeRange?.end) return 'N/A';
  const fmt = (iso) => {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString('en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZone: 'UTC',
    });
  };
  return `${fmt(timeRange.start)} — ${fmt(timeRange.end)} UTC`;
}

export default function SummaryCards({ summary }) {
  const cards = [
    {
      label: 'Total Log Lines',
      value: (summary?.total_lines ?? 0).toLocaleString(),
      icon: FileText,
      color: '#00d4ff',
      bg: 'rgba(0, 212, 255, 0.14)',
    },
    {
      label: 'Threats Detected',
      value: (summary?.total_threats ?? 0).toLocaleString(),
      icon: AlertTriangle,
      color: '#ef4444',
      bg: 'rgba(239, 68, 68, 0.16)',
    },
    {
      label: 'Unique Attackers',
      value: (summary?.unique_attackers ?? 0).toLocaleString(),
      icon: Users,
      color: '#f59e0b',
      bg: 'rgba(245, 158, 11, 0.16)',
    },
    {
      label: 'Time Range',
      value: formatTimeRange(summary?.time_range),
      icon: Clock,
      color: '#22c55e',
      bg: 'rgba(34, 197, 94, 0.14)',
      smallText: true,
    },
  ];

  return (
    <div className="summary-grid">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div className="card summary-card" key={card.label}>
            <div>
              <div className="summary-label">{card.label}</div>
              <div
                className={`summary-value ${card.smallText ? 'small-text' : ''}`}
                style={card.label === 'Threats Detected' ? { color: '#f87171' } : undefined}
              >
                {card.value}
              </div>
            </div>
            <div
              className="summary-icon"
              style={{ background: card.bg, color: card.color }}
            >
              <Icon size={20} />
            </div>
          </div>
        );
      })}
    </div>
  );
}

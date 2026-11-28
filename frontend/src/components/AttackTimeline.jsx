import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { Activity } from 'lucide-react';

const TYPE_COLORS = {
  sql_injection: '#ef4444',
  xss: '#f97316',
  directory_traversal: '#a855f7',
  brute_force: '#eab308',
  scanner: '#00d4ff',
  command_injection: '#ec4899',
};

function formatHour(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const h = d.getUTCHours();
  if (h === 0) return '12 AM';
  if (h === 12) return '12 PM';
  return h < 12 ? `${h} AM` : `${h - 12} PM`;
}

function formatTypeLabel(type) {
  return type
    .split('_')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

export default function AttackTimeline({ timeline = [] }) {
  const allTypes = Array.from(
    new Set(timeline.flatMap((pt) => Object.keys(pt.types || {})))
  );

  const chartData = timeline.map((pt) => {
    const row = {
      hourLabel: formatHour(pt.hour),
      total: pt.count,
    };
    allTypes.forEach((t) => {
      row[t] = pt.types?.[t] || 0;
    });
    return row;
  });

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title">
            <Activity size={18} color="#00d4ff" />
            Attack Timeline
          </div>
          <div className="card-subtitle">Attacks per hour grouped by threat type</div>
        </div>
      </div>

      <div style={{ width: '100%', height: 290 }}>
        <ResponsiveContainer>
          <AreaChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
            <defs>
              {allTypes.map((t) => {
                const color = TYPE_COLORS[t] || '#38bdf8';
                return (
                  <linearGradient key={t} id={`grad-${t}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={color} stopOpacity={0.5} />
                    <stop offset="95%" stopColor={color} stopOpacity={0.04} />
                  </linearGradient>
                );
              })}
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis dataKey="hourLabel" stroke="#94a3b8" fontSize={12} />
            <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
            <Tooltip
              contentStyle={{
                backgroundColor: '#0f172a',
                border: '1px solid #1e293b',
                borderRadius: '8px',
                color: '#e2e8f0',
                fontSize: '0.82rem',
              }}
            />
            <Legend
              formatter={(value) => formatTypeLabel(value)}
              wrapperStyle={{ fontSize: '0.78rem', color: '#cbd5e1' }}
            />
            {allTypes.map((t) => {
              const color = TYPE_COLORS[t] || '#38bdf8';
              return (
                <Area
                  key={t}
                  type="monotone"
                  dataKey={t}
                  name={t}
                  stackId="1"
                  stroke={color}
                  strokeWidth={2}
                  fill={`url(#grad-${t})`}
                />
              );
            })}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { Activity } from 'lucide-react';

const TYPE_COLORS = {
  sql_injection: '#dc2626',
  xss: '#ea580c',
  directory_traversal: '#9333ea',
  brute_force: '#d97706',
  scanner: '#0284c7',
  command_injection: '#db2777',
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
            <Activity size={18} color="#222222" />
            Attacks per Hour
          </div>
          <div className="card-subtitle">Attack timeline grouped by threat category</div>
        </div>
      </div>

      <div style={{ width: '100%', height: 290 }}>
        <ResponsiveContainer>
          <LineChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#e5e5e5" />
            <XAxis dataKey="hourLabel" stroke="#666666" fontSize={12} />
            <YAxis stroke="#666666" fontSize={12} allowDecimals={false} />
            <Tooltip
              contentStyle={{
                backgroundColor: '#ffffff',
                border: '1px solid #222222',
                borderRadius: '6px',
                color: '#222222',
                fontSize: '0.82rem',
              }}
            />
            <Legend
              formatter={(value) => formatTypeLabel(value)}
              wrapperStyle={{ fontSize: '0.78rem', color: '#444444' }}
            />
            <Line
              type="monotone"
              dataKey="total"
              name="total_attacks"
              stroke="#222222"
              strokeWidth={2.5}
              dot={{ r: 3 }}
              activeDot={{ r: 5 }}
            />
            {allTypes.map((t) => {
              const color = TYPE_COLORS[t] || '#2563eb';
              return (
                <Line
                  key={t}
                  type="monotone"
                  dataKey={t}
                  name={t}
                  stroke={color}
                  strokeWidth={2}
                  dot={{ r: 2.5 }}
                  activeDot={{ r: 4 }}
                />
              );
            })}
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

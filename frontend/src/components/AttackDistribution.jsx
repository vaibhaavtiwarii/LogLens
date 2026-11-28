import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip, Legend } from 'recharts';
import { PieChart as PieIcon } from 'lucide-react';

const TYPE_COLORS = {
  sql_injection: '#ef4444',
  xss: '#f97316',
  directory_traversal: '#a855f7',
  brute_force: '#eab308',
  scanner: '#00d4ff',
  command_injection: '#ec4899',
};

function formatTypeLabel(type) {
  return type
    .split('_')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

export default function AttackDistribution({ distribution = [], totalThreats = 0 }) {
  const data = distribution.map((item) => ({
    ...item,
    label: formatTypeLabel(item.type),
    color: TYPE_COLORS[item.type] || '#38bdf8',
  }));

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title">
            <PieIcon size={18} color="#00d4ff" />
            Attack Distribution
          </div>
          <div className="card-subtitle">Breakdown by attack signature</div>
        </div>
      </div>

      <div style={{ position: 'relative', width: '100%', height: 290 }}>
        <ResponsiveContainer>
          <PieChart>
            <Pie
              data={data}
              dataKey="count"
              nameKey="label"
              cx="50%"
              cy="45%"
              innerRadius={58}
              outerRadius={88}
              paddingAngle={3}
              stroke="none"
            >
              {data.map((entry) => (
                <Cell key={entry.type} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip
              formatter={(value, name, props) => [
                `${value} (${props.payload.percentage}%)`,
                name,
              ]}
              contentStyle={{
                backgroundColor: '#0f172a',
                border: '1px solid #1e293b',
                borderRadius: '8px',
                color: '#e2e8f0',
                fontSize: '0.82rem',
              }}
            />
            <Legend wrapperStyle={{ fontSize: '0.76rem', color: '#cbd5e1' }} />
          </PieChart>
        </ResponsiveContainer>

        <div
          style={{
            position: 'absolute',
            top: '45%',
            left: '50%',
            transform: 'translate(-50%, -50%)',
            textAlign: 'center',
            pointerEvents: 'none',
          }}
        >
          <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#f8fafc' }}>
            {totalThreats}
          </div>
          <div style={{ fontSize: '0.7rem', color: '#94a3b8' }}>Threats</div>
        </div>
      </div>
    </div>
  );
}

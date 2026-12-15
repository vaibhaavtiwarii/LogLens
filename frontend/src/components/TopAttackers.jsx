import { ShieldAlert } from 'lucide-react';

function countryToFlag(code) {
  if (!code || code.length !== 2) return '🌐';
  const upper = code.toUpperCase();
  return String.fromCodePoint(
    ...[...upper].map((c) => 127397 + c.charCodeAt(0))
  );
}

export default function TopAttackers({ attackers = [] }) {
  const top10 = attackers.slice(0, 10);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title">
            <ShieldAlert size={18} color="#dc2626" />
            Top Attackers
          </div>
          <div className="card-subtitle">Most active malicious IP addresses</div>
        </div>
      </div>

      <div className="table-scroll" style={{ maxHeight: 320, overflowY: 'auto' }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>#</th>
              <th>IP Address</th>
              <th>Country</th>
              <th>Hits</th>
              <th>Attack Types</th>
              <th>Severity</th>
            </tr>
          </thead>
          <tbody>
            {top10.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', color: '#64748b' }}>
                  No attackers detected.
                </td>
              </tr>
            ) : (
              top10.map((attacker, idx) => (
                <tr key={attacker.ip}>
                  <td>{idx + 1}</td>
                  <td className="mono">{attacker.ip}</td>
                  <td>
                    <span title={attacker.country}>
                      {countryToFlag(attacker.country)} {attacker.country}
                    </span>
                  </td>
                  <td style={{ fontWeight: 700, color: '#0f172a' }}>
                    {attacker.count}
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                      {(attacker.types || []).map((t) => (
                        <span key={t} className="badge badge-type">
                          {t.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    <span className={`badge badge-${attacker.severity || 'medium'}`}>
                      {attacker.severity || 'medium'}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

import { useState, useMemo } from 'react';
import { ListFilter, ArrowUpDown, ChevronLeft, ChevronRight } from 'lucide-react';

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const PAGE_SIZE = 20;

export default function ThreatTable({ threats = [] }) {
  const [typeFilter, setTypeFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [sortBy, setSortBy] = useState('timestamp');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(1);

  const uniqueTypes = useMemo(
    () => Array.from(new Set(threats.map((t) => t.type))).sort(),
    [threats]
  );

  const filtered = useMemo(() => {
    return threats.filter((t) => {
      if (typeFilter !== 'all' && t.type !== typeFilter) return false;
      if (severityFilter !== 'all' && t.severity !== severityFilter) return false;
      return true;
    });
  }, [threats, typeFilter, severityFilter]);

  const sorted = useMemo(() => {
    const copy = [...filtered];
    copy.sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'timestamp') {
        cmp = (a.timestamp || '').localeCompare(b.timestamp || '');
      } else if (sortBy === 'severity') {
        cmp = (SEVERITY_RANK[a.severity] || 0) - (SEVERITY_RANK[b.severity] || 0);
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return copy;
  }, [filtered, sortBy, sortDir]);

  const totalPages = Math.max(1, Math.ceil(sorted.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const pageItems = sorted.slice(
    (currentPage - 1) * PAGE_SIZE,
    currentPage * PAGE_SIZE
  );

  const toggleSort = (column) => {
    if (sortBy === column) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(column);
      setSortDir('desc');
    }
    setPage(1);
  };

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title">
            <ListFilter size={18} color="#222222" />
            Threat Details ({filtered.length})
          </div>
          <div className="card-subtitle">
            Every flagged log entry with matched signature &amp; GeoIP metadata
          </div>
        </div>
      </div>

      <div className="filter-bar">
        <div className="filter-pills">
          <button
            type="button"
            className={`pill-btn ${typeFilter === 'all' ? 'active' : ''}`}
            onClick={() => {
              setTypeFilter('all');
              setPage(1);
            }}
          >
            All Types
          </button>
          {uniqueTypes.map((t) => (
            <button
              key={t}
              type="button"
              className={`pill-btn ${typeFilter === t ? 'active' : ''}`}
              onClick={() => {
                setTypeFilter(t);
                setPage(1);
              }}
            >
              {t.replace(/_/g, ' ')}
            </button>
          ))}
        </div>

        <div className="filter-pills">
          {['all', 'critical', 'high', 'medium', 'low'].map((sev) => (
            <button
              key={sev}
              type="button"
              className={`pill-btn ${severityFilter === sev ? 'active' : ''}`}
              onClick={() => {
                setSeverityFilter(sev);
                setPage(1);
              }}
            >
              {sev === 'all' ? 'All Severities' : sev}
            </button>
          ))}
        </div>
      </div>

      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>#</th>
              <th className="sortable" onClick={() => toggleSort('timestamp')}>
                Timestamp <ArrowUpDown size={12} style={{ verticalAlign: 'middle' }} />
              </th>
              <th>IP</th>
              <th>Method</th>
              <th>Path</th>
              <th>Type</th>
              <th className="sortable" onClick={() => toggleSort('severity')}>
                Severity <ArrowUpDown size={12} style={{ verticalAlign: 'middle' }} />
              </th>
              <th>Country</th>
            </tr>
          </thead>
          <tbody>
            {pageItems.length === 0 ? (
              <tr>
                <td colSpan={8} style={{ textAlign: 'center', color: '#64748b' }}>
                  No threats match the selected filters.
                </td>
              </tr>
            ) : (
              pageItems.map((t, idx) => (
                <tr key={`${t.line_number}-${t.type}-${idx}`}>
                  <td className="mono">{t.line_number}</td>
                  <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                    {t.timestamp?.replace('T', ' ').slice(0, 19)}
                  </td>
                  <td className="mono">{t.ip}</td>
                  <td>
                    <span className="badge badge-type">{t.method}</span>
                  </td>
                  <td className="mono path-cell" title={t.path}>
                    {t.path}
                  </td>
                  <td>
                    <span className="badge badge-type">
                      {t.type?.replace(/_/g, ' ')}
                    </span>
                  </td>
                  <td>
                    <span className={`badge badge-${t.severity || 'medium'}`}>
                      {t.severity}
                    </span>
                  </td>
                  <td>{t.country || 'Unknown'}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="pagination">
        <span>
          Page {currentPage} of {totalPages} ({sorted.length} results)
        </span>
        <div className="pagination-controls">
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: '6px 10px' }}
            disabled={currentPage <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
          >
            <ChevronLeft size={15} />
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: '6px 10px' }}
            disabled={currentPage >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
          >
            <ChevronRight size={15} />
          </button>
        </div>
      </div>
    </div>
  );
}

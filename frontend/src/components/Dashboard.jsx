import SummaryCards from './SummaryCards';
import AttackTimeline from './AttackTimeline';
import AttackDistribution from './AttackDistribution';
import GeoMap from './GeoMap';
import TopAttackers from './TopAttackers';
import ThreatTable from './ThreatTable';
import ExportButton from './ExportButton';
import { exportReport } from '../services/api';

export default function Dashboard({ report, jobId }) {
  return (
    <div className="dashboard">
      <div className="dashboard-toolbar" id="summary">
        <div className="dashboard-heading">
          <h2>Security Analysis Report</h2>
          <p>
            Job ID: <span className="mono">{jobId}</span>
          </p>
        </div>
        <ExportButton jobId={jobId} />
      </div>

      <SummaryCards summary={report.summary} />

      <div className="row-charts" id="timeline">
        <AttackTimeline timeline={report.timeline} />
        <AttackDistribution
          distribution={report.attack_distribution}
          totalThreats={report.summary?.total_threats ?? 0}
        />
      </div>

      <div className="row-middle" id="geo">
        <GeoMap geoData={report.geo_data} />
        <TopAttackers attackers={report.top_attackers} />
      </div>

      <div id="threats">
        <ThreatTable threats={report.threats} />
      </div>

      <nav className="floating-dock" aria-label="Report sections">
        <span className="dock-brand">LL.</span>
        <a className="dock-link" href="#summary">Summary</a>
        <a className="dock-link" href="#timeline">Timeline</a>
        <a className="dock-link" href="#geo">Geo &amp; Attackers</a>
        <a className="dock-link" href="#threats">Threat Log</a>
        <button
          type="button"
          className="dock-cta"
          onClick={() => exportReport(jobId)}
        >
          Export CSV
        </button>
      </nav>
    </div>
  );
}

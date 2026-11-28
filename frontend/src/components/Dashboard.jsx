import SummaryCards from './SummaryCards';
import AttackTimeline from './AttackTimeline';
import AttackDistribution from './AttackDistribution';
import GeoMap from './GeoMap';
import TopAttackers from './TopAttackers';
import ThreatTable from './ThreatTable';
import ExportButton from './ExportButton';

export default function Dashboard({ report, jobId }) {
  return (
    <div className="dashboard">
      <div className="dashboard-toolbar">
        <div className="dashboard-heading">
          <h2>Security Analysis Report</h2>
          <p>
            Job ID: <span className="mono">{jobId}</span>
          </p>
        </div>
        <ExportButton jobId={jobId} />
      </div>

      <SummaryCards summary={report.summary} />

      <div className="row-charts">
        <AttackTimeline timeline={report.timeline} />
        <AttackDistribution
          distribution={report.attack_distribution}
          totalThreats={report.summary?.total_threats ?? 0}
        />
      </div>

      <div className="row-middle">
        <GeoMap geoData={report.geo_data} />
        <TopAttackers attackers={report.top_attackers} />
      </div>

      <ThreatTable threats={report.threats} />
    </div>
  );
}

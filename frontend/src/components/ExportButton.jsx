import { Download } from 'lucide-react';
import { exportReport } from '../services/api';

export default function ExportButton({ jobId }) {
  return (
    <button
      type="button"
      className="btn btn-secondary"
      onClick={() => exportReport(jobId)}
      disabled={!jobId}
    >
      <Download size={16} />
      Export Report (CSV)
    </button>
  );
}

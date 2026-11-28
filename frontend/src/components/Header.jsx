import { Shield, RotateCcw } from 'lucide-react';

export default function Header({ showNewAnalysis, onNewAnalysis }) {
  return (
    <header className="app-header">
      <div className="header-inner">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <div className="brand-title">LogLens</div>
            <div className="brand-tagline">Security Log Analysis</div>
          </div>
        </div>

        <div className="header-actions">
          {showNewAnalysis && (
            <button type="button" className="btn btn-secondary" onClick={onNewAnalysis}>
              <RotateCcw size={16} />
              New Analysis
            </button>
          )}
        </div>
      </div>
    </header>
  );
}

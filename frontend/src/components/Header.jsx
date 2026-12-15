import { RotateCcw } from 'lucide-react';

export default function Header({ showNewAnalysis, onNewAnalysis, onLoadDemo, isSubmitting }) {
  return (
    <header className="app-header">
      <div className="header-inner">
        <div className="brand-group">
          <div className="brand">
            <span className="brand-wordmark">LogLens.</span>
          </div>
          <nav className="brand-nav" aria-label="Capabilities">
            <span className="brand-nav-item">CLF Parser</span>
            <span className="brand-nav-item">
              Threat Engine <span className="nav-pill-tag">20+ Rules</span>
            </span>
            <span className="brand-nav-item">GeoIP</span>
            <span className="brand-nav-item">Async Queue</span>
          </nav>
        </div>

        <div className="header-actions">
          {showNewAnalysis ? (
            <button type="button" className="btn btn-secondary" onClick={onNewAnalysis}>
              <RotateCcw size={15} />
              New Analysis
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              onClick={onLoadDemo}
              disabled={isSubmitting}
            >
              Load Demo Log
            </button>
          )}
        </div>
      </div>
    </header>
  );
}

import { useState, useEffect, useRef } from 'react';
import './App.css';
import Header from './components/Header';
import FileUpload from './components/FileUpload';
import Dashboard from './components/Dashboard';
import { uploadLog, loadDemo, getJobStatus, getReport } from './services/api';

export default function App() {
  const [view, setView] = useState('upload'); // 'upload' | 'loading' | 'dashboard'
  const [jobId, setJobId] = useState(null);
  const [progress, setProgress] = useState(0);
  const [statusText, setStatusText] = useState('Queued for analysis...');
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const pollRef = useRef(null);

  const stopPolling = () => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  };

  useEffect(() => {
    return () => stopPolling();
  }, []);

  const startJobPolling = (id) => {
    setJobId(id);
    setProgress(5);
    setStatusText('Queued for analysis...');
    setError(null);
    setView('loading');

    stopPolling();
    pollRef.current = setInterval(async () => {
      try {
        const job = await getJobStatus(id);
        setProgress(job.progress ?? 0);

        if (job.progress < 50) {
          setStatusText('Streaming & parsing log lines...');
        } else if (job.progress < 80) {
          setStatusText('Running threat signature & brute-force detection...');
        } else {
          setStatusText('Aggregating dashboard analytics...');
        }

        if (job.status === 'completed') {
          stopPolling();
          const fullReport = await getReport(id);
          setReport(fullReport);
          setView('dashboard');
        } else if (job.status === 'failed') {
          stopPolling();
          setError('Log analysis job failed. Please check the file format.');
          setView('upload');
        }
      } catch (err) {
        stopPolling();
        setError(err.message || 'Failed to poll job status.');
        setView('upload');
      }
    }, 1500);
  };

  const handleUpload = async (file) => {
    try {
      setIsSubmitting(true);
      setUploadProgress(0);
      setError(null);
      const data = await uploadLog(file, (pct) => setUploadProgress(pct));
      startJobPolling(data.job_id);
    } catch (err) {
      setError(err.message || 'File upload failed.');
    } finally {
      setIsSubmitting(false);
      setUploadProgress(0);
    }
  };

  const handleLoadDemo = async () => {
    try {
      setIsSubmitting(true);
      setError(null);
      const data = await loadDemo();
      startJobPolling(data.job_id);
    } catch (err) {
      setError(err.message || 'Failed to load demo log.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleReset = () => {
    stopPolling();
    setJobId(null);
    setReport(null);
    setProgress(0);
    setError(null);
    setView('upload');
  };

  return (
    <div className="app-shell">
      <Header
        showNewAnalysis={view === 'dashboard'}
        onNewAnalysis={handleReset}
        onLoadDemo={handleLoadDemo}
        isSubmitting={isSubmitting}
      />

      <main className="app-main">
        {view === 'upload' && (
          <FileUpload
            onUpload={handleUpload}
            onLoadDemo={handleLoadDemo}
            error={error}
            isSubmitting={isSubmitting}
            uploadProgress={uploadProgress}
          />
        )}

        {view === 'loading' && (
          <div className="card loading-card">
            <div className="spinner" />
            <h2>Analyzing Server Logs</h2>
            <p className="card-subtitle" style={{ marginTop: 6 }}>
              {statusText}
            </p>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${progress}%` }} />
            </div>
            <div className="mono" style={{ color: '#222222', fontWeight: 600 }}>
              {progress}% — Job ID: {jobId}
            </div>
          </div>
        )}

        {view === 'dashboard' && report && (
          <Dashboard report={report} jobId={jobId} />
        )}
      </main>
    </div>
  );
}

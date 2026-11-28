import { useState, useCallback } from 'react';
import { useDropzone } from 'react-dropzone';
import { Upload, FileText, Play, Sparkles, AlertCircle } from 'lucide-react';

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export default function FileUpload({ onUpload, onLoadDemo, error, isSubmitting }) {
  const [selectedFile, setSelectedFile] = useState(null);

  const onDrop = useCallback((acceptedFiles) => {
    if (acceptedFiles && acceptedFiles.length > 0) {
      setSelectedFile(acceptedFiles[0]);
    }
  }, []);

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    multiple: false,
    accept: {
      'text/plain': ['.log', '.txt'],
    },
  });

  const handleAnalyze = () => {
    if (selectedFile && !isSubmitting) {
      onUpload(selectedFile);
    }
  };

  return (
    <div className="upload-wrapper">
      <div className="upload-hero">
        <h1>SIEM-Lite Server Log Analyzer</h1>
        <p>
          Upload an Apache or Nginx Common Log Format file to detect SQL injection,
          XSS, directory traversal, command injection, and brute force attacks.
        </p>
      </div>

      <div className="card upload-card">
        <div
          {...getRootProps()}
          className={`dropzone ${isDragActive ? 'active' : ''}`}
        >
          <input {...getInputProps()} />
          <div className="dropzone-icon">
            <Upload size={26} />
          </div>
          <div className="dropzone-title">
            {isDragActive
              ? 'Drop your server log file here'
              : 'Drag & drop a .log file here, or click to browse'}
          </div>
          <div className="dropzone-hint">
            Supports Apache / Nginx Common &amp; Combined Log Format (.log, .txt)
          </div>
        </div>

        {selectedFile && (
          <div className="selected-file">
            <div className="selected-file-meta">
              <FileText size={18} color="#00d4ff" />
              <span className="selected-file-name">{selectedFile.name}</span>
            </div>
            <span className="selected-file-size">{formatBytes(selectedFile.size)}</span>
          </div>
        )}

        {error && (
          <div className="error-banner">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        <div className="upload-actions">
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleAnalyze}
            disabled={!selectedFile || isSubmitting}
          >
            <Play size={16} />
            Analyze Log
          </button>

          <div className="divider-or">or try sample data</div>

          <button
            type="button"
            className="btn btn-demo"
            onClick={onLoadDemo}
            disabled={isSubmitting}
          >
            <Sparkles size={17} />
            Load Demo Log
          </button>
        </div>
      </div>
    </div>
  );
}

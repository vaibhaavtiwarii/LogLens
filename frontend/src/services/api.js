const API_BASE = '/api';

async function handleResponse(res) {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed with status ${res.status}`);
  }
  return data;
}

export const uploadLog = async (file) => {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch(`${API_BASE}/upload`, {
    method: 'POST',
    body: formData,
  });
  return handleResponse(res);
};

export const loadDemo = async () => {
  const res = await fetch(`${API_BASE}/demo`, {
    method: 'POST',
  });
  return handleResponse(res);
};

export const getJobStatus = async (jobId) => {
  const res = await fetch(`${API_BASE}/jobs/${encodeURIComponent(jobId)}`);
  return handleResponse(res);
};

export const getReport = async (jobId) => {
  const res = await fetch(`${API_BASE}/jobs/${encodeURIComponent(jobId)}/report`);
  return handleResponse(res);
};

export const exportReport = (jobId) => {
  window.location.href = `${API_BASE}/export/${encodeURIComponent(jobId)}`;
};

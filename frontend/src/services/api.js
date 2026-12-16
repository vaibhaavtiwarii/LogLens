const API_BASE = '/api';
const CHUNK_THRESHOLD_BYTES = 10 * 1024 * 1024; // 10 MB
const CHUNK_SIZE_BYTES = 5 * 1024 * 1024; // 5 MB per chunk

async function handleResponse(res) {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed with status ${res.status}`);
  }
  return data;
}

async function compressChunk(blob) {
  if (typeof CompressionStream === 'undefined') {
    return { body: blob, encoding: null };
  }
  const stream = blob.stream().pipeThrough(new CompressionStream('gzip'));
  const buffer = await new Response(stream).arrayBuffer();
  return { body: buffer, encoding: 'gzip' };
}

export const uploadLog = async (file, onUploadProgress) => {
  if (file.size <= CHUNK_THRESHOLD_BYTES) {
    const formData = new FormData();
    formData.append('file', file);

    const res = await fetch(`${API_BASE}/upload`, {
      method: 'POST',
      body: formData,
    });
    if (onUploadProgress) onUploadProgress(100);
    return handleResponse(res);
  }

  // Chunked upload for large files (> 10 MB)
  const initRes = await fetch(`${API_BASE}/upload/init`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ filename: file.name }),
  });
  const { upload_id } = await handleResponse(initRes);

  let offset = 0;
  while (offset < file.size) {
    const end = Math.min(offset + CHUNK_SIZE_BYTES, file.size);
    const chunkBlob = file.slice(offset, end);
    const { body, encoding } = await compressChunk(chunkBlob);

    const headers = {
      'Content-Type': 'application/octet-stream',
      'X-Upload-Id': upload_id,
    };
    if (encoding) {
      headers['X-Chunk-Encoding'] = encoding;
    }

    const chunkRes = await fetch(`${API_BASE}/upload/chunk`, {
      method: 'POST',
      headers,
      body,
    });
    await handleResponse(chunkRes);

    offset = end;
    if (onUploadProgress) {
      onUploadProgress(Math.round((offset / file.size) * 100));
    }
  }

  const completeRes = await fetch(`${API_BASE}/upload/complete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ upload_id }),
  });
  return handleResponse(completeRes);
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

"""
LogLens — Flask Application
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Main entry-point for the LogLens SIEM-lite backend.  Exposes a REST API
consumed by the React frontend for uploading log files, triggering demo
analysis, polling job status, fetching reports, and exporting CSV.

Run with:
    python app.py          # development server on port 5000
"""

import csv
import gzip
import io
import os
import shutil
import uuid

from flask import Flask, jsonify, request, Response, send_from_directory
from flask_cors import CORS
from werkzeug.utils import secure_filename

import config
from jobs.queue import submit_job, get_job

# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

_FRONTEND_DIST = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "frontend", "dist")
)

app = Flask(
    __name__,
    static_folder=_FRONTEND_DIST if os.path.isdir(_FRONTEND_DIST) else None,
    static_url_path="",
)
_allowed_origins = os.environ.get(
    "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
).split(",")
CORS(app, origins=_allowed_origins)

app.config["UPLOAD_FOLDER"] = config.UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH

# Path to the built-in demo log
_DEMO_LOG_PATH = os.path.join(os.path.dirname(__file__), "sample_logs", "demo.log")

# Active chunked uploads: upload_id -> {"path": str, "bytes": int}
_CHUNK_UPLOADS: dict[str, dict] = {}


def _allowed_file(filename: str) -> bool:
    """Return True when *filename* has an allowed extension."""
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in config.ALLOWED_EXTENSIONS
    )


def _is_valid_uuid(value: str) -> bool:
    """Return True when *value* is a valid UUID string."""
    try:
        uuid.UUID(value)
        return True
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_frontend(path: str):
    """Serve the built React frontend when frontend/dist is present."""
    if path.startswith("api/"):
        return jsonify({"error": "Resource not found"}), 404
    if os.path.isdir(_FRONTEND_DIST):
        target = os.path.join(_FRONTEND_DIST, path)
        if path and os.path.isfile(target):
            return send_from_directory(_FRONTEND_DIST, path)
        index_path = os.path.join(_FRONTEND_DIST, "index.html")
        if os.path.isfile(index_path):
            return send_from_directory(_FRONTEND_DIST, "index.html")
    return jsonify({"status": "LogLens API running"}), 200


@app.route("/api/upload", methods=["POST"])
def upload_file():
    """Accept a multipart .log file upload and start async processing.

    Returns ``{"job_id": "<uuid>"}`` on success.
    """
    try:
        if "file" not in request.files:
            return jsonify({"error": "No file part in the request"}), 400

        file = request.files["file"]
        if file.filename == "" or file.filename is None:
            return jsonify({"error": "No file selected"}), 400

        if not _allowed_file(file.filename):
            return jsonify({"error": "File type not allowed. Use .log or .txt"}), 400

        # Stream upload to disk in 1 MB chunks to handle up to 1 GB files efficiently
        clean_name = secure_filename(file.filename) or "upload.log"
        safe_name = f"{uuid.uuid4().hex}_{clean_name}"
        dest_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
        with open(dest_path, "wb") as out_fh:
            shutil.copyfileobj(file.stream, out_fh, length=1024 * 1024)

        job_id = submit_job(dest_path)
        return jsonify({"job_id": job_id}), 202

    except Exception:
        app.logger.exception("File upload failed")
        return jsonify({"error": "Upload failed. Please check the file and try again."}), 500


@app.route("/api/upload/init", methods=["POST"])
def upload_init():
    """Initialize a chunked upload session for large log files."""
    data = request.get_json(silent=True) or {}
    raw_name = data.get("filename", "")
    if not raw_name or not _allowed_file(raw_name):
        return jsonify({"error": "File type not allowed. Use .log or .txt"}), 400

    clean_name = secure_filename(raw_name) or "upload.log"
    upload_id = str(uuid.uuid4())
    dest_path = os.path.join(app.config["UPLOAD_FOLDER"], f"{upload_id}_{clean_name}")
    # Create empty file
    with open(dest_path, "wb"):
        pass

    _CHUNK_UPLOADS[upload_id] = {"path": dest_path, "bytes": 0}
    return jsonify({"upload_id": upload_id}), 201


@app.route("/api/upload/chunk", methods=["POST"])
def upload_chunk():
    """Append a binary chunk (<= 10 MB) to an active chunked upload."""
    upload_id = request.headers.get("X-Upload-Id") or request.form.get("upload_id", "")
    if not _is_valid_uuid(upload_id) or upload_id not in _CHUNK_UPLOADS:
        return jsonify({"error": "Invalid or expired upload ID"}), 400

    if "chunk" in request.files:
        data = request.files["chunk"].read()
    else:
        data = request.get_data()

    if not data:
        return jsonify({"error": "Missing chunk data"}), 400

    if request.headers.get("X-Chunk-Encoding") == "gzip":
        try:
            data = gzip.decompress(data)
        except OSError:
            return jsonify({"error": "Invalid gzip chunk"}), 400

    session = _CHUNK_UPLOADS[upload_id]
    new_size = session["bytes"] + len(data)
    if new_size > config.MAX_CONTENT_LENGTH:
        # Clean up oversized partial file
        _CHUNK_UPLOADS.pop(upload_id, None)
        if os.path.exists(session["path"]):
            os.remove(session["path"])
        return jsonify({"error": "File too large. Maximum size is 1 GB."}), 413

    with open(session["path"], "ab") as fh:
        fh.write(data)
    session["bytes"] = new_size
    return jsonify({"bytes_received": new_size}), 200


@app.route("/api/upload/complete", methods=["POST"])
def upload_complete():
    """Finalize a chunked upload and start the async analysis job."""
    data = request.get_json(silent=True) or {}
    upload_id = data.get("upload_id", "")
    if not _is_valid_uuid(upload_id) or upload_id not in _CHUNK_UPLOADS:
        return jsonify({"error": "Invalid or expired upload ID"}), 400

    session = _CHUNK_UPLOADS.pop(upload_id)
    job_id = submit_job(session["path"])
    return jsonify({"job_id": job_id}), 202


@app.route("/api/demo", methods=["POST"])
def run_demo():
    """Trigger analysis of the built-in demo.log file.

    Returns ``{"job_id": "<uuid>"}``.
    """
    try:
        if not os.path.exists(_DEMO_LOG_PATH):
            return jsonify({"error": "Demo log file not found"}), 500

        job_id = submit_job(_DEMO_LOG_PATH)
        return jsonify({"job_id": job_id}), 202

    except Exception:
        app.logger.exception("Demo analysis failed")
        return jsonify({"error": "Failed to start demo analysis."}), 500


@app.route("/api/jobs/<job_id>", methods=["GET"])
def job_status(job_id: str):
    """Poll the status and progress of a processing job."""
    if not _is_valid_uuid(job_id):
        return jsonify({"error": "Invalid job ID"}), 400
    job = get_job(job_id)
    if job is None:
        return jsonify({"error": "Job not found"}), 404

    return jsonify({
        "job_id": job["id"],
        "status": job["status"],
        "progress": job["progress"],
    })


@app.route("/api/jobs/<job_id>/report", methods=["GET"])
def job_report(job_id: str):
    """Return the full analysis report (only when status == completed)."""
    if not _is_valid_uuid(job_id):
        return jsonify({"error": "Invalid job ID"}), 400
    job = get_job(job_id)
    if job is None:
        return jsonify({"error": "Job not found"}), 404

    if job["status"] != "completed":
        return jsonify({
            "error": f"Report not ready. Current status: {job['status']}",
            "status": job["status"],
            "progress": job["progress"],
        }), 202

    return jsonify(job["result"])


@app.route("/api/export/<job_id>", methods=["GET"])
def export_csv(job_id: str):
    """Export detected threats as a downloadable CSV file."""
    if not _is_valid_uuid(job_id):
        return jsonify({"error": "Invalid job ID"}), 400
    job = get_job(job_id)
    if job is None:
        return jsonify({"error": "Job not found"}), 404

    if job["status"] != "completed":
        return jsonify({"error": "Report not ready yet"}), 202

    threats = job["result"].get("threats", [])

    # Build CSV in-memory with formula-injection neutralization
    def _sanitize_csv_cell(val):
        if isinstance(val, str) and val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
            return f"'{val}"
        return val

    output = io.StringIO()
    fieldnames = [
        "line_number", "ip", "timestamp", "method", "path",
        "status_code", "user_agent", "type", "severity",
        "matched_pattern", "country", "city", "latitude", "longitude",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for threat in threats:
        sanitized = {k: _sanitize_csv_cell(threat.get(k)) for k in fieldnames}
        writer.writerow(sanitized)

    csv_content = output.getvalue()
    output.close()

    return Response(
        csv_content,
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=loglens_threats_{job_id[:8]}.csv",
        },
    )


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

@app.after_request
def add_security_headers(response):
    """Attach baseline HTTP security headers to all API responses."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.errorhandler(413)
def too_large(_e):
    return jsonify({"error": "File too large. Maximum size is 1 GB."}), 413


@app.errorhandler(404)
def not_found(_e):
    return jsonify({"error": "Resource not found"}), 404


@app.errorhandler(500)
def server_error(_e):
    return jsonify({"error": "Internal server error"}), 500


# ---------------------------------------------------------------------------
# Entry-point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host=host, port=5000, debug=debug)

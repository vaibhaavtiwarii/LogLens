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
import io
import os
import uuid

from flask import Flask, jsonify, request, Response
from flask_cors import CORS
from werkzeug.utils import secure_filename

import config
from jobs.queue import submit_job, get_job

# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

app = Flask(__name__)
CORS(app)  # Allow all origins for development

app.config["UPLOAD_FOLDER"] = config.UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH

# Path to the built-in demo log
_DEMO_LOG_PATH = os.path.join(os.path.dirname(__file__), "sample_logs", "demo.log")


def _allowed_file(filename: str) -> bool:
    """Return True when *filename* has an allowed extension."""
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in config.ALLOWED_EXTENSIONS
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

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

        # Stream to a unique, sanitized temp file inside UPLOAD_FOLDER
        clean_name = secure_filename(file.filename) or "upload.log"
        safe_name = f"{uuid.uuid4().hex}_{clean_name}"
        dest_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
        file.save(dest_path)

        job_id = submit_job(dest_path)
        return jsonify({"job_id": job_id}), 202

    except Exception:
        app.logger.exception("File upload failed")
        return jsonify({"error": "Upload failed. Please check the file and try again."}), 500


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
    return jsonify({"error": "File too large. Maximum size is 500 MB."}), 413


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

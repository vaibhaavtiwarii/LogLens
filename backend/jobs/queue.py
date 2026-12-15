"""
LogLens — In-Memory Async Job Queue
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Manages background processing of uploaded log files using plain
``threading.Thread``.  No external message broker is required.

Each job progresses through: **queued → processing → completed | failed**
and exposes a ``progress`` integer (0–100) so the frontend can poll.
"""

import os
import threading
import traceback
import uuid
from datetime import datetime, timezone

import config
from parser.log_parser import stream_parse
from detection.threat_detector import detect_threats
from analysis.analyzer import build_report

# ---------------------------------------------------------------------------
# Job store (in-memory, thread-safe)
# ---------------------------------------------------------------------------

_jobs: dict[str, dict] = {}
_lock = threading.Lock()


def _new_job(file_path: str) -> dict:
    """Create a fresh job record."""
    return {
        "id": str(uuid.uuid4()),
        "status": "queued",
        "progress": 0,
        "result": None,
        "error": None,
        "file_path": file_path,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def get_job(job_id: str) -> dict | None:
    """Return a snapshot of the job record (or ``None``)."""
    with _lock:
        job = _jobs.get(job_id)
        if job is None:
            return None
        # Return a shallow copy so callers can't mutate the store
        return dict(job)


def submit_job(file_path: str) -> str:
    """Create a new job and kick off processing in a background thread.

    Returns the ``job_id``.
    """
    job = _new_job(file_path)
    job_id = job["id"]

    with _lock:
        _jobs[job_id] = job

    thread = threading.Thread(
        target=_process_job,
        args=(job_id,),
        daemon=True,
        name=f"loglens-job-{job_id[:8]}",
    )
    thread.start()
    return job_id


# ---------------------------------------------------------------------------
# Processing pipeline
# ---------------------------------------------------------------------------

def _update(job_id: str, **kwargs):
    """Thread-safe update of job fields."""
    with _lock:
        if job_id in _jobs:
            _jobs[job_id].update(kwargs)


def _process_job(job_id: str):
    """Full processing pipeline executed in a background thread.

    Stages & progress mapping:
        0 –  50  → Parsing
       50 –  80  → Threat detection
       80 – 100  → Analysis & report building
    """
    _update(job_id, status="processing", progress=0)

    file_path = None
    try:
        job = get_job(job_id)
        if job is None:
            return
        file_path = job["file_path"]
        file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0

        # --- Stage 1: Parsing (0-50%) --------------------------------
        def _parse_progress(done, total):
            if total > 0:
                pct = int((done / total) * 50)
                _update(job_id, progress=min(pct, 50))

        entries: list[dict] = list(stream_parse(file_path, progress_callback=_parse_progress))
        _update(job_id, progress=50)

        # --- Stage 2: Threat Detection (50-80%) ----------------------
        def _detect_progress(done, total):
            if total > 0:
                pct = 50 + int((done / total) * 30)
                _update(job_id, progress=min(pct, 80))

        threats = detect_threats(entries, progress_callback=_detect_progress)
        _update(job_id, progress=80)

        # --- Stage 3: Analysis (80-100%) -----------------------------
        _update(job_id, progress=90)
        report = build_report(entries, threats, file_size=file_size)
        report["job_id"] = job_id
        report["status"] = "completed"

        _update(job_id, status="completed", progress=100, result=report)

    except Exception as exc:
        _update(
            job_id,
            status="failed",
            progress=100,
            error=f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}",
        )
    finally:
        # Remove temporary uploaded files after processing; never delete demo.log
        if file_path:
            abs_upload = os.path.abspath(config.UPLOAD_FOLDER)
            abs_file = os.path.abspath(file_path)
            if abs_file.startswith(abs_upload + os.sep) and os.path.exists(abs_file):
                try:
                    os.remove(abs_file)
                except OSError:
                    pass

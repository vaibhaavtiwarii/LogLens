# LogLens — Simplified Security Log Analysis

[![Launch Live App](https://img.shields.io/badge/LAUNCH%20LIVE%20APP-%20loglens--6d85.onrender.com-222222?style=for-the-badge&logo=render&logoColor=white)](https://loglens-6d85.onrender.com)
[![Stack](https://img.shields.io/badge/Stack-Python%20%7C%20Flask%20%7C%20React-555555?style=for-the-badge)](#tech-stack)
[![Max Upload](https://img.shields.io/badge/Max%20Upload-1%20GB%20Streaming-16a34a?style=for-the-badge)](#performance-note-streaming-vs-loading)

LogLens is an automated **SIEM-lite** (Security Information and Event Management) web application that parses Apache and Nginx server logs to detect attack patterns such as SQL injection, XSS, directory traversal, command injection, scanner activity, and brute-force login attempts.

SysAdmins can upload a `.log` file (or click **Load Demo Log**) to view an interactive dashboard showing **who attacked, how, and when**.

---

## Key Features

- **Streaming Log Parser** — Parses Apache/Nginx Common Log Format (CLF) and Combined Log Format line-by-line using regex without loading the entire file into memory.
- **Regex Threat Detection Engine** — Matches request paths (both raw and URL-decoded) and user agents against a JSON signature database (`signatures.json`).
- **Brute Force Detection** — Flags IPs generating 10 or more HTTP `401 Unauthorized` responses within a 5-minute sliding window.
- **Interactive Analysis Dashboard** — Displays summary KPIs, an **Attacks per Hour** line chart, **Attack Distribution** donut chart, **Geo-Map** of attack origins, **Top Attackers** table, and a filterable/sortable/paginated **Threat Details** table.
- **Async Job Queue** — Processes logs in a background thread (`Upload -> Job ID -> Poll Status -> View Report`) with real-time progress updates (`0–100%`).
- **CSV Export** — Downloads detected threats as a formula-sanitized CSV report.
- **Demo Mode** — Includes a **Load Demo Log** button backed by a pre-seeded 295-line attack log (`demo.log`).

---

## Tech Stack

| Layer | Technology |
| --- | --- |
| **Backend** | Python 3.12, Flask 3.1, Flask-CORS, Gunicorn |
| **Frontend** | React 18, Vite 6, Recharts, React Simple Maps, React Dropzone, Lucide Icons |
| **Processing** | Streaming line-by-line I/O (`stream_parse`), `threading` job queue |
| **Data & Rules** | JSON signature database (`signatures.json`), deterministic GeoIP lookup |

---

## Architecture

```text
[Upload .log / Load Demo]
         │
         ▼
[Flask API (app.py)] ──► Returns job_id (HTTP 202)
         │
         ▼
[Background Job Queue (jobs/queue.py)]
   ├── 0–50%   : parser/log_parser.py          (CLF/Combined regex streaming)
   ├── 50–80%  : detection/threat_detector.py  (signatures.json + 401 brute force)
   └── 80–100% : analysis/analyzer.py          (timeline, geo, top attackers, summary)
         │
         ▼
[React Dashboard] ◄── Polls GET /api/jobs/<job_id> every 1.5s
```

---

## Project Structure

```text
Persevex-Project2/
├── README.md
├── .gitignore
├── render.yaml                       # Single-service Render deployment blueprint
├── backend/
│   ├── app.py                        # Flask REST API, security headers, static serving
│   ├── config.py                     # Upload folder, 1 GB limit, allowed extensions
│   ├── requirements.txt              # Flask, Flask-CORS, Gunicorn
│   ├── parser/
│   │   ├── __init__.py
│   │   └── log_parser.py             # Streaming CLF / Combined log parser
│   ├── detection/
│   │   ├── __init__.py
│   │   ├── signatures.json           # Regex attack signature database
│   │   └── threat_detector.py        # Signature + brute-force detection engine
│   ├── analysis/
│   │   ├── __init__.py
│   │   └── analyzer.py               # Summary, timeline, geo, top attackers aggregation
│   ├── geoip/
│   │   ├── __init__.py
│   │   └── lookup.py                 # IP-to-location lookup (static + deterministic fallback)
│   ├── jobs/
│   │   ├── __init__.py
│   │   └── queue.py                  # Thread-safe in-memory async job queue
│   └── sample_logs/
│       └── demo.log                  # Pre-loaded sample log with realistic attacks
└── frontend/
    ├── index.html
    ├── package.json
    ├── vite.config.js                # Dev server & /api proxy to localhost:5000
    └── src/
        ├── main.jsx
        ├── App.jsx                   # Upload -> Polling -> Dashboard state machine
        ├── App.css
        ├── index.css
        ├── services/
        │   └── api.js                # Fetch wrappers for backend endpoints
        └── components/
            ├── Header.jsx
            ├── FileUpload.jsx        # Drag-and-drop uploader + Load Demo Log button
            ├── Dashboard.jsx         # Report layout + floating section dock
            ├── SummaryCards.jsx      # Total lines, threats, unique attackers, time range
            ├── AttackTimeline.jsx    # "Attacks per Hour" Recharts LineChart
            ├── AttackDistribution.jsx# Attack type breakdown donut chart
            ├── GeoMap.jsx            # World map of attack origins
            ├── TopAttackers.jsx      # Ranked table of most active attacker IPs
            ├── ThreatTable.jsx       # Filterable, sortable, paginated threat log
            └── ExportButton.jsx      # CSV report download trigger
```

---

## Local Setup

### Prerequisites

- Python 3.9+
- Node.js 18+ and npm

### 1. Start the Backend

```bash
cd backend
pip install -r requirements.txt
python app.py
```

The Flask API runs on `http://127.0.0.1:5000`.

### 2. Start the Frontend

```bash
cd frontend
npm install
npm run dev
```

The React app opens on `http://localhost:5173` and proxies `/api` requests to port `5000`.

### 3. Usage

1. Open `http://localhost:5173` (or the live site at [https://loglens-6d85.onrender.com](https://loglens-6d85.onrender.com)).
2. Click **Load Demo Log** to populate the dashboard with sample attack data, or upload your own `.log` / `.txt` file and click **Analyze Log**.
3. Click **Export Report (CSV)** to download the detected threats.

---

## Deployment (Render)

LogLens is configured in `render.yaml` as a single-service deployment:

- **Build Command:** Builds `frontend/dist` with Vite and installs Python packages from `backend/requirements.txt`.
- **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120` (uses 1 worker with 4 threads so all requests share the in-memory job store).
- Flask serves the compiled React frontend on `/` and exposes the API under `/api/*`.

---

## Performance Note (Streaming vs. Loading)

Loading a 500 MB–1 GB log file all at once (`file.read()` or `readlines()`) can exhaust server RAM or crash the browser. LogLens handles large files using:

1. **Gzipped Chunked Upload + Single-Pass Streaming (`stream_parse`):** Files larger than 10 MB are automatically sliced into 5 MB chunks, gzip-compressed in the browser (`CompressionStream`), and uploaded as `application/octet-stream` (keeping every request small and avoiding edge-proxy WAF false positives on attack payloads). On the backend, `stream_parse()` reads the assembled file in a single pass via Python generators, keeping memory usage near-constant up to 1 GB.
2. **Streaming Detection & Aggregation (`BruteForceTracker`, `ReportAccumulator`):** Signature matching, 5-minute sliding-window 401 tracking, and dashboard aggregations run incrementally per log line.
3. **Async Background Processing:** `POST /api/upload` immediately returns a `job_id` (`202 Accepted`) while the streaming pipeline runs in a background thread. The frontend polls `GET /api/jobs/<job_id>` every 1.5 seconds for progress updates.
4. **Automatic Temp Cleanup:** Uploaded temporary files are removed in a `finally` block once processing completes.

---

## Security Controls

- **Filename Sanitization:** Uploaded filenames are sanitized with `werkzeug.utils.secure_filename` to prevent path traversal.
- **CSV Formula Injection Protection:** Exported CSV cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with `'` to neutralize spreadsheet formula injection.
- **UUID Validation:** All job and export routes validate `job_id` as a proper UUID.
- **HTTP Security Headers & Safe Defaults:** Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin`; CORS origins are restricted and Flask debug mode is disabled by default.

---

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/upload` | Upload a `.log` or `.txt` file (`<= 10 MB`, `multipart/form-data`, field `file`) |
| `POST` | `/api/upload/init` | Initialize a chunked upload session for large files (`> 10 MB`) |
| `POST` | `/api/upload/chunk` | Upload a 5 MB raw or gzipped `application/octet-stream` chunk |
| `POST` | `/api/upload/complete` | Finalize chunked upload and start the async analysis job |
| `POST` | `/api/demo` | Start analysis of the built-in `demo.log` |
| `GET` | `/api/jobs/<job_id>` | Poll job status (`queued`, `processing`, `completed`, `failed`) and `progress` |
| `GET` | `/api/jobs/<job_id>/report` | Fetch full JSON analysis report when `completed` |
| `GET` | `/api/export/<job_id>` | Download detected threats as a CSV file |

---

## License

MIT

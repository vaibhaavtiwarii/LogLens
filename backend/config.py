"""
LogLens Configuration
~~~~~~~~~~~~~~~~~~~~~
Central configuration for the LogLens backend application.
"""

import os
import tempfile

# ---------------------------------------------------------------------------
# File Upload Settings
# ---------------------------------------------------------------------------
UPLOAD_FOLDER = os.path.join(tempfile.gettempdir(), "loglens_uploads")
MAX_CONTENT_LENGTH = 500 * 1024 * 1024  # 500 MB
ALLOWED_EXTENSIONS = {"log", "txt"}

# Ensure the upload directory exists on import
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

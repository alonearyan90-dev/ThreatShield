"""Central configuration for ThreatShield."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
# Use /tmp on read-only serverless runtimes (e.g. Vercel)
if os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"):
    DATA_DIR = Path("/tmp/threatshield_data")
else:
    DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "threatshield.db"

APP_NAME = "ThreatShield"
PROJECT_SUBTITLE = "Intelligent Ransomware Detection System"
MODEL_MODE = "HEURISTIC_STATIC"
MODEL_LABEL = "Static Heuristic Engine (LSTM Weights Pending)"

HOST = "127.0.0.1"
PORT = 8000

# Safety limit for file uploads (15 MB)
MAX_UPLOAD_BYTES = 15 * 1024 * 1024

# Risk thresholds for 3-class detection classification
SUSPICIOUS_THRESHOLD = 35
MALICIOUS_THRESHOLD = 70

CLASS_SAFE = "Safe"
CLASS_SUSPICIOUS = "Suspicious"
CLASS_MALICIOUS = "Highly Malicious"

ENGINE_NOTE = (
    "Analysis uses read-only static heuristic scoring (byte entropy, file headers, "
    "and signature indicators). Trained LSTM model weights are not yet attached. "
    "Uploaded files are never executed, modified, encrypted, or deleted."
)

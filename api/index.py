"""Vercel Python serverless entrypoint for ThreatShield.

Handles /api/* requests using the exact same RansomShieldHandler as local server.py.
"""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.database import init_db
from server import RansomShieldHandler

_db_initialized = False


def _ensure_db() -> None:
    global _db_initialized
    if not _db_initialized:
        init_db()
        _db_initialized = True


class handler(RansomShieldHandler):
    def do_GET(self) -> None:
        _ensure_db()
        super().do_GET()

    def do_POST(self) -> None:
        _ensure_db()
        super().do_POST()

    def do_DELETE(self) -> None:
        _ensure_db()
        super().do_DELETE()

    def do_OPTIONS(self) -> None:
        super().do_OPTIONS()

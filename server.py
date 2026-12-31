"""ThreatShield — Zero-Dependency Python HTTP Server & REST API.

Serves the ThreatShield dashboard and exposes REST + PDF endpoints backed by
SQLite and the modular detection adapter.

Run:
    python server.py
"""

import base64
import json
import mimetypes
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from app.analyzer import extract_static_features, sanitize_filename
from app.config import (
    APP_NAME,
    ENGINE_NOTE,
    HOST,
    MAX_UPLOAD_BYTES,
    MODEL_LABEL,
    MODEL_MODE,
    PORT,
    PROJECT_SUBTITLE,
    STATIC_DIR,
)
from app.database import (
    delete_scan,
    get_dashboard_stats,
    get_scan,
    init_db,
    list_scans,
    reset_demo_data,
    save_scan,
)
from app.model_adapter import get_detector
from app.pdf_report import generate_security_report_pdf
from app.samples import get_demo_sample

# Ensure consistent MIME types on Windows
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/css", ".css")
mimetypes.add_type("image/svg+xml", ".svg")


def _parse_multipart_form(content_type: str, body: bytes) -> Tuple[Dict[str, str], Optional[Tuple[str, bytes]]]:
    """Parse multipart/form-data safely using stdlib byte scanning (Python 3.13 compatible)."""
    match = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type, re.IGNORECASE)
    if not match:
        raise ValueError("Missing multipart boundary.")
    boundary = (match.group(1) or match.group(2)).encode("latin-1")
    delimiter = b"--" + boundary

    fields: Dict[str, str] = {}
    uploaded_file: Optional[Tuple[str, bytes]] = None

    parts = body.split(delimiter)
    for part in parts[1:]:
        if part.startswith(b"--"):
            break
        if part.startswith(b"\r\n"):
            part = part[2:]
        elif part.startswith(b"\n"):
            part = part[1:]

        sep = b"\r\n\r\n"
        idx = part.find(sep)
        header_len = 4
        if idx == -1:
            sep = b"\n\n"
            idx = part.find(sep)
            header_len = 2
        if idx == -1:
            continue

        raw_headers = part[:idx].decode("utf-8", errors="replace")
        content = part[idx + header_len :]
        if content.endswith(b"\r\n"):
            content = content[:-2]
        elif content.endswith(b"\n"):
            content = content[:-1]

        disp_match = re.search(r'Content-Disposition:\s*form-data;([^\r\n]+)', raw_headers, re.IGNORECASE)
        if not disp_match:
            continue
        disp_params = disp_match.group(1)
        name_match = re.search(r'name="([^"]+)"', disp_params)
        if not name_match:
            continue
        field_name = name_match.group(1)

        filename_match = re.search(r'filename="([^"]*)"', disp_params)
        if filename_match is not None:
            fname = filename_match.group(1) or "uploaded_sample.txt"
            uploaded_file = (fname, content)
        else:
            fields[field_name] = content.decode("utf-8", errors="replace").strip()

    return fields, uploaded_file


class RansomShieldHandler(BaseHTTPRequestHandler):
    server_version = "ThreatShield/1.0"

    def log_message(self, fmt: str, *args) -> None:
        print(f"[ThreatShield] {self.address_string()} - {fmt % args}")

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self.end_headers()

    def _send_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(
        self,
        data: bytes,
        content_type: str,
        filename: Optional[str] = None,
        status: int = HTTPStatus.OK,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        if filename:
            safe_dl = sanitize_filename(filename)
            self.send_header("Content-Disposition", f'attachment; filename="{safe_dl}"')
        self.end_headers()
        self.wfile.write(data)

    def _serve_static(self, req_path: str) -> None:
        rel = req_path.lstrip("/")
        if not rel or rel == "index.html":
            target = STATIC_DIR / "index.html"
        else:
            target = (STATIC_DIR / unquote(rel)).resolve()
            # Strict path traversal protection
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                target = STATIC_DIR / "index.html"

        mime, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8" if (mime or "").startswith("text/") or mime == "application/javascript" else (mime or "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json({
                "status": "ok",
                "app": APP_NAME,
                "subtitle": PROJECT_SUBTITLE,
                "model_mode": MODEL_MODE,
                "model_label": MODEL_LABEL,
                "engine_note": ENGINE_NOTE,
            })
            return

        if path == "/api/dashboard":
            self._send_json(get_dashboard_stats())
            return

        if path == "/api/architecture":
            self._send_json({
                "app_name": APP_NAME,
                "subtitle": PROJECT_SUBTITLE,
                "active_detector": "HeuristicStaticDetector",
                "planned_detector": "TrainedLSTMDetector",
                "dataset_families": ["Benign", "LockBit", "Netwalker", "WannaCry"],
                "layers": [
                    {"name": "1. Safe Ingestion & Hashing", "spec": "Read-only in-memory upload, SHA-256 digest & magic header inspection", "status": "active"},
                    {"name": "2. Static Feature Extraction", "spec": "Shannon entropy, double-extension check & signature matching", "status": "active"},
                    {"name": "3. API Sequence Tokenizer", "spec": "Windows API vocabulary encoding (MAX_SEQ_LEN = 500)", "status": "ready"},
                    {"name": "4. Stacked Bi-LSTM Layers", "spec": "128 -> 64 bidirectional cells for temporal ransomware burst detection", "status": "ready"},
                    {"name": "5. Attention & Dropout", "spec": "Weights critical encryption/shadow-copy calls; Dropout(0.30)", "status": "ready"},
                    {"name": "6. Classification & Reporting", "spec": "3-tier verdict, 0-100% risk score & downloadable PDF report", "status": "active"},
                ],
                "limitations": [
                    "Currently runs static heuristic scoring (byte entropy, signatures, and metadata); trained LSTM weights are not yet attached.",
                    "Uploaded files are analyzed read-only in memory and are never executed, modified, encrypted, or deleted.",
                ],
                "future_scope": [
                    "Attach trained Bi-LSTM weights on labeled API call sequences (Benign, LockBit, Netwalker, WannaCry).",
                    "Integrate isolated sandbox traces for dynamic behavioral monitoring.",
                    "Add real-time filesystem watcher with automated quarantine workflows.",
                    "Enrich alerts with threat intelligence feeds and MITRE ATT&CK mapping.",
                ],
            })
            return

        if path == "/api/scans":
            classification = qs.get("classification", [None])[0]
            query = qs.get("q", [None])[0]
            try:
                limit = max(1, min(500, int(qs.get("limit", ["100"])[0])))
            except ValueError:
                limit = 100
            self._send_json({"scans": list_scans(classification=classification, query=query, limit=limit)})
            return

        # GET /api/scans/<id>/report.pdf
        pdf_match = re.fullmatch(r"/api/scans/([A-Za-z0-9_-]+)/report\.pdf", path)
        if pdf_match:
            scan = get_scan(pdf_match.group(1))
            if not scan:
                self._send_json({"error": "Scan record not found."}, status=HTTPStatus.NOT_FOUND)
                return
            pdf_bytes = generate_security_report_pdf(scan)
            report_name = f"ThreatShield_Report_{scan['id']}.pdf"
            self._send_bytes(pdf_bytes, "application/pdf", filename=report_name)
            return

        # GET /api/scans/<id>
        scan_match = re.fullmatch(r"/api/scans/([A-Za-z0-9_-]+)", path)
        if scan_match:
            scan = get_scan(scan_match.group(1))
            if not scan:
                self._send_json({"error": "Scan record not found."}, status=HTTPStatus.NOT_FOUND)
                return
            self._send_json({"scan": scan})
            return

        # GET /api/samples/<kind>
        sample_match = re.fullmatch(r"/api/samples/(safe|suspicious|malicious)", path)
        if sample_match:
            fname, data = get_demo_sample(sample_match.group(1))
            self._send_bytes(data, "text/plain; charset=utf-8", filename=fname)
            return

        if path.startswith("/api/"):
            self._send_json({"error": "API endpoint not found."}, status=HTTPStatus.NOT_FOUND)
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/scans/reset-demo":
            reset_demo_data()
            self._send_json({"status": "ok", "dashboard": get_dashboard_stats()})
            return

        if path == "/api/scan":
            try:
                raw_cl = self.headers.get("Content-Length") or self.headers.get("content-length") or "0"
                content_length = int(raw_cl)
            except ValueError:
                self._send_json({"error": "Invalid Content-Length header."}, status=HTTPStatus.BAD_REQUEST)
                return

            if content_length <= 0:
                self._send_json({"error": "Empty upload payload."}, status=HTTPStatus.BAD_REQUEST)
                return
            if content_length > MAX_UPLOAD_BYTES + 1024 * 64:
                self._send_json(
                    {"error": f"File exceeds upload limit ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)."},
                    status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                )
                return

            try:
                body = self.rfile.read(content_length)
                content_type = (self.headers.get("Content-Type") or self.headers.get("content-type") or "")

                demo_mode = "auto"
                file_name = ""
                file_bytes = b""
                reported_size = None
                sha256_override = None

                if "multipart/form-data" in content_type.lower():
                    fields, uploaded = _parse_multipart_form(content_type, body)
                    demo_mode = fields.get("demo_mode", "auto")
                    sample_kind = fields.get("sample_kind", "")
                    if uploaded is not None:
                        file_name, file_bytes = uploaded
                    elif sample_kind:
                        file_name, file_bytes = get_demo_sample(sample_kind)
                    else:
                        self._send_json({"error": "No file attached to scan request."}, status=HTTPStatus.BAD_REQUEST)
                        return
                elif "application/json" in content_type.lower():
                    payload = json.loads(body.decode("utf-8"))
                    demo_mode = payload.get("demo_mode", "auto")
                    if payload.get("sample_kind"):
                        file_name, file_bytes = get_demo_sample(payload["sample_kind"])
                    else:
                        file_name = payload.get("file_name", "sample.txt")
                        if payload.get("file_size") is not None:
                            reported_size = int(payload["file_size"])
                        if payload.get("sha256"):
                            sha256_override = str(payload["sha256"])
                        if "sample_base64" in payload and payload["sample_base64"]:
                            file_bytes = base64.b64decode(payload["sample_base64"])
                        elif "content_base64" in payload and payload["content_base64"]:
                            file_bytes = base64.b64decode(payload["content_base64"])
                        else:
                            file_bytes = str(payload.get("content", "")).encode("utf-8")
                else:
                    self._send_json({"error": "Unsupported Content-Type."}, status=HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
                    return

                if len(file_bytes) > MAX_UPLOAD_BYTES:
                    self._send_json(
                        {"error": f"File exceeds upload limit ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)."},
                        status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    )
                    return

                # Safe static in-memory inspection (NEVER executed, NEVER written as executable)
                features = extract_static_features(
                    file_name,
                    file_bytes,
                    reported_size=reported_size,
                    sha256_override=sha256_override,
                )
                detector = get_detector()
                result = detector.predict(features, demo_mode=demo_mode)
                saved = save_scan(result)

                self._send_json({"scan": saved, "dashboard": get_dashboard_stats()}, status=HTTPStatus.CREATED)
            except Exception as exc:
                print(f"[ThreatShield ERROR] /api/scan failed: {exc}")
                self._send_json({"error": f"Scan processing failed: {exc}"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        self._send_json({"error": "API endpoint not found."}, status=HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        scan_match = re.fullmatch(r"/api/scans/([A-Za-z0-9_-]+)", parsed.path)
        if scan_match:
            ok = delete_scan(scan_match.group(1))
            if not ok:
                self._send_json({"error": "Scan record not found."}, status=HTTPStatus.NOT_FOUND)
                return
            self._send_json({"status": "deleted", "dashboard": get_dashboard_stats()})
            return

        self._send_json({"error": "API endpoint not found."}, status=HTTPStatus.NOT_FOUND)


def run_server(host: str = HOST, port: int = PORT) -> None:
    init_db()
    server = ThreadingHTTPServer((host, port), RansomShieldHandler)
    print("=" * 64)
    print(f"  {APP_NAME}  |  {PROJECT_SUBTITLE}")
    print(f"  Engine : {MODEL_LABEL}")
    print(f"  URL    : http://{host}:{port}")
    print("  Safety : Uploaded files are never executed or modified.")
    print("=" * 64)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down ThreatShield server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()

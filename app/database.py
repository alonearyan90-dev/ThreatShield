"""SQLite persistence layer for ThreatShield scan records and dashboard metrics."""

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import (
    CLASS_MALICIOUS,
    CLASS_SAFE,
    CLASS_SUSPICIOUS,
    DATA_DIR,
    DB_PATH,
    MODEL_MODE,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


@contextmanager
def get_conn(db_path: Path = DB_PATH):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Path = DB_PATH) -> None:
    """Create tables and seed clearly labelled demonstration records if empty."""
    with get_conn(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                file_name TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                file_type TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                scan_date TEXT NOT NULL,
                classification TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                threat_category TEXT NOT NULL,
                scan_status TEXT NOT NULL,
                analysis_summary TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                simulation_mode TEXT NOT NULL,
                is_demo_seed INTEGER NOT NULL DEFAULT 0,
                details_json TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_date ON scans(scan_date DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_class ON scans(classification)")

        count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        if count == 0:
            _seed_demo_records(conn)


def _seed_demo_records(conn: sqlite3.Connection) -> None:
    """Insert initial reference records so dashboard charts are populated on first launch."""
    base_time = datetime.now(timezone.utc).astimezone()
    seeds = [
        {
            "offset_hours": 130,
            "file_name": "semester_project_notes.pdf",
            "file_size": 428_910,
            "file_type": ".pdf",
            "sha256": "4b92e1a3c09f74d8e2b5a11f06d93e44c2b8f71a93d4e612a50f3c8b219d47e1",
            "classification": CLASS_SAFE,
            "risk_score": 8,
            "threat_category": "Benign Document · No Threat Detected",
            "scan_status": "Completed — Clean",
            "analysis_summary": (
                "Static heuristic analysis found low byte entropy and standard document "
                "structure markers. No ransomware signatures or high-risk indicators "
                "were detected in this file."
            ),
            "recommended_action": "No action required. File appears safe.",
            "simulation_mode": "auto",
            "entropy": 5.12,
            "confidence": 96.4,
            "api_tokens": [
                ("OleInitialize", 0.06), ("NtCreateFile", 0.14), ("NtReadFile", 0.18),
                ("GetFileSize", 0.08), ("RegOpenKeyExA", 0.12), ("NtClose", 0.04),
                ("FindResourceExW", 0.09), ("LoadResource", 0.07),
            ],
            "indicators": ["Low-to-moderate Shannon entropy (5.12 bits/byte)", "No suspicious script or locker keywords", "Baseline benign document profile"],
        },
        {
            "offset_hours": 112,
            "file_name": "quarterly_budget_macro.xlsm",
            "file_size": 194_560,
            "file_type": ".xlsm",
            "sha256": "a8c3f591e72d04b698a1c3f4e2d6b98103a4c5e7f9b1d20384756192a3b4c5d6",
            "classification": CLASS_SUSPICIOUS,
            "risk_score": 54,
            "threat_category": "Suspicious Macro · Heuristic Anomaly",
            "scan_status": "Completed — Caution Advised",
            "analysis_summary": (
                "Macro-enabled office container triggered elevated heuristic weight. "
                "Manual verification is recommended before enabling macros or opening "
                "the file outside an isolated viewer."
            ),
            "recommended_action": "Keep file isolated until inspected in a sandboxed viewer. Disable automatic macros before opening.",
            "simulation_mode": "auto",
            "entropy": 6.48,
            "confidence": 81.2,
            "api_tokens": [
                ("NtCreateFile", 0.24), ("LdrLoadDll", 0.48), ("LdrGetProcedureAddress", 0.52),
                ("RegOpenKeyExA", 0.39), ("NtAllocateVirtualMemory", 0.61), ("NtProtectVirtualMemory", 0.58),
                ("NtWriteFile", 0.42), ("NtClose", 0.11),
            ],
            "indicators": ["Macro-capable extension (.xlsm)", "Elevated memory allocation indicator weight", "Moderate entropy (6.48 bits/byte)"],
        },
        {
            "offset_hours": 96,
            "file_name": "lockbit_analysis_payload.txt",
            "file_size": 12_480,
            "file_type": ".txt",
            "sha256": "f7d41c8a9e2b3056d1f8a2c4b6e8013579bdf02468ace13579bdf02468ace91f",
            "classification": CLASS_MALICIOUS,
            "risk_score": 93,
            "threat_category": "Ransomware · LockBit-like Pattern",
            "scan_status": "Flagged — Action Required",
            "analysis_summary": (
                "Static analysis flagged high-confidence ransomware signature markers "
                "consistent with rapid file enumeration, shadow-copy tampering indicators, "
                "and symmetric encryption routines."
            ),
            "recommended_action": "Do NOT open or execute. Isolate the affected host, disconnect network access, and initiate incident response.",
            "simulation_mode": "auto",
            "entropy": 7.64,
            "confidence": 94.8,
            "api_tokens": [
                ("FindFirstFileExW", 0.72), ("NtOpenFile", 0.68), ("CryptAcquireContextW", 0.89),
                ("CryptEncrypt", 0.96), ("NtWriteFile", 0.84), ("MoveFileWithProgressW", 0.88),
                ("DeleteFileW", 0.91), ("RegSetValueExW", 0.79),
            ],
            "indicators": ["LockBit-like API pattern profile", "High ransomware signature keyword density", "Critical risk score (93/100)"],
        },
        {
            "offset_hours": 78,
            "file_name": "campus_event_banner.png",
            "file_size": 1_240_832,
            "file_type": ".png",
            "sha256": "71e9b4c2d8f0a3659b1e7c3d5a8f2046c8e0b2a4d6f81357924680acebdf1357",
            "classification": CLASS_SAFE,
            "risk_score": 11,
            "threat_category": "Benign Media · No Threat Detected",
            "scan_status": "Completed — Clean",
            "analysis_summary": (
                "Standard image media structure detected with no executable headers "
                "or suspicious script markers."
            ),
            "recommended_action": "No action required.",
            "simulation_mode": "auto",
            "entropy": 7.82,
            "confidence": 95.1,
            "api_tokens": [
                ("NtCreateFile", 0.10), ("GetFileSize", 0.08), ("NtReadFile", 0.15),
                ("NtCreateSection", 0.12), ("NtMapViewOfSection", 0.14), ("GetSystemMetrics", 0.05),
                ("DrawTextExW", 0.04), ("NtClose", 0.03),
            ],
            "indicators": ["Expected compressed PNG entropy", "No executable headers or script payloads", "Clean static inspection"],
        },
        {
            "offset_hours": 60,
            "file_name": "wannacry_trace_report.txt",
            "file_size": 18_920,
            "file_type": ".txt",
            "sha256": "c2e4a680bdf135792468ace013579bdfc2e4a680bdf135792468ace013579aa1",
            "classification": CLASS_MALICIOUS,
            "risk_score": 89,
            "threat_category": "Ransomware · WannaCry-like Pattern",
            "scan_status": "Flagged — Action Required",
            "analysis_summary": (
                "Heuristic analysis identified strong correlation with worm-assisted "
                "ransomware indicators, including rapid directory traversal and bulk "
                "file rename signatures."
            ),
            "recommended_action": "Block execution, quarantine file, verify offline backups, and patch SMB/network services.",
            "simulation_mode": "auto",
            "entropy": 7.41,
            "confidence": 91.6,
            "api_tokens": [
                ("FindResourceExA", 0.63), ("LoadResource", 0.66), ("NtCreateFile", 0.71),
                ("CryptGenRandom", 0.85), ("CryptEncrypt", 0.94), ("NtSetInformationFile", 0.82),
                ("MoveFileExW", 0.86), ("DeleteFileW", 0.88),
            ],
            "indicators": ["WannaCry-like encryption cluster profile", "High-entropy stub markers", "Critical threat classification"],
        },
        {
            "offset_hours": 45,
            "file_name": "readme_helper_script.ps1.txt",
            "file_size": 6_340,
            "file_type": ".txt",
            "sha256": "19a3c5e7b2d4f60891a3c5e7b2d4f60891a3c5e7b2d4f60891a3c5e7b2d4f699",
            "classification": CLASS_SUSPICIOUS,
            "risk_score": 61,
            "threat_category": "Suspicious Script · Obfuscation Hint",
            "scan_status": "Completed — Caution Advised",
            "analysis_summary": (
                "Double-extension naming pattern and script-oriented keywords elevated "
                "the risk score into the Suspicious band. Manual security review recommended."
            ),
            "recommended_action": "Do not run scripts from unverified sources. Inspect contents in a plain-text viewer first.",
            "simulation_mode": "auto",
            "entropy": 5.89,
            "confidence": 79.5,
            "api_tokens": [
                ("LdrLoadDll", 0.54), ("RegOpenKeyExA", 0.45), ("NtAllocateVirtualMemory", 0.62),
                ("NtCreateFile", 0.41), ("NtWriteFile", 0.57), ("CreateProcessInternalW", 0.69),
                ("NtQueryInformationFile", 0.31), ("NtClose", 0.14),
            ],
            "indicators": ["Double file extension detected (.ps1.txt)", "Script execution terminology present", "Elevated heuristic risk score (61%)"],
        },
        {
            "offset_hours": 28,
            "file_name": "dataset_summary_report.csv",
            "file_size": 84_210,
            "file_type": ".csv",
            "sha256": "e0d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5a6f7e8d9c0b1a2f3e4d5c6b7a8f9e0d1",
            "classification": CLASS_SAFE,
            "risk_score": 6,
            "threat_category": "Benign Data Table · No Threat Detected",
            "scan_status": "Completed — Clean",
            "analysis_summary": (
                "Plain-text structured CSV data with uniform character distribution "
                "and zero anomalous byte signatures."
            ),
            "recommended_action": "No action required.",
            "simulation_mode": "auto",
            "entropy": 4.35,
            "confidence": 98.1,
            "api_tokens": [
                ("NtCreateFile", 0.09), ("NtReadFile", 0.11), ("GetFileSize", 0.06),
                ("SetFilePointer", 0.05), ("NtClose", 0.03), ("RegQueryValueExA", 0.04),
                ("GetSystemMetrics", 0.02), ("NtClose", 0.02),
            ],
            "indicators": ["Very low entropy (4.35 bits/byte)", "Structured tabular ASCII text", "Zero suspicious tokens detected"],
        },
        {
            "offset_hours": 14,
            "file_name": "netwalker_sample_trace.txt",
            "file_size": 15_740,
            "file_type": ".txt",
            "sha256": "9f8e7d6c5b4a392817263544536271809f8e7d6c5b4a392817263544536271aa",
            "classification": CLASS_MALICIOUS,
            "risk_score": 86,
            "threat_category": "Ransomware · Netwalker-like Pattern",
            "scan_status": "Flagged — Action Required",
            "analysis_summary": (
                "Analysis flagged patterns analogous to Netwalker-family ransomware: "
                "reflective memory allocation cues, registry persistence keywords, and "
                "bulk encryption indicators."
            ),
            "recommended_action": "Do NOT execute. Quarantine immediately and review endpoint logs.",
            "simulation_mode": "auto",
            "entropy": 7.18,
            "confidence": 89.9,
            "api_tokens": [
                ("NtAllocateVirtualMemory", 0.77), ("NtProtectVirtualMemory", 0.81),
                ("FindFirstFileExW", 0.74), ("NtOpenFile", 0.69), ("CryptEncrypt", 0.92),
                ("NtWriteFile", 0.83), ("RegSetValueExW", 0.76), ("DeleteFileW", 0.85),
            ],
            "indicators": ["Netwalker-like memory & crypto cluster", "High ransomware signature score", "Immediate review advised"],
        },
        {
            "offset_hours": 5,
            "file_name": "lab_assignment_v3.docx",
            "file_size": 91_200,
            "file_type": ".docx",
            "sha256": "5566778899aabbccddeeff00112233445566778899aabbccddeeff0011223344",
            "classification": CLASS_SAFE,
            "risk_score": 14,
            "threat_category": "Benign Document · No Threat Detected",
            "scan_status": "Completed — Clean",
            "analysis_summary": (
                "Standard Office Open XML document container with no macro extension "
                "and benign static markers."
            ),
            "recommended_action": "No action required.",
            "simulation_mode": "auto",
            "entropy": 6.81,
            "confidence": 93.7,
            "api_tokens": [
                ("OleInitialize", 0.08), ("NtCreateFile", 0.13), ("NtReadFile", 0.16),
                ("FindResourceExW", 0.07), ("GetForegroundWindow", 0.05), ("RegOpenKeyExA", 0.09),
                ("GetSystemMetrics", 0.04), ("NtClose", 0.03),
            ],
            "indicators": ["Standard OOXML document (.docx)", "No executable payload markers", "Low risk score"],
        },
    ]

    for item in seeds:
        scan_id = f"RS-{uuid.uuid4().hex[:8].upper()}"
        scan_date = (base_time - timedelta(hours=item["offset_hours"])).isoformat(timespec="seconds")
        details = {
            "entropy": item["entropy"],
            "confidence": item["confidence"],
            "model_mode": MODEL_MODE,
            "model_label": "Static Heuristic Engine (LSTM Weights Pending)",
            "api_sequence_preview": [
                {"token": t, "attention": a} for t, a in item["api_tokens"]
            ],
            "indicators": item["indicators"],
            "matched_keywords": [],
            "static_flags": {
                "pe_header_detected": False,
                "double_extension": item["file_name"].count(".") >= 2,
                "high_entropy": item["entropy"] >= 7.2,
                "macro_or_script_ext": item["file_type"] in {".xlsm", ".docm", ".ps1", ".bat", ".vbs", ".js"},
            },
            "feature_scores": {
                "entropy_score": min(100, round(item["entropy"] / 8.0 * 100)),
                "extension_risk": 62 if item["file_type"] in {".xlsm", ".ps1"} else 14,
                "keyword_density": max(5, min(98, item["risk_score"] + 3)),
                "lstm_sequence_score": item["risk_score"],
            },
            "architecture_note": (
                "Static heuristic scoring active. Ready for Bi-LSTM Windows API sequence weights "
                "(Benign / LockBit / Netwalker / WannaCry)."
            ),
        }
        conn.execute(
            """
            INSERT INTO scans (
                id, file_name, file_size, file_type, sha256, scan_date,
                classification, risk_score, threat_category, scan_status,
                analysis_summary, recommended_action, simulation_mode,
                is_demo_seed, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                item["file_name"],
                item["file_size"],
                item["file_type"],
                item["sha256"],
                scan_date,
                item["classification"],
                item["risk_score"],
                item["threat_category"],
                item["scan_status"],
                item["analysis_summary"],
                item["recommended_action"],
                item["simulation_mode"],
                1,
                json.dumps(details),
            ),
        )


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    data = dict(row)
    try:
        data["details"] = json.loads(data.pop("details_json", "{}"))
    except json.JSONDecodeError:
        data["details"] = {}
    data["is_demo_seed"] = bool(data.get("is_demo_seed", 0))
    return data


def save_scan(record: Dict[str, Any], db_path: Path = DB_PATH) -> Dict[str, Any]:
    scan_id = record.get("id") or f"RS-{uuid.uuid4().hex[:8].upper()}"
    scan_date = record.get("scan_date") or _now_iso()
    details_json = json.dumps(record.get("details", {}))
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO scans (
                id, file_name, file_size, file_type, sha256, scan_date,
                classification, risk_score, threat_category, scan_status,
                analysis_summary, recommended_action, simulation_mode,
                is_demo_seed, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                record["file_name"],
                int(record["file_size"]),
                record["file_type"],
                record["sha256"],
                scan_date,
                record["classification"],
                int(record["risk_score"]),
                record["threat_category"],
                record["scan_status"],
                record["analysis_summary"],
                record["recommended_action"],
                record.get("simulation_mode", "auto"),
                0,
                details_json,
            ),
        )
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _row_to_dict(row)


def list_scans(
    classification: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 100,
    db_path: Path = DB_PATH,
) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM scans WHERE 1=1"
    params: List[Any] = []
    if classification and classification.lower() != "all":
        sql += " AND LOWER(classification) = LOWER(?)"
        params.append(classification)
    if query:
        sql += " AND (LOWER(file_name) LIKE LOWER(?) OR LOWER(threat_category) LIKE LOWER(?) OR LOWER(id) LIKE LOWER(?))"
        like = f"%{query.strip()}%"
        params.extend([like, like, like])
    sql += " ORDER BY scan_date DESC LIMIT ?"
    params.append(int(limit))
    with get_conn(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_scan(scan_id: str, db_path: Path = DB_PATH) -> Optional[Dict[str, Any]]:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _row_to_dict(row) if row else None


def delete_scan(scan_id: str, db_path: Path = DB_PATH) -> bool:
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0


def clear_non_seed_scans(db_path: Path = DB_PATH) -> int:
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE is_demo_seed = 0")
        return cur.rowcount


def reset_demo_data(db_path: Path = DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.execute("DELETE FROM scans")
        _seed_demo_records(conn)


def get_dashboard_stats(db_path: Path = DB_PATH) -> Dict[str, Any]:
    with get_conn(db_path) as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY scan_date DESC").fetchall()

    scans = [_row_to_dict(r) for r in rows]
    total = len(scans)
    safe_count = sum(1 for s in scans if s["classification"] == CLASS_SAFE)
    suspicious_count = sum(1 for s in scans if s["classification"] == CLASS_SUSPICIOUS)
    malicious_count = sum(1 for s in scans if s["classification"] == CLASS_MALICIOUS)
    avg_risk = round(sum(s["risk_score"] for s in scans) / total, 1) if total else 0.0

    # Determine overall security status banner
    recent_5 = scans[:5]
    recent_malicious = sum(1 for s in recent_5 if s["classification"] == CLASS_MALICIOUS)
    if malicious_count > 0 and recent_malicious >= 1:
        overall_status = {
            "level": "critical",
            "label": "Active Threat Alert",
            "description": f"{malicious_count} highly malicious file(s) flagged in scan records. Review alerts and security reports.",
        }
    elif suspicious_count > 0:
        overall_status = {
            "level": "warning",
            "label": "Elevated Caution",
            "description": f"{suspicious_count} suspicious file(s) require manual review before execution.",
        }
    else:
        overall_status = {
            "level": "safe",
            "label": "System Protected",
            "description": "No active ransomware or high-risk anomalies detected across recorded scans.",
        }

    # Build daily trend series (last 7 days)
    today = datetime.now(timezone.utc).astimezone().date()
    trend_map: Dict[str, Dict[str, Any]] = {}
    for offset in range(6, -1, -1):
        d = today - timedelta(days=offset)
        key = d.isoformat()
        trend_map[key] = {
            "date": key,
            "label": d.strftime("%b %d"),
            "safe": 0,
            "suspicious": 0,
            "malicious": 0,
            "total": 0,
        }
    for s in scans:
        day_key = s["scan_date"][:10]
        if day_key in trend_map:
            trend_map[day_key]["total"] += 1
            if s["classification"] == CLASS_SAFE:
                trend_map[day_key]["safe"] += 1
            elif s["classification"] == CLASS_SUSPICIOUS:
                trend_map[day_key]["suspicious"] += 1
            else:
                trend_map[day_key]["malicious"] += 1

    # Category breakdown
    category_counts: Dict[str, int] = {}
    for s in scans:
        cat = s["threat_category"].split("(")[0].strip()
        category_counts[cat] = category_counts.get(cat, 0) + 1
    top_categories = [
        {"category": k, "count": v}
        for k, v in sorted(category_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
    ]

    return {
        "total_scanned": total,
        "safe_count": safe_count,
        "suspicious_count": suspicious_count,
        "malicious_count": malicious_count,
        "average_risk_score": avg_risk,
        "overall_status": overall_status,
        "trend": list(trend_map.values()),
        "categories": top_categories,
        "recent_scans": scans[:6],
        "model_mode": MODEL_MODE,
    }

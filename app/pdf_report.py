"""Pure-Python PDF 1.4 security report generator (zero external dependencies).

Produces a valid, polished single-page cybersecurity report with vector banner,
shield graphic, color-coded verdict badge, risk bar gauge, metadata table,
simulated LSTM attention bars, analysis summary, recommended actions, and
an explicit academic prototype disclaimer footer.
"""

from datetime import datetime
from typing import Any, Dict, List, Tuple

from .config import (
    CLASS_MALICIOUS,
    CLASS_SUSPICIOUS,
    ENGINE_NOTE,
)

PAGE_W = 612.0
PAGE_H = 792.0
MARGIN = 36.0
CONTENT_W = PAGE_W - 2 * MARGIN


def _pdf_escape(text: str) -> str:
    """Sanitize to ASCII/WinAnsi safe string and escape PDF literal delimiters."""
    safe = (text or "").replace("\r", " ").replace("\n", " ")
    safe = (
        safe.replace("\u2014", "-")
        .replace("\u2013", "-")
        .replace("\u00b7", "|")
        .replace("\u2019", "'")
        .replace("\u2018", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u26a0", "!")
        .replace("\ufe0f", "")
    )
    ascii_only = safe.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_only.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_text(text: str, max_chars: int) -> List[str]:
    """Word-wrap text cleanly without breaking short words unnecessarily."""
    words = (text or "").split()
    if not words:
        return [""]
    lines: List[str] = []
    current = ""
    for word in words:
        # Hard-break very long tokens like SHA-256 hashes or filenames
        while len(word) > max_chars:
            if current:
                lines.append(current)
                current = ""
            lines.append(word[:max_chars])
            word = word[max_chars:]
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= max_chars:
            current += " " + word
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def _format_bytes(num_bytes: int) -> str:
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.2f} {unit} ({num_bytes:,} bytes)"
        size /= 1024.0
    return f"{num_bytes:,} bytes"


def _format_date(iso_str: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_str)
        return dt.strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    except Exception:
        return str(iso_str)


def _rgb(hex_color: str) -> Tuple[float, float, float]:
    h = hex_color.lstrip("#")
    return (
        int(h[0:2], 16) / 255.0,
        int(h[2:4], 16) / 255.0,
        int(h[4:6], 16) / 255.0,
    )


class _PDFCanvas:
    def __init__(self) -> None:
        self.cmds: List[str] = []

    def rect(self, x: float, y: float, w: float, h: float, fill: str = "", stroke: str = "", lw: float = 1.0) -> None:
        self.cmds.append("q")
        if fill:
            r, g, b = _rgb(fill)
            self.cmds.append(f"{r:.3f} {g:.3f} {b:.3f} rg")
        if stroke:
            r, g, b = _rgb(stroke)
            self.cmds.append(f"{r:.3f} {g:.3f} {b:.3f} RG {lw:.2f} w")
        self.cmds.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re")
        if fill and stroke:
            self.cmds.append("B")
        elif fill:
            self.cmds.append("f")
        elif stroke:
            self.cmds.append("S")
        self.cmds.append("Q")

    def line(self, x1: float, y1: float, x2: float, y2: float, color: str = "#cbd5e1", lw: float = 0.8) -> None:
        r, g, b = _rgb(color)
        self.cmds.append(
            f"q {r:.3f} {g:.3f} {b:.3f} RG {lw:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q"
        )

    def shield_icon(self, cx: float, cy: float, size: float, stroke: str = "#00f5a0", fill: str = "#0b2239") -> None:
        """Draw a crisp geometric cybersecurity shield vector emblem."""
        r_f, g_f, b_f = _rgb(fill)
        r_s, g_s, b_s = _rgb(stroke)
        w = size * 0.44
        top = cy + size * 0.50
        mid = cy - size * 0.05
        bot = cy - size * 0.52
        self.cmds.append(f"q {r_f:.3f} {g_f:.3f} {b_f:.3f} rg {r_s:.3f} {g_s:.3f} {b_s:.3f} RG 1.8 w")
        self.cmds.append(f"{cx:.2f} {top:.2f} m")
        self.cmds.append(f"{cx + w:.2f} {top - size * 0.14:.2f} l")
        self.cmds.append(f"{cx + w * 0.92:.2f} {mid:.2f} l")
        self.cmds.append(f"{cx:.2f} {bot:.2f} l")
        self.cmds.append(f"{cx - w * 0.92:.2f} {mid:.2f} l")
        self.cmds.append(f"{cx - w:.2f} {top - size * 0.14:.2f} l h B Q")
        # Inner checkmark / pulse line
        self.cmds.append(f"q {r_s:.3f} {g_s:.3f} {b_s:.3f} RG 1.7 w")
        self.cmds.append(
            f"{cx - w * 0.42:.2f} {cy:.2f} m {cx - w * 0.08:.2f} {cy - size * 0.16:.2f} l "
            f"{cx + w * 0.46:.2f} {cy + size * 0.16:.2f} l S Q"
        )

    def text(self, x: float, y: float, text: str, font: str = "F1", size: float = 10.0, color: str = "#0f172a") -> None:
        r, g, b = _rgb(color)
        esc = _pdf_escape(text)
        self.cmds.append(
            f"BT /{font} {size:.1f} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.2f} {y:.2f} Tm ({esc}) Tj ET"
        )

    def text_right(self, x_right: float, y: float, text: str, font: str = "F1", size: float = 10.0, color: str = "#0f172a") -> None:
        # Approximate average Helvetica character width for crisp right alignment
        char_factor = 0.54 if font == "F2" else 0.50 if font == "F1" else 0.59
        est_w = len(text) * size * char_factor
        self.text(x_right - est_w, y, text, font=font, size=size, color=color)

    def build_stream(self) -> bytes:
        return "\n".join(self.cmds).encode("latin-1")


def _assemble_pdf(stream: bytes) -> bytes:
    """Wrap content stream in a valid PDF 1.4 document with Helvetica & Courier fonts."""
    objs: List[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> "
            b"/Contents 7 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
        b"6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n",
        (
            f"7 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: List[int] = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        (
            f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def generate_security_report_pdf(scan: Dict[str, Any]) -> bytes:
    """Render a complete downloadable PDF report for a single scan record."""
    c = _PDFCanvas()
    details = scan.get("details") or {}
    cls = scan.get("classification", "Safe")
    risk = max(0, min(100, int(scan.get("risk_score", 0))))

    if cls == CLASS_MALICIOUS:
        accent = "#dc2626"
        soft_bg = "#fef2f2"
        soft_border = "#fecaca"
        verdict_note = "CRITICAL ALERT - DO NOT EXECUTE OR OPEN"
    elif cls == CLASS_SUSPICIOUS:
        accent = "#d97706"
        soft_bg = "#fffbeb"
        soft_border = "#fde68a"
        verdict_note = "CAUTION - MANUAL SECURITY REVIEW RECOMMENDED"
    else:
        accent = "#059669"
        soft_bg = "#ecfdf5"
        soft_border = "#a7f3d0"
        verdict_note = "LOW RISK - NO THREAT INDICATORS DETECTED"

    # Subtle page background border
    c.rect(0, 0, PAGE_W, PAGE_H, fill="#f8fafc")

    # Top dark cybersecurity banner
    banner_h = 92
    banner_y = PAGE_H - banner_h
    c.rect(0, banner_y, PAGE_W, banner_h, fill="#070d1c")
    c.rect(0, banner_y, PAGE_W, 4, fill="#00d4ff")
    c.shield_icon(MARGIN + 22, banner_y + 48, 38, stroke="#00f5a0", fill="#0e1e38")
    c.text(MARGIN + 52, banner_y + 52, "ThreatShield", font="F2", size=21, color="#ffffff")
    c.text(MARGIN + 52, banner_y + 34, "Intelligent Ransomware Detection | Security Report", font="F1", size=9.5, color="#94a3b8")
    c.rect(MARGIN + 52, banner_y + 15, 206, 14, fill="#102542", stroke="#00d4ff", lw=0.6)
    c.text(MARGIN + 58, banner_y + 19, "STATIC HEURISTIC ENGINE | LSTM READY", font="F2", size=6.8, color="#38bdf8")

    # Scan ID & Date on banner right
    c.text_right(PAGE_W - MARGIN, banner_y + 54, f"REPORT ID: {scan.get('id', 'N/A')}", font="F2", size=9.5, color="#00f5a0")
    c.text_right(PAGE_W - MARGIN, banner_y + 38, _format_date(scan.get("scan_date", "")), font="F1", size=8.5, color="#cbd5e1")
    c.text_right(PAGE_W - MARGIN, banner_y + 22, "Static Metadata Analysis Only", font="F1", size=7.8, color="#64748b")

    # Verdict & Risk Score Card
    cursor_y = banner_y - 18
    verdict_h = 84
    verdict_y = cursor_y - verdict_h
    c.rect(MARGIN, verdict_y, CONTENT_W, verdict_h, fill=soft_bg, stroke=soft_border, lw=1.2)
    c.rect(MARGIN, verdict_y, 7, verdict_h, fill=accent)

    c.text(MARGIN + 20, verdict_y + 62, "DETECTION RESULT", font="F2", size=8.0, color="#475569")
    c.text(MARGIN + 20, verdict_y + 36, cls.upper(), font="F2", size=22.0, color=accent)
    c.text(MARGIN + 20, verdict_y + 17, verdict_note, font="F2", size=8.0, color=accent)

    # Risk gauge on right side of verdict card
    gauge_w = 195
    gauge_x = PAGE_W - MARGIN - gauge_w - 18
    c.text(gauge_x, verdict_y + 62, "RISK SCORE", font="F2", size=8.0, color="#475569")
    c.text_right(gauge_x + gauge_w, verdict_y + 42, f"{risk}%", font="F2", size=24.0, color=accent)
    bar_y = verdict_y + 22
    bar_h = 11
    c.rect(gauge_x, bar_y, gauge_w, bar_h, fill="#e2e8f0")
    fill_w = max(4.0, gauge_w * (risk / 100.0))
    c.rect(gauge_x, bar_y, fill_w, bar_h, fill=accent)
    c.text(gauge_x, verdict_y + 10, "0% Safe", font="F1", size=6.8, color="#64748b")
    c.text(gauge_x + gauge_w * 0.42, verdict_y + 10, "50%", font="F1", size=6.8, color="#64748b")
    c.text_right(gauge_x + gauge_w, verdict_y + 10, "100% Critical", font="F1", size=6.8, color="#64748b")

    # Section 1: File & Scan Metadata Table
    cursor_y = verdict_y - 20
    c.text(MARGIN, cursor_y, "1. FILE & SCAN METADATA", font="F2", size=9.5, color="#0f172a")
    c.line(MARGIN, cursor_y - 4, PAGE_W - MARGIN, cursor_y - 4, color="#00d4ff", lw=1.2)

    meta_h = 112
    meta_y = cursor_y - 12 - meta_h
    c.rect(MARGIN, meta_y, CONTENT_W, meta_h, fill="#ffffff", stroke="#cbd5e1", lw=0.8)

    col_mid = MARGIN + CONTENT_W * 0.49
    rows_left = [
        ("File Name:", scan.get("file_name", "unknown")),
        ("File Size:", _format_bytes(int(scan.get("file_size", 0)))),
        ("File Extension:", scan.get("file_type", "none")),
        ("Scan Date / Time:", _format_date(scan.get("scan_date", ""))),
    ]
    rows_right = [
        ("Threat Class:", scan.get("threat_category", "Unknown")),
        ("Scan Status:", scan.get("scan_status", "Completed")),
        ("Entropy (Static):", f"{details.get('entropy', 'N/A')} bits / byte"),
        ("Confidence Score:", f"{details.get('confidence', 'N/A')}%"),
    ]

    ry = meta_y + meta_h - 19
    for (k1, v1), (k2, v2) in zip(rows_left, rows_right):
        c.text(MARGIN + 12, ry, k1, font="F2", size=7.8, color="#475569")
        v1_disp = str(v1)[:34] + ("..." if len(str(v1)) > 34 else "")
        c.text(MARGIN + 92, ry, v1_disp, font="F1", size=8.0, color="#0f172a")

        c.text(col_mid + 8, ry, k2, font="F2", size=7.8, color="#475569")
        v2_disp = str(v2)[:44] + ("..." if len(str(v2)) > 44 else "")
        c.text(col_mid + 84, ry, v2_disp, font="F1", size=7.5, color="#0f172a")
        ry -= 20

    # Full-width SHA-256 line
    c.line(MARGIN + 10, meta_y + 24, PAGE_W - MARGIN - 10, meta_y + 24, color="#e2e8f0", lw=0.6)
    c.text(MARGIN + 12, meta_y + 10, "SHA-256 Digest:", font="F2", size=7.8, color="#475569")
    c.text(MARGIN + 96, meta_y + 10, str(scan.get("sha256", "N/A")), font="F3", size=7.4, color="#334155")

    # Section 2: Security Analysis Summary
    cursor_y = meta_y - 20
    c.text(MARGIN, cursor_y, "2. SECURITY ANALYSIS SUMMARY", font="F2", size=9.5, color="#0f172a")
    c.line(MARGIN, cursor_y - 4, PAGE_W - MARGIN, cursor_y - 4, color="#00d4ff", lw=1.2)

    summary_lines = _wrap_text(scan.get("analysis_summary", ""), 96)[:6]
    sum_h = 22 + len(summary_lines) * 13.5
    sum_y = cursor_y - 12 - sum_h
    c.rect(MARGIN, sum_y, CONTENT_W, sum_h, fill="#ffffff", stroke="#cbd5e1", lw=0.8)
    ly = sum_y + sum_h - 17
    for line in summary_lines:
        c.text(MARGIN + 12, ly, line, font="F1", size=8.8, color="#1e293b")
        ly -= 13.5

    # Section 3: Two-column Indicators & API Pattern Profile
    cursor_y = sum_y - 20
    c.text(MARGIN, cursor_y, "3. DETECTION INDICATORS & API SEQUENCE PROFILE", font="F2", size=9.5, color="#0f172a")
    c.line(MARGIN, cursor_y - 4, PAGE_W - MARGIN, cursor_y - 4, color="#00d4ff", lw=1.2)

    panel_h = 136
    panel_y = cursor_y - 12 - panel_h
    gap = 12
    left_w = (CONTENT_W - gap) * 0.49
    right_w = CONTENT_W - gap - left_w
    right_x = MARGIN + left_w + gap

    # Left panel: indicators
    c.rect(MARGIN, panel_y, left_w, panel_h, fill="#ffffff", stroke="#cbd5e1", lw=0.8)
    c.text(MARGIN + 10, panel_y + panel_h - 16, "Static & Heuristic Indicators", font="F2", size=8.3, color="#0f172a")
    indicators = details.get("indicators") or ["No notable anomalies recorded."]
    iy = panel_y + panel_h - 33
    for ind in indicators[:5]:
        wrapped = _wrap_text(str(ind), 42)[:2]
        c.rect(MARGIN + 11, iy + 2, 4, 4, fill=accent)
        for wl in wrapped:
            c.text(MARGIN + 20, iy, wl, font="F1", size=7.8, color="#334155")
            iy -= 10.5
        iy -= 4

    # Right panel: API call pattern profile (illustrative)
    c.rect(right_x, panel_y, right_w, panel_h, fill="#0b1426", stroke="#1e3a5f", lw=0.8)
    c.text(right_x + 10, panel_y + panel_h - 16, "API Call Pattern Weights (Heuristic Map)", font="F2", size=8.0, color="#38bdf8")
    api_seq = details.get("api_sequence_preview") or []
    ay = panel_y + panel_h - 32
    max_bar = 82.0
    for item in api_seq[:8]:
        tok = str(item.get("token", "API"))[:22]
        att = max(0.0, min(1.0, float(item.get("attention", 0.0))))
        c.text(right_x + 10, ay, tok, font="F3", size=6.6, color="#cbd5e1")
        bx = right_x + 124
        c.rect(bx, ay, max_bar, 6.5, fill="#1e293b")
        bar_col = "#ff3b5c" if att >= 0.7 else "#f59e0b" if att >= 0.35 else "#00f5a0"
        c.rect(bx, ay, max(2.0, max_bar * att), 6.5, fill=bar_col)
        c.text_right(right_x + right_w - 8, ay, f"{int(round(att * 100))}%", font="F1", size=6.6, color="#94a3b8")
        ay -= 12.2

    # Section 4: Recommended Security Action
    cursor_y = panel_y - 20
    c.text(MARGIN, cursor_y, "4. RECOMMENDED SECURITY ACTION", font="F2", size=9.5, color="#0f172a")
    c.line(MARGIN, cursor_y - 4, PAGE_W - MARGIN, cursor_y - 4, color="#00d4ff", lw=1.2)

    action_lines = _wrap_text(scan.get("recommended_action", ""), 95)[:4]
    act_h = 20 + len(action_lines) * 13.5
    act_y = cursor_y - 12 - act_h
    c.rect(MARGIN, act_y, CONTENT_W, act_h, fill=soft_bg, stroke=soft_border, lw=1.0)
    c.rect(MARGIN, act_y, 5, act_h, fill=accent)
    ay2 = act_y + act_h - 16
    for line in action_lines:
        c.text(MARGIN + 14, ay2, line, font="F2", size=8.6, color="#0f172a")
        ay2 -= 13.5

    # Footer / Engine Note
    footer_h = 54
    footer_y = 26
    c.rect(MARGIN, footer_y, CONTENT_W, footer_h, fill="#f1f5f9", stroke="#cbd5e1", lw=0.7)
    c.text(MARGIN + 10, footer_y + 40, "ANALYSIS ENGINE & SAFETY NOTE", font="F2", size=7.2, color="#334155")
    disc_lines = _wrap_text(ENGINE_NOTE, 132)[:3]
    dy = footer_y + 28
    for dl in disc_lines:
        c.text(MARGIN + 10, dy, dl, font="F1", size=6.8, color="#475569")
        dy -= 9.0
    c.text(MARGIN + 10, footer_y + 6, "ThreatShield | Intelligent Ransomware Detection System", font="F1", size=6.5, color="#64748b")
    c.text_right(PAGE_W - MARGIN - 10, footer_y + 6, "Page 1 of 1", font="F1", size=6.5, color="#64748b")

    return _assemble_pdf(c.build_stream())

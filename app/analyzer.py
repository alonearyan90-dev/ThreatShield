

import hashlib
import math
import os
import re
from collections import Counter
from typing import Any, Dict, List

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".msi", ".xlsm", ".docm", ".pptm", ".jar",
}

RANSOMWARE_EXTENSION_HINTS = {
    ".locked", ".lockbit", ".wncry", ".wcry", ".crypt", ".enc", ".ryuk", ".netwalker",
}

HIGH_RISK_KEYWORDS = [
    "lockbit", "wannacry", "wncry", "netwalker", "ransom", "vssadmin",
    "delete shadows", "bcdedit", "cryptencrypt", "decrypt_instructions",
    "readme_to_decrypt", "bitcoin", "wallet", "shadowcopy", "wbadmin",
    "disable_defender", "encrypt_files", "payload_simulation", "malicious_demo",
]

MEDIUM_RISK_KEYWORDS = [
    "powershell", "cmd.exe", "reg add", "regsetvalue", "virtualalloc",
    "writeprocessmemory", "macro", "autoopen", "base64", "obfuscate",
    "suspicious", "dropper", "invoke-expression", "hidden", "bypass",
    "socket", "downloadstring", "shellexecute", "urldownload",
]


def sanitize_filename(raw_name: str) -> str:
    """Keep only a safe display basename without path traversal characters."""
    name = os.path.basename((raw_name or "uploaded_sample.txt").replace("\\", "/"))
    name = re.sub(r"[\x00-\x1f\x7f<>:\"/\\|?*]+", "_", name).strip()
    return name[:120] if name else "uploaded_sample.txt"


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    sample = data[: min(len(data), 524_288)]  # Cap at 512 KB for instant speed
    counts = Counter(sample)
    length = len(sample)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 2)


def extract_static_features(
    file_name: str,
    data: bytes,
    reported_size: int | None = None,
    sha256_override: str | None = None,
) -> Dict[str, Any]:
    """Extract purely static, safe indicators from file bytes in memory."""
    safe_name = sanitize_filename(file_name)
    lower_name = safe_name.lower()
    _, ext = os.path.splitext(lower_name)
    if not ext:
        ext = "none"

    if sha256_override and re.fullmatch(r"[0-9a-fA-F]{64}", sha256_override.strip()):
        sha256_hash = sha256_override.strip().lower()
    else:
        sha256_hash = hashlib.sha256(data).hexdigest()

    effective_size = int(reported_size) if (reported_size is not None and int(reported_size) >= 0) else len(data)
    entropy = shannon_entropy(data)

    # Safe text scan on first 256 KB only (never executes anything)
    # Strip brand names so they never self-trigger keyword matches
    text_slice = data[:262_144].decode("utf-8", errors="ignore").lower()
    combined_search = f"{lower_name}\n{text_slice}".replace("ransomshield", "").replace("threatshield", "")

    def _matches_kw(keyword: str, text: str) -> bool:
        if " " in keyword or "_" in keyword or "." in keyword:
            return keyword in text
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", text))

    high_hits: List[str] = [kw for kw in HIGH_RISK_KEYWORDS if _matches_kw(kw, combined_search)]
    med_hits: List[str] = [kw for kw in MEDIUM_RISK_KEYWORDS if _matches_kw(kw, combined_search)]

    # Check common magic bytes read-only (MZ = PE header, %PDF = PDF, PK = ZIP/Office)
    magic = data[:8]
    pe_header = magic.startswith(b"MZ")
    pdf_header = magic.startswith(b"%PDF")
    zip_header = magic.startswith(b"PK\x03\x04")
    png_header = magic.startswith(b"\x89PNG")

    name_parts = lower_name.split(".")
    double_extension = False
    if len(name_parts) >= 3:
        inner_ext = "." + name_parts[-2]
        if inner_ext in SUSPICIOUS_EXTENSIONS or inner_ext in RANSOMWARE_EXTENSION_HINTS:
            double_extension = True

    ransomware_ext = ext in RANSOMWARE_EXTENSION_HINTS or any(
        hint in lower_name for hint in (".lockbit", ".wncry", ".crypt", ".locked")
    )
    macro_or_script_ext = ext in SUSPICIOUS_EXTENSIONS

    return {
        "file_name": safe_name,
        "file_size": effective_size,
        "file_type": ext,
        "sha256": sha256_hash,
        "entropy": entropy,
        "high_risk_keywords": high_hits[:8],
        "medium_risk_keywords": med_hits[:8],
        "static_flags": {
            "pe_header_detected": pe_header,
            "pdf_header_detected": pdf_header,
            "zip_container_detected": zip_header,
            "png_image_detected": png_header,
            "double_extension": double_extension,
            "high_entropy": entropy >= 7.2,
            "macro_or_script_ext": macro_or_script_ext,
            "ransomware_extension": ransomware_ext,
        },
    }

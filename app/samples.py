"""Generator for harmless plain-text sample files for testing ThreatShield."""

from typing import Dict, Tuple

DEMO_SAMPLES: Dict[str, Tuple[str, str]] = {
    "safe": (
        "invoice_2026_verified.txt",
        """ThreatShield — Benign Test File
Document Type: Project Invoice Summary
Reference ID: TS-2026-0419
Status: Clean Plain-Text File

Notes:
This text file contains standard sample metadata with readable words and
numeric references for verifying low-risk (Safe) file scanning.
""",
    ),
    "suspicious": (
        "macro_report_draft.ps1.txt",
        """ThreatShield — Suspicious Pattern Test File
Document Type: Script Metadata Sample (Plain Text Only)
Reference ID: TS-SUSP-0208

Heuristic Markers (Plain Text):
macro autoopen powershell hidden bypass base64 obfuscate reg add
virtualalloc dropper suspicious

Note:
Harmless plain-text file containing heuristic script markers.
""",
    ),
    "malicious": (
        "lockbit_analysis_sample.txt",
        """ThreatShield — High-Risk Ransomware Pattern Test File
Document Type: Static Signature Test File (Plain Text Only)
Reference ID: TS-MAL-0991

Detection Markers (Plain Text):
lockbit ransomware payload_simulation cryptencrypt
vssadmin delete shadows bcdedit shadowcopy wbadmin readme_to_decrypt
decrypt_instructions encrypt_files disable_defender

SAFETY NOTE:
Harmless plain-text file containing static ransomware keywords only.
Contains zero executable instructions.
""",
    ),
}


def get_demo_sample(kind: str) -> Tuple[str, bytes]:
    key = (kind or "safe").lower()
    if key not in DEMO_SAMPLES:
        key = "safe"
    filename, text = DEMO_SAMPLES[key]
    return filename, text.encode("utf-8")

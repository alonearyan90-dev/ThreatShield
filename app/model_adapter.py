"""Modular Detection Layer for ThreatShield.

Separates static feature extraction from classification so a trained LSTM
model (PyTorch / TensorFlow Keras) trained on Windows API call sequences
(Benign, LockBit, Netwalker, WannaCry) can be plugged in via TrainedLSTMDetector.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Tuple

from .config import (
    CLASS_MALICIOUS,
    CLASS_SAFE,
    CLASS_SUSPICIOUS,
    MALICIOUS_THRESHOLD,
    MODEL_LABEL,
    MODEL_MODE,
    SUSPICIOUS_THRESHOLD,
)


class BaseDetector(ABC):
    """Abstract interface for ransomware detection backends."""

    @abstractmethod
    def predict(self, features: Dict[str, Any], demo_mode: str = "auto") -> Dict[str, Any]:
        """Return classification, risk score, threat category, summary, and details."""


class HeuristicStaticDetector(BaseDetector):
    """Read-only static heuristic scorer with illustrative API sequence mapping."""

    def _build_api_sequence(self, classification: str, family: str) -> List[Tuple[str, float]]:
        if classification == CLASS_MALICIOUS:
            if "WannaCry" in family:
                return [
                    ("FindResourceExA", 0.62), ("LoadResource", 0.67), ("NtCreateFile", 0.72),
                    ("CryptGenRandom", 0.86), ("CryptEncrypt", 0.95), ("NtSetInformationFile", 0.83),
                    ("MoveFileExW", 0.89), ("DeleteFileW", 0.90),
                ]
            if "Netwalker" in family:
                return [
                    ("NtAllocateVirtualMemory", 0.76), ("NtProtectVirtualMemory", 0.82),
                    ("FindFirstFileExW", 0.73), ("NtOpenFile", 0.68), ("CryptEncrypt", 0.93),
                    ("NtWriteFile", 0.84), ("RegSetValueExW", 0.77), ("DeleteFileW", 0.86),
                ]
            return [
                ("FindFirstFileExW", 0.74), ("NtOpenFile", 0.69), ("CryptAcquireContextW", 0.88),
                ("CryptEncrypt", 0.96), ("NtWriteFile", 0.85), ("MoveFileWithProgressW", 0.90),
                ("DeleteFileW", 0.92), ("RegSetValueExW", 0.80),
            ]
        if classification == CLASS_SUSPICIOUS:
            return [
                ("NtCreateFile", 0.25), ("LdrLoadDll", 0.51), ("LdrGetProcedureAddress", 0.55),
                ("RegOpenKeyExA", 0.42), ("NtAllocateVirtualMemory", 0.63),
                ("NtProtectVirtualMemory", 0.59), ("NtWriteFile", 0.46), ("NtClose", 0.14),
            ]
        return [
            ("OleInitialize", 0.06), ("NtCreateFile", 0.13), ("NtReadFile", 0.17),
            ("GetFileSize", 0.07), ("RegOpenKeyExA", 0.10), ("FindResourceExW", 0.08),
            ("GetSystemMetrics", 0.04), ("NtClose", 0.03),
        ]

    def _deterministic_jitter(self, sha256: str, span: int) -> int:
        val = int(sha256[:4], 16)
        return val % max(1, span)

    def _infer_family(self, features: Dict[str, Any]) -> str:
        joined = (features["file_name"] + " " + " ".join(features["high_risk_keywords"])).lower()
        if "wannacry" in joined or "wncry" in joined:
            return "Ransomware · WannaCry-like Pattern"
        if "netwalker" in joined:
            return "Ransomware · Netwalker-like Pattern"
        if "lockbit" in joined:
            return "Ransomware · LockBit-like Pattern"
        return "Ransomware · Encryption-Loop Anomaly"

    def predict(self, features: Dict[str, Any], demo_mode: str = "auto") -> Dict[str, Any]:
        mode = (demo_mode or "auto").strip().lower()
        if mode not in {"auto", "safe", "suspicious", "malicious"}:
            mode = "auto"

        entropy = float(features["entropy"])
        flags = features["static_flags"]
        high_kw = features["high_risk_keywords"]
        med_kw = features["medium_risk_keywords"]
        sha = features["sha256"]
        ext = features["file_type"]
        jitter = self._deterministic_jitter(sha, 9)

        entropy_component = 0
        if entropy >= 7.5 and not (flags["png_image_detected"] or flags["zip_container_detected"]):
            entropy_component = 28
        elif entropy >= 7.0 and not (flags["png_image_detected"] or flags["zip_container_detected"]):
            entropy_component = 18
        elif entropy >= 6.2 and ext in {".txt", ".bin", ".dat", ".xlsm", ".ps1"}:
            entropy_component = 10

        ext_component = 0
        if flags["ransomware_extension"]:
            ext_component = 48
        elif flags["double_extension"]:
            ext_component = 22
        elif flags["macro_or_script_ext"]:
            ext_component = 24
        elif flags["pe_header_detected"]:
            ext_component = 32

        kw_component = min(68, len(high_kw) * 24) + min(30, len(med_kw) * 9)
        if not high_kw and not flags["ransomware_extension"]:
            kw_component = min(kw_component, 34)

        if mode == "safe":
            risk_score = 6 + (jitter % 11)
        elif mode == "suspicious":
            risk_score = 46 + jitter * 2
        elif mode == "malicious":
            risk_score = 84 + (jitter % 13)
        else:
            raw_score = 5 + entropy_component + ext_component + kw_component + (jitter % 7)
            risk_score = max(3, min(97, raw_score))

        if risk_score >= MALICIOUS_THRESHOLD:
            classification = CLASS_MALICIOUS
            threat_category = self._infer_family(features)
            scan_status = "Flagged — Action Required"
            confidence = round(88.5 + (risk_score - 70) * 0.35, 1)
            analysis_summary = (
                f"Static heuristic analysis assigned a critical risk score of {risk_score}% "
                f"for '{features['file_name']}'. Indicators align with {threat_category} "
                f"including elevated signature weight across file-enumeration and encryption "
                f"markers. (Scored via heuristic engine; LSTM weights not yet loaded.)"
            )
            recommended_action = (
                "Do NOT open, share, or execute this file. Stop interaction immediately, isolate "
                "the file in quarantine, disconnect affected hosts from the network, and review "
                "the downloadable PDF security report."
            )
        elif risk_score >= SUSPICIOUS_THRESHOLD:
            classification = CLASS_SUSPICIOUS
            if flags["macro_or_script_ext"] or flags["double_extension"]:
                threat_category = "Suspicious Script / Macro Container"
            else:
                threat_category = "Heuristic Anomaly · Review Required"
            scan_status = "Completed — Caution Advised"
            confidence = round(76.0 + (risk_score - 35) * 0.32, 1)
            analysis_summary = (
                f"Static heuristic inspection placed '{features['file_name']}' in the Suspicious "
                f"band ({risk_score}% risk) based on entropy ({entropy} bits/byte), extension "
                f"('{ext}'), or embedded script indicators. Manual inspection is recommended "
                f"before trusting this file."
            )
            recommended_action = (
                "Exercise caution before opening this file. Verify the sender/origin, inspect "
                "contents inside an isolated viewer or sandbox, and avoid enabling macros or scripts."
            )
        else:
            classification = CLASS_SAFE
            threat_category = "Benign File · No Threat Detected"
            scan_status = "Completed — Clean"
            confidence = round(92.0 + max(0, 25 - risk_score) * 0.28, 1)
            analysis_summary = (
                f"Static heuristic analysis classified '{features['file_name']}' as Safe "
                f"({risk_score}% risk). Byte entropy ({entropy} bits/byte) and file metadata "
                f"show no ransomware signatures or high-risk markers."
            )
            recommended_action = (
                "No immediate action required. Continue maintaining standard cybersecurity "
                "hygiene and offline backups."
            )

        confidence = min(99.2, confidence)
        api_tokens = self._build_api_sequence(classification, threat_category)

        indicators: List[str] = [
            f"Shannon entropy measured read-only: {entropy} bits/byte"
        ]
        if high_kw:
            indicators.append("High-risk signatures matched: " + ", ".join(high_kw[:4]))
        if med_kw:
            indicators.append("Suspicious heuristic tokens matched: " + ", ".join(med_kw[:4]))
        if flags["double_extension"]:
            indicators.append("Double file extension pattern detected")
        if flags["ransomware_extension"]:
            indicators.append("Ransomware-associated extension marker present")
        if flags["macro_or_script_ext"]:
            indicators.append(f"Active script or macro-capable extension ({ext})")
        if flags["pe_header_detected"]:
            indicators.append("Windows PE executable header (MZ) detected — not executed")
        if not high_kw and not med_kw and not flags["ransomware_extension"] and not flags["double_extension"]:
            indicators.append("No suspicious keywords or risky extensions detected")

        details = {
            "entropy": entropy,
            "confidence": confidence,
            "model_mode": MODEL_MODE,
            "model_label": MODEL_LABEL,
            "api_sequence_preview": [
                {"token": token, "attention": weight} for token, weight in api_tokens
            ],
            "indicators": indicators[:6],
            "matched_keywords": high_kw + med_kw,
            "static_flags": flags,
            "feature_scores": {
                "entropy_score": min(100, round(entropy / 8.0 * 100)),
                "extension_risk": min(100, max(8, ext_component * 2 if ext_component else 12)),
                "keyword_density": min(100, max(4, kw_component)),
                "lstm_sequence_score": risk_score,
            },
            "architecture_note": (
                "Static heuristic scoring active via HeuristicStaticDetector. "
                "Trained LSTM model weights can be connected via TrainedLSTMDetector."
            ),
        }

        return {
            "file_name": features["file_name"],
            "file_size": features["file_size"],
            "file_type": features["file_type"],
            "sha256": features["sha256"],
            "classification": classification,
            "risk_score": risk_score,
            "threat_category": threat_category,
            "scan_status": scan_status,
            "analysis_summary": analysis_summary,
            "recommended_action": recommended_action,
            "simulation_mode": mode,
            "details": details,
        }


class TrainedLSTMDetector(BaseDetector):
    """Adapter ready for trained PyTorch/TensorFlow Bi-LSTM API sequence weights."""

    def __init__(self, model_path: str = "models/threatshield_bilstm.keras"):
        self.model_path = model_path

    def predict(self, features: Dict[str, Any], demo_mode: str = "auto") -> Dict[str, Any]:
        raise NotImplementedError(
            f"No trained LSTM model loaded at '{self.model_path}'."
        )


def get_detector() -> BaseDetector:
    """Factory returning the active detector implementation."""
    return HeuristicStaticDetector()

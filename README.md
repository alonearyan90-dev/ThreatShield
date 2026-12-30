# ThreatShield — Intelligent Ransomware Detection System

A clean, interactive cybersecurity web application for pre-execution file scanning, risk scoring, threat alerting, and downloadable PDF incident reporting.

## Quick Start

Requires Python 3.10+ (zero external packages needed).

```bash
cd ransomshield-ai
python server.py
```

Open **http://127.0.0.1:8000** in your browser.

## Engine Architecture

- **Active Engine:** `HeuristicStaticDetector` — performs read-only in-memory static inspection (SHA-256 hashing, Shannon entropy, magic headers, double-extension checks, and ransomware signature markers). Uploaded files are never executed, modified, encrypted, or deleted.
- **LSTM Adapter Ready:** `TrainedLSTMDetector` inside `app/model_adapter.py` implements the same `BaseDetector` interface so trained PyTorch/TensorFlow Bi-LSTM weights (`Benign`, `LockBit`, `Netwalker`, `WannaCry` API call sequences) can be plugged in without changing backend routes or UI code.
- **Current Note:** Trained LSTM model weights are not yet attached; current verdicts come from static heuristic scoring.

## Sample Test Files

Three harmless plain-text files can be downloaded directly from the running server for testing each verdict tier:

- Safe: `http://127.0.0.1:8000/api/samples/safe`
- Suspicious: `http://127.0.0.1:8000/api/samples/suspicious`
- High-Risk: `http://127.0.0.1:8000/api/samples/malicious`

## Key Endpoints

- `GET /api/dashboard` — KPI metrics, security status, 7-day trend, categories, recent scans
- `POST /api/scan` — Safe in-memory multipart file scan
- `GET /api/scans` — Searchable/filterable SQLite scan history
- `GET /api/scans/<id>/report.pdf` — Formatted downloadable PDF 1.4 incident report
- `DELETE /api/scans/<id>` — Remove a scan record
- `GET /api/architecture` — Pipeline layers, engine scope, and roadmap

/* ThreatShield — Modular REST API Client */

(function () {
  // Automatically talk to local Python backend when opened via VS Code Live Server (port 5500-5503)
  const isLiveServer =
    window.location.protocol === "file:" ||
    ((window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost") &&
      ["5500", "5501", "5502", "5503"].includes(window.location.port));
  const API_BASE = isLiveServer ? "http://127.0.0.1:8000" : "";

  // Read-only base64 encoder for the first 256 KB slice so large files never hit serverless payload limits (4.5 MB)
  function bytesToBase64(uint8) {
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < uint8.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, uint8.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  async function computeSha256Hex(file) {
    // Compute SHA-256 safely in browser memory via WebCrypto (skip hashing huge >40 MB files to stay instant)
    if (!window.crypto || !window.crypto.subtle || file.size > 40 * 1024 * 1024) {
      return null;
    }
    try {
      const buf = await file.arrayBuffer();
      const digest = await window.crypto.subtle.digest("SHA-256", buf);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    } catch {
      return null;
    }
  }

  window.RansomAPI = {
    baseUrl: API_BASE,
    isLiveServer,

    async request(url, options = {}) {
      const fullUrl = API_BASE + url;
      let res;
      try {
        res = await fetch(fullUrl, options);
      } catch (err) {
        if (isLiveServer) {
          throw new Error(
            "Backend server not running. Run 'python server.py' or double-click start.bat first."
          );
        }
        throw new Error(`Network error: ${err.message || "Unable to reach server"}`);
      }

      const rawText = await res.text();
      let data = {};
      try {
        data = rawText ? JSON.parse(rawText) : {};
      } catch {
        data = {};
      }

      if (!res.ok) {
        const fallback = res.status === 413
          ? "File is too large for upload limit."
          : `Request failed (HTTP ${res.status})`;
        throw new Error(data.error || fallback);
      }
      return data;
    },

    getHealth() {
      return this.request("/api/health");
    },

    getDashboard() {
      return this.request("/api/dashboard");
    },

    getArchitecture() {
      return this.request("/api/architecture");
    },

    getScans({ classification = "all", q = "", limit = 200 } = {}) {
      const params = new URLSearchParams();
      if (classification && classification !== "all") params.set("classification", classification);
      if (q) params.set("q", q);
      params.set("limit", String(limit));
      return this.request(`/api/scans?${params.toString()}`);
    },

    getScan(id) {
      return this.request(`/api/scans/${encodeURIComponent(id)}`);
    },

    async scanFile(file, demoMode = "auto") {
      // Send compact JSON with full file metadata + SHA-256 + first 256 KB only.
      // Works reliably for any file size on both local server.py and Vercel serverless (no 413 error!).
      const sliceLen = Math.min(file.size, 262144);
      const sampleBuf = await file.slice(0, sliceLen).arrayBuffer();
      const sampleBase64 = bytesToBase64(new Uint8Array(sampleBuf));
      const sha256 = await computeSha256Hex(file);

      const payload = {
        file_name: file.name || "uploaded_file.bin",
        file_size: file.size || 0,
        demo_mode: demoMode,
        sample_base64: sampleBase64,
      };
      if (sha256) payload.sha256 = sha256;

      return this.request("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
    },

    async fetchSampleFile(kind) {
      const res = await fetch(`${API_BASE}/api/samples/${encodeURIComponent(kind)}`);
      if (!res.ok) throw new Error("Unable to load test sample.");
      const blob = await res.blob();
      const names = {
        safe: "invoice_2026_verified.txt",
        suspicious: "macro_report_draft.ps1.txt",
        malicious: "lockbit_analysis_sample.txt",
      };
      return new File([blob], names[kind] || "sample.txt", { type: "text/plain" });
    },

    deleteScan(id) {
      return this.request(`/api/scans/${encodeURIComponent(id)}`, { method: "DELETE" });
    },

    resetDemo() {
      return this.request("/api/scans/reset-demo", { method: "POST" });
    },

    pdfUrl(id) {
      return `${API_BASE}/api/scans/${encodeURIComponent(id)}/report.pdf`;
    },
  };
})();

/* ThreatShield — Modular REST API Client */

window.RansomAPI = {
  async request(url, options = {}) {
    const res = await fetch(url, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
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
    const form = new FormData();
    form.append("file", file, file.name);
    form.append("demo_mode", demoMode);
    return this.request("/api/scan", { method: "POST", body: form });
  },

  async fetchSampleFile(kind) {
    const res = await fetch(`/api/samples/${encodeURIComponent(kind)}`);
    if (!res.ok) throw new Error("Unable to load demo sample.");
    const blob = await res.blob();
    const names = {
      safe: "invoice_2026_verified.txt",
      suspicious: "macro_report_draft.ps1.txt",
      malicious: "lockbit_simulation_sample.txt",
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
    return `/api/scans/${encodeURIComponent(id)}/report.pdf`;
  },
};

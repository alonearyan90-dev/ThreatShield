/* ThreatShield — Main SPA Controller */

(function () {
  const state = {
    view: "dashboard",
    dashboard: null,
    scans: [],
    historyFilter: "all",
    historyQuery: "",
    selectedFile: null,
    isScanning: false,
    lastResult: null,
    activeModalScan: null,
  };

  const VIEW_TITLES = {
    dashboard: "Security Dashboard",
    scan: "File Scanner",
    history: "Scan History",
    architecture: "System Architecture",
    reports: "Security Reports",
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    const num = Math.max(0, Number(bytes) || 0);
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
    return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatDateShort(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return iso;
    }
  }

  function classKey(cls) {
    if (cls === "Highly Malicious") return "malicious";
    if (cls === "Suspicious") return "suspicious";
    return "safe";
  }

  function toast(message, kind = "info") {
    const stack = $("toastStack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 3200);
  }

  /* ---------------- Clock ---------------- */
  function startClock() {
    const update = () => {
      const now = new Date();
      $("liveClock").textContent = now.toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    };
    update();
    setInterval(update, 1000);
  }

  /* ---------------- Navigation ---------------- */
  function switchView(viewName) {
    if (!VIEW_TITLES[viewName]) return;
    state.view = viewName;

    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    const target = $(`view-${viewName}`);
    if (target) target.classList.add("active");

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.nav === viewName);
    });

    $("pageTitle").textContent = VIEW_TITLES[viewName];
    closeSidebar();

    if (viewName === "dashboard" && state.dashboard) {
      requestAnimationFrame(() => {
        RansomCharts.renderTrendChart($("trendChart"), state.dashboard.trend);
      });
    }
    if (viewName === "history") loadHistory();
    if (viewName === "reports") loadReports();
    if (viewName === "architecture") loadArchitecture();
  }

  function openSidebar() {
    $("sidebar").classList.add("open");
    $("sidebarBackdrop").classList.add("open");
  }

  function closeSidebar() {
    $("sidebar").classList.remove("open");
    $("sidebarBackdrop").classList.remove("open");
  }

  /* ---------------- Dashboard ---------------- */
  async function loadDashboard() {
    try {
      const data = await RansomAPI.getDashboard();
      state.dashboard = data;
      renderDashboard(data);
    } catch (err) {
      toast(`Dashboard error: ${err.message}`, "danger");
    }
  }

  function renderDashboard(d) {
    const total = d.total_scanned || 0;
    const safe = d.safe_count || 0;
    const susp = d.suspicious_count || 0;
    const mal = d.malicious_count || 0;

    $("navScanCount").textContent = String(total);
    $("kpiTotal").textContent = String(total);
    $("kpiSafe").textContent = String(safe);
    $("kpiSuspicious").textContent = String(susp);
    $("kpiMalicious").textContent = String(mal);

    const safePct = total ? Math.round((safe / total) * 100) : 0;
    const suspPct = total ? Math.round((susp / total) * 100) : 0;
    const malPct = total ? Math.round((mal / total) * 100) : 0;

    $("kpiSafePct").textContent = `${safePct}% of total`;
    $("kpiSuspiciousPct").textContent = `${suspPct}% caution`;
    $("kpiMaliciousPct").textContent = `${malPct}% critical`;

    $("kpiSafeBar").style.width = `${safePct}%`;
    $("kpiSuspiciousBar").style.width = `${suspPct}%`;
    $("kpiMaliciousBar").style.width = `${malPct}%`;

    $("avgRiskValue").textContent = `${d.average_risk_score ?? 0}%`;

    const st = d.overall_status || { level: "safe", label: "System Protected", description: "" };
    const hero = $("overallStatusHero");
    hero.classList.remove("level-safe", "level-warning", "level-critical");
    hero.classList.add(`level-${st.level}`);
    $("overallStatusLabel").textContent = st.label;
    $("overallStatusDesc").textContent = st.description;

    const iconSvg =
      st.level === "critical"
        ? `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`
        : st.level === "warning"
        ? `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`
        : `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>`;
    $("statusOrbIcon").innerHTML = iconSvg;

    RansomCharts.renderTrendChart($("trendChart"), d.trend || []);
    RansomCharts.renderDonutChart($("donutChart"), $("donutLegend"), safe, susp, mal);
    RansomCharts.renderCategoryBars($("categoryBars"), d.categories || []);

    renderScanTableRows($("recentScansBody"), d.recent_scans || [], false);
  }

  function renderScanTableRows(tbody, scans, showDelete) {
    if (!tbody) return;
    if (!scans.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No scan records found.</td></tr>`;
      return;
    }

    tbody.innerHTML = scans
      .map((s) => {
        const key = classKey(s.classification);
        const col = RansomCharts.colorForClass(s.classification);
        return `
          <tr>
            <td class="mono" style="color:var(--cyan);font-size:12px">${esc(s.id)}</td>
            <td>
              <div class="file-cell-name" title="${esc(s.file_name)}">${esc(s.file_name)}</div>
            </td>
            <td class="mono" style="font-size:12px;color:var(--text-muted)">${formatBytes(s.file_size)}</td>
            <td><span class="verdict-badge ${key}">${esc(s.classification)}</span></td>
            <td>
              <div class="risk-mini">
                <div class="risk-mini-track">
                  <div class="risk-mini-fill" style="width:${s.risk_score}%;background:${col}"></div>
                </div>
                <span class="mono" style="font-size:12px;color:${col}">${s.risk_score}%</span>
              </div>
            </td>
            <td style="font-size:12px;color:var(--text-muted);max-width:210px">${esc(s.threat_category)}</td>
            <td class="mono" style="font-size:11.5px;color:var(--text-dim);white-space:nowrap">${esc(formatDateShort(s.scan_date))}</td>
            <td class="text-right">
              <div class="row-actions">
                <button type="button" class="tbl-btn" data-action="view" data-id="${esc(s.id)}">Report</button>
                <a class="tbl-btn pdf" href="${RansomAPI.pdfUrl(s.id)}" target="_blank">PDF</a>
                ${showDelete ? `<button type="button" class="tbl-btn del" data-action="delete" data-id="${esc(s.id)}" title="Delete record">×</button>` : ""}
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  /* ---------------- Scanner Workflow ---------------- */
  function setSelectedFile(file) {
    state.selectedFile = file;
    if (!file) {
      $("selectedFileCard").classList.add("hidden");
      $("scanFileBtn").disabled = true;
      $("fileInput").value = "";
      return;
    }
    $("selectedFileName").textContent = file.name;
    $("selectedFileMeta").textContent = `${formatBytes(file.size)} · Ready to scan`;
    $("selectedFileCard").classList.remove("hidden");
    $("scanFileBtn").disabled = false;
  }

  function appendTerminalLine(text, color = "#7dd3fc") {
    const term = $("scanTerminal");
    const line = document.createElement("div");
    line.style.color = color;
    line.textContent = text;
    term.appendChild(line);
    term.scrollTop = term.scrollHeight;
  }

  function setProgressUI(pct, stageIdx, stageLabel) {
    const clamped = Math.max(0, Math.min(100, pct));
    const circ = 326.7;
    $("progressRingFill").style.strokeDashoffset = String(circ * (1 - clamped / 100));
    $("progressPctText").textContent = `${Math.round(clamped)}%`;
    $("linearProgressBar").style.width = `${clamped}%`;
    if (stageLabel) $("progressStageLabel").textContent = stageLabel;

    document.querySelectorAll("#scanStageList li").forEach((li, idx) => {
      li.classList.toggle("done", idx < stageIdx);
      li.classList.toggle("active", idx === stageIdx);
    });
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  async function runScan() {
    if (!state.selectedFile || state.isScanning) return;
    state.isScanning = true;
    $("scanFileBtn").disabled = true;

    $("scanIdleCard").classList.add("hidden");
    $("scanResultCard").classList.add("hidden");
    $("scanProgressCard").classList.remove("hidden");
    $("progressFileName").textContent = state.selectedFile.name;
    $("scanTerminal").innerHTML = "";
    setProgressUI(4, 0, "Opening file read-only in memory...");

    // Catch immediately so browser never logs an unhandled rejection during the progress animation
    let apiError = null;
    const apiPromise = RansomAPI.scanFile(state.selectedFile, "auto").catch((err) => {
      apiError = err;
      return null;
    });

    const steps = [
      { pct: 20, stage: 0, label: "Computing SHA-256 digest safely...", log: "[INGEST] Read-only stream opened · zero execution" },
      { pct: 42, stage: 1, label: "Measuring Shannon entropy & extension risk...", log: "[STATIC] Evaluating byte distribution (bits/byte)" },
      { pct: 64, stage: 2, label: "Scanning headers & static signature tokens...", log: "[SIGN]   Checking PE header, double-extensions & markers" },
      { pct: 84, stage: 3, label: "Calculating heuristic risk score...", log: "[SCORE]  Aggregating static weights (LSTM weights pending)" },
      { pct: 96, stage: 4, label: "Saving verdict & report record...", log: "[REPORT] Writing analysis record to SQLite" },
    ];

    try {
      for (const s of steps) {
        setProgressUI(s.pct, s.stage, s.label);
        appendTerminalLine(s.log, s.stage === 3 ? "#00f5a0" : "#7dd3fc");
        await sleep(420);
      }

      const response = await apiPromise;
      if (apiError || !response) {
        throw apiError || new Error("Scan response was empty.");
      }
      setProgressUI(100, 5, "Scan complete.");
      appendTerminalLine(`[DONE]   ${response.scan.classification} (${response.scan.risk_score}% risk)`, "#00f5a0");
      await sleep(240);

      state.lastResult = response.scan;
      state.dashboard = response.dashboard;
      renderDashboard(response.dashboard);
      renderScanResult(response.scan);

      if (response.scan.classification === "Highly Malicious") {
        showMaliciousModal(response.scan);
      } else if (response.scan.classification === "Suspicious") {
        showSuspiciousModal(response.scan);
      } else {
        toast(`Clean: ${response.scan.file_name} (${response.scan.risk_score}% risk)`, "success");
      }
    } catch (err) {
      appendTerminalLine(`[ERROR]  ${err.message}`, "#ff3b5c");
      toast(`Scan failed: ${err.message}`, "danger");
      $("scanProgressCard").classList.add("hidden");
      $("scanIdleCard").classList.remove("hidden");
    } finally {
      state.isScanning = false;
      $("scanFileBtn").disabled = !state.selectedFile;
    }
  }

  function renderScanResult(scan) {
    const key = classKey(scan.classification);
    const details = scan.details || {};

    $("scanProgressCard").classList.add("hidden");
    $("scanResultCard").classList.remove("hidden");

    const banner = $("resultBanner");
    banner.classList.remove("safe", "suspicious", "malicious");
    banner.classList.add(key);

    $("resultVerdict").textContent = scan.classification.toUpperCase();
    $("resultCategory").textContent = scan.threat_category;
    $("resultStatusTag").textContent = scan.scan_status;

    RansomCharts.renderRiskGauge($("resultGauge"), scan.risk_score, scan.classification);

    $("resSize").textContent = formatBytes(scan.file_size);
    $("resEntropy").textContent = `${details.entropy ?? "—"} / 8.0`;
    $("resConfidence").textContent = `${details.confidence ?? "—"}%`;
    $("resId").textContent = scan.id;
    $("resSummary").textContent = scan.analysis_summary;

    RansomCharts.renderAttentionHeatmap($("lstmHeatmap"), details.api_sequence_preview || []);
    RansomCharts.renderFeatureBars($("resFeatureBars"), details.feature_scores || {});

    $("resIndicators").innerHTML = (details.indicators || ["No anomalies detected."])
      .map((item) => `<li>${esc(item)}</li>`)
      .join("");

    const actionBox = $("resActionBox");
    actionBox.classList.remove("safe", "suspicious", "malicious");
    actionBox.classList.add(key);
    $("resActionText").textContent = scan.recommended_action;

    $("resDownloadPdfBtn").href = RansomAPI.pdfUrl(scan.id);
  }

  /* ---------------- Modals ---------------- */
  function showMaliciousModal(scan) {
    state.activeModalScan = scan;
    $("malModalFile").textContent = scan.file_name;
    $("malModalRisk").textContent = `${scan.risk_score}%`;
    $("malModalCat").textContent = scan.threat_category;
    $("maliciousModal").classList.remove("hidden");
  }

  function showSuspiciousModal(scan) {
    state.activeModalScan = scan;
    $("suspModalFile").textContent = scan.file_name;
    $("suspModalRisk").textContent = `${scan.risk_score}%`;
    $("suspModalCat").textContent = scan.threat_category;
    $("suspiciousModal").classList.remove("hidden");
  }

  async function openReportModal(scanOrId) {
    let scan = typeof scanOrId === "object" ? scanOrId : null;
    if (!scan) {
      try {
        const res = await RansomAPI.getScan(scanOrId);
        scan = res.scan;
      } catch (err) {
        toast(`Could not load report: ${err.message}`, "danger");
        return;
      }
    }

    const details = scan.details || {};
    const key = classKey(scan.classification);
    const col = RansomCharts.colorForClass(scan.classification);

    $("reportModalTitle").textContent = `Security Report · ${scan.id}`;
    $("reportModalPdfBtn").href = RansomAPI.pdfUrl(scan.id);
    $("reportModalBody").innerHTML = `
      <div class="result-banner ${key}" style="margin-bottom:0">
        <div>
          <div class="eyebrow">DETECTION CLASSIFICATION</div>
          <div class="result-verdict">${esc(scan.classification.toUpperCase())}</div>
          <div class="result-category">${esc(scan.threat_category)}</div>
        </div>
        <div class="mono" style="font-size:32px;font-weight:900;color:${col}">${scan.risk_score}%</div>
      </div>

      <div class="report-kv-grid">
        <div class="report-kv"><span>File Name</span><strong>${esc(scan.file_name)}</strong></div>
        <div class="report-kv"><span>File Size</span><strong class="mono">${formatBytes(scan.file_size)} (${scan.file_size.toLocaleString()} B)</strong></div>
        <div class="report-kv"><span>Scan Date &amp; Time</span><strong class="mono">${esc(formatDateShort(scan.scan_date))}</strong></div>
        <div class="report-kv"><span>Scan Status</span><strong>${esc(scan.scan_status)}</strong></div>
        <div class="report-kv"><span>Static Entropy</span><strong class="mono">${esc(details.entropy ?? "N/A")} bits/byte</strong></div>
        <div class="report-kv"><span>Confidence Score</span><strong class="mono">${esc(details.confidence ?? "N/A")}%</strong></div>
        <div class="report-kv" style="grid-column:1 / -1"><span>SHA-256 Digest</span><strong class="mono" style="font-size:11.5px">${esc(scan.sha256)}</strong></div>
      </div>

      <div class="result-section" style="margin-bottom:0">
        <h4>Analysis Summary</h4>
        <p>${esc(scan.analysis_summary)}</p>
      </div>

      <div class="result-section" style="margin-bottom:0">
        <h4>API Call Pattern Profile</h4>
        <div id="modalHeatmapSlot"></div>
      </div>

      <div class="result-action-callout ${key}" style="margin-bottom:0">
        <strong>Recommended Action</strong>
        <p>${esc(scan.recommended_action)}</p>
      </div>
    `;

    RansomCharts.renderAttentionHeatmap($("modalHeatmapSlot"), details.api_sequence_preview || []);
    $("reportModal").classList.remove("hidden");
  }

  /* ---------------- History & Reports ---------------- */
  async function loadHistory() {
    try {
      const data = await RansomAPI.getScans({
        classification: state.historyFilter,
        q: state.historyQuery,
      });
      state.scans = data.scans || [];
      renderScanTableRows($("historyBody"), state.scans, true);
    } catch (err) {
      toast(`History error: ${err.message}`, "danger");
    }
  }

  async function loadReports() {
    try {
      const data = await RansomAPI.getScans({ limit: 100 });
      const scans = data.scans || [];
      $("reportsCountChip").textContent = `${scans.length} Reports`;
      const grid = $("reportsGrid");
      if (!scans.length) {
        grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1">No reports yet.</div>`;
        return;
      }
      grid.innerHTML = scans
        .map((s) => {
          const key = classKey(s.classification);
          const col = RansomCharts.colorForClass(s.classification);
          return `
            <article class="report-card">
              <div class="report-card-top">
                <div>
                  <span class="report-card-meta">${esc(s.id)}</span>
                  <h4>${esc(s.file_name)}</h4>
                </div>
                <span class="verdict-badge ${key}">${esc(s.classification)}</span>
              </div>
              <div style="display:flex;justify-content:space-between;font-size:12px;color:var(--text-muted)">
                <span>Risk Score</span>
                <strong class="mono" style="color:${col}">${s.risk_score}%</strong>
              </div>
              <div class="cat-track"><div class="cat-fill" style="width:${s.risk_score}%;background:${col}"></div></div>
              <div class="report-card-meta">${formatBytes(s.file_size)} · ${esc(formatDateShort(s.scan_date))}</div>
              <div class="report-card-actions">
                <button type="button" class="btn btn-ghost btn-sm" style="flex:1" data-action="view" data-id="${esc(s.id)}">Preview</button>
                <a class="btn btn-secondary btn-sm" style="flex:1" href="${RansomAPI.pdfUrl(s.id)}" target="_blank">PDF</a>
              </div>
            </article>
          `;
        })
        .join("");
    } catch (err) {
      toast(`Reports error: ${err.message}`, "danger");
    }
  }

  function exportHistoryCsv() {
    if (!state.scans.length) {
      toast("No scan records to export.", "danger");
      return;
    }
    const headers = ["Scan ID", "File Name", "Size (Bytes)", "Classification", "Risk Score (%)", "Threat Category", "Scan Date", "SHA-256"];
    const rows = state.scans.map((s) => [
      s.id, s.file_name, s.file_size, s.classification, s.risk_score, s.threat_category, s.scan_date, s.sha256,
    ]);
    const csv = [headers, ...rows]
      .map((r) => r.map((v) => `"${String(v ?? "").replace(/"/g, '""')}"`).join(","))
      .join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ThreatShield_Scan_History.csv";
    a.click();
    URL.revokeObjectURL(url);
    toast("Exported ThreatShield_Scan_History.csv.", "success");
  }

  /* ---------------- Architecture View ---------------- */
  let archLoaded = false;
  async function loadArchitecture() {
    if (archLoaded) return;
    try {
      const data = await RansomAPI.getArchitecture();
      archLoaded = true;
      $("archLayers").innerHTML = (data.layers || [])
        .map((layer) => {
          const badgeClass = layer.status === "active" ? "chip-green" : "chip-cyan";
          const cardClass = layer.status === "active" ? "active" : "";
          return `
            <div class="arch-layer ${cardClass}">
              <span class="chip ${badgeClass}">${esc(layer.status.toUpperCase())}</span>
              <h4>${esc(layer.name)}</h4>
              <p>${esc(layer.spec)}</p>
            </div>
          `;
        })
        .join("");

      $("datasetFamilies").innerHTML = (data.dataset_families || [])
        .map((fam) => `<span class="chip ${fam === "Benign" ? "chip-green" : "chip-red"}">${esc(fam)}</span>`)
        .join("");

      $("limitationsList").innerHTML = (data.limitations || [])
        .map((lim) => `<li>${esc(lim)}</li>`)
        .join("");

      $("futureScopeGrid").innerHTML = (data.future_scope || [])
        .map((item, idx) => `
          <div class="roadmap-card">
            <div class="roadmap-num">0${idx + 1}</div>
            <p>${esc(item)}</p>
          </div>
        `)
        .join("");
    } catch (err) {
      toast(`Architecture error: ${err.message}`, "danger");
    }
  }

  /* ---------------- Event Wiring ---------------- */
  function bindEvents() {
    document.addEventListener("click", async (e) => {
      const navBtn = e.target.closest("[data-nav]");
      if (navBtn) {
        switchView(navBtn.dataset.nav);
        return;
      }

      const actionBtn = e.target.closest("[data-action]");
      if (actionBtn) {
        const id = actionBtn.dataset.id;
        if (actionBtn.dataset.action === "view") {
          openReportModal(id);
        } else if (actionBtn.dataset.action === "delete") {
          try {
            const res = await RansomAPI.deleteScan(id);
            state.dashboard = res.dashboard;
            renderDashboard(res.dashboard);
            loadHistory();
            toast(`Deleted ${id}.`, "success");
          } catch (err) {
            toast(`Delete failed: ${err.message}`, "danger");
          }
        }
      }
    });

    $("openSidebarBtn").addEventListener("click", openSidebar);
    $("closeSidebarBtn").addEventListener("click", closeSidebar);
    $("sidebarBackdrop").addEventListener("click", closeSidebar);

    const dz = $("dropzone");
    const fi = $("fileInput");
    $("browseBtn").addEventListener("click", (e) => {
      e.stopPropagation();
      fi.click();
    });
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fi.click();
      }
    });
    fi.addEventListener("change", () => {
      if (fi.files && fi.files[0]) setSelectedFile(fi.files[0]);
    });
    ["dragenter", "dragover"].forEach((evt) =>
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.add("dragover");
      })
    );
    ["dragleave", "drop"].forEach((evt) =>
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.remove("dragover");
      })
    );
    dz.addEventListener("drop", (e) => {
      const files = e.dataTransfer?.files;
      if (files && files[0]) setSelectedFile(files[0]);
    });
    $("clearFileBtn").addEventListener("click", () => setSelectedFile(null));

    $("scanFileBtn").addEventListener("click", runScan);
    $("resViewReportBtn").addEventListener("click", () => {
      if (state.lastResult) openReportModal(state.lastResult);
    });
    $("resScanAnotherBtn").addEventListener("click", () => {
      setSelectedFile(null);
      $("scanResultCard").classList.add("hidden");
      $("scanIdleCard").classList.remove("hidden");
    });

    let searchTimer = null;
    $("historySearch").addEventListener("input", (e) => {
      state.historyQuery = e.target.value;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadHistory, 180);
    });
    document.querySelectorAll("#historyFilters .filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        document.querySelectorAll("#historyFilters .filter-pill").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.historyFilter = pill.dataset.filter;
        loadHistory();
      });
    });
    $("exportCsvBtn").addEventListener("click", exportHistoryCsv);
    $("resetDemoBtn").addEventListener("click", async () => {
      try {
        const res = await RansomAPI.resetDemo();
        state.dashboard = res.dashboard;
        renderDashboard(res.dashboard);
        loadHistory();
        toast("Scan records reset.", "success");
      } catch (err) {
        toast(`Reset failed: ${err.message}`, "danger");
      }
    });

    $("malViewReportBtn").addEventListener("click", () => {
      $("maliciousModal").classList.add("hidden");
      if (state.activeModalScan) openReportModal(state.activeModalScan);
    });
    $("malCancelBtn").addEventListener("click", () => {
      $("maliciousModal").classList.add("hidden");
      toast("Stopped safely. File was never executed.", "danger");
    });

    $("suspViewReportBtn").addEventListener("click", () => {
      $("suspiciousModal").classList.add("hidden");
      if (state.activeModalScan) openReportModal(state.activeModalScan);
    });
    $("suspCloseBtn").addEventListener("click", () => {
      $("suspiciousModal").classList.add("hidden");
    });

    $("closeReportModalBtn").addEventListener("click", () => $("reportModal").classList.add("hidden"));
    $("reportModalCloseBtn").addEventListener("click", () => $("reportModal").classList.add("hidden"));
    $("reportModal").addEventListener("click", (e) => {
      if (e.target === $("reportModal")) $("reportModal").classList.add("hidden");
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        $("maliciousModal").classList.add("hidden");
        $("suspiciousModal").classList.add("hidden");
        $("reportModal").classList.add("hidden");
      }
    });

    window.addEventListener("resize", () => {
      if (state.view === "dashboard" && state.dashboard) {
        RansomCharts.renderTrendChart($("trendChart"), state.dashboard.trend);
      }
    });
  }

  startClock();
  bindEvents();
  loadDashboard();
})();

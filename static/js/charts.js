/* ThreatShield — Crisp Zero-Dependency SVG & Canvas Charts */

(function () {
  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function colorForClass(cls) {
    if (cls === "Highly Malicious") return "#ff3b5c";
    if (cls === "Suspicious") return "#fbbf24";
    return "#00f5a0";
  }

  function renderTrendChart(canvas, trend) {
    if (!canvas || !Array.isArray(trend) || !trend.length) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.parentElement.getBoundingClientRect();
    const width = Math.max(300, Math.floor(rect.width || 620));
    const height = 240;

    canvas.width = width * dpr;
    canvas.height = height * dpr;
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const pad = { top: 20, right: 20, bottom: 34, left: 36 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const maxVal = Math.max(
      3,
      ...trend.map((d) => Math.max(d.safe || 0, d.suspicious || 0, d.malicious || 0))
    );
    const stepX = trend.length > 1 ? plotW / (trend.length - 1) : plotW;

    // Horizontal grid lines
    ctx.font = "11px 'JetBrains Mono', Consolas, monospace";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    const gridSteps = Math.min(4, maxVal);
    for (let i = 0; i <= gridSteps; i++) {
      const val = Math.round((maxVal * i) / gridSteps);
      const y = pad.top + plotH - (val / maxVal) * plotH;
      ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();
      ctx.fillStyle = "#647997";
      ctx.fillText(String(val), pad.left - 8, y);
    }

    // X labels
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    trend.forEach((d, i) => {
      const x = pad.left + i * stepX;
      ctx.fillStyle = "#8aa0be";
      ctx.fillText(d.label || d.date.slice(5), x, height - pad.bottom + 10);
    });

    const series = [
      { key: "safe", stroke: "#00f5a0", fill: "rgba(0, 245, 160, 0.12)" },
      { key: "suspicious", stroke: "#fbbf24", fill: "rgba(251, 191, 36, 0.10)" },
      { key: "malicious", stroke: "#ff3b5c", fill: "rgba(255, 59, 92, 0.14)" },
    ];

    series.forEach(({ key, stroke, fill }) => {
      const pts = trend.map((d, i) => ({
        x: pad.left + i * stepX,
        y: pad.top + plotH - ((d[key] || 0) / maxVal) * plotH,
      }));

      // Soft area fill
      ctx.beginPath();
      ctx.moveTo(pts[0].x, pad.top + plotH);
      pts.forEach((p, idx) => {
        if (idx === 0) {
          ctx.lineTo(p.x, p.y);
        } else {
          const prev = pts[idx - 1];
          const midX = (prev.x + p.x) / 2;
          ctx.bezierCurveTo(midX, prev.y, midX, p.y, p.x, p.y);
        }
      });
      ctx.lineTo(pts[pts.length - 1].x, pad.top + plotH);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();

      // Smooth stroke line
      ctx.beginPath();
      pts.forEach((p, idx) => {
        if (idx === 0) {
          ctx.moveTo(p.x, p.y);
        } else {
          const prev = pts[idx - 1];
          const midX = (prev.x + p.x) / 2;
          ctx.bezierCurveTo(midX, prev.y, midX, p.y, p.x, p.y);
        }
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2.4;
      ctx.stroke();

      // Data points
      pts.forEach((p) => {
        ctx.beginPath();
        ctx.arc(p.x, p.y, 3.6, 0, Math.PI * 2);
        ctx.fillStyle = "#060d1f";
        ctx.fill();
        ctx.strokeStyle = stroke;
        ctx.lineWidth = 2;
        ctx.stroke();
      });
    });
  }

  function renderDonutChart(container, legendEl, safe, suspicious, malicious) {
    if (!container) return;
    const total = safe + suspicious + malicious;
    const size = 168;
    const r = 64;
    const circ = 2 * Math.PI * r;

    const segments = [
      { label: "Safe", value: safe, color: "#00f5a0" },
      { label: "Suspicious", value: suspicious, color: "#fbbf24" },
      { label: "Highly Malicious", value: malicious, color: "#ff3b5c" },
    ];

    let offset = 0;
    const arcs = total
      ? segments
          .map((seg) => {
            if (!seg.value) return "";
            const len = (seg.value / total) * circ;
            const dash = `${len} ${circ - len}`;
            const curOffset = -offset;
            offset += len;
            return `<circle cx="84" cy="84" r="${r}" fill="none" stroke="${seg.color}" stroke-width="17" stroke-dasharray="${dash}" stroke-dashoffset="${curOffset}" />`;
          })
          .join("")
      : "";

    container.innerHTML = `
      <svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" aria-label="Detection distribution donut chart">
        <g transform="rotate(-90 84 84)">
          <circle cx="84" cy="84" r="${r}" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="17" />
          ${arcs}
        </g>
        <text x="84" y="80" text-anchor="middle" fill="#e6f0ff" font-size="28" font-weight="800" font-family="JetBrains Mono, Consolas, monospace">${total}</text>
        <text x="84" y="100" text-anchor="middle" fill="#8aa0be" font-size="11" font-weight="600" letter-spacing="0.06em">SCANS</text>
      </svg>
    `;

    if (legendEl) {
      legendEl.innerHTML = segments
        .map((seg) => {
          const pct = total ? Math.round((seg.value / total) * 100) : 0;
          return `
            <div class="legend-row">
              <span class="legend-left"><i class="dot" style="background:${seg.color}"></i>${esc(seg.label)}</span>
              <span class="mono"><strong>${seg.value}</strong> <span style="color:#647997">(${pct}%)</span></span>
            </div>
          `;
        })
        .join("");
    }
  }

  function renderCategoryBars(container, categories) {
    if (!container) return;
    if (!categories || !categories.length) {
      container.innerHTML = `<div class="empty-state">No scan categories recorded yet.</div>`;
      return;
    }
    const max = Math.max(1, ...categories.map((c) => c.count));
    container.innerHTML = categories
      .map((c) => {
        const pct = Math.max(8, Math.round((c.count / max) * 100));
        return `
          <div class="cat-row">
            <div class="cat-row-head">
              <span>${esc(c.category)}</span>
              <span>${c.count}</span>
            </div>
            <div class="cat-track"><div class="cat-fill" style="width:${pct}%"></div></div>
          </div>
        `;
      })
      .join("");
  }

  function renderRiskGauge(container, score, classification) {
    if (!container) return;
    const val = Math.max(0, Math.min(100, Number(score) || 0));
    const color = colorForClass(classification);
    const r = 46;
    const circ = 2 * Math.PI * r;
    const offset = circ * (1 - val / 100);
    container.innerHTML = `
      <svg viewBox="0 0 118 118" width="114" height="114">
        <circle cx="59" cy="59" r="${r}" fill="none" stroke="rgba(255,255,255,0.1)" stroke-width="11" />
        <circle cx="59" cy="59" r="${r}" fill="none" stroke="${color}" stroke-width="11" stroke-linecap="round"
          stroke-dasharray="${circ}" stroke-dashoffset="${offset}" transform="rotate(-90 59 59)"
          style="filter:drop-shadow(0 0 8px ${color})" />
        <text x="59" y="56" text-anchor="middle" fill="${color}" font-size="25" font-weight="900" font-family="JetBrains Mono, Consolas, monospace">${val}%</text>
        <text x="59" y="74" text-anchor="middle" fill="#93a7c4" font-size="9.5" font-weight="700" letter-spacing="0.08em">RISK SCORE</text>
      </svg>
    `;
  }

  function renderAttentionHeatmap(container, sequence) {
    if (!container) return;
    if (!sequence || !sequence.length) {
      container.innerHTML = `<div class="tiny-muted">No simulated API sequence available.</div>`;
      return;
    }
    container.innerHTML = `<div class="att-grid">${sequence
      .map((item) => {
        const pct = Math.max(4, Math.min(100, Math.round((Number(item.attention) || 0) * 100)));
        const col = pct >= 70 ? "#ff3b5c" : pct >= 35 ? "#fbbf24" : "#00f5a0";
        return `
          <div class="att-row">
            <span class="att-token" title="${esc(item.token)}">${esc(item.token)}</span>
            <div class="att-track"><div class="att-fill" style="width:${pct}%;background:${col}"></div></div>
            <span class="att-pct">${pct}%</span>
          </div>
        `;
      })
      .join("")}</div>`;
  }

  function renderFeatureBars(container, featureScores) {
    if (!container) return;
    const rows = [
      { label: "Byte Entropy Score", value: featureScores?.entropy_score ?? 0 },
      { label: "Extension / Header Risk", value: featureScores?.extension_risk ?? 0 },
      { label: "Signature Match Density", value: featureScores?.keyword_density ?? 0 },
      { label: "Overall Heuristic Score", value: featureScores?.lstm_sequence_score ?? 0 },
    ];
    container.innerHTML = `<div class="category-bars">${rows
      .map((row) => {
        const v = Math.max(0, Math.min(100, Number(row.value) || 0));
        const col = v >= 70 ? "#ff3b5c" : v >= 35 ? "#fbbf24" : "#00f5a0";
        return `
          <div class="cat-row">
            <div class="cat-row-head">
              <span>${esc(row.label)}</span>
              <span style="color:${col}">${v}%</span>
            </div>
            <div class="cat-track"><div class="cat-fill" style="width:${v}%;background:${col}"></div></div>
          </div>
        `;
      })
      .join("")}</div>`;
  }

  window.RansomCharts = {
    renderTrendChart,
    renderDonutChart,
    renderCategoryBars,
    renderRiskGauge,
    renderAttentionHeatmap,
    renderFeatureBars,
    colorForClass,
  };
})();

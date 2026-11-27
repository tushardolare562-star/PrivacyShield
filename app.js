/**
 * PrivacyShield UI Controller
 * Handles live scanning, file uploads (TXT/CSV), downloads, and audit logs locally.
 */
(function () {
  "use strict";

  const Engine = window.PrivacyShieldEngine;

  const SAMPLE_NOISY_TEXT = `Customer Support & Server Export (Sample)
--------------------------------------------------
Ticket #4821 | User: Priya Sharma | Email: priya.sharma@techcorp.in
Alt Contact: priya.sharma@techcorp.in (repeat user to verify consistent pseudonymization)
Phone: +91 98765 43210 | Secondary: (415) 555-0198
KYC Docs -> PAN: ABCDE1234F | Aadhaar: 5432 8765 1098
Payment Card (Visa): 4532-1488-0343-6464 | Invalid Checksum Ref: 4532-1488-0343-6460
Client IPv4: 192.168.14.228 | Gateway IPv6: 2001:0db8:85a3:0000:0000:8a2e:0370:7334
Local Loopback IPv6: ::1 | Event Time (not IP): 14:35:20

Ticket #4822 | User: Rohan Verma | Email: rohan.verma@campus.edu
Phone: 9123456789 | PAN: BNZAA2318J | Aadhaar: 234567890123
Backup IPv4: 10.24.0.15 | MasterCard: 5425 2334 3010 9903`;

  const state = {
    mode: "partial", // "full" | "partial" | "pseudonym"
    inputFormat: "txt", // "txt" | "csv"
    fileName: "",
    originalView: "edit", // "edit" | "highlight"
    revealRawAudit: false,
    auditFilter: "ALL",
    auditSearch: "",
    lastResult: null,
  };

  const els = {
    rawInput: document.getElementById("rawInput"),
    highlightedOriginal: document.getElementById("highlightedOriginal"),
    sanitizedOutput: document.getElementById("sanitizedOutput"),
    outputModeSummary: document.getElementById("outputModeSummary"),
    formatBadge: document.getElementById("formatBadge"),
    fileInput: document.getElementById("fileInput"),
    dropzone: document.getElementById("dropzone"),
    uploadLabel: document.getElementById("uploadLabel"),
    uploadSubLabel: document.getElementById("uploadSubLabel"),
    modeGroup: document.getElementById("modeGroup"),
    detectorToggles: document.getElementById("detectorToggles"),
    viewEditBtn: document.getElementById("viewEditBtn"),
    viewHighlightBtn: document.getElementById("viewHighlightBtn"),
    loadSampleBtn: document.getElementById("loadSampleBtn"),
    clearAllBtn: document.getElementById("clearAllBtn"),
    copyOutputBtn: document.getElementById("copyOutputBtn"),
    downloadBtn: document.getElementById("downloadBtn"),
    auditFilterType: document.getElementById("auditFilterType"),
    auditSearchInput: document.getElementById("auditSearchInput"),
    distributionChart: document.getElementById("distributionChart"),
    chartSummary: document.getElementById("chartSummary"),
    toggleRevealRawBtn: document.getElementById("toggleRevealRawBtn"),
    exportAuditBtn: document.getElementById("exportAuditBtn"),
    auditTableBody: document.getElementById("auditTableBody"),
    auditRowCount: document.getElementById("auditRowCount"),
    toastContainer: document.getElementById("toastContainer"),
  };

  function showToast(message, type = "default") {
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    els.toastContainer.appendChild(toast);
    setTimeout(() => toast.remove(), 2800);
  }

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text ?? "";
    return div.innerHTML;
  }

  function getEnabledTypes() {
    return Array.from(els.detectorToggles.querySelectorAll("input:checked")).map(
      (input) => input.value
    );
  }

  function getModeLabel(mode) {
    if (mode === "full") return "Full Mask";
    if (mode === "pseudonym") return "Consistent Pseudonymization";
    return "Partial Mask";
  }

  function runSanitization() {
    const raw = els.rawInput.value;
    const enabledTypes = getEnabledTypes();
    const pseudonymState = Engine.createPseudonymState();

    let result;
    if (state.inputFormat === "csv") {
      result = Engine.sanitizeCSV(raw, {
        mode: state.mode,
        enabledTypes,
        pseudonymState,
      });
    } else {
      result = Engine.sanitizeText(raw, {
        mode: state.mode,
        enabledTypes,
        pseudonymState,
      });
    }

    state.lastResult = result;
    els.sanitizedOutput.value = result.sanitizedText;
    els.outputModeSummary.textContent = `Mode: ${getModeLabel(state.mode)}`;
    els.formatBadge.textContent = state.inputFormat.toUpperCase();

    updateCounters(result);
    renderHighlights(raw, enabledTypes);
    renderAuditTable(result.auditEntries);
  }

  function updateCounters(result) {
    document.getElementById("countTotal").textContent = String(result.totalCount);
    for (const typeKey of Object.keys(Engine.PII_TYPES)) {
      const el = document.getElementById(`count${typeKey}`);
      if (el) el.textContent = String(result.counts[typeKey] || 0);
    }
    renderDistributionChart(result);
  }

  function renderDistributionChart(result) {
    const total = result.totalCount;
    els.chartSummary.textContent = total
      ? `${total} total detection${total === 1 ? "" : "s"} across active categories`
      : "Run a scan to visualize detected PII categories";

    els.distributionChart.innerHTML = Object.values(Engine.PII_TYPES)
      .map((meta) => {
        const count = result.counts[meta.id] || 0;
        const pct = total > 0 ? Math.round((count / total) * 100) : 0;
        return `
          <div class="chart-bar-item">
            <div class="chart-bar-label">
              <span>${escapeHtml(meta.label)}</span>
              <span>${count}</span>
            </div>
            <div class="chart-track">
              <div class="chart-fill" style="width: ${pct}%"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function renderHighlights(rawText, enabledTypes) {
    if (!rawText) {
      els.highlightedOriginal.innerHTML =
        '<span style="color:#64748b;">Nothing to inspect yet.</span>';
      return;
    }

    const matches = Engine.detectPII(rawText, enabledTypes);
    let cursor = 0;
    let html = "";

    for (const m of matches) {
      html += escapeHtml(rawText.slice(cursor, m.start));
      html += `<mark class="pii-mark pii-${m.type}" title="${escapeHtml(m.label)} (${escapeHtml(m.rule)})">${escapeHtml(m.value)}</mark>`;
      cursor = m.end;
    }
    html += escapeHtml(rawText.slice(cursor));
    els.highlightedOriginal.innerHTML = html;
  }

  function maskAuditPreview(value) {
    if (value.length <= 4) return "*".repeat(value.length);
    return `${value.slice(0, 2)}${"*".repeat(Math.min(8, value.length - 4))}${value.slice(-2)}`;
  }

  function renderAuditTable(entries) {
    const q = state.auditSearch.trim().toLowerCase();
    const filtered = entries.filter((item) => {
      if (state.auditFilter !== "ALL" && item.type !== state.auditFilter) return false;
      if (q) {
        const hay = `${item.label} ${item.rule} ${item.sanitized} ${item.location || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    els.auditRowCount.textContent = String(filtered.length);

    if (filtered.length === 0) {
      els.auditTableBody.innerHTML = `
        <tr>
          <td colspan="8" class="empty-cell">
            ${entries.length === 0 ? "No PII detected in current input." : "No audit entries match the selected filter."}
          </td>
        </tr>
      `;
      return;
    }

    const modeName = getModeLabel(state.mode);
    const scanTime = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    const getRisk = (type) => {
      if (type === "CREDIT_CARD" || type === "AADHAAR" || type === "PAN") return { label: "High", cls: "risk-high" };
      if (type === "EMAIL" || type === "PHONE") return { label: "Medium", cls: "risk-medium" };
      return { label: "Low", cls: "risk-low" };
    };

    els.auditTableBody.innerHTML = filtered
      .map((entry, idx) => {
        const originalCell = state.revealRawAudit
          ? escapeHtml(entry.original)
          : escapeHtml(maskAuditPreview(entry.original));
        const loc = entry.location ? entry.location : `Chars ${entry.start}–${entry.end}`;
        const risk = getRisk(entry.type);

        return `
          <tr>
            <td>${idx + 1}</td>
            <td><span class="pii-mark pii-${entry.type}">${escapeHtml(entry.label)}</span></td>
            <td>${escapeHtml(entry.rule)}</td>
            <td class="mono">${originalCell}</td>
            <td class="mono">${escapeHtml(entry.sanitized)}</td>
            <td>${escapeHtml(modeName)}</td>
            <td><span class="status-badge">Redacted</span></td>
            <td class="${risk.cls}">${risk.label}</td>
            <td>${scanTime}</td>
            <td>${escapeHtml(loc)}</td>
          </tr>
        `;
      })
      .join("");
  }

  function setOriginalView(view) {
    state.originalView = view;
    const isHighlight = view === "highlight";
    els.viewEditBtn.classList.toggle("active", !isHighlight);
    els.viewHighlightBtn.classList.toggle("active", isHighlight);
    els.rawInput.classList.toggle("hidden", isHighlight);
    els.highlightedOriginal.classList.toggle("hidden", !isHighlight);
  }

  function handleUploadedFile(file) {
    if (!file) return;
    const ext = file.name.split(".").pop().toLowerCase();
    if (ext !== "txt" && ext !== "csv") {
      showToast("Please upload a .txt or .csv file.", "error");
      return;
    }

    const reader = new FileReader();
    reader.onload = (event) => {
      state.inputFormat = ext;
      state.fileName = file.name;
      els.rawInput.value = String(event.target.result || "");
      els.uploadLabel.textContent = `Loaded: ${file.name}`;
      els.uploadSubLabel.textContent = `${Math.max(1, Math.round(file.size / 1024))} KB · Processed locally`;
      els.fileInput.value = "";
      runSanitization();
      showToast(`Scanned ${file.name} locally!`, "success");
    };
    reader.onerror = () => {
      els.fileInput.value = "";
      showToast("Failed to read file.", "error");
    };
    reader.readAsText(file);
  }

  function downloadTextFile(content, filename, mimeType) {
    const blob = new Blob([content], { type: `${mimeType};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function wireEvents() {
    // Live scan on typing
    els.rawInput.addEventListener("input", () => {
      // If user manually edits after clearing file, keep format accurate
      runSanitization();
    });

    // Mode selection
    els.modeGroup.addEventListener("click", (e) => {
      const btn = e.target.closest(".mode-btn");
      if (!btn) return;
      state.mode = btn.dataset.mode;
      els.modeGroup.querySelectorAll(".mode-btn").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      runSanitization();
    });

    // Detector checkboxes
    els.detectorToggles.addEventListener("change", runSanitization);

    // Original view toggle (Edit vs Highlights)
    els.viewEditBtn.addEventListener("click", () => setOriginalView("edit"));
    els.viewHighlightBtn.addEventListener("click", () => setOriginalView("highlight"));

    // Load Sample Data
    els.loadSampleBtn.addEventListener("click", () => {
      state.inputFormat = "txt";
      state.fileName = "";
      els.uploadLabel.textContent = "Click to upload or drag & drop `.txt` / `.csv`";
      els.uploadSubLabel.textContent = "Never leaves your browser · Instant sanitization";
      els.rawInput.value = SAMPLE_NOISY_TEXT;
      setOriginalView("highlight");
      runSanitization();
      showToast("Sample noisy data loaded and scanned!", "success");
    });

    // Clear all
    els.clearAllBtn.addEventListener("click", () => {
      state.inputFormat = "txt";
      state.fileName = "";
      els.fileInput.value = "";
      els.rawInput.value = "";
      els.uploadLabel.textContent = "Click to upload or drag & drop `.txt` / `.csv`";
      els.uploadSubLabel.textContent = "Never leaves your browser · Instant sanitization";
      setOriginalView("edit");
      runSanitization();
    });

    // File input & drag-and-drop
    els.fileInput.addEventListener("change", (e) => {
      handleUploadedFile(e.target.files[0]);
    });

    els.dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      els.dropzone.classList.add("dragover");
    });

    els.dropzone.addEventListener("dragleave", () => {
      els.dropzone.classList.remove("dragover");
    });

    els.dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      els.dropzone.classList.remove("dragover");
      handleUploadedFile(e.dataTransfer.files[0]);
    });

    // Copy sanitized output
    els.copyOutputBtn.addEventListener("click", async () => {
      const text = els.sanitizedOutput.value;
      if (!text) {
        showToast("Nothing to copy yet.", "error");
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        showToast("Sanitized output copied!", "success");
      } catch {
        els.sanitizedOutput.select();
        document.execCommand("copy");
        showToast("Sanitized output copied!", "success");
      }
    });

    // Download sanitized TXT or CSV
    els.downloadBtn.addEventListener("click", () => {
      const content = els.sanitizedOutput.value;
      if (!content) {
        showToast("Add or upload data before downloading.", "error");
        return;
      }
      const ext = state.inputFormat === "csv" ? "csv" : "txt";
      const base = state.fileName ? state.fileName.replace(/\.(txt|csv)$/i, "") : "privacyshield_output";
      const mime = ext === "csv" ? "text/csv" : "text/plain";
      downloadTextFile(content, `${base}_sanitized.${ext}`, mime);
      showToast(`Downloaded ${base}_sanitized.${ext}`, "success");
    });

    // Audit log filter, search, reveal toggle, and JSON export
    els.auditFilterType.addEventListener("change", (e) => {
      state.auditFilter = e.target.value;
      if (state.lastResult) renderAuditTable(state.lastResult.auditEntries);
    });

    els.auditSearchInput.addEventListener("input", (e) => {
      state.auditSearch = e.target.value;
      if (state.lastResult) renderAuditTable(state.lastResult.auditEntries);
    });

    els.toggleRevealRawBtn.addEventListener("click", () => {
      state.revealRawAudit = !state.revealRawAudit;
      els.toggleRevealRawBtn.textContent = state.revealRawAudit
        ? "🙈 Hide Raw Values"
        : "👁 Reveal Raw Values";
      if (state.lastResult) renderAuditTable(state.lastResult.auditEntries);
    });

    els.exportAuditBtn.addEventListener("click", () => {
      if (!state.lastResult || state.lastResult.auditEntries.length === 0) {
        showToast("No audit entries to export.", "error");
        return;
      }
      const report = {
        generatedAt: new Date().toISOString(),
        mode: state.mode,
        totalDetections: state.lastResult.totalCount,
        countsByType: state.lastResult.counts,
        entries: state.lastResult.auditEntries.map((e) => ({
          type: e.type,
          label: e.label,
          rule: e.rule,
          sanitized: e.sanitized,
          location: e.location || `Chars ${e.start}-${e.end}`,
        })),
      };
      downloadTextFile(
        JSON.stringify(report, null, 2),
        "privacyshield_audit_log.json",
        "application/json"
      );
      showToast("Audit log exported!", "success");
    });
  }

  wireEvents();
  runSanitization();
})();

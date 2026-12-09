(() => {
  "use strict";

  const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
  const ALLOWED_EXTENSIONS = [".csv", ".json", ".log", ".txt"];

  const VIEW_TITLES = {
    overview: "Security Command Center",
    investigate: "New Investigation",
    agent: "Autonomous Agent Activity",
    incidents: "Incidents & Evidence",
    response: "Response & Human Review",
    reports: "Incident Report & Export",
  };

  const TOOL_LABELS = {
    threat_detection_tool: "Threat Detection Engine",
    log_correlation_tool: "Log Correlation Engine",
    ip_analysis_tool: "IP Activity Profiler",
    risk_assessment_tool: "Evidence Risk Scorer",
    evidence_verification_tool: "Semantic Evidence Verifier",
  };

  const SEV_PREFIX = {
    Critical: "[CRIT]",
    High: "[HIGH]",
    Medium: "[MED]",
    Low: "[LOW]",
  };

  const state = {
    activeView: "overview",
    datasets: [],
    selectedFile: null,
    currentInvestigationId: null,
    currentStatus: "waiting",
    currentReport: null,
    pollTimer: null,
    startedAtMs: null,
    durationText: "--",
  };

  const els = {
    appShell: document.getElementById("app-shell"),
    sidebarCollapseBtn: document.getElementById("sidebar-collapse-btn"),
    mobileMenuBtn: document.getElementById("mobile-menu-btn"),
    mobileCloseBtn: document.getElementById("mobile-close-btn"),
    mobileBackdrop: document.getElementById("mobile-backdrop"),
    navItems: Array.from(document.querySelectorAll(".nav-item[data-view]")),
    views: {
      overview: document.getElementById("view-overview"),
      investigate: document.getElementById("view-investigate"),
      agent: document.getElementById("view-agent"),
      incidents: document.getElementById("view-incidents"),
      response: document.getElementById("view-response"),
      reports: document.getElementById("view-reports"),
    },
    topbarViewTitle: document.getElementById("topbar-view-title"),
    topbarInvMeta: document.getElementById("topbar-inv-meta"),
    topbarNewInvBtn: document.getElementById("topbar-new-inv-btn"),
    heroNewInvBtn: document.getElementById("hero-new-inv-btn"),
    heroViewAgentBtn: document.getElementById("hero-view-agent-btn"),
    gotoAgentBtn: document.getElementById("goto-agent-btn"),
    investigationStatePill: document.getElementById("investigation-state-pill"),
    geminiStatusPill: document.getElementById("gemini-status-pill"),
    alertBanner: document.getElementById("alert-banner"),
    navBadgeTools: document.getElementById("nav-badge-tools"),
    navBadgeIncidents: document.getElementById("nav-badge-incidents"),

    // Overview
    kpiLogs: document.getElementById("kpi-logs"),
    kpiDatasetName: document.getElementById("kpi-dataset-name"),
    kpiThreats: document.getElementById("kpi-threats"),
    kpiObsSplit: document.getElementById("kpi-obs-split"),
    kpiRisk: document.getElementById("kpi-risk"),
    kpiSeverity: document.getElementById("kpi-severity"),
    kpiToolCount: document.getElementById("kpi-tool-count"),
    kpiDuration: document.getElementById("kpi-duration"),
    kpiReview: document.getElementById("kpi-review"),
    kpiModelSub: document.getElementById("kpi-model-sub"),
    overviewEmptyState: document.getElementById("overview-empty-state"),
    demoScenariosGrid: document.getElementById("demo-scenarios-grid"),
    overviewAnalytics: document.getElementById("overview-analytics"),
    riskGaugeBadge: document.getElementById("risk-gauge-badge"),
    riskChart: document.getElementById("risk-chart"),
    riskChartSummary: document.getElementById("risk-chart-summary"),
    severityChart: document.getElementById("severity-chart"),
    severityChartSummary: document.getElementById("severity-chart-summary"),
    timelineSpanBadge: document.getElementById("timeline-span-badge"),
    activityChart: document.getElementById("activity-chart"),
    activityChartSummary: document.getElementById("activity-chart-summary"),
    modelBadge: document.getElementById("model-badge"),
    executiveSummary: document.getElementById("executive-summary"),
    relevantIpsList: document.getElementById("relevant-ips-list"),
    affectedAccountsList: document.getElementById("affected-accounts-list"),
    limitationsList: document.getElementById("limitations-list"),

    // New Investigation
    workflowStepper: document.getElementById("workflow-stepper"),
    dropzone: document.getElementById("dropzone"),
    fileInput: document.getElementById("file-input"),
    selectedFileLabel: document.getElementById("selected-file-label"),
    uploadValidationMsg: document.getElementById("upload-validation-msg"),
    investigateUploadBtn: document.getElementById("investigate-upload-btn"),
    sampleSelect: document.getElementById("sample-select"),
    sampleDescription: document.getElementById("sample-description"),
    previewSampleBtn: document.getElementById("preview-sample-btn"),
    investigateSampleBtn: document.getElementById("investigate-sample-btn"),
    progressWrap: document.getElementById("progress-bar-wrap"),
    progressSpinner: document.getElementById("progress-spinner"),
    progressText: document.getElementById("progress-text"),
    investigationIdBadge: document.getElementById("investigation-id-badge"),
    previewPanel: document.getElementById("preview-panel"),
    previewTitle: document.getElementById("preview-title"),
    previewTbody: document.getElementById("preview-tbody"),
    closePreviewBtn: document.getElementById("close-preview-btn"),

    // Agent Activity
    agentStatusBadge: document.getElementById("agent-status-badge"),
    agentDurationBadge: document.getElementById("agent-duration-badge"),
    agentProgressText: document.getElementById("agent-progress-text"),
    agentFlowDiagram: document.getElementById("agent-flow-diagram"),
    toolTimeline: document.getElementById("tool-timeline"),

    // Incidents & Evidence
    filterSeverity: document.getElementById("filter-severity"),
    filterClassification: document.getElementById("filter-classification"),
    incidentsCountLabel: document.getElementById("incidents-count-label"),
    incidentsContainer: document.getElementById("incidents-container"),
    evidencePanel: document.getElementById("evidence-panel"),

    // Response & Review
    responseEmptyState: document.getElementById("response-empty-state"),
    responseActiveGrid: document.getElementById("response-active-grid"),
    actionsContainer: document.getElementById("actions-container"),
    reviewBadge: document.getElementById("review-badge"),
    reviewCurrentMeta: document.getElementById("review-current-meta"),
    reviewForm: document.getElementById("review-form"),
    reviewerName: document.getElementById("reviewer-name"),
    reviewDecision: document.getElementById("review-decision"),
    reviewNotes: document.getElementById("review-notes"),
    submitReviewBtn: document.getElementById("submit-review-btn"),
    reviewFeedback: document.getElementById("review-feedback"),

    // Reports
    downloadReportBtn: document.getElementById("download-report-btn"),
    printReportBtn: document.getElementById("print-report-btn"),
    reportEmptyState: document.getElementById("report-empty-state"),
    printableReport: document.getElementById("printable-report"),
    repTitle: document.getElementById("rep-title"),
    repMetaGrid: document.getElementById("rep-meta-grid"),
    repExecSummary: document.getElementById("rep-exec-summary"),
    repIncidentsList: document.getElementById("rep-incidents-list"),
    repActionsList: document.getElementById("rep-actions-list"),
    repToolsList: document.getElementById("rep-tools-list"),
    repLimitationsList: document.getElementById("rep-limitations-list"),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showAlert(message, isWarning = false) {
    els.alertBanner.textContent = message;
    els.alertBanner.classList.remove("hidden", "alert-info");
    if (isWarning) els.alertBanner.classList.add("alert-info");
  }

  function clearAlert() {
    els.alertBanner.classList.add("hidden");
    els.alertBanner.textContent = "";
  }

  function switchView(viewName) {
    if (!els.views[viewName]) return;
    state.activeView = viewName;
    Object.entries(els.views).forEach(([key, section]) => {
      section.classList.toggle("hidden", key !== viewName);
      section.classList.toggle("active", key === viewName);
    });
    els.navItems.forEach((btn) => {
      const isMatch = btn.dataset.view === viewName;
      btn.classList.toggle("active", isMatch);
      if (isMatch) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    els.topbarViewTitle.textContent = VIEW_TITLES[viewName] || "AEGIS AI";
    closeMobileSidebar();
  }

  function openMobileSidebar() {
    els.appShell.classList.add("mobile-open");
    els.mobileBackdrop.classList.remove("hidden");
    els.mobileMenuBtn.setAttribute("aria-expanded", "true");
    els.mobileCloseBtn.focus();
  }

  function closeMobileSidebar() {
    els.appShell.classList.remove("mobile-open");
    els.mobileBackdrop.classList.add("hidden");
    els.mobileMenuBtn.setAttribute("aria-expanded", "false");
  }

  function toggleDesktopSidebar() {
    const collapsed = els.appShell.classList.toggle("sidebar-collapsed");
    els.sidebarCollapseBtn.setAttribute("aria-expanded", String(!collapsed));
  }

  async function init() {
    bindEvents();
    updateStateBadges("waiting");
    updateWorkflowStepper(1);
    await Promise.all([loadHealth(), loadDatasets()]);
  }

  function bindEvents() {
    els.navItems.forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    els.sidebarCollapseBtn.addEventListener("click", toggleDesktopSidebar);
    els.mobileMenuBtn.addEventListener("click", openMobileSidebar);
    els.mobileCloseBtn.addEventListener("click", closeMobileSidebar);
    els.mobileBackdrop.addEventListener("click", closeMobileSidebar);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && els.appShell.classList.contains("mobile-open")) {
        closeMobileSidebar();
      }
    });

    els.topbarNewInvBtn.addEventListener("click", () => switchView("investigate"));
    els.heroNewInvBtn.addEventListener("click", () => switchView("investigate"));
    els.heroViewAgentBtn.addEventListener("click", () => switchView("agent"));
    els.gotoAgentBtn.addEventListener("click", () => switchView("agent"));

    els.sampleSelect.addEventListener("change", updateSelectedDatasetMeta);
    els.previewSampleBtn.addEventListener("click", () => previewDataset(els.sampleSelect.value));
    els.closePreviewBtn.addEventListener("click", () => els.previewPanel.classList.add("hidden"));
    els.investigateSampleBtn.addEventListener("click", () => startSampleInvestigation(els.sampleSelect.value));

    els.dropzone.addEventListener("click", () => els.fileInput.click());
    els.dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        els.fileInput.click();
      }
    });
    els.dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      els.dropzone.classList.add("drag-over");
    });
    els.dropzone.addEventListener("dragleave", () => els.dropzone.classList.remove("drag-over"));
    els.dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      els.dropzone.classList.remove("drag-over");
      if (e.dataTransfer && e.dataTransfer.files.length > 0) {
        selectUploadFile(e.dataTransfer.files[0]);
      }
    });
    els.fileInput.addEventListener("change", () => {
      if (els.fileInput.files && els.fileInput.files.length > 0) {
        selectUploadFile(els.fileInput.files[0]);
      }
    });
    els.investigateUploadBtn.addEventListener("click", handleInvestigateUpload);

    els.filterSeverity.addEventListener("change", () => {
      if (state.currentReport) renderIncidents(state.currentReport.incidents);
    });
    els.filterClassification.addEventListener("change", () => {
      if (state.currentReport) renderIncidents(state.currentReport.incidents);
    });

    els.reviewForm.addEventListener("submit", handleSubmitReview);
    els.downloadReportBtn.addEventListener("click", handleDownloadReport);
    els.printReportBtn.addEventListener("click", () => window.print());
  }

  async function loadHealth() {
    try {
      const resp = await fetch("/health", { credentials: "same-origin" });
      const data = await resp.json();
      if (data.gemini_configured) {
        els.geminiStatusPill.textContent = `Gemini Ready (${data.model})`;
        els.geminiStatusPill.className = "status-pill status-ok";
      } else {
        els.geminiStatusPill.textContent = "GEMINI_API_KEY Not Set";
        els.geminiStatusPill.className = "status-pill status-warn";
        showAlert(
          "Gemini API key is not configured on the server. Set GEMINI_API_KEY in your environment to run autonomous investigations.",
          true
        );
      }
    } catch {
      els.geminiStatusPill.textContent = "Backend Unreachable";
      els.geminiStatusPill.className = "status-pill status-warn";
    }
  }

  async function loadDatasets() {
    try {
      const resp = await fetch("/api/datasets", { credentials: "same-origin" });
      const items = await resp.json();
      state.datasets = items;

      els.sampleSelect.replaceChildren();
      items.forEach((ds) => {
        const opt = document.createElement("option");
        opt.value = ds.dataset_id;
        opt.textContent = `${ds.name} (${ds.format.toUpperCase()}, ${ds.event_count} events)`;
        els.sampleSelect.appendChild(opt);
      });

      if (items.length > 0) {
        updateSelectedDatasetMeta();
        els.previewSampleBtn.disabled = false;
        els.investigateSampleBtn.disabled = false;
      }
      renderScenarioCards(items);
    } catch {
      showAlert("Failed to load synthetic demonstration scenarios.");
    }
  }

  function renderScenarioCards(items) {
    els.demoScenariosGrid.replaceChildren();
    if (!items || items.length === 0) {
      els.demoScenariosGrid.appendChild(el("p", "muted", "No demonstration scenarios available."));
      return;
    }

    items.forEach((ds) => {
      const card = el("article", "scenario-card");
      const top = el("div", "scenario-top");
      top.appendChild(el("h3", "scenario-title", ds.name));
      top.appendChild(
        el(
          "span",
          `badge badge-sev-${ds.expected_severity}`,
          `${SEV_PREFIX[ds.expected_severity] || ""} ${ds.expected_severity}`
        )
      );
      card.appendChild(top);
      card.appendChild(el("p", "scenario-desc", ds.description));
      card.appendChild(
        el("span", "scenario-meta", `Format: ${ds.format.toUpperCase()} • ${ds.event_count} events`)
      );

      const actions = el("div", "scenario-actions");
      const prevBtn = el("button", "btn btn-secondary btn-sm", "Preview");
      queueMicrotask(() => {
        const card = prevBtn.parentElement?.parentElement;
        const heading = card?.querySelector("h2, h3, h4, .scenario-title");
        if (heading) {
          prevBtn.setAttribute("aria-label", "Preview " + heading.textContent.trim());
        }
      });
      prevBtn.type = "button";
      prevBtn.addEventListener("click", () => {
        els.sampleSelect.value = ds.dataset_id;
        updateSelectedDatasetMeta();
        switchView("investigate");
        previewDataset(ds.dataset_id);
      });

      const runBtn = el("button", "btn btn-primary btn-sm", "Investigate");
      queueMicrotask(() => {
        const card = runBtn.parentElement?.parentElement;
        const heading = card?.querySelector("h2, h3, h4, .scenario-title");
        if (heading) {
          runBtn.setAttribute("aria-label", "Investigate " + heading.textContent.trim());
        }
      });
      runBtn.type = "button";
      runBtn.addEventListener("click", () => {
        els.sampleSelect.value = ds.dataset_id;
        updateSelectedDatasetMeta();
        startSampleInvestigation(ds.dataset_id);
      });

      actions.appendChild(prevBtn);
      actions.appendChild(runBtn);
      card.appendChild(actions);
      els.demoScenariosGrid.appendChild(card);
    });
  }

  function updateSelectedDatasetMeta() {
    const selected = state.datasets.find((d) => d.dataset_id === els.sampleSelect.value);
    if (selected) {
      els.sampleDescription.textContent = selected.description;
    }
  }

  function selectUploadFile(file) {
    els.uploadValidationMsg.classList.add("hidden");
    els.uploadValidationMsg.textContent = "";

    const dotIdx = file.name.lastIndexOf(".");
    const ext = dotIdx >= 0 ? file.name.slice(dotIdx).toLowerCase() : "";
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      state.selectedFile = null;
      els.investigateUploadBtn.disabled = true;
      els.uploadValidationMsg.textContent = `Unsupported file extension '${ext || "none"}'. Allowed: ${ALLOWED_EXTENSIONS.join(", ")}.`;
      els.uploadValidationMsg.classList.remove("hidden");
      return;
    }
    if (file.size === 0) {
      state.selectedFile = null;
      els.investigateUploadBtn.disabled = true;
      els.uploadValidationMsg.textContent = "Selected file is empty (0 bytes).";
      els.uploadValidationMsg.classList.remove("hidden");
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      state.selectedFile = null;
      els.investigateUploadBtn.disabled = true;
      els.uploadValidationMsg.textContent = `File exceeds maximum size limit of 2 MB (${(file.size / (1024 * 1024)).toFixed(2)} MB).`;
      els.uploadValidationMsg.classList.remove("hidden");
      return;
    }

    state.selectedFile = file;
    els.selectedFileLabel.textContent = `Selected: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    els.investigateUploadBtn.disabled = false;
  }

  async function previewDataset(datasetId) {
    if (!datasetId) return;
    clearAlert();
    try {
      const resp = await fetch(`/api/datasets/${encodeURIComponent(datasetId)}/preview`, {
        credentials: "same-origin",
      });
      if (!resp.ok) throw new Error("Failed to load dataset preview.");
      const data = await resp.json();
      els.previewTitle.textContent = `Preview: ${data.name} (${data.preview_events.length} of ${data.total_events} events)`;
      els.previewTbody.replaceChildren();
      data.preview_events.forEach((ev) => {
        const tr = document.createElement("tr");
        [
          ev.event_id,
          ev.timestamp,
          ev.source_ip,
          ev.username || "-",
          `${ev.event_type}:${ev.action}`,
          ev.status,
          ev.message,
        ].forEach((val) => tr.appendChild(el("td", null, val)));
        els.previewTbody.appendChild(tr);
      });
      els.previewPanel.classList.remove("hidden");
      updateWorkflowStepper(2);
    } catch (err) {
      showAlert(err.message || "Unable to preview dataset.");
    }
  }

  async function startSampleInvestigation(datasetId) {
    if (!datasetId) return;
    await startInvestigation("/api/investigate/sample", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ dataset_id: datasetId }),
    });
  }

  async function handleInvestigateUpload() {
    if (!state.selectedFile) return;
    const formData = new FormData();
    formData.append("file", state.selectedFile);
    await startInvestigation("/api/investigate/upload", {
      method: "POST",
      credentials: "same-origin",
      body: formData,
    });
  }

  function resetInvestigationUI() {
    state.currentReport = null;
    els.overviewEmptyState.classList.remove("hidden");
    els.overviewAnalytics.classList.add("hidden");
    els.responseEmptyState.classList.remove("hidden");
    els.responseActiveGrid.classList.add("hidden");
    els.reportEmptyState.classList.remove("hidden");
    els.printableReport.classList.add("hidden");

    els.kpiLogs.textContent = "--";
    els.kpiDatasetName.textContent = "Investigation in progress";
    els.kpiThreats.textContent = "--";
    els.kpiObsSplit.textContent = "Confirmed vs. suspected findings";
    els.kpiRisk.textContent = "--";
    els.kpiSeverity.textContent = "Evidence-weighted 0–100";
    els.kpiToolCount.textContent = "0 call(s)";
    els.kpiDuration.textContent = "Duration: --";
    els.kpiReview.textContent = "Pending";
    els.kpiModelSub.textContent = "Model: --";

    els.navBadgeTools.classList.add("hidden");
    els.navBadgeIncidents.classList.add("hidden");
    els.incidentsContainer.replaceChildren(
      el("p", "empty-hint", "Run an investigation to view detected incidents.")
    );
    els.evidencePanel.replaceChildren(
      el("p", "empty-hint", "Select an incident or Event ID button to inspect supporting log records.")
    );
    els.agentFlowDiagram.replaceChildren(
      el("p", "empty-hint", "Tool flow nodes will appear here in real time as Gemini selects and executes investigation tools.")
    );
    els.toolTimeline.replaceChildren(el("li", "empty-hint", "Waiting for agent tool calls..."));
  }

  async function startInvestigation(url, fetchOptions) {
    clearAlert();
    stopPolling();
    setBusy(true);
    state.startedAtMs = performance.now();
    state.durationText = "Running...";
    resetInvestigationUI();

    els.progressWrap.classList.remove("hidden");
    els.progressSpinner.classList.remove("hidden");
    els.progressText.textContent = "Submitting logs to AEGIS AI...";
    els.investigationIdBadge.textContent = "";
    els.downloadReportBtn.disabled = true;
    els.printReportBtn.disabled = true;
    els.submitReviewBtn.disabled = true;
    updateStateBadges("running");
    updateWorkflowStepper(3);

    try {
      const resp = await fetch(url, fetchOptions);
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.detail || "Investigation request failed.");
      }
      state.currentInvestigationId = data.investigation_id;
      els.investigationIdBadge.textContent = data.investigation_id;
      els.topbarInvMeta.textContent = `${data.investigation_id} • ${data.dataset_name}`;
      renderLiveState(data);
      if (data.status === "queued" || data.status === "running") {
        pollInvestigation(data.investigation_id);
      } else {
        setBusy(false);
      }
    } catch (err) {
      setBusy(false);
      els.progressSpinner.classList.add("hidden");
      els.progressText.textContent = "Investigation could not start.";
      updateStateBadges("failed");
      els.agentProgressText.textContent = err.message || "Investigation failed.";
      showAlert(err.message || "Investigation error.");
    }
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function pollInvestigation(investigationId) {
    stopPolling();
    state.pollTimer = setTimeout(async () => {
      try {
        const resp = await fetch(`/api/investigations/${encodeURIComponent(investigationId)}`, {
          credentials: "same-origin",
        });
        if (!resp.ok) {
          const errData = await resp.json().catch(() => ({}));
          throw new Error(errData.detail || "Failed to poll investigation status.");
        }
        const data = await resp.json();
        renderLiveState(data);
        if (data.status === "queued" || data.status === "running") {
          pollInvestigation(investigationId);
        } else {
          setBusy(false);
        }
      } catch (err) {
        setBusy(false);
        els.progressSpinner.classList.add("hidden");
        updateStateBadges("failed");
        showAlert(err.message || "Lost connection while polling investigation.");
      }
    }, 450);
  }

  function setBusy(busy) {
    els.investigateSampleBtn.disabled = busy || !els.sampleSelect.value;
    els.investigateUploadBtn.disabled = busy || !state.selectedFile;
  }

  function updateStateBadges(status) {
    state.currentStatus = status;
    const labelMap = {
      waiting: "Waiting",
      queued: "Queued",
      running: "Running",
      completed: "Completed",
      incomplete: "Incomplete",
      failed: "Failed",
    };
    const cssStatus = status === "queued" ? "running" : status;
    const text = labelMap[status] || status;
    [els.investigationStatePill, els.agentStatusBadge].forEach((pill) => {
      pill.textContent = text;
      pill.className = `state-pill state-${cssStatus}`;
    });
  }

  function updateWorkflowStepper(activeStep) {
    const items = els.workflowStepper.querySelectorAll(".step-item");
    items.forEach((item) => {
      const stepNum = Number(item.dataset.step);
      item.classList.remove("active", "done");
      if (stepNum < activeStep) item.classList.add("done");
      else if (stepNum === activeStep) item.classList.add("active");
    });
  }

  function computeDurationText(report) {
    if (report && report.created_at && report.completed_at) {
      const ms = Date.parse(report.completed_at) - Date.parse(report.created_at);
      if (Number.isFinite(ms) && ms >= 0) {
        return `${(ms / 1000).toFixed(2)}s`;
      }
    }
    if (state.startedAtMs) {
      return `${((performance.now() - state.startedAtMs) / 1000).toFixed(2)}s`;
    }
    return "--";
  }

  function renderLiveState(data) {
    const tools = data.tool_executions || [];
    updateStateBadges(data.status);

    els.progressText.textContent = data.progress_message || data.status;
    els.agentProgressText.textContent = data.progress_message || data.status;
    els.kpiLogs.textContent = String(data.logs_analyzed ?? "--");
    els.kpiDatasetName.textContent = data.dataset_name || "";
    els.kpiToolCount.textContent = `${tools.length} call(s)`;

    if (tools.length > 0) {
      els.navBadgeTools.textContent = String(tools.length);
      els.navBadgeTools.classList.remove("hidden");
    }

    renderAgentFlow(tools);
    renderTimeline(tools);

    if (data.status === "failed") {
      els.progressSpinner.classList.add("hidden");
      state.durationText = computeDurationText(null);
      els.kpiDuration.textContent = `Duration: ${state.durationText}`;
      els.agentDurationBadge.textContent = `Elapsed: ${state.durationText}`;
      showAlert(data.error_message || "Investigation failed.");
      return;
    }

    if ((data.status === "completed" || data.status === "incomplete") && data.report) {
      els.progressSpinner.classList.add("hidden");
      state.currentReport = data.report;
      state.durationText = computeDurationText(data.report);
      renderReport(data.report);
      if (data.status === "incomplete") {
        showAlert(
          "Investigation reached its tool-call budget limit and is marked incomplete. Review verified evidence carefully.",
          true
        );
      }
    }
  }

  function renderAgentFlow(tools) {
    els.agentFlowDiagram.replaceChildren();
    if (!tools || tools.length === 0) {
      els.agentFlowDiagram.appendChild(
        el("p", "empty-hint", "Tool flow nodes will appear here in real time as Gemini selects and executes investigation tools.")
      );
      return;
    }

    const startNode = el("div", "flow-node flow-ok");
    startNode.appendChild(el("span", "flow-node-title", "Dataset Context"));
    startNode.appendChild(el("span", "flow-node-meta", "Redacted & Bounded"));
    els.agentFlowDiagram.appendChild(startNode);

    tools.forEach((rec) => {
      els.agentFlowDiagram.appendChild(el("span", "flow-arrow", "→"));
      const node = el("div", `flow-node ${rec.status === "error" ? "flow-error" : "flow-ok"}`);
      node.appendChild(el("span", "flow-node-title", TOOL_LABELS[rec.tool_name] || rec.tool_name));
      node.appendChild(
        el("span", "flow-node-meta", `Step ${rec.step} • ${rec.status.toUpperCase()} • ${rec.duration_ms} ms`)
      );
      els.agentFlowDiagram.appendChild(node);
    });
  }

  function renderTimeline(records) {
    els.toolTimeline.replaceChildren();
    if (!records || records.length === 0) {
      els.toolTimeline.appendChild(el("li", "empty-hint", "Waiting for agent tool calls..."));
      return;
    }

    records.forEach((rec) => {
      const li = el("li", `timeline-item ${rec.status === "error" ? "timeline-error" : ""}`);
      const top = el("div", "timeline-top");
      const titleWrap = el("div");
      titleWrap.appendChild(
        el("span", "timeline-tool", `Step ${rec.step}: ${TOOL_LABELS[rec.tool_name] || rec.tool_name}`)
      );
      titleWrap.appendChild(el("span", "timeline-tool-id", rec.tool_name));
      top.appendChild(titleWrap);
      top.appendChild(
        el("span", "timeline-meta", `${rec.status.toUpperCase()} • ${rec.duration_ms} ms`)
      );
      li.appendChild(top);
      li.appendChild(el("p", "timeline-summary", rec.summary));
      li.appendChild(
        el("p", "timeline-args", `Arguments: ${JSON.stringify(rec.arguments || {})}`)
      );

      if (rec.result_preview && Object.keys(rec.result_preview).length > 0) {
        const details = document.createElement("details");
        details.className = "details-toggle";
        details.appendChild(el("summary", null, "Inspect structured tool output"));
        details.appendChild(el("pre", "details-pre", JSON.stringify(rec.result_preview, null, 2)));
        li.appendChild(details);
      }
      els.toolTimeline.appendChild(li);
    });
  }

  function renderReport(report) {
    els.overviewEmptyState.classList.add("hidden");
    els.overviewAnalytics.classList.remove("hidden");

    els.responseEmptyState.classList.add("hidden");
    els.responseActiveGrid.classList.remove("hidden");
    els.submitReviewBtn.disabled = false;

    els.reportEmptyState.classList.add("hidden");
    els.printableReport.classList.remove("hidden");
    els.downloadReportBtn.disabled = false;
    els.printReportBtn.disabled = false;
    els.reviewFeedback.textContent = "";

    const confirmedCount = report.incidents.filter((i) => i.observation_type === "confirmed").length;
    const suspectedCount = report.incidents.filter((i) => i.observation_type === "suspected").length;

    els.kpiLogs.textContent = String(report.logs_analyzed);
    els.kpiDatasetName.textContent = report.dataset_name;
    els.kpiThreats.textContent = String(report.incidents.length);
    els.kpiObsSplit.textContent = `${confirmedCount} confirmed • ${suspectedCount} suspected`;
    els.kpiRisk.textContent = `${report.risk_score}/100`;
    els.kpiSeverity.textContent = `${SEV_PREFIX[report.overall_severity] || ""} ${report.overall_severity} severity`;
    els.kpiToolCount.textContent = `${report.tool_executions.length} call(s)`;
    els.kpiDuration.textContent = `Duration: ${state.durationText}`;
    els.agentDurationBadge.textContent = `Elapsed: ${state.durationText}`;
    els.kpiReview.textContent = formatReviewStatus(report.human_review.status);
    els.kpiModelSub.textContent = `Model: ${report.model_used || "--"}`;

    els.navBadgeIncidents.textContent = String(report.incidents.length);
    els.navBadgeIncidents.classList.remove("hidden");

    els.riskGaugeBadge.textContent = `${SEV_PREFIX[report.overall_severity] || ""} ${report.overall_severity} (${report.risk_score}/100)`;
    els.riskGaugeBadge.className = `badge badge-sev-${report.overall_severity}`;
    els.modelBadge.textContent = `Model: ${report.model_used || "--"}`;
    els.executiveSummary.textContent = report.executive_summary;

    if (report.dataset_summary && report.dataset_summary.time_range_start) {
      els.timelineSpanBadge.textContent = `${report.dataset_summary.time_range_start} → ${report.dataset_summary.time_range_end}`;
    } else {
      els.timelineSpanBadge.textContent = `${report.logs_analyzed} events`;
    }

    renderChipList(els.relevantIpsList, report.relevant_ips);
    renderChipList(els.affectedAccountsList, report.affected_accounts);

    els.limitationsList.replaceChildren();
    report.investigation_limitations.forEach((lim) => {
      els.limitationsList.appendChild(el("li", null, lim));
    });

    renderRiskChart(report.risk_score, report.overall_severity);
    renderSeverityChart(report.severity_distribution || {});
    renderActivityChart(report.timeline_series || []);
    renderIncidents(report.incidents);
    renderActions(report.recommended_actions);
    renderReviewMeta(report.human_review);
    renderPrintableReport(report);

    updateWorkflowStepper(report.human_review.status === "pending_review" ? 5 : 6);

    if (report.supporting_event_ids.length > 0) {
      inspectEvents(report.supporting_event_ids.slice(0, 10));
    } else {
      els.evidencePanel.replaceChildren(
        el("p", "empty-hint", "No threat-supporting event IDs were flagged in this dataset.")
      );
    }
  }

  function renderChipList(container, items) {
    container.replaceChildren();
    if (!items || items.length === 0) {
      container.appendChild(el("span", "muted", "None observed"));
      return;
    }
    items.forEach((item) => container.appendChild(el("span", "chip", item)));
  }

  function renderIncidents(incidents) {
    els.incidentsContainer.replaceChildren();
    const sevFilter = els.filterSeverity.value;
    const clsFilter = els.filterClassification.value;

    const filtered = (incidents || []).filter((inc) => {
      if (sevFilter !== "all" && inc.severity !== sevFilter) return false;
      if (clsFilter === "confirmed" || clsFilter === "suspected") {
        if (inc.observation_type !== clsFilter) return false;
      } else if (clsFilter === "verified" || clsFilter === "partially_verified") {
        if (inc.verification_status !== clsFilter) return false;
      }
      return true;
    });

    els.incidentsCountLabel.textContent = `${filtered.length} of ${(incidents || []).length} incident(s) shown`;

    if (filtered.length === 0) {
      els.incidentsContainer.appendChild(
        el(
          "p",
          "empty-hint",
          incidents && incidents.length > 0
            ? "No incidents match the selected filters."
            : "No verified security incidents detected in this dataset."
        )
      );
      return;
    }

    filtered.forEach((inc) => {
      const card = el("article", "incident-card");
      const header = el("div", "incident-header");
      header.appendChild(el("h3", "incident-title", `${inc.incident_id}: ${inc.title}`));

      const badges = el("div", "badge-group");
      badges.appendChild(
        el(
          "span",
          `badge badge-sev-${inc.severity}`,
          `${SEV_PREFIX[inc.severity] || ""} ${inc.severity} (${inc.risk_score})`
        )
      );
      badges.appendChild(
        el(
          "span",
          `badge ${inc.observation_type === "confirmed" ? "badge-confirmed" : "badge-suspected"}`,
          inc.observation_type === "confirmed" ? "✓ CONFIRMED" : "? SUSPECTED"
        )
      );
      badges.appendChild(el("span", "badge badge-neutral", inc.verification_status));
      header.appendChild(badges);
      card.appendChild(header);

      card.appendChild(
        el(
          "p",
          "muted",
          `Category: ${inc.category} • Confidence: ${Math.round(inc.confidence * 100)}% • IPs: ${
            inc.relevant_ips.join(", ") || "N/A"
          } • Accounts: ${inc.affected_accounts.join(", ") || "N/A"}`
        )
      );

      if (inc.evidence_descriptions.length > 0) {
        const ul = el("ul", "bullet-list");
        inc.evidence_descriptions.forEach((d) => ul.appendChild(el("li", null, d)));
        card.appendChild(ul);
      }

      const details = document.createElement("details");
      details.className = "details-toggle";
      details.appendChild(el("summary", null, "Verification notes & entity scope"));
      details.appendChild(
        el(
          "p",
          "muted",
          `${inc.verification_notes} Supporting IDs: ${inc.supporting_event_ids.join(", ")}`
        )
      );
      card.appendChild(details);

      const idRow = el("div", "chip-list");
      inc.supporting_event_ids.slice(0, 10).forEach((eid) => {
        const btn = el("button", "event-id-btn", eid);
        btn.type = "button";
        btn.addEventListener("click", () => inspectEvents([eid]));
        idRow.appendChild(btn);
      });
      if (inc.supporting_event_ids.length > 0) {
        const allBtn = el("button", "btn btn-ghost", `Inspect all (${inc.supporting_event_ids.length})`);
        allBtn.type = "button";
        allBtn.addEventListener("click", () => inspectEvents(inc.supporting_event_ids));
        idRow.appendChild(allBtn);
      }
      card.appendChild(idRow);
      els.incidentsContainer.appendChild(card);
    });
  }

  async function inspectEvents(eventIds) {
    if (!state.currentInvestigationId || !eventIds.length) return;
    try {
      const qs = encodeURIComponent(eventIds.join(","));
      const resp = await fetch(
        `/api/investigations/${encodeURIComponent(state.currentInvestigationId)}/evidence?event_ids=${qs}`,
        { credentials: "same-origin" }
      );
      if (!resp.ok) throw new Error("Failed to load evidence records.");
      const data = await resp.json();
      els.evidencePanel.replaceChildren();
      if (!data.events || data.events.length === 0) {
        els.evidencePanel.appendChild(el("p", "empty-hint", "No matching event records found."));
        return;
      }
      data.events.forEach((ev) => {
        const box = el("div", "evidence-record");
        box.appendChild(
          el(
            "div",
            "evidence-meta",
            `${ev.event_id} • ${ev.timestamp} • ${ev.source_ip} → ${ev.destination_ip || "-"} • user=${
              ev.username || "-"
            } • ${ev.event_type}:${ev.action} [${ev.status}]`
          )
        );
        box.appendChild(el("p", "evidence-msg", ev.message));
        els.evidencePanel.appendChild(box);
      });
    } catch (err) {
      showAlert(err.message || "Error inspecting evidence.");
    }
  }

  function renderActions(actions) {
    els.actionsContainer.replaceChildren();
    if (!actions || actions.length === 0) {
      els.actionsContainer.appendChild(el("p", "empty-hint", "No response actions recommended."));
      return;
    }
    actions.forEach((act) => {
      const card = el("article", "action-card");
      const header = el("div", "action-header");
      header.appendChild(el("h3", "action-title", `${act.action_id}: ${act.title}`));
      const badges = el("div", "badge-group");
      badges.appendChild(
        el("span", `badge badge-sev-${act.priority}`, `${SEV_PREFIX[act.priority] || ""} ${act.priority}`)
      );
      if (act.requires_human_review) {
        badges.appendChild(el("span", "badge badge-warning", "Human Approval Required"));
      }
      header.appendChild(badges);
      card.appendChild(header);
      card.appendChild(el("p", "summary-text", act.description));
      if (act.target_entities && act.target_entities.length > 0) {
        card.appendChild(el("p", "muted", `Targets: ${act.target_entities.join(", ")}`));
      }
      els.actionsContainer.appendChild(card);
    });
  }

  function renderReviewMeta(review) {
    els.reviewBadge.textContent = review.status;
    if (review.reviewer) {
      els.reviewCurrentMeta.textContent = `Latest decision: ${review.status} by ${review.reviewer} (${
        review.updated_at || "just now"
      })${review.notes ? ` — "${review.notes}"` : ""}`;
      els.reviewCurrentMeta.classList.remove("hidden");
    } else {
      els.reviewCurrentMeta.classList.add("hidden");
    }
  }

  async function handleSubmitReview(e) {
    e.preventDefault();
    if (!state.currentInvestigationId) return;
    const reviewer = els.reviewerName.value.trim();
    if (!reviewer) {
      els.reviewFeedback.textContent = "Please enter your analyst name.";
      return;
    }
    try {
      const resp = await fetch(
        `/api/investigations/${encodeURIComponent(state.currentInvestigationId)}/review`,
        {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            status: els.reviewDecision.value,
            reviewer,
            notes: els.reviewNotes.value.trim(),
          }),
        }
      );
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "Failed to record review.");
      els.kpiReview.textContent = formatReviewStatus(data.status);
      renderReviewMeta(data);
      els.reviewFeedback.textContent = `Review saved (${data.status}) by ${data.reviewer}.`;
      if (state.currentReport) {
        state.currentReport.human_review = data;
        renderPrintableReport(state.currentReport);
      }
      updateWorkflowStepper(6);
    } catch (err) {
      showAlert(err.message || "Error saving human review.");
    }
  }

  function handleDownloadReport() {
    if (!state.currentInvestigationId) return;
    window.location.href = `/api/investigations/${encodeURIComponent(state.currentInvestigationId)}/report`;
  }

  function renderPrintableReport(report) {
    els.repTitle.textContent = `${report.dataset_name} (${report.investigation_id})`;
    els.repMetaGrid.replaceChildren();
    const metaPairs = [
      ["Status", report.status.toUpperCase()],
      ["Risk / Severity", `${report.risk_score}/100 (${report.overall_severity})`],
      ["Logs Analyzed", String(report.logs_analyzed)],
      ["Model Used", report.model_used || "--"],
      ["Tool Calls", String(report.tool_executions.length)],
      ["Human Review", report.human_review.status],
    ];
    metaPairs.forEach(([k, v]) => {
      const row = el("div");
      row.appendChild(el("strong", null, `${k}: `));
      row.appendChild(el("span", null, v));
      els.repMetaGrid.appendChild(row);
    });

    els.repExecSummary.textContent = report.executive_summary;

    els.repIncidentsList.replaceChildren();
    if (report.incidents.length === 0) {
      els.repIncidentsList.appendChild(el("p", "muted", "No verified security incidents detected."));
    } else {
      report.incidents.forEach((inc) => {
        const item = el("div", "report-item");
        item.appendChild(
          el(
            "strong",
            null,
            `${inc.incident_id}: ${inc.title} — ${inc.severity} (${inc.risk_score}/100, ${inc.observation_type.toUpperCase()})`
          )
        );
        item.appendChild(
          el(
            "p",
            "muted",
            `IPs: ${inc.relevant_ips.join(", ") || "N/A"} | Accounts: ${
              inc.affected_accounts.join(", ") || "N/A"
            } | Event IDs: ${inc.supporting_event_ids.join(", ")}`
          )
        );
        els.repIncidentsList.appendChild(item);
      });
    }

    els.repActionsList.replaceChildren();
    report.recommended_actions.forEach((act) => {
      const item = el("div", "report-item");
      item.appendChild(el("strong", null, `${act.action_id} [${act.priority}]: ${act.title}`));
      item.appendChild(el("p", null, act.description));
      els.repActionsList.appendChild(item);
    });

    els.repToolsList.replaceChildren();
    report.tool_executions.forEach((t) => {
      els.repToolsList.appendChild(
        el("li", null, `Step ${t.step}: ${t.tool_name} (${t.status}, ${t.duration_ms} ms) — ${t.summary}`)
      );
    });

    els.repLimitationsList.replaceChildren();
    report.investigation_limitations.forEach((lim) => {
      els.repLimitationsList.appendChild(el("li", null, lim));
    });
  }

  function formatReviewStatus(status) {
    const map = {
      pending_review: "Pending",
      approved: "Approved",
      needs_followup: "Follow-up",
      rejected: "Rejected",
    };
    return map[status] || status;
  }

  function renderRiskChart(score, severity) {
    const canvas = els.riskChart;
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    const cx = canvas.width / 2;
    const cy = canvas.height - 34;
    const radius = 92;

    const colorMap = {
      Low: "#38bdf8",
      Medium: "#fbbf24",
      High: "#fb923c",
      Critical: "#f87171",
    };
    const activeColor = colorMap[severity] || "#22d3ee";

    // Background track semicircle
    ctx.lineWidth = 18;
    ctx.lineCap = "round";
    ctx.strokeStyle = "#16243d";
    ctx.beginPath();
    ctx.arc(cx, cy, radius, Math.PI, 2 * Math.PI);
    ctx.stroke();

    // Score arc
    const pct = Math.max(0, Math.min(100, score)) / 100;
    if (pct > 0) {
      ctx.strokeStyle = activeColor;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, Math.PI, Math.PI + pct * Math.PI);
      ctx.stroke();
    }

    ctx.fillStyle = "#eaf1fc";
    ctx.font = "bold 30px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(`${score}`, cx, cy - 22);

    ctx.fillStyle = "#b3c5df";
    ctx.font = "13px sans-serif";
    ctx.fillText(`out of 100 • ${severity}`, cx, cy + 4);
    ctx.textAlign = "left";

    els.riskChartSummary.textContent = `Accessible summary: Overall risk score is ${score} out of 100 (${severity} severity).`;
  }

  function renderSeverityChart(dist) {
    const canvas = els.severityChart;
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    const levels = [
      { key: "Critical", color: "#f87171" },
      { key: "High", color: "#fb923c" },
      { key: "Medium", color: "#fbbf24" },
      { key: "Low", color: "#38bdf8" },
    ];
    const counts = levels.map((l) => dist[l.key] || 0);
    const maxCount = Math.max(1, ...counts);

    const padL = 78;
    const padR = 44;
    const padT = 18;
    const rowH = 40;
    const maxW = canvas.width - padL - padR;

    ctx.font = "13px sans-serif";
    levels.forEach((lvl, idx) => {
      const count = counts[idx];
      const y = padT + idx * rowH;
      const barW = count > 0 ? Math.max(12, (count / maxCount) * maxW) : 0;

      ctx.fillStyle = "#eaf1fc";
      ctx.fillText(lvl.key, 12, y + 17);

      ctx.fillStyle = "#16243d";
      ctx.fillRect(padL, y + 4, maxW, 18);

      if (barW > 0) {
        ctx.fillStyle = lvl.color;
        ctx.fillRect(padL, y + 4, barW, 18);
      }

      ctx.fillStyle = "#b3c5df";
      ctx.fillText(String(count), padL + maxW + 12, y + 18);
    });

    els.severityChartSummary.textContent =
      `Accessible summary: Critical ${counts[0]}, High ${counts[1]}, Medium ${counts[2]}, Low ${counts[3]}.`;
  }

  function renderActivityChart(series) {
    const canvas = els.activityChart;
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    if (!series || series.length === 0) {
      els.activityChartSummary.textContent = "Accessible summary: No chronological event buckets available.";
      return;
    }

    const padL = 42;
    const padR = 16;
    const padT = 24;
    const padB = 34;
    const w = canvas.width - padL - padR;
    const h = canvas.height - padT - padB;
    const maxVal = Math.max(1, ...series.map((b) => b.total_events));

    ctx.strokeStyle = "#1f314f";
    ctx.lineWidth = 1;
    ctx.font = "11px sans-serif";

    for (let i = 0; i <= 4; i++) {
      const y = padT + (h * i) / 4;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + w, y);
      ctx.stroke();
      ctx.fillStyle = "#b3c5df";
      ctx.fillText(String(Math.round(maxVal * (1 - i / 4))), 8, y + 4);
    }

    const slotW = w / series.length;
    const barW = Math.max(10, Math.min(34, slotW * 0.56));
    let totalSum = 0;
    let failSum = 0;

    series.forEach((bucket, idx) => {
      totalSum += bucket.total_events;
      failSum += bucket.failed_events;
      const x = padL + idx * slotW + (slotW - barW) / 2;
      const totalH = (bucket.total_events / maxVal) * h;
      const failH = (bucket.failed_events / maxVal) * h;
      const okH = Math.max(0, totalH - failH);

      ctx.fillStyle = "#22d3ee";
      ctx.fillRect(x, padT + h - totalH, barW, okH);

      ctx.fillStyle = "#f87171";
      ctx.fillRect(x, padT + h - failH, barW, failH);

      if (series.length <= 12 || idx % 2 === 0) {
        ctx.fillStyle = "#b3c5df";
        ctx.fillText(bucket.bucket_label, x - 4, padT + h + 18);
      }
    });

    ctx.fillStyle = "#22d3ee";
    ctx.fillRect(padL, 4, 10, 10);
    ctx.fillStyle = "#eaf1fc";
    ctx.fillText("Normal/Other", padL + 14, 13);

    ctx.fillStyle = "#f87171";
    ctx.fillRect(padL + 110, 4, 10, 10);
    ctx.fillStyle = "#eaf1fc";
    ctx.fillText("Failed/Denied", padL + 124, 13);

    els.activityChartSummary.textContent =
      `Accessible summary: ${totalSum} total event(s) across ${series.length} time bucket(s), including ${failSum} failed/denied event(s).`;
  }

  document.addEventListener("DOMContentLoaded", init);
})();

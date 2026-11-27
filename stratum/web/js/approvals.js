// Level 2: Hardened Approval Cards (`data-scrollable`), Arrivals Strip, Lease Conflicts & Steer Target.
// Imports ONLY Level 0/1 modules; calls `hooks.renderDockedTaskPane` to stay strictly acyclic.

import { escapeHtml, formatSafeMultiline, formatSafeToken, formatTaintSources } from "./format.js";
import { CAPABILITY_LABELS, dom, getThreadTitleById, hooks, state } from "./store.js";

export function setSteerTarget(target) {
  state.steerTarget = target || null;
  if (state.steerTarget) {
    dom.steerTargetLabel.textContent = "Steering: " + (state.steerTarget.nodeTitle || state.steerTarget.nodeId);
    dom.steerTargetChip.hidden = false;
    dom.promptInput.focus();
  } else {
    dom.steerTargetChip.hidden = true;
  }
}

export function buildApprovalCardHtml(req, noteInputId) {
  const inputId = noteInputId || "approval-deny-note";
  const isExtElicit = Boolean(req.is_external_elicitation) || String(req.tool || "").startsWith("mcp_elicitation:");
  const extSrv = req.external_server || (String(req.tool || "").startsWith("mcp_elicitation:") ? String(req.tool).slice(16) : "external tool");
  const isExtTainted = Number(req.taint_level || 0) >= 3 || (Array.isArray(req.capability_badges) && req.capability_badges.indexOf("EXTERNAL_TAINT") !== -1);
  const tierLabel = req.risk_tier === 1 ? "Local change" : "High-impact command";

  const capBadges = (Array.isArray(req.capability_badges) ? req.capability_badges : [])
    .filter((code) => code && code !== "EXTERNAL_TAINT")
    .map((code) => {
      const mapped = CAPABILITY_LABELS[code] || { label: code, tone: "warn" };
      return '<span class="cap-badge" data-tone="' + escapeHtml(mapped.tone) + '">' + escapeHtml(mapped.label) + "</span>";
    })
    .join("");

  const argvHtml = Array.isArray(req.argv) && req.argv.length
    ? '<div class="argv-preview" data-scrollable="true" aria-label="Parsed command arguments">' +
      req.argv.map((tok, i) => '<span class="argv-token mono"><span class="argv-token-idx">' + i + "</span>" + escapeHtml(formatSafeToken(tok)) + "</span>").join("") +
      "</div>"
    : '<div class="argv-preview mono" data-scrollable="true">' + escapeHtml(formatSafeToken(req.command || req.tool)) + "</div>";

  const taintBannerHtml = isExtTainted && !isExtElicit
    ? '<div class="taint-banner">External data in context: ' + escapeHtml(formatSafeToken(formatTaintSources(req.taint_sources))) + "</div>" +
      '<div class="section-note">Single-use approval required while external data is in context.</div>'
    : "";

  const allowSession = !isExtElicit && !isExtTainted && req.allow_session_pattern_enabled !== false && req.risk_tier === 1 && Boolean(req.suggested_pattern);
  const safeExtSrv = formatSafeToken(extSrv);
  const safeNodeLabel = formatSafeToken(req.node_title || req.node_id);
  const isOtherThread = Boolean(req.thread_id && state.activeThreadId && req.thread_id !== state.activeThreadId);
  const safeThreadLabel = isOtherThread ? formatSafeToken(req.thread_title || getThreadTitleById(req.thread_id)) : "";
  const topicPrefix = isOtherThread ? "Thread: " + safeThreadLabel + " | Topic: " + safeNodeLabel : "Topic: " + safeNodeLabel;
  const bannerHtml = isExtElicit
    ? '<div class="approval-banner"><span>Requested by external tool: ' + escapeHtml(safeExtSrv) + (isOtherThread ? " (Thread: " + escapeHtml(safeThreadLabel) + ")" : "") +
      '</span><span>Not a Stratum prompt</span></div><div class="external-origin-note">This prompt came from an external connection. Never enter passwords, API keys, or private tokens.</div>'
    : '<div class="approval-banner"><span>' + escapeHtml(topicPrefix) + "</span><span>" + tierLabel + "</span></div>";

  const inputPlaceholder = isExtElicit ? "Optional response for " + safeExtSrv + " (redacted from logs)..." : "Optional note if declining (teaches your preferences)...";
  const approveLabel = isExtElicit ? "Send response" : "Approve once";
  const safePattern = formatSafeToken(req.suggested_pattern || "");
  const safeReasons = (req.risk_reasons || []).map((r) => formatSafeToken(r)).join(" ");

  return (
    '<div class="approval-card" data-tier="' + escapeHtml(req.risk_tier) + '" data-external="' + String(isExtElicit) + '" data-scrollable="true">' +
    bannerHtml + taintBannerHtml + (capBadges ? '<div class="cap-badge-row">' + capBadges + "</div>" : "") + argvHtml +
    (req.cwd ? '<div class="section-sub mono">Directory: ' + escapeHtml(formatSafeToken(req.cwd)) + "</div>" : "") +
    (safeReasons ? '<div class="section-note">' + escapeHtml(safeReasons) + "</div>" : "") +
    (req.diff_preview ? '<pre class="code-viewer mono" data-scrollable="true">' + escapeHtml(formatSafeMultiline(req.diff_preview)) + "</pre>" : "") +
    '<input type="text" class="text-control" id="' + escapeHtml(inputId) + '" placeholder="' + escapeHtml(inputPlaceholder) + '">' +
    '<div class="approval-actions">' +
    '<button type="button" class="btn-primary" data-ap-decision="allow_once" data-ap-note-id="' + escapeHtml(inputId) + '" data-ap-id="' + escapeHtml(req.approval_id) + '" data-ap-run="' + escapeHtml(req.run_id) + '">' + approveLabel + "</button>" +
    (allowSession
      ? '<button type="button" class="btn-inline" data-ap-decision="allow_session_pattern" data-ap-note-id="' + escapeHtml(inputId) + '" data-ap-pattern="' + escapeHtml(req.suggested_pattern) + '" data-ap-id="' + escapeHtml(req.approval_id) + '" data-ap-run="' + escapeHtml(req.run_id) + '">Allow "' + escapeHtml(safePattern) + '" for session</button>'
      : "") +
    '<button type="button" class="btn-inline" data-ap-decision="deny" data-ap-note-id="' + escapeHtml(inputId) + '" data-ap-id="' + escapeHtml(req.approval_id) + '" data-ap-run="' + escapeHtml(req.run_id) + '">Decline</button>' +
    "</div></div>"
  );
}

export function getInlineApprovalsForRun(run) {
  if (!run || !state.approvals.pending.size) return [];
  const runThread = run.threadId || state.activeThreadId || "main";
  const matched = [];
  state.approvals.pending.forEach((req) => {
    if (!req || !req.approval_id) return;
    const reqThread = req.thread_id || state.activeThreadId || "main";
    if (reqThread !== runThread) return;
    if ((run.runId && req.run_id && String(req.run_id) === String(run.runId)) ||
        (run.topicId && req.node_id && String(req.node_id) === String(run.topicId))) {
      matched.push(req);
    }
  });
  return matched;
}

export function renderInlineApprovalsHtml(run) {
  return getInlineApprovalsForRun(run)
    .map((req) => buildApprovalCardHtml(req, "inline-ap-note-" + String(req.approval_id || "ap").replace(/[^a-zA-Z0-9_-]/g, "")))
    .join("");
}

export function syncInlineStreamApprovals() {
  if (!dom.chatInner) return;
  state.activeStreams.forEach((run, localKey) => {
    const asstEl = dom.chatInner.querySelector('[data-stream-assistant="' + localKey + '"]');
    const apHost = asstEl && asstEl.querySelector('[data-stream-role="approvals"]');
    if (!apHost) return;
    const reqs = getInlineApprovalsForRun(run);
    const nextSig = reqs.map((r) => String(r.approval_id || "")).join(",");
    if (apHost.dataset.apSig === nextSig) return;
    apHost.dataset.apSig = nextSig;
    apHost.innerHTML = renderInlineApprovalsHtml(run);
  });
}

export function renderArrivalsAndGates() {
  const pills = [];
  state.approvals.pending.forEach((req, apId) => {
    const isExtElicit = Boolean(req.is_external_elicitation) || String(req.tool || "").startsWith("mcp_elicitation:");
    const extSrv = req.external_server || (String(req.tool || "").startsWith("mcp_elicitation:") ? String(req.tool).slice(16) : "external tool");
    const isOtherThread = Boolean(req.thread_id && state.activeThreadId && req.thread_id !== state.activeThreadId);
    const threadPrefix = isOtherThread ? escapeHtml(formatSafeToken(req.thread_title || getThreadTitleById(req.thread_id))) + " / " : "";
    const labelHtml = isExtElicit
      ? "<span>External request from <strong>" + escapeHtml(formatSafeToken(extSrv)) + "</strong> in <strong>" + threadPrefix + escapeHtml(formatSafeToken(req.node_title || req.node_id)) + "</strong></span>"
      : "<span>Action needed in <strong>" + threadPrefix + escapeHtml(formatSafeToken(req.node_title || req.node_id)) + '</strong>: run <code class="mono">' + escapeHtml(formatSafeToken(req.command || req.tool)) + "</code></span>";
    pills.push('<div class="arrival-pill" data-kind="approval">' + labelHtml + '<button type="button" class="chip-btn" data-review-approval="' + escapeHtml(apId) + '">Review</button></div>');
  });

  const recentArrivals = state.arrivals.slice(-3);
  const offset = Math.max(0, state.arrivals.length - recentArrivals.length);
  recentArrivals.forEach((item, localIdx) => {
    const idx = offset + localIdx;
    if (item.kind === "mcp_app") {
      pills.push(
        '<div class="arrival-pill" data-kind="approval"><span>External view from <strong>' + escapeHtml(item.server || "external tool") + "</strong>" +
        (item.tool ? " (" + escapeHtml(item.tool) + ")" : "") + '</span><div class="item-actions">' +
        '<button type="button" class="chip-btn" data-open-mcp-app="' + item.appIdx + '" data-arrival-idx="' + idx + '">Open</button>' +
        '<button type="button" class="action-link" data-dismiss-arrival="' + idx + '">Dismiss</button></div></div>'
      );
    } else if (item.kind === "steer") {
      pills.push(
        '<div class="arrival-pill" data-kind="done"><span><strong>' + escapeHtml(item.title) + "</strong>: " + escapeHtml(item.summary) +
        '</span><button type="button" class="action-link" data-dismiss-arrival="' + idx + '">Dismiss</button></div>'
      );
    } else {
      pills.push(
        '<div class="arrival-pill" data-kind="done"><span><strong>' + escapeHtml(item.title) + "</strong> finished: " + escapeHtml(item.summary) +
        '</span><div class="item-actions"><button type="button" class="chip-btn" data-view-arrival="' + idx + '">View</button>' +
        '<button type="button" class="action-link" data-dismiss-arrival="' + idx + '">Dismiss</button></div></div>'
      );
    }
  });
  dom.arrivalStrip.hidden = pills.length === 0;
  dom.arrivalStrip.innerHTML = pills.join("");

  const cards = [];
  if (state.approvals.openGateId && state.approvals.pending.has(state.approvals.openGateId)) {
    cards.push(buildApprovalCardHtml(state.approvals.pending.get(state.approvals.openGateId), "approval-deny-note"));
  }
  state.leaseConflicts.slice(-2).forEach((lc, idx) => {
    cards.push(
      '<div class="approval-card" data-tier="1"><div class="approval-banner"><span>File busy</span><span>' + escapeHtml(lc.path) + "</span></div>" +
      '<div class="section-note"><strong>' + escapeHtml((lc.holder && lc.holder.node_title) || "Another task") + "</strong> is currently editing this file.</div>" +
      '<div class="approval-actions"><button type="button" class="btn-inline" data-dismiss-lease="' + idx + '">Dismiss</button></div></div>'
    );
  });
  dom.gateCardHost.hidden = cards.length === 0;
  dom.gateCardHost.innerHTML = cards.join("");
  syncInlineStreamApprovals();
  if (state.folioOpen && state.folioMode === "task" && hooks.renderDockedTaskPane) hooks.renderDockedTaskPane();
}

// Level 2: Timeline rendering, live workstream patching, approval cards, task strip, docked pane.
// Integrates `workstreamMachine` (5-line output clamp + smart scroll) & `approvalMachine` (`data-scrollable`).

import { AUTO_SCROLL_PAUSE_THRESHOLD_PX, TOOL_OUTPUT_AUTO_SHOW_LINES } from "./machines.js";
import {
  escapeHtml,
  formatMs,
  formatSafeMultiline,
  formatSafeToken,
  formatTaintSources,
  isNodeExternalTainted,
  isPreviewablePath,
  previewFileCaption,
  renderMarkdown,
  topicAccentIndex,
} from "./format.js";
import {
  RELAY_ROLE_LABELS,
  buildPreviewUrl,
  dom,
  getActiveThreadStreams,
  getLensesList,
  getNodeById,
  hooks,
  isRunDocked,
  state,
  updateWhisperBar,
} from "./store.js";
import {
  buildApprovalCardHtml,
  getInlineApprovalsForRun,
  renderArrivalsAndGates,
  renderInlineApprovalsHtml,
  setSteerTarget,
} from "./approvals.js";

export { renderArrivalsAndGates, setSteerTarget };

export function renderRelayRailHtml(railState, railKey) {
  const stages = Array.isArray(railState.stages) ? railState.stages : [];
  const dotState = railState.error ? "error" : railState.complete ? "done" : "active";
  const chev = railState.folded ? "&#9662;" : "&#9652;";
  const totalMs = Number(railState.total_ms || 0);
  const summaryLabel = railState.complete
    ? "Relay: " + stages.length + " steps" + (totalMs > 0 ? " | " + formatMs(totalMs) : "")
    : (railState.summary || "Relay running...");
  const headerBtn =
    '<button type="button" class="prov-pill" data-toggle-rail="' + escapeHtml(railKey) + '">' +
    '<span class="prov-dot" data-state="' + dotState + '"></span><span>' + escapeHtml(summaryLabel) + '</span><span aria-hidden="true">' + chev + "</span></button>";
  if (railState.folded) return '<div class="relay-wrap">' + headerBtn + "</div>";

  const selStageId = state.selectedRelayPip.get(railKey) || null;
  const pipsHtml = stages.map((st) => {
    const stState = st.status === "completed" || st.status === "done" ? "done" : st.status === "running" || st.status === "active" ? "active" : st.status === "failed" || st.status === "error" ? "error" : "pending";
    const label = RELAY_ROLE_LABELS[st.role] || st.label || st.role || "Step";
    const msTxt = st.elapsed_ms ? " " + formatMs(st.elapsed_ms) : "";
    return (
      '<button type="button" class="relay-pip mono" data-state="' + stState + '" data-selected="' + String(Boolean(selStageId && selStageId === st.stage_id)) +
      '" data-select-relay-pip="' + escapeHtml(st.stage_id || "") + '" data-relay-rail-key="' + escapeHtml(railKey) + '">' +
      '<span class="prov-dot" data-state="' + stState + '"></span><span>' + escapeHtml(formatSafeToken(label + msTxt)) + "</span></button>"
    );
  }).join("");

  let detailHtml = "";
  const sel = selStageId ? stages.find((st) => st.stage_id === selStageId) : null;
  if (sel) {
    const label = RELAY_ROLE_LABELS[sel.role] || sel.label || sel.role || "Step";
    const bits = [];
    if (sel.elapsed_ms) bits.push(formatMs(sel.elapsed_ms));
    if (typeof sel.tool_calls === "number") bits.push(sel.tool_calls + " tools");
    if (state.showInternals && typeof sel.cache_hit_pct === "number") bits.push("cache " + sel.cache_hit_pct.toFixed(0) + "%");
    if (state.showInternals && typeof sel.cost_usd === "number") bits.push("$" + sel.cost_usd.toFixed(4));
    detailHtml =
      '<div class="relay-pip-detail"><div class="relay-pip-detail-head"><strong>' + escapeHtml(formatSafeToken(label)) +
      '</strong> <span class="section-sub mono">' + escapeHtml(bits.join(" | ")) + "</span>" +
      (sel.stage_node_id ? '<button type="button" class="chip-btn" data-promote-node="' + escapeHtml(sel.stage_node_id) + '">Open in own thread</button>' : "") +
      "</div>" +
      (sel.summary_1line ? "<div>" + escapeHtml(formatSafeToken(sel.summary_1line)) + "</div>" : "") +
      (sel.handback_summary ? '<div class="msg-body md-body">' + renderMarkdown(sel.handback_summary) + "</div>" : "") +
      "</div>";
  }
  return '<div class="relay-wrap">' + headerBtn + '<div class="step-rail"><div class="relay-pip-row">' + pipsHtml + "</div>" + detailHtml + "</div></div>";
}

export function renderStepRailHtml(railState, railId) {
  if (!railState) return "";
  if (railState.isRelay) return renderRelayRailHtml(railState, railId);
  const dotState = railState.error ? "error" : railState.complete ? "done" : "active";
  const chev = railState.folded ? "&#9662;" : "&#9652;";
  const chips = (Array.isArray(railState.steps) ? railState.steps : [])
    .map((s) => '<span class="rail-chip mono" data-state="' + escapeHtml(s.state) + '">' + escapeHtml(s.label + (s.receipt ? ": " + s.receipt : "")) + "</span>")
    .join("");
  return (
    '<div class="relay-wrap"><button type="button" class="prov-pill" data-toggle-rail="' + escapeHtml(railId) + '">' +
    '<span class="prov-dot" data-state="' + dotState + '"></span><span>' + escapeHtml(railState.summary || "Working...") + '</span><span aria-hidden="true">' + chev + "</span></button>" +
    (railState.folded ? "" : '<div class="step-rail"><div class="step-rail-items">' + chips + "</div></div>") + "</div>"
  );
}

export function syncJumpTailButton() {
  if (!dom.btnJumpTail) return;
  const show = getActiveThreadStreams().some((r) => r && r.ws && r.ws.shouldFollow === false);
  dom.btnJumpTail.hidden = !show;
}

export function renderActiveTaskStrip() {
  const active = getActiveThreadStreams();
  if (hooks.syncComposerStopButton) hooks.syncComposerStopButton();
  syncJumpTailButton();
  if (!active.length) {
    dom.activeTaskStrip.hidden = true;
    dom.activeTaskStrip.dataset.stripSig = "";
    dom.activeTaskStrip.innerHTML = "";
    return;
  }
  const sig = active
    .map((r) => [r.localKey, r.runId || "", state.peekStreamKeys.has(r.localKey) ? "p" : "", isRunDocked(r) ? "d" : "", topicAccentIndex(r.topicId) ?? ""].join(":"))
    .join("|");
  if (!dom.activeTaskStrip.hidden && dom.activeTaskStrip.dataset.stripSig === sig) {
    active.forEach((run) => {
      const card = dom.activeTaskStrip.querySelector('[data-strip-key="' + run.localKey + '"]');
      if (!card) return;
      const tEl = card.querySelector(".active-task-title");
      const pEl = card.querySelector("[data-strip-phase]");
      if (tEl) tEl.textContent = run.nodeTitle || run.topicId || "Active task";
      if (pEl) pEl.textContent = run.phase || "working...";
    });
    return;
  }
  dom.activeTaskStrip.dataset.stripSig = sig;
  const savedPeekScroll = new Map();
  dom.activeTaskStrip.querySelectorAll("[data-peek-stream]").forEach((el) => {
    const k = el.getAttribute("data-peek-stream");
    if (k) savedPeekScroll.set(k, { scrollTop: el.scrollTop, nearBottom: el.scrollHeight - el.scrollTop - el.clientHeight < 40 });
  });
  dom.activeTaskStrip.hidden = false;
  dom.activeTaskStrip.innerHTML = active.map((run) => {
    const title = escapeHtml(run.nodeTitle || run.topicId || "Active task");
    const skey = escapeHtml(run.localKey);
    const rid = escapeHtml(run.runId || "");
    const accent = topicAccentIndex(run.topicId);
    const peeking = state.peekStreamKeys.has(run.localKey);
    const docked = isRunDocked(run);
    const peekHtml = peeking
      ? '<div class="task-peek-well" data-peek-stream="' + skey + '">' +
        '<div data-stream-role="rail">' + renderStepRailHtml(run.rail, "stream-" + run.localKey) + "</div>" +
        '<details class="thought-disclosure" data-stream-role="thought-wrap"' + (run.thoughtText ? "" : " hidden") + '><summary>Reasoning summary</summary><div class="thought-body md-body" data-stream-role="thought-body">' + renderMarkdown(run.thoughtText) + "</div></details>" +
        '<div class="msg-body md-body" data-stream-role="body">' + (run.replyText ? renderMarkdown(run.replyText) : '<p class="md-p">' + escapeHtml(run.error ? "Error: " + run.error : "Working...") + "</p>") + "</div></div>"
      : "";
    return (
      '<div class="task-dock-card" data-strip-key="' + skey + '"' + (accent !== null ? ' data-accent="' + accent + '"' : "") + ">" +
      '<div class="active-task-row"><div class="active-task-info"><span class="status-dot" data-dot="running"></span><span class="active-task-title">' + title + '</span><span data-strip-phase="true">' + escapeHtml(run.phase || "working...") + "</span></div>" +
      '<div class="active-task-actions">' +
      '<button type="button" class="chip-btn" data-peek-stream-btn="' + skey + '">' + (peeking ? "Hide peek" : "Peek") + "</button>" +
      (docked ? '<button type="button" class="chip-btn" data-undock-task="true">Undock</button>' : '<button type="button" class="chip-btn" data-dock-stream="' + skey + '" data-dock-topic="' + escapeHtml(run.topicId || "") + '">Dock right</button>') +
      (rid ? '<button type="button" class="chip-btn" data-steer-run="' + rid + '" data-steer-node="' + escapeHtml(run.topicId || "") + '" data-steer-title="' + title + '">Steer</button><button type="button" class="chip-btn" data-tone="danger" data-stop-run="' + rid + '">Stop</button>' : "") +
      "</div></div>" + peekHtml + "</div>"
    );
  }).join("");
  savedPeekScroll.forEach((pos, k) => {
    const el = dom.activeTaskStrip.querySelector('[data-peek-stream="' + k + '"]');
    if (el) el.scrollTop = pos.nearBottom ? el.scrollHeight : pos.scrollTop;
  });
}

export function renderDockedTaskPane() {
  if (!dom.dockedTaskPane || !state.folioOpen || state.folioMode !== "task") return;
  let activeRun = null;
  if (state.dockedStreamKey && state.activeStreams.has(state.dockedStreamKey)) {
    activeRun = state.activeStreams.get(state.dockedStreamKey);
    if (activeRun.topicId && !state.dockedTopicId) state.dockedTopicId = activeRun.topicId;
  } else if (state.dockedTopicId) {
    state.activeStreams.forEach((r) => { if (r.topicId === state.dockedTopicId) activeRun = r; });
  }
  const node = state.dockedTopicId ? getNodeById(state.dockedTopicId) : null;
  const title = (activeRun && activeRun.nodeTitle) || (node && node.title) || state.dockedTopicId || "Active task";
  if (dom.folioTitle) dom.folioTitle.textContent = title;
  if (dom.dockedTaskMeta) {
    const dot = '<span class="status-dot" data-dot="' + (activeRun ? "running" : "done") + '"></span>';
    const statusText = activeRun ? escapeHtml(activeRun.phase || "working...") : (node ? node.turn_count + " turns | idle" : "completed");
    const rid = activeRun && activeRun.runId ? escapeHtml(activeRun.runId) : "";
    dom.dockedTaskMeta.innerHTML =
      '<span class="active-task-info">' + dot + "<span>" + statusText + "</span></span>" +
      '<span class="active-task-actions">' +
      (rid ? '<button type="button" class="chip-btn" data-tone="danger" data-stop-run="' + rid + '">Stop</button>' : "") +
      '<button type="button" class="action-link" data-undock-task="true">Undock</button></span>';
  }
  const timeline = (state.serverState && state.serverState.timeline) || [];
  const blocks = (state.dockedTopicId ? timeline.filter((e) => (e.node_id || e.topic_id) === state.dockedTopicId) : []).map((ev) =>
    ev.role === "user"
      ? '<article class="msg msg-user"><div class="msg-meta-row"><span class="msg-author">You</span></div><div class="msg-body">' + escapeHtml(ev.text) + "</div></article>"
      : '<article class="msg msg-assistant"><div class="msg-meta-row"><span class="msg-author">Stratum</span></div><div class="msg-body md-body">' + renderMarkdown(ev.text) + "</div></article>"
  );
  if (activeRun) {
    blocks.push('<article class="msg msg-user"><div class="msg-meta-row"><span class="msg-author">You</span></div><div class="msg-body">' + escapeHtml(activeRun.userText) + "</div></article>");
    blocks.push(
      '<article class="msg msg-assistant" data-docked-stream="' + escapeHtml(activeRun.localKey) + '">' +
      '<div data-stream-role="rail">' + renderStepRailHtml(activeRun.rail, "stream-" + activeRun.localKey) + "</div>" +
      '<details class="thought-disclosure" data-stream-role="thought-wrap"' + (activeRun.thoughtText ? "" : " hidden") + '><summary>Reasoning summary</summary><div class="thought-body md-body" data-stream-role="thought-body">' + renderMarkdown(activeRun.thoughtText) + "</div></details>" +
      '<div class="msg-body md-body" data-stream-role="body">' + (activeRun.replyText ? renderMarkdown(activeRun.replyText) : '<p class="md-p">' + escapeHtml(activeRun.error ? "Error: " + activeRun.error : "Working...") + "</p>") + "</div></article>"
    );
  }
  if (dom.dockedTaskBody) dom.dockedTaskBody.innerHTML = blocks.length ? blocks.join("") : '<div class="detail-item">Task activity will stream here.</div>';
  if (dom.dockedTaskGate) {
    const matching = [];
    state.approvals.pending.forEach((req) => {
      if ((state.dockedTopicId && req.node_id === state.dockedTopicId) || (activeRun && activeRun.runId && req.run_id === activeRun.runId)) {
        matching.push(buildApprovalCardHtml(req, "docked-approval-deny-note"));
      }
    });
    dom.dockedTaskGate.hidden = matching.length === 0;
    dom.dockedTaskGate.innerHTML = matching.join("");
  }
  if (dom.dockedTaskInput && dom.btnDockedSend) {
    dom.dockedTaskInput.placeholder = activeRun ? "Steer " + title + "..." : "Follow up on " + title + "...";
    dom.btnDockedSend.textContent = activeRun ? "Steer" : "Send";
  }
}

export function collectPreviewableFilesForEvent(ev) {
  const seen = new Map();
  const add = (p, u) => {
    const pathStr = String(p || "").trim();
    if (!pathStr || !isPreviewablePath(pathStr)) return;
    const urlStr = u && String(u).startsWith("/api/preview/") ? String(u) : buildPreviewUrl(pathStr);
    if (urlStr && !seen.has(pathStr)) seen.set(pathStr, { path: pathStr, url: urlStr });
  };
  (state.lastPreviews.get((state.activeThreadId || "main") + ":turn-" + ev.turn_id) || []).forEach((f) => f && add(f.path, f.url));
  if (Array.isArray(ev.previewable_files)) {
    ev.previewable_files.forEach((f) => (typeof f === "string" ? add(f, "") : f && add(f.path, f.url || f.preview_url || "")));
  }
  const tcFiles = ev && ev.turn_changes && Array.isArray(ev.turn_changes.files) ? ev.turn_changes.files : [];
  tcFiles.forEach((f) => (typeof f === "string" ? add(f, "") : f && f.path && add(f.path, f.preview_url || "")));
  return Array.from(seen.values());
}

export function renderArtifactPreviewStrip(files) {
  if (!Array.isArray(files) || !files.length) return "";
  const cards = files.map((f) => {
    const p = formatSafeToken(f.path || "");
    const u = String(f.url || "");
    if (!p || !u.startsWith("/api/preview/")) return "";
    return (
      '<div class="artifact-preview-card"><div class="artifact-preview-meta"><span class="artifact-preview-name mono">' + escapeHtml(p) +
      '</span><span class="section-sub">' + escapeHtml(previewFileCaption(p)) + '</span></div>' +
      '<a class="btn-inline artifact-preview-link" href="' + escapeHtml(u) + '" data-open-preview-url="' + escapeHtml(u) + '" data-open-preview-path="' + escapeHtml(p) + '">Open preview</a></div>'
    );
  }).filter(Boolean);
  return cards.length ? '<div class="artifact-preview-strip" data-artifact-previews="true">' + cards.join("") + "</div>" : "";
}

export function renderWorkstreamHtml(steps, opts) {
  if (!Array.isArray(steps) || !steps.length) return "";
  const live = Boolean(opts && opts.live);
  const streamKey = opts && opts.streamKey ? String(opts.streamKey) : "";
  const hasTools = steps.some((s) => s && s.kind === "tool");
  if (!live && !hasTools) return "";

  const itemsHtml = steps.map((step) => {
    if (!step) return "";
    if (step.kind === "reasoning" || step.kind === "thought") {
      const txt = String(step.text || "").trim();
      return txt ? '<div class="ws-step-reason md-body">' + renderMarkdown(txt) + "</div>" : "";
    }
    if (step.kind === "tool") {
      const st = step.status === "error" || step.is_error ? "error" : step.status === "done" || step.status === "ok" || step.is_error === false ? "done" : "running";
      const stLabel = st === "running" ? "running..." : st;
      const dotKind = st === "running" ? "running" : st === "error" ? "approval" : "done";
      const stepTarget = String(step.target || step.summary || "").trim();
      const safePreview = formatSafeMultiline(step.preview || step.result_preview || "");
      const writtenPath = String(step.writtenFile || step.written_file || "").trim();
      const rawUrl = String(step.previewUrl || step.preview_url || "").trim() || (writtenPath && isPreviewablePath(writtenPath) ? buildPreviewUrl(writtenPath) : "");
      const safeUrl = rawUrl.startsWith("/api/preview/") ? rawUrl : "";
      const callIdVal = String(step.callId || step.call_id || "");
      const lines = safePreview ? safePreview.split("\n") : [];
      const needsClamp = lines.length > TOOL_OUTPUT_AUTO_SHOW_LINES && step.autoExpand === false;
      const clamped = needsClamp && !step.expanded;
      const shownPreview = clamped ? lines.slice(0, TOOL_OUTPUT_AUTO_SHOW_LINES).join("\n") : safePreview;
      const toggleBtn = needsClamp && streamKey
        ? '<button type="button" class="action-link ws-tool-toggle" data-toggle-tool-output="' + escapeHtml(callIdVal) + '" data-tool-stream="' + escapeHtml(streamKey) + '">' +
          (clamped ? "Show all " + lines.length + " lines" : "Collapse") + "</button>"
        : "";
      return (
        '<div class="ws-step-tool" data-status="' + st + '"><div class="ws-tool-head"><span class="ws-tool-left">' +
        '<span class="status-dot" data-dot="' + dotKind + '"></span><span class="ws-tool-name mono">' + escapeHtml(formatSafeToken(step.name || "tool")) + "</span>" +
        (stepTarget ? '<span class="ws-tool-target mono">' + escapeHtml(formatSafeToken(stepTarget)) + "</span>" : "") +
        '</span><span class="ws-tool-state mono">' +
        (safeUrl ? '<a class="action-link artifact-preview-link" href="' + escapeHtml(safeUrl) + '" data-open-preview-url="' + escapeHtml(safeUrl) + '" data-open-preview-path="' + escapeHtml(writtenPath || stepTarget || "artifact") + '">Open preview</a> &middot; ' : "") +
        escapeHtml(stLabel) + "</span></div>" +
        (shownPreview ? '<div class="ws-tool-preview mono" data-clamped="' + String(clamped) + '">' + escapeHtml(shownPreview) + "</div>" + toggleBtn : "") +
        "</div>"
      );
    }
    return "";
  }).filter(Boolean).join("");
  if (!itemsHtml) return "";
  if (live) return '<div class="live-workstream">' + itemsHtml + "</div>";
  const toolCount = steps.filter((s) => s && s.kind === "tool").length;
  return '<details class="workstream-trail"><summary>Activity trail (' + toolCount + (toolCount === 1 ? " step)" : " steps)") + '</summary><div class="live-workstream">' + itemsHtml + "</div></details>";
}

export function renderTurnChangesFooter(ev) {
  const tc = ev && ev.turn_changes && typeof ev.turn_changes === "object" ? ev.turn_changes : null;
  if (!tc || Number(tc.file_count || 0) <= 0) return "";
  const n = Number(tc.file_count);
  const tid = Number(tc.turn_id || ev.turn_id || 0);
  const noun = n === 1 ? "file" : "files";
  if (tc.rolled_back) {
    return '<div class="turn-changes-bar" data-rolled-back="true"><span class="mono">' + n + " " + noun + ' changed (Undone)</span><div class="item-actions"><button type="button" class="action-link" data-view-turn-diff="' + tid + '">View diff</button></div></div>';
  }
  return (
    '<div class="turn-changes-bar"><span class="mono">' + n + " " + noun + ' changed (<span class="diff-stat-add">+' + Number(tc.added || 0) + '</span> / <span class="diff-stat-del">-' + Number(tc.removed || 0) + '</span>)</span>' +
    '<div class="item-actions"><button type="button" class="action-link" data-view-turn-diff="' + tid + '">View diff</button><button type="button" class="action-link" data-undo-turn="' + tid + '">Undo</button></div></div>'
  );
}

function renderTurnActionDrawerHtml(ev, evTopicId, turnMenuKey) {
  const tm = state.drawer.turnMenu;
  if (tm.kind === "menu" && tm.key === turnMenuKey) {
    return (
      '<div class="rehome-menu"><button type="button" class="chip-btn" data-open-lens-picker="' + escapeHtml(turnMenuKey) + '">Second opinion...</button>' +
      '<button type="button" class="chip-btn" data-split-turn="' + ev.turn_id + '">Split from here</button>' +
      (ev.role === "user" ? '<button type="button" class="chip-btn" data-open-remember="' + ev.turn_id + '">Remember as rule</button>' : "") +
      '<button type="button" class="action-link" data-close-turn-menu="true">Close</button></div>'
    );
  }
  if (tm.kind === "lens" && tm.key === turnMenuKey) {
    const btns = getLensesList().map((l) =>
      '<button type="button" class="chip-btn" data-run-lens="' + escapeHtml(l.lens_id) + '" data-lens-turn="' + ev.turn_id + '" data-lens-node="' + escapeHtml(evTopicId) + '" title="' + escapeHtml(formatSafeToken(l.description || l.summary || "")) + '">' +
      escapeHtml(formatSafeToken(l.label || l.lens_id)) + "</button>"
    ).join("");
    const cwBtn = '<button type="button" class="chip-btn" data-run-counterweights="true" data-cw-turn="' + ev.turn_id + '" data-cw-node="' + escapeHtml(evTopicId) + '" title="Run opposing lenses in parallel and compare findings">Counterweights (all 3 lenses)</button>';
    return '<div class="rehome-menu"><span class="section-sub">Choose reviewer:</span>' + cwBtn + btns + '<button type="button" class="action-link" data-close-turn-menu="true">Close</button></div>';
  }
  if (ev.role === "user" && tm.kind === "remember" && tm.key === String(ev.turn_id)) {
    return (
      '<form class="remember-inline-form" data-remember-form="' + ev.turn_id + '">' +
      '<input type="text" class="text-control" name="statement" value="' + escapeHtml(formatSafeToken(String(ev.text || "").slice(0, 180))) + '" placeholder="Rule to remember...">' +
      '<div class="remember-inline-row"><input type="text" class="text-control scope-input" list="scope-suggestions-list" name="scope" value="global" aria-label="Rule scope">' +
      '<button type="submit" class="btn-primary">Save rule</button><button type="button" class="action-link" data-cancel-remember="true">Cancel</button></div>' +
      (state.rememberErrorMsg ? '<div class="section-note" data-tone="danger">' + escapeHtml(formatSafeToken(state.rememberErrorMsg)) + "</div>" : "") + "</form>"
    );
  }
  return "";
}

export function renderTimeline() {
  const rawTimeline = (state.serverState && state.serverState.timeline) || [];
  const nodes = (state.serverState && state.serverState.nodes) || [];
  const activeStreams = getActiveThreadStreams();
  const curTid = state.activeThreadId || "main";
  const ephemeralList = state.ephemeralTurns.filter((et) => !et.threadId || et.threadId === curTid);
  const timeline = state.viewTopic ? rawTimeline.filter((e) => (e.node_id || e.topic_id) === state.viewTopic) : rawTimeline;

  if (!timeline.length && !activeStreams.length && !ephemeralList.length) {
    dom.chatInner.innerHTML = state.viewTopic
      ? '<section class="empty-thread"><p class="empty-copy">No turns in this topic yet. Type below or return to All activity.</p></section>'
      : '<section class="empty-thread"><h1 class="empty-title">One calm thread for your workspace</h1>' +
        '<p class="empty-copy">Ask anything below. Topics organize themselves automatically, long work summarizes cleanly in the background, and every rule or memory stays inspectable.</p>' +
        '<div class="starter-grid">' +
        '<button type="button" class="starter-card" data-starter-action="audit-code"><span class="starter-title">Check Python code structure</span><span class="starter-desc">Scan for circular imports, silent errors, and cross-module boundary leaks offline.</span></button>' +
        '<button type="button" class="starter-card" data-starter-action="terrain"><span class="starter-title">Scan project map</span><span class="starter-desc">Map workspace folders, manifests, and stale files instantly.</span></button>' +
        '<button type="button" class="starter-card" data-starter-action="tools"><span class="starter-title">Inspect workspace &amp; git changes</span><span class="starter-desc">Review diffs, branch status, permissions, and connected tools.</span></button>' +
        '<button type="button" class="starter-card" data-starter-prompt="Rule: keep responses concise, lead with the verdict first, and always list modified files."><span class="starter-title">Set a working rule</span><span class="starter-desc">Save a shared rule and watch it appear under Inspect -> Memory.</span></button>' +
        "</div></section>";
    return;
  }

  const blocks = [];
  if (!state.viewTopic && state.serverState && state.serverState.timeline_has_more) {
    blocks.push('<div class="load-earlier-wrap"><button type="button" class="chip-btn" id="btn-load-earlier" data-load-earlier="true"' + (state.loadingEarlierTimeline ? " disabled" : "") + ">" + (state.loadingEarlierTimeline ? "Loading earlier..." : "Load earlier messages") + "</button></div>");
  }
  const nodeById = new Map(nodes.map((n) => [n.node_id, n]));
  const foldedNodes = new Set(nodes.filter((n) => n.fold_count > 0).map((n) => n.node_id));
  let shownHorizon = false;
  let lastDividerTopic = null;

  timeline.forEach((ev) => {
    const evTopicId = ev.node_id || ev.topic_id || "general";
    const evNode = nodeById.get(evTopicId);
    const accent = topicAccentIndex(evTopicId);
    const accentAttr = accent !== null ? ' data-accent="' + accent + '"' : "";
    if (!state.viewTopic && evTopicId !== lastDividerTopic) {
      if (lastDividerTopic !== null) {
        blocks.push('<div class="topic-divider"><button type="button" class="topic-divider-label"' + accentAttr + ' data-topic-id="' + escapeHtml(evTopicId) + '">' + escapeHtml(ev.node_title || evTopicId) + "</button></div>");
      }
      lastDividerTopic = evTopicId;
    }
    const extBadgeHtml = isNodeExternalTainted(evNode)
      ? '<span class="taint-badge" title="External data read: ' + escapeHtml(formatTaintSources(evNode.taint_sources)) + '">External data read</span>'
      : "";
    if (foldedNodes.has(ev.node_id) && !shownHorizon) {
      shownHorizon = true;
      blocks.push('<div class="horizon-mark"><button type="button" class="horizon-btn" data-open-memory="true">Earlier context summarized &middot; Inspect</button></div>');
    }
    if (ev.event_kind === "handback_receipt" || ev.event_kind === "second_opinion_fold") {
      blocks.push('<details class="receipt-card"><summary>' + (ev.event_kind === "second_opinion_fold" ? "Second opinion findings" : "Folded summary") + " &middot; " + escapeHtml(formatSafeToken(ev.node_title || evTopicId)) + '</summary><div class="msg-body md-body">' + renderMarkdown(ev.text || "") + "</div></details>");
      return;
    }
    const turnMenuKey = ev.turn_id + ":" + (ev.role || "assistant");
    const tm = state.drawer.turnMenu;
    const expanded = (tm.key === turnMenuKey && (tm.kind === "menu" || tm.kind === "lens")) || (ev.role === "user" && tm.kind === "remember" && tm.key === String(ev.turn_id));
    const turnMoreBtn = '<button type="button" class="turn-more-btn" data-open-turn-menu="' + escapeHtml(turnMenuKey) + '" aria-expanded="' + String(expanded) + '" title="Turn actions">&middot;&middot;&middot;</button>';
    const drawerHtml = renderTurnActionDrawerHtml(ev, evTopicId, turnMenuKey);

    if (ev.role === "user") {
      const chips = (ev.constraints || []).map((c) => '<span class="constraint-chip">Rule saved: ' + escapeHtml(c) + "</span>").join("");
      const rehomeOpen = tm.kind === "rehome" && tm.key === String(ev.turn_id);
      const rehomeHtml = rehomeOpen
        ? '<div class="rehome-menu"><button type="button" class="chip-btn" data-rehome-prev="' + ev.turn_id + '">Attach to previous topic</button>' +
          nodes.filter((n) => n.node_id !== ev.node_id).slice(0, 6).map((n) => '<button type="button" class="chip-btn" data-rehome-turn="' + ev.turn_id + '" data-rehome-target="' + escapeHtml(n.node_id) + '">Move to ' + escapeHtml(n.title) + "</button>").join("") +
          '<button type="button" class="action-link" data-close-rehome="true">Close</button></div>'
        : "";
      blocks.push(
        '<article class="msg msg-user" data-turn-id="' + Number(ev.turn_id || 0) + '"><div class="msg-meta-row"><span class="msg-author">You</span><span class="msg-meta-right">' +
        '<button type="button" class="action-link" data-reuse-turn="' + ev.turn_id + '">Reuse</button>' +
        '<button type="button" class="action-link" data-edit-branch-turn="' + ev.turn_id + '">Edit &amp; branch</button>' +
        '<button type="button" class="action-link" data-copy-turn-msg="' + ev.turn_id + ':user">Copy</button>' +
        '<button type="button" class="topic-label-btn" data-open-rehome="' + ev.turn_id + '" title="Re-home this turn">' + escapeHtml(ev.node_title || ev.topic_id) + "</button>" + turnMoreBtn + "</span></div>" +
        rehomeHtml + drawerHtml + '<div class="msg-body">' + escapeHtml(ev.text) + "</div>" + (chips ? '<div class="constraint-chips">' + chips + "</div>" : "") + "</article>"
      );
    } else {
      const railId = "turn-" + ev.turn_id;
      let savedRail = state.lastRails.get(railId);
      if (!savedRail && ev.relay_summary && Array.isArray(ev.relay_summary.stages) && ev.relay_summary.stages.length) {
        savedRail = { isRelay: true, folded: true, complete: true, error: false, summary: "Relay completed", stages: ev.relay_summary.stages, total_ms: Number(ev.relay_summary.total_ms || 0) };
        state.lastRails.set(railId, savedRail);
      }
      const railHtml = savedRail ? renderStepRailHtml(savedRail, railId) : "";
      let reviewHtml = "";
      if (ev.review_verdict && (ev.review_verdict.verdict === "flag_blindside" || ev.original_draft)) {
        const showOrig = state.openOriginalDraftTurns.has(ev.turn_id);
        const rawIssues = Array.isArray(ev.review_verdict.issues) ? ev.review_verdict.issues : [];
        const issueText = rawIssues.map((i) => (i && typeof i === "object" ? (i.detail || "") : String(i || ""))).filter(Boolean).join(" ") || "Presentation adjusted for your working preferences.";
        reviewHtml =
          '<div class="recipient-banner"><div class="recipient-banner-head"><strong>Recipient Check:</strong>' +
          (ev.original_draft ? '<button type="button" class="action-link" data-toggle-orig="' + ev.turn_id + '">' + (showOrig ? "Hide original draft" : "View original draft") + "</button>" : "") +
          "</div><span>" + escapeHtml(issueText) + "</span>" +
          (showOrig && ev.original_draft ? '<div class="original-draft-box">' + escapeHtml(ev.original_draft) + "</div>" : "") + "</div>";
      }
      const isWorkCard = ev.execution_tier === "work" || Boolean(ev.relay_summary) || (!ev.execution_tier && Boolean(ev.trace_path)) ||
        (ev.execution_tier !== "fast" && evTopicId !== "general" && Boolean(evNode && (evNode.modified_files || []).length > 0));
      const collapsed = state.collapsedTurns.has(ev.turn_id);
      const turnStateKey = curTid + ":turn-" + ev.turn_id;
      const rawSteps = state.lastWorkstreams.get(turnStateKey) || (Array.isArray(ev.workstream_steps) ? ev.workstream_steps : []);
      const savedThought = state.lastThoughts.get(turnStateKey) || String(ev.thought_text || "");
      const hasToolStep = rawSteps.some((s) => s && s.kind === "tool");
      const hasReasonStep = rawSteps.some((s) => s && (s.kind === "reasoning" || s.kind === "thought") && String(s.text || "").trim());
      const mergedSteps = hasToolStep && savedThought && !hasReasonStep
        ? rawSteps.concat([{ kind: "reasoning", text: savedThought }])
        : rawSteps;
      const wsTrailHtml = renderWorkstreamHtml(mergedSteps, { live: false });
      const thoughtHtml = savedThought && !hasReasonStep && !hasToolStep ? '<details class="thought-disclosure"><summary>Reasoning summary</summary><div class="thought-body md-body">' + renderMarkdown(savedThought) + "</div></details>" : "";
      const copyAsstBtn = '<button type="button" class="action-link" data-copy-turn-msg="' + ev.turn_id + ':assistant">Copy</button>';
      const continueHtml = ev.halt_reason === "budget_exceeded"
        ? '<div class="continue-bar"><span>Stopped at spending cap (partial reply saved).</span></div>'
        : (ev.truncated === true || ev.halt_reason === "max_tokens")
        ? '<div class="continue-bar"><span>Output reached model limit.</span><button type="button" class="chip-btn" data-continue-turn="' + ev.turn_id + '">Continue</button></div>'
        : "";
      const bodyParts = railHtml + wsTrailHtml + thoughtHtml + reviewHtml + '<div class="msg-body md-body">' + renderMarkdown(ev.text) + "</div>" + continueHtml + renderArtifactPreviewStrip(collectPreviewableFilesForEvent(ev)) + renderTurnChangesFooter(ev);

      if (isWorkCard && !state.viewTopic) {
        const firstLine = String(ev.text || "").split("\n").find((l) => l.trim()) || "Completed";
        blocks.push(
          '<article class="msg msg-assistant task-card" data-turn-id="' + Number(ev.turn_id || 0) + '"' + accentAttr + '><div class="task-card-head"><span class="msg-author">' + escapeHtml(ev.node_title || evTopicId) +
          '</span><span class="msg-meta-right">' + extBadgeHtml + copyAsstBtn +
          '<button type="button" class="action-link" data-dock-topic="' + escapeHtml(evTopicId) + '">Dock right</button>' +
          '<button type="button" class="action-link" data-toggle-collapse-turn="' + ev.turn_id + '">' + (collapsed ? "Expand" : "Collapse") + "</button>" + turnMoreBtn + "</span></div>" +
          drawerHtml + (collapsed ? '<div class="task-card-collapsed-line">' + escapeHtml(firstLine.slice(0, 140)) + "</div>" : bodyParts) + "</article>"
        );
      } else {
        blocks.push(
          '<article class="msg msg-assistant" data-turn-id="' + Number(ev.turn_id || 0) + '"><div class="msg-meta-row"><span class="msg-author">Stratum</span><span class="msg-meta-right">' +
          extBadgeHtml + copyAsstBtn + '<span class="topic-label-btn">' + escapeHtml(ev.node_title || ev.topic_id) + "</span>" + turnMoreBtn + "</span></div>" + drawerHtml + bodyParts + "</article>"
        );
      }
    }
  });

  const undocked = activeStreams.filter((r) => !isRunDocked(r));
  const newestKey = undocked.length ? undocked[undocked.length - 1].localKey : null;
  activeStreams.forEach((run) => {
    const key = run.localKey;
    if (isRunDocked(run)) {
      blocks.push('<div class="docked-breadcrumb"><span><strong>' + escapeHtml(run.nodeTitle || run.topicId || "Task") + '</strong> - streaming in side pane</span><button type="button" class="action-link" data-undock-task="true">Undock</button></div>');
      return;
    }
    if (undocked.length >= 2 && key !== newestKey) return;
    const accent = topicAccentIndex(run.topicId);
    const wsSteps = run.ws ? run.ws.steps : [];
    const liveWsHtml = renderWorkstreamHtml(wsSteps, { live: true, streamKey: key });
    const apReqs = getInlineApprovalsForRun(run);
    const apSig = apReqs.map((r) => String(r.approval_id || "")).join(",");
    const inner =
      '<div data-stream-role="rail">' + renderStepRailHtml(run.rail, "stream-" + key) + "</div>" +
      '<div class="live-workstream-host" data-stream-role="workstream">' + liveWsHtml + "</div>" +
      '<details class="thought-disclosure" data-stream-role="thought-wrap"' + (Boolean(run.thoughtText) && !liveWsHtml ? "" : " hidden") + '><summary>Reasoning summary</summary><div class="thought-body md-body" data-stream-role="thought-body">' + renderMarkdown(run.thoughtText) + "</div></details>" +
      '<div class="inline-approval-host" data-stream-role="approvals" data-ap-sig="' + escapeHtml(apSig) + '">' + renderInlineApprovalsHtml(run) + "</div>" +
      '<div class="msg-body md-body" data-stream-role="body">' + (run.replyText ? renderMarkdown(run.replyText) : '<p class="md-p">' + escapeHtml(run.error ? "Error: " + run.error : "Working...") + "</p>") + "</div>";

    blocks.push(
      '<article class="msg msg-user" data-stream-user="' + escapeHtml(key) + '"><div class="msg-meta-row"><span class="msg-author">You</span><span class="topic-label-btn" data-stream-role="user-topic">' +
      escapeHtml(run.nodeTitle || run.topicId || "Routing") + '</span></div><div class="msg-body">' + escapeHtml(run.userText) + "</div></article>"
    );
    if (run.executionTier === "work" || run.hasWorkspaceTools) {
      blocks.push(
        '<article class="msg msg-assistant task-card"' + (accent !== null ? ' data-accent="' + accent + '"' : "") + ' data-stream-assistant="' + escapeHtml(key) + '">' +
        '<div class="task-card-head"><span class="active-task-info"><span class="status-dot" data-dot="running"></span><span class="active-task-title" data-stream-role="topic">' + escapeHtml(run.nodeTitle || run.topicId || "Working") + "</span></span>" +
        '<span class="active-task-actions"><button type="button" class="chip-btn" data-dock-stream="' + escapeHtml(key) + '" data-dock-topic="' + escapeHtml(run.topicId || "") + '">Dock right</button></span></div>' +
        '<div class="task-card-well" data-stream-role="well">' + inner + "</div></article>"
      );
    } else {
      blocks.push(
        '<article class="msg msg-assistant" data-stream-assistant="' + escapeHtml(key) + '"><div class="msg-meta-row"><span class="msg-author">Stratum</span><span class="topic-label-btn" data-stream-role="topic">' +
        escapeHtml(run.nodeTitle || run.topicId || "Working") + "</span></div>" + inner + "</article>"
      );
    }
  });

  ephemeralList.forEach((et, idx) => {
    blocks.push(
      '<article class="ephemeral-turn-card"><div class="msg-meta-row"><span class="msg-author">Off the record (not saved)</span>' +
      '<button type="button" class="action-link" data-clear-ephemeral-turn="' + idx + '">Clear</button></div>' +
      '<div class="msg-body"><strong>You:</strong> ' + escapeHtml(et.userText) + "</div>" +
      (et.thoughtText ? '<details class="thought-disclosure"><summary>Reasoning summary</summary><div class="thought-body md-body">' + renderMarkdown(et.thoughtText) + "</div></details>" : "") +
      '<div class="msg-body md-body">' + renderMarkdown(et.replyText || "") + "</div></article>"
    );
  });
  dom.chatInner.innerHTML = blocks.join("");
}

function patchStreamContainer(containerEl, run, flags, localKey) {
  if (!containerEl) return false;
  let changed = false;
  const wsSteps = run.ws ? run.ws.steps : [];
  if (flags.text) {
    const bodyEl = containerEl.querySelector('[data-stream-role="body"]');
    if (bodyEl) {
      bodyEl.innerHTML = run.replyText ? renderMarkdown(run.replyText) : '<p class="md-p">' + escapeHtml(run.error ? "Error: " + run.error : "Working...") + "</p>";
      changed = true;
    }
    const thoughtWrap = containerEl.querySelector('[data-stream-role="thought-wrap"]');
    const thoughtBody = containerEl.querySelector('[data-stream-role="thought-body"]');
    const hasLiveWs = Boolean(containerEl.querySelector('[data-stream-role="workstream"]')) && wsSteps.length > 0;
    if (thoughtWrap && thoughtBody && run.thoughtText) {
      thoughtWrap.hidden = hasLiveWs;
      thoughtBody.innerHTML = renderMarkdown(run.thoughtText);
      changed = true;
    }
  }
  if (flags.workstream) {
    const wsHost = containerEl.querySelector('[data-stream-role="workstream"]');
    if (wsHost) {
      wsHost.innerHTML = renderWorkstreamHtml(wsSteps, { live: true, streamKey: localKey });
      const thoughtWrap = containerEl.querySelector('[data-stream-role="thought-wrap"]');
      if (thoughtWrap && wsSteps.length > 0) thoughtWrap.hidden = true;
      changed = true;
    }
  }
  if (flags.approvals) {
    const apHost = containerEl.querySelector('[data-stream-role="approvals"]');
    if (apHost) {
      const nextSig = getInlineApprovalsForRun(run).map((r) => String(r.approval_id || "")).join(",");
      if (apHost.dataset.apSig !== nextSig) {
        apHost.dataset.apSig = nextSig;
        apHost.innerHTML = renderInlineApprovalsHtml(run);
        changed = true;
      }
    }
  }
  if (flags.rail) {
    const railHost = containerEl.querySelector('[data-stream-role="rail"]');
    if (railHost) railHost.innerHTML = renderStepRailHtml(run.rail, "stream-" + localKey);
    const topicEl = containerEl.querySelector('[data-stream-role="topic"]');
    if (topicEl) topicEl.textContent = run.nodeTitle || run.topicId || "Working";
  }
  return changed;
}

export function flushStreamPatches() {
  state.streamRafId = null;
  const scrollEl = dom.chatScroll;
  const nearMain = scrollEl ? scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight <= AUTO_SCROLL_PAUSE_THRESHOLD_PX : false;
  const dockedScroll = dom.dockedTaskScroll;
  const nearDocked = dockedScroll && state.folioOpen && state.folioMode === "task"
    ? dockedScroll.scrollHeight - dockedScroll.scrollTop - dockedScroll.clientHeight <= AUTO_SCROLL_PAUSE_THRESHOLD_PX
    : false;
  let anyMain = false;
  let anyDocked = false;
  let followAllowed = true;

  state.dirtyStreams.forEach((flags, localKey) => {
    const run = state.activeStreams.get(localKey);
    if (!run) return;
    if (run.ws && run.ws.shouldFollow === false) followAllowed = false;
    const asstEl = dom.chatInner.querySelector('[data-stream-assistant="' + localKey + '"]');
    if (asstEl) {
      if (patchStreamContainer(asstEl, run, flags, localKey)) anyMain = true;
      if (flags.rail) {
        const userEl = dom.chatInner.querySelector('[data-stream-user="' + localKey + '"]');
        const ut = userEl && userEl.querySelector('[data-stream-role="user-topic"]');
        if (ut) ut.textContent = run.nodeTitle || run.topicId || "Routing";
      }
    }
    const peekEl = dom.activeTaskStrip && dom.activeTaskStrip.querySelector('[data-peek-stream="' + localKey + '"]');
    if (peekEl) {
      const nearPeek = peekEl.scrollHeight - peekEl.scrollTop - peekEl.clientHeight <= AUTO_SCROLL_PAUSE_THRESHOLD_PX;
      if (patchStreamContainer(peekEl, run, flags, localKey) && nearPeek) peekEl.scrollTop = peekEl.scrollHeight;
    }
    const dockedEl = dom.dockedTaskBody && dom.dockedTaskBody.querySelector('[data-docked-stream="' + localKey + '"]');
    if (dockedEl && patchStreamContainer(dockedEl, run, flags, localKey)) anyDocked = true;
  });
  state.dirtyStreams.clear();

  if (state.dirtyStrip) {
    state.dirtyStrip = false;
    renderActiveTaskStrip();
    updateWhisperBar();
    if (state.folioOpen && state.folioMode === "task") {
      const dockedRun = Array.from(state.activeStreams.values()).find((r) => isRunDocked(r));
      const span = dockedRun && dom.dockedTaskMeta && dom.dockedTaskMeta.querySelector(".active-task-info span:last-child");
      if (span) span.textContent = dockedRun.phase || "working...";
    }
  }
  if (anyMain && nearMain && followAllowed && scrollEl) scrollEl.scrollTop = scrollEl.scrollHeight;
  if (anyDocked && nearDocked && followAllowed && dockedScroll) dockedScroll.scrollTop = dockedScroll.scrollHeight;
  syncJumpTailButton();
}

export function scheduleStreamPatch(localKey, flags) {
  const prev = state.dirtyStreams.get(localKey) || { text: false, rail: false, workstream: false, approvals: false };
  if (flags.text) prev.text = true;
  if (flags.rail) prev.rail = true;
  if (flags.workstream) prev.workstream = true;
  if (flags.approvals) prev.approvals = true;
  state.dirtyStreams.set(localKey, prev);
  if (flags.strip) state.dirtyStrip = true;
  if (state.streamRafId === null) state.streamRafId = window.requestAnimationFrame(flushStreamPatches);
}

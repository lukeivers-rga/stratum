// Level 2: Sidebar, threads, workspaces, project trust, topic views & composition.
// Imports ONLY Level 0/1 modules; cross-module renders go through `hooks`.

import { escapeHtml, formatSafeToken, formatTaintSources, isNodeExternalTainted } from "./format.js";
import {
  apiJson,
  clearError,
  dispatchApproval,
  dispatchDrawer,
  dispatchRollback,
  dom,
  getActiveThreadStreams,
  getNodeById,
  getThreadTitleById,
  hooks,
  setInlineFormError,
  showError,
  state,
  updateWhisperBar,
} from "./store.js";

export function openThreadPopover() {
  dispatchDrawer({ type: "OPEN_POPOVER", popover: "thread" });
  renderThreadSwitcher();
}

export function closeThreadPopover() {
  dispatchDrawer({ type: "CLOSE_POPOVER", popover: "thread" });
}

export function openWorkspacePopover() {
  if (!dom.workspaceSwitcherPopover || !dom.workspacePill) return;
  dispatchDrawer({ type: "OPEN_POPOVER", popover: "workspace" });
  setInlineFormError(dom.workspacePopoverError, "");
  renderWorkspacePopover();
}

export function closeWorkspacePopover() {
  setInlineFormError(dom.workspacePopoverError, "");
  dispatchDrawer({ type: "CLOSE_POPOVER", popover: "workspace" });
}

export function renderProjectTrustBanner() {
  if (!dom.projectTrustBanner || !dom.projectTrustBannerCopy) return;
  const s = state.serverState;
  const pt = s && s.policy && s.policy.pending_project_trust;
  if (!pt || typeof pt !== "object") {
    dom.projectTrustBanner.hidden = true;
    return;
  }
  const wsName = formatSafeToken(pt.workspace_name || (s.workspace && s.workspace.name) || s.workspace_name || "this project");
  const widenings = Array.isArray(pt.requested_widenings)
    ? pt.requested_widenings.map((w) => formatSafeToken(w)).filter(Boolean)
    : [];
  dom.projectTrustBannerCopy.textContent =
    wsName + (widenings.length ? ": " + widenings.join("; ") : " requests wider tool permissions.");
  dom.projectTrustBanner.hidden = false;
}

export async function submitProjectTrustDecision(decision) {
  const s = state.serverState;
  const pt = s && s.policy && s.policy.pending_project_trust;
  if (!pt || !pt.policy_sha256 || state.policyBusy) return;
  clearError();
  state.policyBusy = true;
  if (dom.btnTrustProject) dom.btnTrustProject.disabled = true;
  if (dom.btnRestrictProject) dom.btnRestrictProject.disabled = true;
  try {
    const data = await apiJson("/api/permissions/trust-project", {
      method: "POST",
      body: JSON.stringify({ decision, policy_sha256: pt.policy_sha256 }),
    });
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
    updateWhisperBar(decision === "trust" ? "Project rules trusted" : "Project kept restricted");
  } catch (err) {
    showError("Could not update project trust: " + err.message);
    hooks.refreshState(state.selectedPack).catch(() => {});
  } finally {
    state.policyBusy = false;
    if (dom.btnTrustProject) dom.btnTrustProject.disabled = false;
    if (dom.btnRestrictProject) dom.btnRestrictProject.disabled = false;
  }
}

export function renderWorkspacePopover() {
  if (!dom.workspaceRecentList) return;
  const s = state.serverState || {};
  const ws = s.workspace && typeof s.workspace === "object" ? s.workspace : {};
  if (dom.workspaceCurrentPath) {
    dom.workspaceCurrentPath.textContent = formatSafeToken(ws.display_path || ws.name || s.workspace_name || "");
  }
  const recent = Array.isArray(ws.recent) ? ws.recent : [];
  if (!recent.length) {
    dom.workspaceRecentList.innerHTML = '<li class="nav-empty">No recent workspaces yet.</li>';
    return;
  }
  dom.workspaceRecentList.innerHTML = recent
    .map((item) => {
      const isActive = Boolean(item.active);
      const name = formatSafeToken(item.name || item.workspace_id || "workspace");
      const dpath = formatSafeToken(item.display_path || "");
      return (
        '<li class="thread-row" data-active="' + String(isActive) + '">' +
        '<button type="button" class="thread-row-main" data-switch-workspace-id="' + escapeHtml(item.workspace_id || "") + '"' + (isActive ? " disabled" : "") + ">" +
        '<span class="thread-row-title-line"><span class="thread-row-title">' + escapeHtml(name) + "</span></span>" +
        (dpath ? '<span class="thread-row-meta mono">' + escapeHtml(dpath) + "</span>" : "") +
        "</button>" +
        (isActive ? '<span class="section-sub mono">active</span>' : "") +
        "</li>"
      );
    })
    .join("");
}

export function renderThreadSwitcher() {
  if (!dom.threadSwitcherTitle || !dom.threadList) return;
  const threads = Array.isArray(state.threads) && state.threads.length
    ? state.threads
    : [{ thread_id: state.activeThreadId || "main", title: "Main thread", archived: false, turn_count: 0, topic_count: 0, active_run_count: 0 }];

  const activeThread = threads.find((t) => t.thread_id === state.activeThreadId) || threads[0];
  const activeTid = (activeThread && activeThread.thread_id) || state.activeThreadId || "main";
  dom.threadSwitcherTitle.textContent = formatSafeToken((activeThread && activeThread.title) || "Main thread");
  if (dom.linkExportMd) dom.linkExportMd.href = "/api/threads/" + encodeURIComponent(activeTid) + "/export?format=md";
  if (dom.linkExportJson) dom.linkExportJson.href = "/api/threads/" + encodeURIComponent(activeTid) + "/export?format=json";

  const localRunning = new Map();
  state.activeStreams.forEach((r) => {
    const tid = r.threadId || state.activeThreadId || "main";
    localRunning.set(tid, (localRunning.get(tid) || 0) + 1);
  });
  const otherRunning = threads.some(
    (t) => t.thread_id !== state.activeThreadId && (Number(t.active_run_count || 0) > 0 || (localRunning.get(t.thread_id) || 0) > 0)
  );
  if (dom.threadSwitcherDot) dom.threadSwitcherDot.hidden = !otherRunning;
  if (state.drawer.popover !== "thread") return;

  const liveThreads = threads.filter((t) => !t.archived);
  const archivedThreads = threads.filter((t) => Boolean(t.archived));
  dom.threadList.innerHTML = liveThreads.length
    ? liveThreads.map((t) => {
        const isActive = t.thread_id === state.activeThreadId;
        const safeTitle = formatSafeToken(t.title || t.thread_id);
        const runningCount = Math.max(Number(t.active_run_count || 0), localRunning.get(t.thread_id) || 0);
        const dotHtml = runningCount > 0 ? '<span class="status-dot" data-dot="running"></span>' : "";
        const metaText = Number(t.topic_count || 0) + " topics | " + Number(t.turn_count || 0) + " turns";
        if (state.renamingThreadId === t.thread_id) {
          return (
            '<li class="thread-row" data-active="' + String(isActive) + '">' +
            '<form class="thread-rename-form" data-rename-thread-form="' + escapeHtml(t.thread_id) + '">' +
            '<input type="text" class="text-control thread-rename-input" maxlength="80" value="' + escapeHtml(safeTitle) + '" aria-label="Rename thread">' +
            '<button type="submit" class="chip-btn">Save</button>' +
            '<button type="button" class="action-link" data-cancel-rename-thread="true">Cancel</button>' +
            "</form></li>"
          );
        }
        return (
          '<li class="thread-row" data-active="' + String(isActive) + '">' +
          '<button type="button" class="thread-row-main" data-select-thread="' + escapeHtml(t.thread_id) + '">' +
          '<span class="thread-row-title-line">' + dotHtml + '<span class="thread-row-title">' + escapeHtml(safeTitle) + "</span></span>" +
          '<span class="thread-row-meta mono">' + escapeHtml(metaText) + "</span>" +
          "</button>" +
          '<div class="thread-row-actions">' +
          '<button type="button" class="action-link" data-start-rename-thread="' + escapeHtml(t.thread_id) + '">Rename</button>' +
          '<button type="button" class="action-link" data-archive-thread="' + escapeHtml(t.thread_id) + '">Archive</button>' +
          "</div></li>"
        );
      }).join("")
    : '<li class="nav-empty">No threads yet.</li>';

  if (dom.threadArchivedWrap && dom.threadArchivedSummary && dom.threadArchivedList) {
    if (archivedThreads.length) {
      dom.threadArchivedWrap.hidden = false;
      dom.threadArchivedSummary.textContent = "Archived (" + archivedThreads.length + ")";
      dom.threadArchivedList.innerHTML = archivedThreads
        .map((t) =>
          '<li class="thread-row"><div class="thread-row-main"><span class="thread-row-title">' +
          escapeHtml(formatSafeToken(t.title || t.thread_id)) +
          '</span><span class="thread-row-meta mono">' + Number(t.topic_count || 0) + " topics | " + Number(t.turn_count || 0) + " turns</span></div>" +
          '<button type="button" class="action-link" data-restore-thread="' + escapeHtml(t.thread_id) + '">Restore</button></li>'
        )
        .join("");
    } else {
      dom.threadArchivedWrap.hidden = true;
      dom.threadArchivedList.innerHTML = "";
    }
  }
}

export function resetThreadScopedUi(nextThreadId) {
  state.viewTopic = null;
  state.rememberErrorMsg = "";
  state.opinionState = null;
  state.diffState = null;
  if (hooks.clearPreviewState) hooks.clearPreviewState();
  else state.previewState = null;
  state.ephemeralTurns = [];
  if (hooks.clearPendingAttachments) hooks.clearPendingAttachments();
  else state.pendingAttachments = [];
  state.memoryData = null;
  state.memoryHistoryMap.clear();
  dispatchDrawer({ type: "RESET" });
  dispatchRollback({ type: "RESET" });
  if (hooks.renderComposerAttachments) hooks.renderComposerAttachments();
  state.selectedCombineIds.clear();
  dom.body.dataset.combineActive = "false";
  state.collapsedTurns.clear();
  state.peekStreamKeys.clear();
  if (hooks.setSteerTarget) hooks.setSteerTarget(null);
  state.pendingMcpAppMessage = null;
  if (state.mcpAppVisible) {
    const curApp = state.mcpApps[state.activeMcpAppIdx];
    if (!curApp || (curApp.thread_id && curApp.thread_id !== nextThreadId)) {
      state.mcpAppVisible = false;
      if (hooks.renderMcpAppPanel) hooks.renderMcpAppPanel();
    }
  }
  if (state.folioOpen && (state.folioMode === "task" || state.folioMode === "opinion" || state.folioMode === "diff" || state.folioMode === "preview")) {
    hooks.closeFolio();
  }
  if (hooks.restoreDraftForThread) hooks.restoreDraftForThread(nextThreadId);
  if (dom.traceLogViewer) {
    dom.traceLogViewer.hidden = true;
    dom.traceLogViewer.textContent = "";
  }
}

export function resetWorkspaceScopedUi(nextThreadId) {
  resetThreadScopedUi(nextThreadId || "main");
  state.terrainResult = null;
  state.codeAuditResult = null;
  state.gitStatus = null;
  state.usageData = null;
  state.cmdkSearchHits = [];
  state.cmdkSearchQuery = "";
  state.selectedGitPaths.clear();
  state.arrivals = [];
  state.leaseConflicts = [];
  dispatchApproval({ type: "RESET" });
  state.lastRails.clear();
  state.lastThoughts.clear();
  state.lastWorkstreams.clear();
  state.lastPreviews.clear();
  state.mcpApps = [];
  state.mcpAppVisible = false;
  state.lastMergeSummaryByThread.clear();
  if (dom.terrainMarkdownViewer) {
    dom.terrainMarkdownViewer.hidden = true;
    dom.terrainMarkdownViewer.textContent = "";
  }
  if (dom.codeAuditKpis) dom.codeAuditKpis.innerHTML = "";
  if (dom.codeAuditViolations) dom.codeAuditViolations.innerHTML = "";
  if (dom.terrainKpis) dom.terrainKpis.innerHTML = "";
  if (dom.gitCommitStatus) dom.gitCommitStatus.textContent = "";
  setInlineFormError(dom.gitCommitError, "");
  setInlineFormError(dom.gitBranchError, "");
}

export function renderChildThreadBar() {
  if (!dom.childThreadBar || !dom.childThreadInfo) return;
  const curThread = (state.threads || []).find((t) => t.thread_id === state.activeThreadId);
  const parentId = curThread && curThread.parent_thread_id;
  if (!parentId) {
    dom.childThreadBar.hidden = true;
    return;
  }
  dom.childThreadBar.hidden = false;
  const parentTitle = formatSafeToken(getThreadTitleById(parentId));
  const mergeInfo = state.lastMergeSummaryByThread.get(state.activeThreadId);
  if (mergeInfo && Array.isArray(mergeInfo.parent_titles) && mergeInfo.parent_titles.length) {
    const joined = mergeInfo.parent_titles.map((t) => formatSafeToken(t)).join(" + ");
    dom.childThreadInfo.innerHTML =
      "Combined <strong>" + escapeHtml(joined) + "</strong> | " + Number(mergeInfo.files_remembered || 0) +
      ' files remembered | <button type="button" class="action-link" data-open-memory="true">Inspect</button>';
  } else if (curThread.origin === "merged_topics") {
    dom.childThreadInfo.innerHTML =
      "Combined thread from <strong>" + escapeHtml(parentTitle) +
      '</strong> | <button type="button" class="action-link" data-open-memory="true">Inspect</button>';
  } else {
    dom.childThreadInfo.innerHTML = "From <strong>" + escapeHtml(parentTitle) + "</strong>";
  }
}

export function renderCombineRail() {
  if (!dom.combineTopicsBar || !dom.combineCountLabel) return;
  const count = state.selectedCombineIds.size;
  dom.body.dataset.combineActive = String(count > 0);
  dom.combineTopicsBar.hidden = count < 2;
  if (count >= 2) dom.combineCountLabel.textContent = "Combine " + count + " topics";
}

export function renderMergeGuardHost() {
  if (!dom.mergeGuardHost) return;
  const nodes = (state.serverState && state.serverState.nodes) || [];
  const cards = [];
  nodes.forEach((n) => {
    if (n.taint_crossing_notice) {
      cards.push('<div class="taint-banner"><strong>External data notice:</strong> ' + escapeHtml(formatSafeToken(n.taint_crossing_notice)) + "</div>");
    }
    const conflicts = Array.isArray(n.unresolved_conflicts) ? n.unresolved_conflicts : [];
    if (conflicts.length) {
      const pairRows = conflicts.map((c) => {
        const cid = escapeHtml(c.conflict_id || "");
        const nid = escapeHtml(n.node_id || "");
        return (
          '<div class="conflict-pair"><div class="conflict-rules">' +
          "<div><strong>A (" + escapeHtml(formatSafeToken(c.source_a || "Topic A")) + "):</strong> " + escapeHtml(formatSafeToken(c.rule_a || "")) + "</div>" +
          "<div><strong>B (" + escapeHtml(formatSafeToken(c.source_b || "Topic B")) + "):</strong> " + escapeHtml(formatSafeToken(c.rule_b || "")) + "</div>" +
          (c.reason ? '<div class="section-sub">' + escapeHtml(formatSafeToken(c.reason)) + "</div>" : "") +
          '</div><div class="conflict-actions">' +
          '<button type="button" class="chip-btn" data-resolve-conflict="' + cid + '" data-conflict-node="' + nid + '" data-conflict-choice="keep_a">Keep A</button>' +
          '<button type="button" class="chip-btn" data-resolve-conflict="' + cid + '" data-conflict-node="' + nid + '" data-conflict-choice="keep_b">Keep B</button>' +
          '<button type="button" class="chip-btn" data-resolve-conflict="' + cid + '" data-conflict-node="' + nid + '" data-conflict-choice="keep_both_scoped">Keep both scoped</button>' +
          "</div></div>"
        );
      }).join("");
      cards.push(
        '<div class="conflict-card"><div class="approval-banner"><span>Rule conflict to resolve (' + conflicts.length + ")</span><span>" +
        escapeHtml(formatSafeToken(n.title || n.node_id)) + '</span></div>' +
        '<div class="section-note">Choose which rule to keep before sending your next message.</div>' + pairRows + "</div>"
      );
    }
  });
  dom.mergeGuardHost.hidden = cards.length === 0;
  dom.mergeGuardHost.innerHTML = cards.join("");
}

export function renderTopicViewBar() {
  if (!dom.topicViewBar) return;
  if (!state.viewTopic) {
    dom.topicViewBar.hidden = true;
    if (hooks.syncComposerModeUi) hooks.syncComposerModeUi();
    else if (dom.promptInput) dom.promptInput.placeholder = "Ask anything...";
    return;
  }
  const node = getNodeById(state.viewTopic);
  const title = (node && node.title) || state.viewTopic;
  dom.topicViewBar.hidden = false;
  if (dom.topicViewTitle) dom.topicViewTitle.textContent = title;
  if (dom.topicViewMeta) {
    const turns = node ? node.turn_count + " turn" + (node.turn_count === 1 ? "" : "s") : "";
    const modCount = node && node.modified_files ? node.modified_files.length : 0;
    dom.topicViewMeta.textContent = modCount ? turns + " | " + modCount + " files" : turns;
  }
  if (dom.btnTopicViewPin && node) dom.btnTopicViewPin.textContent = node.pinned_to_index ? "Unpin" : "Pin";
  if (dom.promptInput) dom.promptInput.placeholder = "Ask about " + title + ", or anything else...";
}

export function setViewTopic(topicId) {
  state.viewTopic = topicId || null;
  if (state.drawer.mobileSidebarOpen) dispatchDrawer({ type: "CLOSE_MOBILE_SIDEBAR" });
  if (dom.topicTargetChip) dom.topicTargetChip.hidden = true;
  renderTopicViewBar();
  renderSidebar();
  if (hooks.renderTimeline) hooks.renderTimeline();
}

export function renderSidebar() {
  const s = state.serverState;
  if (!s) return;
  const wsName = (s.workspace && s.workspace.name) || s.workspace_name || "workspace";
  if (dom.workspacePillLabel) dom.workspacePillLabel.textContent = formatSafeToken(wsName);
  else if (dom.workspacePill) dom.workspacePill.textContent = formatSafeToken(wsName);

  const apiCfg = Boolean(s.api_key && (s.api_key.configured || s.api_key.requires_api_key === false));
  dom.apiStatusBadge.dataset.state = apiCfg ? "live" : "offline";
  dom.apiStatusBadge.textContent = apiCfg ? "Live" : "Offline";
  if (dom.offlineModeBadge) dom.offlineModeBadge.hidden = !Boolean(s.offline);
  if (hooks.syncApiKeyBannerVisibility) hooks.syncApiKeyBannerVisibility();
  renderProjectTrustBanner();
  if (state.drawer.popover === "workspace") renderWorkspacePopover();

  const allNodes = s.nodes || s.topics || [];
  const nowMs = Date.now();
  const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
  const runningIds = new Set(getActiveThreadStreams().map((r) => r.topicId));
  const approvalIds = new Set(
    Array.from(state.approvals.pending.values())
      .filter((a) => !a.thread_id || a.thread_id === state.activeThreadId)
      .map((a) => a.node_id)
  );
  renderThreadSwitcher();

  const visible = [];
  const older = [];
  allNodes.forEach((t) => {
    if (t.visibility === "ephemeral" || t.relation === "relay_stage") return;
    const updatedMs = t.last_active_at ? Date.parse(t.last_active_at) : nowMs;
    const isOld = !Number.isNaN(updatedMs) && nowMs - updatedMs > sevenDaysMs && !t.pinned_to_index;
    if (t.index_visible && !isOld) visible.push(t);
    else older.push(t);
  });

  if (dom.btnViewAllTopics) dom.btnViewAllTopics.dataset.active = String(!state.viewTopic);
  dom.sidebarTopicCount.textContent = String(visible.length);
  const renderTopicItem = (t) => {
    const active = state.viewTopic === t.node_id;
    const checked = state.selectedCombineIds.has(t.node_id);
    const dot = approvalIds.has(t.node_id)
      ? '<span class="status-dot" data-dot="approval"></span>'
      : runningIds.has(t.node_id)
      ? '<span class="status-dot" data-dot="running"></span>'
      : "";
    const extBadge = isNodeExternalTainted(t)
      ? '<span class="taint-badge-compact" title="External data read: ' + escapeHtml(formatTaintSources(t.taint_sources)) + '">Ext</span>'
      : "";
    return (
      '<li class="nav-item-wrap">' +
      '<input type="checkbox" class="topic-select-chk" data-combine-check="' + escapeHtml(t.node_id) + '" aria-label="Select ' + escapeHtml(formatSafeToken(t.title || t.node_id)) + ' to combine"' + (checked ? " checked" : "") + ">" +
      '<button type="button" class="nav-row" data-topic-id="' + escapeHtml(t.node_id) + '" data-active="' + String(active) + '">' +
      '<span class="nav-label-wrap">' + dot + '<span class="nav-label">' + escapeHtml(t.title) + "</span>" + extBadge + "</span>" +
      '<span class="nav-sub mono">' + t.turn_count + "</span></button></li>"
    );
  };
  dom.sidebarTopicList.innerHTML = visible.length
    ? visible.map(renderTopicItem).join("")
    : '<li class="nav-empty">Durable topics appear here automatically.</li>';
  if (older.length) {
    dom.olderTopicsWrap.hidden = false;
    dom.olderTopicsSummary.textContent = "Older (" + older.length + ")";
    dom.sidebarOlderList.innerHTML = older.map(renderTopicItem).join("");
  } else {
    dom.olderTopicsWrap.hidden = true;
  }
  renderCombineRail();
}

export async function switchThread(threadId) {
  if (!threadId || threadId === state.activeThreadId) { closeThreadPopover(); return; }
  clearError();
  const prevThreadId = state.activeThreadId;
  closeThreadPopover();
  state.activeThreadId = threadId;
  resetThreadScopedUi(threadId);
  renderThreadSwitcher();
  try {
    const data = await apiJson("/api/threads/select", { method: "POST", body: JSON.stringify({ thread_id: threadId }) });
    hooks.applyThreadPayload(data);
  } catch (err) {
    state.activeThreadId = prevThreadId;
    renderThreadSwitcher();
    showError("Could not switch thread: " + err.message);
  }
}

export async function createNewThread(title) {
  clearError();
  const cleaned = String(title || "").trim();
  closeThreadPopover();
  try {
    const data = await apiJson("/api/threads", { method: "POST", body: JSON.stringify(cleaned ? { title: cleaned } : {}) });
    resetThreadScopedUi(data.active_thread_id || (data.thread && data.thread.thread_id) || state.activeThreadId);
    hooks.applyThreadPayload(data);
  } catch (err) { showError("Could not create thread: " + err.message); }
}

export async function renameThread(threadId, newTitle) {
  clearError();
  const cleaned = String(newTitle || "").trim();
  state.renamingThreadId = null;
  if (!cleaned) { renderThreadSwitcher(); return; }
  const match = (state.threads || []).find((t) => t.thread_id === threadId);
  const prevTitle = match ? match.title : "";
  if (match) match.title = cleaned;
  renderThreadSwitcher();
  try {
    const data = await apiJson("/api/threads/" + encodeURIComponent(threadId), { method: "PATCH", body: JSON.stringify({ title: cleaned }) });
    hooks.applyThreadPayload(data);
  } catch (err) {
    if (match) match.title = prevTitle;
    renderThreadSwitcher();
    showError("Could not rename thread: " + err.message);
  }
}

export async function setThreadArchived(threadId, archived) {
  clearError();
  const wasActive = threadId === state.activeThreadId;
  try {
    const data = await apiJson("/api/threads/" + encodeURIComponent(threadId), { method: "PATCH", body: JSON.stringify({ archived: Boolean(archived) }) });
    if (wasActive && archived) {
      closeThreadPopover();
      resetThreadScopedUi(data.active_thread_id || state.activeThreadId);
    }
    hooks.applyThreadPayload(data);
  } catch (err) { showError("Could not update thread: " + err.message); }
}

async function runWorkspaceChange(endpoint, body, successPrefix, errEl) {
  if (state.workspaceBusy) return;
  clearError();
  setInlineFormError(dom.workspacePopoverError, "");
  state.workspaceBusy = true;
  if (dom.btnWorkspaceOpen) dom.btnWorkspaceOpen.disabled = true;
  if (dom.btnWorkspaceCreate) dom.btnWorkspaceCreate.disabled = true;
  try {
    const data = await apiJson(endpoint, { method: "POST", body: JSON.stringify(body || {}) });
    if (dom.workspacePathInput) dom.workspacePathInput.value = "";
    closeWorkspacePopover();
    resetWorkspaceScopedUi((data && data.state && data.state.active_thread_id) || "main");
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
    if (state.showInternals && hooks.loadUsage) hooks.loadUsage();
    const nextName = (data && data.workspace && data.workspace.name) || (state.serverState && state.serverState.workspace_name) || "workspace";
    updateWhisperBar(successPrefix + " " + formatSafeToken(nextName));
  } catch (err) {
    const msg = (err && err.message) || "Workspace action failed.";
    if (errEl || state.drawer.popover === "workspace") setInlineFormError(dom.workspacePopoverError, msg);
    else showError(msg);
  } finally {
    state.workspaceBusy = false;
    if (dom.btnWorkspaceOpen) dom.btnWorkspaceOpen.disabled = false;
    if (dom.btnWorkspaceCreate) dom.btnWorkspaceCreate.disabled = false;
  }
}

export function switchWorkspace(payload) {
  return runWorkspaceChange("/api/workspaces/switch", payload, "Switched to", false);
}

export function createWorkspace(rawPath) {
  const cleaned = String(rawPath || "").trim();
  if (!cleaned) {
    setInlineFormError(dom.workspacePopoverError, "Enter a folder path to create.");
    if (dom.workspacePathInput) dom.workspacePathInput.focus();
    return;
  }
  return runWorkspaceChange("/api/workspaces/create", { path: cleaned }, "Created", true);
}

export async function promoteNodeToThread(nodeId) {
  if (!nodeId) return;
  clearError();
  try {
    const data = await apiJson("/api/nodes/" + encodeURIComponent(nodeId) + "/promote", {
      method: "POST",
      body: JSON.stringify({ thread_id: state.activeThreadId || "main" }),
    });
    resetThreadScopedUi(data.active_thread_id || (data.thread && data.thread.thread_id) || state.activeThreadId);
    hooks.applyThreadPayload(data);
  } catch (err) { showError("Could not open topic in its own thread: " + err.message); }
}

export async function foldActiveThreadBack() {
  const meta = (state.threads || []).find((t) => t.thread_id === state.activeThreadId);
  if (!meta || !meta.parent_thread_id) return;
  clearError();
  try {
    const data = await apiJson("/api/threads/" + encodeURIComponent(state.activeThreadId) + "/fold-back", {
      method: "POST",
      body: JSON.stringify({ target_thread_id: meta.parent_thread_id }),
    });
    resetThreadScopedUi(data.active_thread_id || meta.parent_thread_id);
    hooks.applyThreadPayload(data);
    updateWhisperBar("Folded summary back to thread");
  } catch (err) { showError("Could not fold summary back: " + err.message); }
}

export async function combineSelectedTopics() {
  const ids = Array.from(state.selectedCombineIds);
  if (ids.length < 2) return;
  clearError();
  try {
    const data = await apiJson("/api/topics/combine", {
      method: "POST",
      body: JSON.stringify({ node_ids: ids, thread_id: state.activeThreadId || "main" }),
    });
    const nextId = data.active_thread_id || (data.thread && data.thread.thread_id) || state.activeThreadId;
    state.selectedCombineIds.clear();
    if (data.merge_summary && nextId) state.lastMergeSummaryByThread.set(nextId, data.merge_summary);
    resetThreadScopedUi(nextId);
    hooks.applyThreadPayload(data);
    updateWhisperBar("Combined " + ids.length + " topics");
  } catch (err) { showError("Could not combine topics: " + err.message); }
}

export async function resolveMergeConflict(nodeId, conflictId, choice) {
  if (!conflictId || !choice) return;
  clearError();
  const node = getNodeById(nodeId);
  const prev = node && Array.isArray(node.unresolved_conflicts) ? node.unresolved_conflicts.slice() : null;
  if (node && Array.isArray(node.unresolved_conflicts)) {
    node.unresolved_conflicts = node.unresolved_conflicts.filter((c) => c.conflict_id !== conflictId);
    renderMergeGuardHost();
  }
  try {
    const data = await apiJson("/api/topics/conflicts/resolve", {
      method: "POST",
      body: JSON.stringify({ thread_id: state.activeThreadId || "main", node_id: nodeId || "", resolutions: [{ conflict_id: conflictId, choice }] }),
    });
    if (data.state) hooks.applyServerStateObject(data.state);
    else renderMergeGuardHost();
  } catch (err) {
    if (node && prev) { node.unresolved_conflicts = prev; renderMergeGuardHost(); }
    showError("Could not resolve rule conflict: " + err.message);
  }
}

export async function splitTurnFromHere(turnId) {
  if (!turnId) return;
  clearError();
  dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" });
  hooks.renderTimeline();
  try {
    const data = await apiJson("/api/turns/" + encodeURIComponent(String(turnId)) + "/split", {
      method: "POST",
      body: JSON.stringify({ thread_id: state.activeThreadId || "main" }),
    });
    if (data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
    updateWhisperBar("Split into " + (data.new_node_title || "new topic"));
  } catch (err) { showError("Could not split topic: " + err.message); }
}

export async function rememberTurnAsRule(turnId, statement, scope) {
  const cleaned = String(statement || "").trim();
  if (!cleaned) {
    state.rememberErrorMsg = "Enter a short rule to save.";
    hooks.renderTimeline();
    return;
  }
  clearError();
  state.rememberErrorMsg = "";
  try {
    const data = await apiJson("/api/turns/" + encodeURIComponent(String(turnId)) + "/remember", {
      method: "POST",
      body: JSON.stringify({ thread_id: state.activeThreadId || "main", statement: cleaned, scope: scope || "global" }),
    });
    dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" });
    if (data.profile && state.serverState) {
      state.serverState.profile = data.profile;
      if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "preferences" && hooks.renderFolioPreferences) {
        hooks.renderFolioPreferences();
      }
    }
    hooks.renderTimeline();
    updateWhisperBar("Saved rule to Working Preferences");
  } catch (err) {
    state.rememberErrorMsg = err.message || "Could not save rule.";
    hooks.renderTimeline();
  }
}

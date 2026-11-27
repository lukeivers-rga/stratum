// Level 3 entrypoint: wires cross-module hooks, Folio lifecycle, server-state hydration & declarative event dispatch.

import { clientPreviewLint, renderLintItemsHtml } from "./format.js";
import { apiJson, clearError, dispatchApproval, dispatchDrawer, dispatchQueue, dom, getNodeById, hooks, prefersReducedMotion, saveUiState, scheduleDraftSave, showError, state, updateWhisperBar } from "./store.js";
import * as sidebar from "./sidebar.js";
import * as timeline from "./timeline.js";
import * as memory from "./folio_memory.js";
import * as git from "./folio_git.js";
import * as tools from "./folio_tools.js";
import * as onboarding from "./onboarding.js";
import * as prefs from "./folio_prefs.js";
import * as cmdk from "./cmdk.js";
import * as streams from "./streams.js";
import * as composer from "./composer.js";
import * as preview from "./folio_preview.js";
import * as attachments from "./attachments.js";
import * as attention from "./attention.js";
import * as observer from "./observer.js";
import * as opinion from "./opinion.js";

function applyThemeImmediate(themeName) {
  const next = themeName === "paper" ? "paper" : "graphite";
  state.theme = next;
  dom.html.dataset.theme = next;
  if (dom.btnThemeToggle) dom.btnThemeToggle.textContent = next === "graphite" ? "Light" : "Dark";
}

function toggleTheme(originEl) {
  const nextTheme = state.theme === "graphite" ? "paper" : "graphite";
  const apply = () => applyThemeImmediate(nextTheme);
  saveUiState({ theme: nextTheme });
  if (prefersReducedMotion || typeof document.startViewTransition !== "function") { apply(); return; }
  if (originEl) {
    const r = originEl.getBoundingClientRect();
    dom.html.style.setProperty("--tx", Math.round(r.left + r.width / 2) + "px");
    dom.html.style.setProperty("--ty", Math.round(r.top + r.height / 2) + "px");
  }
  dom.html.dataset.vt = "theme";
  const vt = document.startViewTransition(apply);
  vt.finished.finally(() => { delete dom.html.dataset.vt; });
}

function setFolioChrome(mode, inspectExpanded) {
  dispatchDrawer({ type: "CLOSE_MOBILE_SIDEBAR" });
  state.folioOpen = true;
  state.folioMode = mode;
  dom.body.dataset.folio = "open";
  if (dom.rightFolio) dom.rightFolio.dataset.folioMode = mode;
  if (dom.btnFolioSwitchInspect) dom.btnFolioSwitchInspect.hidden = mode === "inspect";
  if (dom.dockedTaskPane) dom.dockedTaskPane.hidden = mode !== "task";
  if (dom.opinionPane) dom.opinionPane.hidden = mode !== "opinion";
  if (dom.diffPane) dom.diffPane.hidden = mode !== "diff";
  if (dom.previewPane) dom.previewPane.hidden = mode !== "preview";
  dom.btnInspect.setAttribute("aria-expanded", String(Boolean(inspectExpanded)));
}

function renderActiveFolioTab() {
  if (!state.folioOpen) return;
  if (state.folioMode === "task") { timeline.renderDockedTaskPane(); return; }
  if (state.folioMode === "opinion") { opinion.renderOpinionPane(); return; }
  if (state.folioMode === "diff") { git.renderDiffPane(); return; }
  if (state.folioMode === "preview") { preview.renderPreviewPane(); return; }
  if (state.folioTab === "memory") memory.renderFolioMemory();
  else if (state.folioTab === "preferences") prefs.renderFolioPreferences();
  else if (state.folioTab === "tools") tools.renderFolioTools();
}

function openFolio(tabName) {
  state.folioTab = tabName || state.folioTab;
  setFolioChrome("inspect", true);
  if (dom.folioTitle) dom.folioTitle.textContent = "Inspect";
  document.querySelectorAll(".tab-btn").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.folioTab === state.folioTab)));
  document.querySelectorAll(".folio-view").forEach((v) => { v.dataset.active = String(v.id === "folio-" + state.folioTab); });
  renderActiveFolioTab();
  timeline.renderActiveTaskStrip();
  timeline.renderTimeline();
  if (state.folioTab === "memory" && !state.memoryData && !state.memoryLoading) memory.loadMemory();
  else if (state.folioTab === "preferences" && !state.promptsData && !state.promptsLoading) prefs.loadPrompts();
  else if (state.folioTab === "tools") {
    if (!state.gitStatus && !state.gitLoading) git.loadGitStatus();
    if (state.showInternals && !state.promptsData && !state.promptsLoading) prefs.loadPrompts();
  }
}

function openDockedTask(opts) {
  const o = opts || {};
  state.dockedTopicId = o.topicId || null;
  state.dockedStreamKey = o.streamKey || null;
  if (state.dockedStreamKey && !state.dockedTopicId) {
    const r = state.activeStreams.get(state.dockedStreamKey);
    if (r && r.topicId) state.dockedTopicId = r.topicId;
  }
  setFolioChrome("task", false);
  timeline.renderDockedTaskPane();
  timeline.renderActiveTaskStrip();
  timeline.renderTimeline();
}

function openOpinionPane() { setFolioChrome("opinion", false); opinion.renderOpinionPane(); }
function openDiffPane() { setFolioChrome("diff", false); git.renderDiffPane(); }
function openPreviewPane() { setFolioChrome("preview", false); preview.renderPreviewPane(); }

function closeFolio() {
  if (state.folioMode === "preview") preview.clearPreviewState();
  state.folioOpen = false;
  state.folioMode = "inspect";
  state.dockedTopicId = null;
  state.dockedStreamKey = null;
  dom.body.dataset.folio = "closed";
  if (dom.rightFolio) dom.rightFolio.dataset.folioMode = "inspect";
  if (dom.dockedTaskPane) dom.dockedTaskPane.hidden = true;
  if (dom.opinionPane) dom.opinionPane.hidden = true;
  if (dom.diffPane) dom.diffPane.hidden = true;
  if (dom.previewPane) dom.previewPane.hidden = true;
  if (dom.btnFolioSwitchInspect) dom.btnFolioSwitchInspect.hidden = true;
  dom.btnInspect.setAttribute("aria-expanded", "false");
  timeline.renderActiveTaskStrip();
  timeline.renderTimeline();
}

function undockTask() { state.dockedTopicId = null; state.dockedStreamKey = null; closeFolio(); }

function renderAll(opts) {
  sidebar.renderSidebar();
  sidebar.renderChildThreadBar();
  sidebar.renderTopicViewBar();
  sidebar.renderMergeGuardHost();
  timeline.renderActiveTaskStrip();
  timeline.renderArrivalsAndGates();
  if (!(opts && opts.skipTimeline)) timeline.renderTimeline();
  updateWhisperBar();
  renderActiveFolioTab();
}

function applyServerStateObject(st) {
  if (!st || typeof st !== "object") return;
  const prevState = state.serverState;
  const prevTid = state.activeThreadId || "main";
  const tlSig = (arr) => {
    const list = Array.isArray(arr) ? arr : [];
    const last = list.length ? list[list.length - 1] : null;
    return list.length + ":" + (last ? (last.turn_id + ":" + last.role + ":" + (last.text || "").length) : "");
  };
  const prevSig = tlSig(prevState && prevState.timeline);
  state.serverState = st;
  if (st.active_thread_id) state.activeThreadId = st.active_thread_id;
  const preserveLiveStreamDom = state.activeStreams.size > 0 && prevTid === (state.activeThreadId || "main") && prevSig === tlSig(st.timeline) && Boolean(prevState);

  if (Array.isArray(st.threads)) state.threads = st.threads;
  if (Array.isArray(st.lenses) && st.lenses.length) state.lenses = st.lenses;
  if (st.stack && st.stack.pack_slug) state.selectedPack = st.stack.pack_slug;
  if (st.ui_state && typeof st.ui_state === "object") state.uiState = st.ui_state;
  if (!state.initialUiHydrated) {
    state.initialUiHydrated = true;
    const savedTheme = state.uiState && state.uiState.theme;
    if (savedTheme === "paper" || savedTheme === "graphite") applyThemeImmediate(savedTheme);
    if (dom.promptInput && !dom.promptInput.value) composer.restoreDraftForThread(state.activeThreadId);
  }
  if (Array.isArray(st.active_runs)) observer.reconcileActiveRuns(st.active_runs);
  prefs.syncScopeSuggestions(st.scopes);
  if (Array.isArray(st.pending_approvals)) {
    dispatchApproval({
      type: "SYNC_SNAPSHOT",
      pendingApprovals: st.pending_approvals,
      activeRunIds: Array.from(state.activeStreams.values()).map((r) => r && r.runId).filter(Boolean),
      hasActiveStreams: state.activeStreams.size > 0,
    });
  }
  if (Array.isArray(st.recent_timings) && st.recent_timings.length) prefs.mergeTimingsList(st.recent_timings);
  else if (st.last_timings) prefs.recordTimingEntry(st.last_timings);
  else { state.timings = []; state.selectedTimingIdx = 0; }

  renderAll({ skipTimeline: preserveLiveStreamDom });
  if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "memory" && !state.memoryData && !state.memoryLoading) memory.loadMemory();
  const gsum = st.git_summary;
  if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "tools" && gsum && gsum.is_git_repo &&
      (!state.gitStatus || state.gitStatus.branch !== gsum.branch || Number(state.gitStatus.dirty_count || 0) !== Number(gsum.dirty_count || 0))) {
    git.loadGitStatus();
  }
  if (st.onboarding && st.onboarding.needs_onboarding === true && !state.onboardingOpen && !state.onboardingDismissedOnce) {
    onboarding.openOnboardingSheet("first_run");
  }
}

function applyThreadPayload(data) {
  if (!data || typeof data !== "object") return;
  if (data.active_thread_id) state.activeThreadId = data.active_thread_id;
  if (Array.isArray(data.threads)) state.threads = data.threads;
  if (data.state) applyServerStateObject(data.state);
  else sidebar.renderThreadSwitcher();
}

async function refreshThreadsMeta() {
  try {
    const data = await apiJson("/api/threads");
    if (Array.isArray(data.threads)) state.threads = data.threads;
    sidebar.renderThreadSwitcher();
  } catch (_err) { /* Optional */ }
}

async function refreshState(packSlug) {
  try {
    const params = [];
    if (packSlug) params.push("pack=" + encodeURIComponent(packSlug));
    if (state.activeThreadId) params.push("thread=" + encodeURIComponent(state.activeThreadId));
    const st = await apiJson("/api/state" + (params.length ? "?" + params.join("&") : ""));
    applyServerStateObject(st);
  } catch (err) { showError("Could not load state: " + err.message); }
}

Object.assign(hooks, {
  applyServerStateObject, applyThreadPayload, refreshThreadsMeta, refreshState,
  openFolio, openDockedTask, openOpinionPane, openDiffPane, openPreviewPane, closeFolio,
  renderSidebar: sidebar.renderSidebar, renderThreadSwitcher: sidebar.renderThreadSwitcher,
  renderTopicViewBar: sidebar.renderTopicViewBar, renderMergeGuardHost: sidebar.renderMergeGuardHost,
  setViewTopic: sidebar.setViewTopic, switchThread: sidebar.switchThread, createNewThread: sidebar.createNewThread,
  switchWorkspace: sidebar.switchWorkspace, combineSelectedTopics: sidebar.combineSelectedTopics,
  foldActiveThreadBack: sidebar.foldActiveThreadBack, promoteNodeToThread: sidebar.promoteNodeToThread,
  renderTimeline: timeline.renderTimeline, renderActiveTaskStrip: timeline.renderActiveTaskStrip,
  renderArrivalsAndGates: timeline.renderArrivalsAndGates, renderDockedTaskPane: timeline.renderDockedTaskPane,
  scheduleStreamPatch: timeline.scheduleStreamPatch, flushStreamPatches: timeline.flushStreamPatches,
  setSteerTarget: timeline.setSteerTarget, syncJumpTailButton: timeline.syncJumpTailButton,
  renderFolioMemory: memory.renderFolioMemory, loadMemory: memory.loadMemory,
  fetchMemoryHistory: memory.fetchMemoryHistory, renderComposerAttachments: attachments.renderComposerAttachments,
  closeAttachPopover: memory.closeAttachPopover, uploadMediaFileObject: attachments.uploadMediaFileObject,
  clearPendingAttachments: attachments.clearPendingAttachments, removePendingAttachment: attachments.removePendingAttachment, revokeAttachmentList: attachments.revokeAttachmentList,
  hydrateAttachmentFromNote: attachments.hydrateAttachmentFromNote,
  promptLargePasteChoice: attachments.promptLargePasteChoice, handleAtMentionKeydown: attachments.handleAtMentionKeydown,
  renderGitChanges: git.renderGitChanges, openGitDiff: git.openGitDiff,
  openMediaAttachmentPreview: preview.openMediaAttachmentPreview, clearPreviewState: preview.clearPreviewState,
  renderMcpAppPanel: tools.renderMcpAppPanel, runSecondOpinion: opinion.runSecondOpinion, runCounterweights: opinion.runCounterweights,
  syncApiKeyBannerVisibility: onboarding.syncApiKeyBannerVisibility, renderConnectionSummary: onboarding.renderConnectionSummary,
  renderFolioPreferences: prefs.renderFolioPreferences, renderEngineInternals: prefs.renderEngineInternals,
  recordTimingEntry: prefs.recordTimingEntry, loadPrompts: prefs.loadPrompts, loadUsage: prefs.loadUsage,
  syncComposerModeUi: streams.syncComposerModeUi, setEphemeralMode: streams.setEphemeralMode,
  setPlanMode: streams.setPlanMode, setRelayMode: streams.setRelayMode,
  sendMessage: streams.sendMessage, applySseEvent: streams.applySseEvent,
  setComposerDraft: composer.setComposerDraft, renderQueueAndFailedBars: composer.renderQueueAndFailedBars,
  restoreDraftForThread: composer.restoreDraftForThread, restoreFailedDraft: composer.restoreFailedDraft,
  clearSavedDraftNow: composer.clearSavedDraftNow, syncComposerStopButton: composer.syncComposerStopButton,
  loadWorkspaceFiles: composer.loadWorkspaceFiles, signalAttention: attention.signalAttention,
});

async function handlePromptSave(kind, action) {
  clearError();
  const isVoice = kind === "voice";
  const statusEl = isVoice ? dom.voiceSaveStatus : dom.coreSaveStatus;
  const setMsg = (m) => { if (isVoice) state.voiceSaveMsg = m; else state.coreSaveMsg = m; if (statusEl) statusEl.textContent = m; };
  setMsg(action === "reset" ? "Resetting..." : "Saving...");
  try {
    const body = isVoice
      ? (action === "reset" ? { slug: (state.promptsData && state.promptsData.active_persona) || "chief_of_staff", action: "reset" } : { slug: (state.promptsData && state.promptsData.active_persona) || "chief_of_staff", content: dom.voiceEditorTextarea ? dom.voiceEditorTextarea.value : "" })
      : (action === "reset" ? { action: "reset" } : { content: dom.coreEditorTextarea ? dom.coreEditorTextarea.value : "" });
    const data = await apiJson(isVoice ? "/api/prompts/persona" : "/api/prompts/core", { method: "PUT", body: JSON.stringify(body) });
    state.promptsData = data;
    if (isVoice) { state.voiceDirty = false; state.voiceLintOverride = action === "reset" ? null : (data.lint || null); }
    else { state.coreDirty = false; state.coreLintOverride = action === "reset" ? null : (data.lint || null); }
    setMsg(action === "reset" ? "Reset to default. Applies on your next message." : "Saved. Applies on your next message.");
    prefs.patchPromptsIntoServerState(data);
    if (isVoice) prefs.renderVoiceEditor(); else prefs.renderCorePromptEditor();
  } catch (err) {
    if (err.data && err.data.lint) {
      if (isVoice) state.voiceLintOverride = err.data.lint; else state.coreLintOverride = err.data.lint;
      setMsg("Could not save. Fix highlighted items below.");
      if (isVoice) prefs.renderVoiceEditor(); else prefs.renderCorePromptEditor();
    } else { setMsg(""); showError("Could not update " + kind + " prompt: " + err.message); }
  }
}

const CLICK_ACTIONS = [
  ["selectThread", (t) => sidebar.switchThread(t.dataset.selectThread)],
  ["startRenameThread", (t) => { state.renamingThreadId = t.dataset.startRenameThread; sidebar.renderThreadSwitcher(); const i = dom.threadSwitcherPopover && dom.threadSwitcherPopover.querySelector(".thread-rename-input"); if (i) { i.focus(); i.select(); } }],
  ["cancelRenameThread", () => { state.renamingThreadId = null; sidebar.renderThreadSwitcher(); }],
  ["archiveThread", (t) => sidebar.setThreadArchived(t.dataset.archiveThread, true)],
  ["restoreThread", (t) => sidebar.setThreadArchived(t.dataset.restoreThread, false)],
  ["copyCode", (t) => { const c = t.closest(".md-code-wrap") && t.closest(".md-code-wrap").querySelector("code"); preview.copyTextWithFeedback(c ? c.textContent || "" : "", t, t.textContent); }],
  ["copyTurnMsg", (t) => { const [tidStr, role] = String(t.dataset.copyTurnMsg || "").split(":"); const tl = (state.serverState && state.serverState.timeline) || []; const m = tl.find((e) => Number(e.turn_id) === Number(tidStr) && e.role === role); if (m) preview.copyTextWithFeedback(m.text || "", t, t.textContent); }],
  ["reuseTurn", (t) => composer.reuseUserTurn(Number(t.dataset.reuseTurn))],
  ["editBranchTurn", (t) => composer.editAndBranchUserTurn(Number(t.dataset.editBranchTurn))],
  ["continueTurn", (t) => composer.continueTruncatedTurn(Number(t.dataset.continueTurn))],
  ["inspectAttachment", (t) => attachments.toggleAttachmentInspector(t.dataset.inspectAttachment)],
  ["openMediaPreview", (t) => attachments.openAttachmentInFolioPreview(t.dataset.openMediaPreview)],
  ["closeAttachInspector", () => attachments.closeAttachmentInspector()],
  ["largePasteAction", (t) => attachments.resolveLargePasteAction(t.dataset.largePasteAction)],
  ["pickAtMention", (t) => attachments.pickAtMentionFile(t.dataset.pickAtMention)],
  ["retryFailedTurn", () => composer.retryFailedTurn()],
  ["dismissFailedTurn", () => { if (state.queue.failedTurn) attachments.revokeAttachmentList(state.queue.failedTurn.attachments); dispatchQueue({ type: "DISMISS_FAILED" }); }],
  ["resumeQueue", () => composer.resumeQueuedTurns()],
  ["removeQueued", (t) => { const hit = state.queue.items.find((x) => x.id === t.dataset.removeQueued); if (hit) attachments.revokeAttachmentList(hit.attachments); dispatchQueue({ type: "REMOVE_QUEUED", id: t.dataset.removeQueued }); }],
  ["clearQueue", () => { state.queue.items.forEach((x) => attachments.revokeAttachmentList(x.attachments)); dispatchQueue({ type: "CLEAR_QUEUE" }); }],
  ["pickAttachFile", (t) => composer.pickAttachWorkspaceFile(t.dataset.pickAttachFile)],
  ["togglePreviewRaw", () => preview.togglePreviewRaw()],
  ["copyPreview", (t) => preview.copyPreviewContent(t)],
  ["openEditPref", (t) => dispatchDrawer({ type: "TOGGLE_PREF_EDIT", traitId: t.dataset.openEditPref })],
  ["cancelEditPref", () => dispatchDrawer({ type: "CLOSE_PREF_EDIT" })],
  ["peekStreamBtn", (t) => { const k = t.dataset.peekStreamBtn; if (state.peekStreamKeys.has(k)) state.peekStreamKeys.delete(k); else state.peekStreamKeys.add(k); timeline.renderActiveTaskStrip(); }],
  ["dockStream", (t) => openDockedTask({ streamKey: t.dataset.dockStream, topicId: t.dataset.dockTopic || null })],
  ["dockTopic", (t) => openDockedTask({ topicId: t.dataset.dockTopic })],
  ["undockTask", () => undockTask()],
  ["toggleCollapseTurn", (t) => { const id = Number(t.dataset.toggleCollapseTurn); if (state.collapsedTurns.has(id)) state.collapsedTurns.delete(id); else state.collapsedTurns.add(id); timeline.renderTimeline(); }],
  ["toggleToolOutput", (t) => streams.toggleToolOutput(t.dataset.toolStream, t.dataset.toggleToolOutput)],
  ["topicId", (t) => sidebar.setViewTopic(state.viewTopic === t.dataset.topicId ? null : t.dataset.topicId)],
  ["steerRun", (t) => timeline.setSteerTarget({ runId: t.dataset.steerRun, nodeId: t.dataset.steerNode, nodeTitle: t.dataset.steerTitle })],
  ["stopRun", async (t) => { const rid = t.dataset.stopRun; state.activeStreams.forEach((r) => { if (r.runId === rid) r.phase = "stopping..."; }); timeline.renderActiveTaskStrip(); try { await apiJson("/api/runs/" + encodeURIComponent(rid) + "/cancel", { method: "POST", body: JSON.stringify({ preserve_partial: true }) }); } catch (e) { showError("Could not stop task: " + e.message); } }],
  ["reviewApproval", (t) => { dispatchApproval({ type: "OPEN_GATE", approvalId: t.dataset.reviewApproval }); timeline.renderArrivalsAndGates(); }],
  ["apDecision", (t) => streams.submitApprovalDecision({ approvalId: t.dataset.apId, runId: t.dataset.apRun, decision: t.dataset.apDecision, pattern: t.dataset.apPattern || "", noteInputId: t.dataset.apNoteId })],
  ["selectPersona", async (t) => { clearError(); const nextSlug = t.dataset.selectPersona; const prevSlug = state.promptsData && state.promptsData.active_persona; if (state.promptsData) { state.promptsData.active_persona = nextSlug; state.voiceDirty = false; state.voiceLintOverride = null; state.voiceSaveMsg = "Switched. Applies on your next message."; prefs.renderVoiceEditor(); } try { const d = await apiJson("/api/prompts/select", { method: "POST", body: JSON.stringify({ persona: nextSlug }) }); state.promptsData = d; state.voiceDirty = false; state.voiceLintOverride = null; state.voiceSaveMsg = "Switched. Applies on your next message."; prefs.patchPromptsIntoServerState(d); prefs.renderVoiceEditor(); } catch (e) { if (state.promptsData && prevSlug) { state.promptsData.active_persona = prevSlug; state.voiceSaveMsg = ""; prefs.renderVoiceEditor(); } showError("Could not switch voice: " + e.message); } }],
  ["openMcpApp", (t) => { state.activeMcpAppIdx = Number(t.dataset.openMcpApp) || 0; state.activeMcpResourceIdx = 0; state.pendingMcpAppMessage = null; state.mcpAppVisible = true; if (t.dataset.arrivalIdx !== undefined) { state.arrivals.splice(Number(t.dataset.arrivalIdx), 1); timeline.renderArrivalsAndGates(); } openFolio("tools"); tools.renderMcpAppPanel(); if (dom.mcpAppSection) dom.mcpAppSection.scrollIntoView({ behavior: prefersReducedMotion ? "auto" : "smooth", block: "nearest" }); }],
  ["mcpResIdx", (t) => { state.activeMcpResourceIdx = Number(t.dataset.mcpResIdx) || 0; state.pendingMcpAppMessage = null; tools.renderMcpAppPanel(); }],
  ["timingIdx", (t) => { state.selectedTimingIdx = Number(t.dataset.timingIdx) || 0; prefs.renderTimingWaterfall(); }],
  ["dismissArrival", (t) => { state.arrivals.splice(Number(t.dataset.dismissArrival), 1); timeline.renderArrivalsAndGates(); }],
  ["viewArrival", async (t) => { const item = state.arrivals[Number(t.dataset.viewArrival)]; state.arrivals.splice(Number(t.dataset.viewArrival), 1); timeline.renderArrivalsAndGates(); if (item && item.threadId && item.threadId !== state.activeThreadId) await sidebar.switchThread(item.threadId); if (item && item.nodeId) sidebar.setViewTopic(item.nodeId); }],
  ["dismissLease", (t) => { state.leaseConflicts.splice(Number(t.dataset.dismissLease), 1); timeline.renderArrivalsAndGates(); }],
  ["openRehome", (t) => { dispatchDrawer({ type: "SET_TURN_MENU", kind: "rehome", key: t.dataset.openRehome, toggle: true }); timeline.renderTimeline(); }],
  ["closeRehome", () => { dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" }); timeline.renderTimeline(); }],
  ["rehomePrev", async (t) => { dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" }); timeline.renderTimeline(); try { await apiJson("/api/turns/" + t.dataset.rehomePrev + "/rehome", { method: "POST", body: JSON.stringify({ action: "attach_previous" }) }); refreshState(state.selectedPack); } catch (e) { showError("Could not re-home turn: " + e.message); } }],
  ["rehomeTurn", async (t) => { const tid = Number(t.dataset.rehomeTurn); const tgt = t.dataset.rehomeTarget; dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" }); if (state.serverState && Array.isArray(state.serverState.timeline)) { const n = getNodeById(tgt); state.serverState.timeline.forEach((e) => { if (e.turn_id === tid) { e.node_id = tgt; e.topic_id = tgt; if (n) e.node_title = n.title; } }); } timeline.renderTimeline(); try { await apiJson("/api/turns/" + tid + "/rehome", { method: "POST", body: JSON.stringify({ target_node_id: tgt }) }); refreshState(state.selectedPack); } catch (e) { showError("Could not move turn: " + e.message); refreshState(state.selectedPack); } }],
  ["openMemory", () => openFolio("memory")],
  ["toggleOrig", (t) => { const id = Number(t.dataset.toggleOrig); if (state.openOriginalDraftTurns.has(id)) state.openOriginalDraftTurns.delete(id); else state.openOriginalDraftTurns.add(id); timeline.renderTimeline(); }],
  ["viewTrace", async (t) => { const tr = await apiJson("/api/traces?path=" + encodeURIComponent(t.dataset.viewTrace) + "&thread=" + encodeURIComponent(state.activeThreadId || "main")); dom.traceLogViewer.hidden = false; dom.traceLogViewer.textContent = tr.content || ""; }],
  ["pinNode", async (t) => { const nid = t.dataset.pinNode; const nextPin = t.dataset.pinNext === "true"; const n = getNodeById(nid); const prev = n ? Boolean(n.pinned_to_index) : !nextPin; if (n) { n.pinned_to_index = nextPin; if (nextPin) n.index_visible = true; sidebar.renderSidebar(); if (state.folioOpen && state.folioTab === "memory") memory.renderFolioMemory(); } try { await apiJson("/api/nodes/" + encodeURIComponent(nid) + "/pin", { method: "POST", body: JSON.stringify({ pinned_to_index: nextPin }) }); } catch (e) { if (n) { n.pinned_to_index = prev; sidebar.renderSidebar(); if (state.folioOpen && state.folioTab === "memory") memory.renderFolioMemory(); } showError("Could not update pin: " + e.message); } }],
  ["dropFactNode", async (t) => { const nid = t.dataset.dropFactNode; const txt = t.dataset.dropFactText; const prev = (state.serverState && state.serverState.pinned_constraints) ? state.serverState.pinned_constraints.slice() : []; if (state.serverState && Array.isArray(state.serverState.pinned_constraints)) { state.serverState.pinned_constraints = state.serverState.pinned_constraints.filter((c) => !(c.topic_id === nid && c.text === txt)); if (state.folioOpen && state.folioTab === "memory") memory.renderFolioMemory(); } try { await apiJson("/api/nodes/" + encodeURIComponent(nid) + "/pin", { method: "POST", body: JSON.stringify({ drop_fact: txt }) }); } catch (e) { if (state.serverState) { state.serverState.pinned_constraints = prev; if (state.folioOpen && state.folioTab === "memory") memory.renderFolioMemory(); } showError("Could not drop rule: " + e.message); } }],
  ["prefStatus", async (t) => { const id = t.dataset.prefId; const st = t.dataset.prefStatus; const tr = ((state.serverState && state.serverState.profile && state.serverState.profile.traits) || []).find((x) => x.trait_id === id); const prev = tr && tr.status; if (tr) { tr.status = st; prefs.renderFolioPreferences(); } try { const d = await apiJson("/api/profile", { method: "PATCH", body: JSON.stringify({ trait_id: id, status: st }) }); if (d.profile && state.serverState) { state.serverState.profile = d.profile; prefs.renderFolioPreferences(); } } catch (e) { if (tr && prev) { tr.status = prev; prefs.renderFolioPreferences(); } showError("Could not update preference: " + e.message); } }],
  ["prefDelete", async (t) => { const id = t.dataset.prefDelete; const prev = (state.serverState && state.serverState.profile && state.serverState.profile.traits) ? state.serverState.profile.traits.slice() : []; if (state.serverState && state.serverState.profile) { state.serverState.profile.traits = prev.filter((x) => x.trait_id !== id); prefs.renderFolioPreferences(); } try { const d = await apiJson("/api/profile?trait_id=" + encodeURIComponent(id), { method: "DELETE" }); if (d.profile && state.serverState) { state.serverState.profile = d.profile; prefs.renderFolioPreferences(); } } catch (e) { if (state.serverState && state.serverState.profile) { state.serverState.profile.traits = prev; prefs.renderFolioPreferences(); } showError("Could not delete preference: " + e.message); } }],
  ["revokePerm", async (t) => { const pat = t.dataset.revokePerm; const prev = state.serverState ? (state.serverState.permissions || []).slice() : []; if (state.serverState) { state.serverState.permissions = prev.filter((p) => p !== pat); tools.renderFolioTools(); } try { await apiJson("/api/permissions", { method: "POST", body: JSON.stringify({ action: "revoke", pattern: pat }) }); } catch (e) { if (state.serverState) { state.serverState.permissions = prev; tools.renderFolioTools(); } showError("Could not revoke permission: " + e.message); } }],
  ["starterAction", (t) => { const a = t.dataset.starterAction; if (a === "audit-code") tools.runAuditCode("stratum"); else if (a === "terrain") tools.runTerrain("."); else if (a === "taste") openFolio("tools"); }],
  ["starterPrompt", (t) => composer.setComposerDraft(t.dataset.starterPrompt, { focus: true })],
  ["removeRepellor", (t) => tools.postTasteAction({ action: "remove_repellor", rule_id: t.dataset.removeRepellor })],
  ["removeAttractor", (t) => tools.postTasteAction({ action: "remove_attractor", token_id: t.dataset.removeAttractor })],
  ["promoteNode", (t) => sidebar.promoteNodeToThread(t.dataset.promoteNode)],
  ["resolveConflict", (t) => sidebar.resolveMergeConflict(t.dataset.conflictNode || "", t.dataset.resolveConflict, t.dataset.conflictChoice || "keep_a")],
  ["selectRelayPip", (t) => { const k = t.dataset.relayRailKey; if (!k) return; const sid = t.dataset.selectRelayPip; if (state.selectedRelayPip.get(k) === sid) state.selectedRelayPip.delete(k); else state.selectedRelayPip.set(k, sid); if (k.startsWith("stream-")) timeline.scheduleStreamPatch(k.slice(7), { rail: true }); else timeline.renderTimeline(); }],
  ["openTurnMenu", (t) => { const k = t.dataset.openTurnMenu; const tm = state.drawer.turnMenu; const isOpen = (tm.key === k && (tm.kind === "menu" || tm.kind === "lens")) || (k.endsWith(":user") && tm.kind === "remember" && tm.key === k.split(":")[0]); state.rememberErrorMsg = ""; dispatchDrawer({ type: "SET_TURN_MENU", kind: isOpen ? "none" : "menu", key: k }); timeline.renderTimeline(); }],
  ["closeTurnMenu", () => { state.rememberErrorMsg = ""; dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" }); timeline.renderTimeline(); }],
  ["openLensPicker", (t) => { dispatchDrawer({ type: "SET_TURN_MENU", kind: "lens", key: t.dataset.openLensPicker }); timeline.renderTimeline(); }],
  ["runLens", (t) => opinion.runSecondOpinion({ lensId: t.dataset.runLens, turnId: t.dataset.lensTurn ? Number(t.dataset.lensTurn) : null, nodeId: t.dataset.lensNode || state.viewTopic || "general" })],
  ["runCounterweights", (t) => opinion.runCounterweights({ turnId: t.dataset.cwTurn ? Number(t.dataset.cwTurn) : null, nodeId: t.dataset.cwNode || state.viewTopic || "general" })],
  ["splitTurn", (t) => sidebar.splitTurnFromHere(Number(t.dataset.splitTurn))],
  ["openRemember", (t) => { state.rememberErrorMsg = ""; dispatchDrawer({ type: "SET_TURN_MENU", kind: "remember", key: t.dataset.openRemember }); timeline.renderTimeline(); const inp = dom.chatInner && dom.chatInner.querySelector('[data-remember-form="' + Number(t.dataset.openRemember) + '"] input[name="statement"]'); if (inp) { inp.focus(); inp.select(); } }],
  ["cancelRemember", () => { state.rememberErrorMsg = ""; dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" }); timeline.renderTimeline(); }],
  ["cmdkIdx", (t) => cmdk.executeCmdkItem(Number(t.dataset.cmdkIdx))],
  ["onboardingCap", (t) => { if (dom.onboardingCapInput) { dom.onboardingCapInput.value = t.dataset.onboardingCap; onboarding.updateOnboardingCapPresetHighlight(); } }],
  ["onboardingPersona", (t) => { state.onboardingSelectedPersona = t.dataset.onboardingPersona; onboarding.renderOnboardingVoiceList(); }],
  ["switchWorkspaceId", (t) => sidebar.switchWorkspace({ workspace_id: t.dataset.switchWorkspaceId })],
  ["policyPreset", (t) => tools.setGlobalPolicyPreset(t.dataset.policyPreset)],
  ["removeMount", (t) => tools.removeExtraMount(t.dataset.removeMount)],
  ["removePolicyRule", (t) => tools.removePolicyRule(t.dataset.removePolicyRule)],
  ["viewTurnDiff", (t) => git.openTurnDiff(Number(t.dataset.viewTurnDiff))],
  ["undoTurn", (t) => git.rollbackTurn(Number(t.dataset.undoTurn), null, false)],
  ["selectDiffFile", (t) => { if (state.diffState) { state.diffState.selectedPath = t.dataset.selectDiffFile; git.renderDiffPane(); } }],
  ["undoTurnFile", (t) => { if (state.diffState && state.diffState.kind === "turn" && state.diffState.turnId) git.rollbackTurn(state.diffState.turnId, [t.dataset.undoTurnFile], false); }],
  ["confirmForceRollback", () => git.confirmForceRollback()],
  ["cancelForceRollback", () => git.cancelForceRollback()],
  ["viewGitDiff", (t) => git.openGitDiff(t.dataset.viewGitDiff)],
  ["pickGitBranch", (t) => { if (dom.gitBranchInput) dom.gitBranchInput.value = t.dataset.pickGitBranch; if (dom.chkGitBranchCreate) dom.chkGitBranchCreate.checked = false; if (dom.btnGitBranch) dom.btnGitBranch.textContent = "Switch"; }],
  ["loadEarlier", () => memory.loadEarlierTimeline()],
  ["clearEphemeralTurn", (t) => { const idx = Number(t.dataset.clearEphemeralTurn); const curTid = state.activeThreadId || "main"; let seen = 0; for (let i = 0; i < state.ephemeralTurns.length; i += 1) { if (!state.ephemeralTurns[i].threadId || state.ephemeralTurns[i].threadId === curTid) { if (seen === idx) { state.ephemeralTurns.splice(i, 1); break; } seen += 1; } } timeline.renderTimeline(); }],
  ["attachSource", (t) => memory.setAttachSourceType(t.dataset.attachSource)],
  ["removeAttachment", (t) => attachments.removePendingAttachment(t.dataset.removeAttachment)],
  ["openForget", (t) => { dispatchDrawer({ type: "TOGGLE_MEMORY_DRAWER", kind: "forget", key: t.dataset.openForget }); memory.renderFolioMemory(); }],
  ["cancelForget", () => { dispatchDrawer({ type: "CLOSE_MEMORY_DRAWER" }); memory.renderFolioMemory(); }],
  ["confirmForget", (t) => memory.submitMemoryForget(t.dataset.confirmForget, t.dataset.forgetKind || "", t.dataset.forgetId || "", t.dataset.forgetLabel || "")],
  ["refreshNote", (t) => memory.refreshStaleArtifact(t.dataset.refreshNote)],
  ["openEditMemory", (t) => { dispatchDrawer({ type: "TOGGLE_MEMORY_DRAWER", kind: "edit", key: t.dataset.openEditMemory }); memory.renderFolioMemory(); }],
  ["cancelEditMemory", () => { dispatchDrawer({ type: "CLOSE_MEMORY_DRAWER" }); memory.renderFolioMemory(); }],
  ["toggleMemoryHistory", (t) => { dispatchDrawer({ type: "TOGGLE_MEMORY_DRAWER", kind: "history", key: t.dataset.toggleMemoryHistory, subjectKey: t.dataset.historySubject || "" }); memory.renderFolioMemory(); }],
  ["memoryPatch", (t) => memory.submitMemoryPatch({ action: t.dataset.memoryPatch, record_table: t.dataset.patchTable || "memory_items", record_id: t.dataset.patchId || "" })],
  ["toggleRail", (t) => { const rid = t.dataset.toggleRail; if (rid.startsWith("stream-")) { const r = state.activeStreams.get(rid.slice(7)); if (r && r.rail) { r.rail.folded = !r.rail.folded; timeline.scheduleStreamPatch(rid.slice(7), { rail: true }); } } else { const rail = state.lastRails.get(rid); if (rail) { rail.folded = !rail.folded; timeline.renderTimeline(); } } }],
];

const EMPTY_ALLOWED_KEYS = new Set([
  "openMcpApp", "mcpResIdx", "timingIdx", "dismissArrival", "viewArrival", "dismissLease",
  "selectRelayPip", "cmdkIdx", "onboardingCap", "selectDiffFile", "viewGitDiff", "clearEphemeralTurn",
]);

function wireEvents() {
  const on = (el, ev, fn) => { if (el) el.addEventListener(ev, fn); };
  on(dom.btnThemeToggle, "click", () => toggleTheme(dom.btnThemeToggle));
  on(dom.btnInspect, "click", () => (state.folioOpen && state.folioMode === "inspect" ? closeFolio() : openFolio(state.folioTab)));
  on(dom.btnFolioSwitchInspect, "click", () => openFolio(state.folioTab));
  on(dom.btnViewAllTopics, "click", () => sidebar.setViewTopic(null));
  on(dom.btnTopicViewAll, "click", () => sidebar.setViewTopic(null));
  on(dom.btnTopicViewDock, "click", () => state.viewTopic && openDockedTask({ topicId: state.viewTopic }));
  on(dom.btnTopicViewInspect, "click", () => openFolio("memory"));
  on(dom.btnTopicViewPromote, "click", () => state.viewTopic && sidebar.promoteNodeToThread(state.viewTopic));
  on(dom.btnFoldThreadBack, "click", () => sidebar.foldActiveThreadBack());
  on(dom.btnCombineTopics, "click", () => sidebar.combineSelectedTopics());
  on(dom.btnCombineClear, "click", () => { state.selectedCombineIds.clear(); sidebar.renderSidebar(); });
  on(dom.btnEphemeralToggle, "click", () => streams.setEphemeralMode(!state.ephemeralMode));
  on(dom.btnPlanToggle, "click", () => streams.setPlanMode(!state.planMode));
  on(dom.btnRelayToggle, "click", () => streams.setRelayMode(!state.relayMode));
  on(dom.btnAttachToggle, "click", (ev) => { ev.stopPropagation(); if (state.drawer.popover === "attach") memory.closeAttachPopover(); else memory.openAttachPopover(); });
  on(dom.btnAttachCancel, "click", () => memory.closeAttachPopover());
  on(dom.btnAttachSubmit, "click", () => memory.submitAttachment());
  [dom.attachPathInput, dom.attachTitleInput, dom.attachUrlInput].forEach((inp) => on(inp, "keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); ev.stopPropagation(); memory.submitAttachment(); } }));
  on(dom.btnFoldOpinionBack, "click", () => opinion.foldOpinionBack());
  on(dom.cmdkBackdrop, "click", (ev) => { if (ev.target === dom.cmdkBackdrop) cmdk.closeCmdk(); });
  on(dom.cmdkInput, "input", () => { state.cmdkQuery = dom.cmdkInput.value; state.cmdkSelectedIdx = 0; cmdk.renderCmdkList(); cmdk.scheduleCmdkSearch(state.cmdkQuery); });
  on(dom.cmdkInput, "keydown", (ev) => {
    if (ev.key === "ArrowDown" && state.cmdkItems.length) { ev.preventDefault(); state.cmdkSelectedIdx = (state.cmdkSelectedIdx + 1) % state.cmdkItems.length; cmdk.renderCmdkList(); }
    else if (ev.key === "ArrowUp" && state.cmdkItems.length) { ev.preventDefault(); state.cmdkSelectedIdx = (state.cmdkSelectedIdx - 1 + state.cmdkItems.length) % state.cmdkItems.length; cmdk.renderCmdkList(); }
    else if (ev.key === "Enter" && state.cmdkItems.length) { ev.preventDefault(); cmdk.executeCmdkItem(state.cmdkSelectedIdx); }
    else if (ev.key === "Escape") { ev.preventDefault(); cmdk.closeCmdk(); }
  });
  on(dom.chatScroll, "scroll", () => {
    if (state.activeStreams.size > 0) streams.handleWorkstreamScroll(dom.chatScroll.scrollHeight - dom.chatScroll.scrollTop - dom.chatScroll.clientHeight);
  });
  on(dom.dockedTaskScroll, "scroll", () => {
    if (state.activeStreams.size > 0) streams.handleWorkstreamScroll(dom.dockedTaskScroll.scrollHeight - dom.dockedTaskScroll.scrollTop - dom.dockedTaskScroll.clientHeight);
  });
  on(dom.btnJumpTail, "click", () => streams.jumpToLiveTail());
  on(dom.btnComposerStop, "click", () => composer.stopActiveComposerRun());
  on(dom.btnQueueNext, "click", () => composer.submitComposerIntent(true));
  on(dom.linkExportMd, "click", (ev) => { ev.preventDefault(); cmdk.triggerThreadExport(state.activeThreadId, "md"); });
  on(dom.linkExportJson, "click", (ev) => { ev.preventDefault(); cmdk.triggerThreadExport(state.activeThreadId, "json"); });
  on(dom.promptInput, "input", () => {
    composer.autoResizeTextarea(dom.promptInput, 180);
    state.promptHistoryIdx = -1;
    scheduleDraftSave(state.activeThreadId, dom.promptInput.value);
    attachments.handleAtMentionInput(dom.promptInput);
  });
  on(dom.promptInput, "keydown", (ev) => composer.handleComposerKeydown(ev, dom.composerForm, true));
  on(dom.promptInput, "paste", (ev) => composer.handleComposerPaste(ev));
  on(dom.dockedTaskInput, "input", () => composer.autoResizeTextarea(dom.dockedTaskInput, 120));
  on(dom.dockedTaskInput, "keydown", (ev) => composer.handleComposerKeydown(ev, dom.dockedTaskForm, false));
  on(dom.composerBox, "dragover", (ev) => { ev.preventDefault(); if (dom.composerBox) dom.composerBox.dataset.dragover = "true"; });
  on(dom.composerBox, "dragleave", () => { if (dom.composerBox) dom.composerBox.dataset.dragover = "false"; });
  on(dom.composerBox, "drop", (ev) => composer.handleComposerDrop(ev));
  let attachFilterTimer = null;
  on(dom.attachPathInput, "input", () => {
    if (attachFilterTimer) window.clearTimeout(attachFilterTimer);
    attachFilterTimer = window.setTimeout(() => composer.loadWorkspaceFiles(dom.attachPathInput ? dom.attachPathInput.value : ""), 140);
  });
  on(dom.attachLocalFile, "change", async () => {
    const picked = dom.attachLocalFile && dom.attachLocalFile.files ? Array.from(dom.attachLocalFile.files) : [];
    if (dom.attachLocalFile) dom.attachLocalFile.value = "";
    await composer.attachLocalFileBatch(picked);
  });
  on(dom.btnTopicViewPin, "click", async () => {
    const node = state.viewTopic && getNodeById(state.viewTopic);
    if (!node) return;
    const nextPin = !node.pinned_to_index;
    node.pinned_to_index = nextPin;
    if (nextPin) node.index_visible = true;
    sidebar.renderTopicViewBar(); sidebar.renderSidebar();
    try { await apiJson("/api/nodes/" + encodeURIComponent(node.node_id) + "/pin", { method: "POST", body: JSON.stringify({ pinned_to_index: nextPin }) }); }
    catch (err) { node.pinned_to_index = !nextPin; sidebar.renderTopicViewBar(); sidebar.renderSidebar(); showError("Could not update pin: " + err.message); }
  });
  on(dom.dockedTaskForm, "submit", async (ev) => {
    ev.preventDefault();
    const val = dom.dockedTaskInput ? dom.dockedTaskInput.value.trim() : "";
    if (!val) return;
    dom.dockedTaskInput.value = "";
    composer.autoResizeTextarea(dom.dockedTaskInput, 120);
    let activeRun = state.dockedStreamKey ? state.activeStreams.get(state.dockedStreamKey) : null;
    if (!activeRun && state.dockedTopicId) state.activeStreams.forEach((r) => { if (r.topicId === state.dockedTopicId) activeRun = r; });
    if (activeRun && activeRun.runId) {
      updateWhisperBar("Steered " + (activeRun.nodeTitle || activeRun.topicId || "task"));
      try { await apiJson("/api/runs/" + encodeURIComponent(activeRun.runId) + "/steer", { method: "POST", body: JSON.stringify({ kind: "guidance", text: val }) }); }
      catch (err) { showError("Could not steer docked task: " + err.message); }
    } else if (state.dockedTopicId) streams.sendMessage(val, { explicitTopic: state.dockedTopicId, fromDockedPane: true });
  });
  on(dom.btnMobileNav, "click", (ev) => {
    ev.stopPropagation();
    const opening = !state.drawer.mobileSidebarOpen;
    if (opening && state.folioOpen) closeFolio();
    dispatchDrawer({ type: "TOGGLE_MOBILE_SIDEBAR" });
  });
  on(dom.btnDismissApiBanner, "click", () => { dom.apiKeyBanner.dataset.dismissed = "true"; dom.apiKeyBanner.hidden = true; });
  on(dom.btnBannerSetupKey, "click", () => onboarding.openOnboardingSheet(onboarding.getOnboardingInfo().needs_onboarding ? "first_run" : "edit"));
  on(dom.btnOpenSetupSheet, "click", () => onboarding.openOnboardingSheet("edit"));
  on(dom.onboardingForm, "submit", (ev) => { ev.preventDefault(); onboarding.submitOnboarding(false); });
  on(dom.btnOnboardingSecondary, "click", () => (state.onboardingMode === "first_run" ? onboarding.submitOnboarding(true) : onboarding.closeOnboardingSheet()));
  on(dom.onboardingBackdrop, "click", (ev) => { if (ev.target === dom.onboardingBackdrop && !state.onboardingSaving) onboarding.closeOnboardingSheet(); });
  on(dom.onboardingCapInput, "input", () => onboarding.updateOnboardingCapPresetHighlight());
  on(dom.onboardingProviderSelect, "change", () => { state.onboardingSelectedProvider = dom.onboardingProviderSelect.value; onboarding.setOnboardingError(""); onboarding.renderOnboardingProviderFields(state.onboardingSelectedProvider, { preserveActiveModel: false }); });
  on(dom.btnDismissError, "click", clearError);
  on(dom.btnReloadSession, "click", () => window.location.reload());
  document.querySelectorAll(".tab-btn").forEach((btn) => btn.addEventListener("click", () => { openFolio(btn.dataset.folioTab); if (btn.dataset.folioTab === "preferences" && !state.promptsData) prefs.loadPrompts(); }));
  on(dom.btnFolioClose, "click", closeFolio);
  on(dom.btnFolioRefresh, "click", () => {
    refreshState(state.selectedPack);
    prefs.loadPrompts();
    if (state.folioMode === "inspect" && state.folioTab === "memory") memory.loadMemory();
    if (state.folioMode === "inspect" && state.folioTab === "tools") git.loadGitStatus(true);
    if (state.folioMode === "diff" && state.diffState) {
      if (state.diffState.kind === "turn") git.openTurnDiff(state.diffState.turnId, { selectedPath: state.diffState.selectedPath });
      else git.openGitDiff(state.diffState.selectedPath);
    }
    if (state.showInternals) { prefs.loadTimings(); prefs.loadUsage(); }
  });
  on(dom.voiceEditorTextarea, "input", () => { state.voiceDirty = true; state.voiceSaveMsg = ""; state.voiceLintOverride = clientPreviewLint(dom.voiceEditorTextarea.value, "persona"); if (dom.voiceSaveStatus) dom.voiceSaveStatus.textContent = ""; if (dom.voiceLintList) dom.voiceLintList.innerHTML = renderLintItemsHtml(state.voiceLintOverride); });
  on(dom.btnSaveVoice, "click", () => handlePromptSave("voice", "save"));
  on(dom.btnResetVoice, "click", () => handlePromptSave("voice", "reset"));
  on(dom.chkIncludeRefManual, "change", async () => {
    clearError();
    const next = dom.chkIncludeRefManual.checked;
    if (state.promptsData) state.promptsData.include_reference_manual = next;
    try { const d = await apiJson("/api/prompts/select", { method: "POST", body: JSON.stringify({ include_reference_manual: next }) }); state.promptsData = d; prefs.patchPromptsIntoServerState(d); prefs.renderCorePromptEditor(); }
    catch (err) { dom.chkIncludeRefManual.checked = !next; if (state.promptsData) state.promptsData.include_reference_manual = !next; showError("Could not update Reference Manual setting: " + err.message); }
  });
  on(dom.coreEditorTextarea, "input", () => { state.coreDirty = true; state.coreSaveMsg = ""; state.coreLintOverride = clientPreviewLint(dom.coreEditorTextarea.value, "core"); if (dom.coreSaveStatus) dom.coreSaveStatus.textContent = ""; if (dom.coreLintList) dom.coreLintList.innerHTML = renderLintItemsHtml(state.coreLintOverride); });
  on(dom.btnSaveCore, "click", () => handlePromptSave("core", "save"));
  on(dom.btnResetCore, "click", () => handlePromptSave("core", "reset"));
  on(dom.btnCloseMcpApp, "click", () => { state.mcpAppVisible = false; state.pendingMcpAppMessage = null; tools.renderMcpAppPanel(); });
  on(dom.btnSendMcpAppMsg, "click", () => { const p = state.pendingMcpAppMessage; if (!p || !p.text) return; state.pendingMcpAppMessage = null; tools.renderMcpAppPanel(); streams.sendMessage(p.text, { origin: "mcp_app", mcpServer: p.server }); });
  on(dom.btnDismissMcpAppMsg, "click", () => { state.pendingMcpAppMessage = null; tools.renderMcpAppPanel(); });
  window.addEventListener("message", (ev) => {
    if (!state.mcpAppVisible || !dom.mcpAppFrame || ev.source !== dom.mcpAppFrame.contentWindow || ev.origin !== "null") return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object" || String(msg.method || msg.type || "") === "tools/call") return;
    if (String(msg.method || msg.type || "") === "ui/message") {
      const raw = typeof msg.text === "string" ? msg.text : (msg.params && (msg.params.text || msg.params.content)) || "";
      const cleaned = String(raw).trim();
      if (!cleaned) return;
      const app = state.mcpApps[state.activeMcpAppIdx] || state.mcpApps[state.mcpApps.length - 1];
      state.pendingMcpAppMessage = { server: (app && app.server) || "external tool", tool: (app && app.tool) || "", text: cleaned.slice(0, 2000) };
      tools.renderMcpAppPanel();
    }
  });
  on(dom.btnThreadSwitcher, "click", (ev) => { ev.stopPropagation(); if (state.drawer.popover === "thread") sidebar.closeThreadPopover(); else sidebar.openThreadPopover(); });
  on(dom.threadNewForm, "submit", (ev) => { ev.preventDefault(); const t = dom.threadNewInput.value.trim(); dom.threadNewInput.value = ""; sidebar.createNewThread(t); });
  on(dom.threadSwitcherPopover, "submit", (ev) => { const f = ev.target.closest("[data-rename-thread-form]"); if (!f) return; ev.preventDefault(); const i = f.querySelector("input"); sidebar.renameThread(f.getAttribute("data-rename-thread-form"), i ? i.value : ""); });
  on(dom.workspacePill, "click", (ev) => { ev.stopPropagation(); if (state.drawer.popover === "workspace") sidebar.closeWorkspacePopover(); else sidebar.openWorkspacePopover(); });
  on(dom.workspacePathForm, "submit", (ev) => { ev.preventDefault(); const p = dom.workspacePathInput.value.trim(); if (!p) { dom.workspacePopoverError.textContent = "Enter a folder path to open."; dom.workspacePopoverError.hidden = false; dom.workspacePathInput.focus(); return; } sidebar.switchWorkspace({ path: p }); });
  on(dom.btnWorkspaceCreate, "click", () => sidebar.createWorkspace(dom.workspacePathInput.value));
  on(dom.btnTrustProject, "click", () => sidebar.submitProjectTrustDecision("trust"));
  on(dom.btnRestrictProject, "click", () => sidebar.submitProjectTrustDecision("restrict"));
  on(dom.addMountForm, "submit", (ev) => { ev.preventDefault(); tools.addExtraMount(dom.mountPathInput ? dom.mountPathInput.value : "", dom.mountModeSelect ? dom.mountModeSelect.value : "ro", dom.mountAliasInput ? dom.mountAliasInput.value : ""); });
  on(dom.addRuleForm, "submit", (ev) => { ev.preventDefault(); tools.addGlobalRule(dom.ruleEffectSelect ? dom.ruleEffectSelect.value : "deny", dom.rulePatternInput ? dom.rulePatternInput.value : ""); });
  on(dom.btnRefreshGit, "click", () => git.loadGitStatus(true));
  on(dom.gitCommitMsg, "input", () => { if (dom.gitCommitStatus) dom.gitCommitStatus.textContent = ""; });
  on(dom.gitCommitForm, "submit", (ev) => { ev.preventDefault(); git.submitGitCommit(); });
  on(dom.gitBranchForm, "submit", (ev) => { ev.preventDefault(); git.submitGitBranch(); });
  on(dom.chkGitBranchCreate, "change", () => { if (dom.btnGitBranch) dom.btnGitBranch.textContent = dom.chkGitBranchCreate.checked ? "Create" : "Switch"; });
  on(dom.btnClearTopicTarget, "click", () => sidebar.setViewTopic(null));
  on(dom.btnClearSteerTarget, "click", () => timeline.setSteerTarget(null));
  document.querySelectorAll(".lens-btn[data-lens]").forEach((btn) => btn.addEventListener("click", () => streams.setLens(btn.dataset.lens)));
  on(dom.composerForm, "submit", (ev) => { ev.preventDefault(); composer.submitComposerIntent(false); });
  on(dom.btnRefreshMap, "click", async () => { try { await apiJson("/api/terrain/refresh", { method: "POST", body: "{}" }); await refreshState(state.selectedPack); } catch (e) { showError("Could not refresh project map: " + e.message); } });
  on(dom.chkPauseLearning, "change", async () => { const next = dom.chkPauseLearning.checked; if (state.serverState && state.serverState.profile) state.serverState.profile.auto_learning_paused = next; try { const d = await apiJson("/api/profile", { method: "POST", body: JSON.stringify({ auto_learning_paused: next }) }); if (d.profile && state.serverState) state.serverState.profile = d.profile; } catch (e) { dom.chkPauseLearning.checked = !next; if (state.serverState && state.serverState.profile) state.serverState.profile.auto_learning_paused = !next; showError("Could not update auto-learning setting: " + e.message); } });
  on(dom.btnAddPref, "click", async () => { const st = dom.prefStatementInput.value.trim(); if (!st) return; const sc = (dom.prefScopeSelect.value || "").trim() || "global"; dom.prefStatementInput.value = ""; try { const d = await apiJson("/api/profile", { method: "POST", body: JSON.stringify({ scope: sc, statement: st, status: "confirmed" }) }); if (d.profile && state.serverState) { state.serverState.profile = d.profile; prefs.renderFolioPreferences(); } } catch (e) { dom.prefStatementInput.value = st; showError("Could not save preference: " + e.message); } });
  on(dom.btnRefreshMcp, "click", async () => { clearError(); try { await apiJson("/api/mcp/refresh", { method: "POST", body: "{}" }); await refreshState(state.selectedPack); } catch (e) { showError("Could not refresh connections: " + e.message); } });
  on(dom.btnClearPermissions, "click", async () => { const prevP = state.serverState ? (state.serverState.permissions || []).slice() : []; const prevR = state.serverState && state.serverState.policy && Array.isArray(state.serverState.policy.rules) ? state.serverState.policy.rules.slice() : null; if (state.serverState) { state.serverState.permissions = []; if (state.serverState.policy && prevR) state.serverState.policy.rules = prevR.filter((r) => r.source !== "session"); tools.renderFolioTools(); } try { const d = await apiJson("/api/permissions", { method: "POST", body: JSON.stringify({ action: "clear" }) }); if (d && d.state) applyServerStateObject(d.state); else if (d && d.policy && state.serverState) { state.serverState.policy = d.policy; tools.renderFolioTools(); } } catch (e) { if (state.serverState) { state.serverState.permissions = prevP; if (state.serverState.policy && prevR) state.serverState.policy.rules = prevR; tools.renderFolioTools(); } showError("Could not clear permissions: " + e.message); } });
  on(dom.chkEngineInternals, "change", () => { state.showInternals = dom.chkEngineInternals.checked; dom.body.dataset.internals = String(state.showInternals); if (state.showInternals) { prefs.loadTimings(); prefs.loadUsage(); if (!state.promptsData) prefs.loadPrompts(); } prefs.renderEngineInternals(); });
  on(dom.packSelect, "change", () => { state.selectedPack = dom.packSelect.value; refreshState(state.selectedPack); });
  on(dom.btnRunTerrain, "click", () => tools.runTerrain());
  on(dom.btnRunAuditCode, "click", () => tools.runAuditCode());
  on(dom.btnRunUiAudit, "click", tools.runUiAudit);
  on(dom.btnCompileTaste, "click", () => { const fb = dom.tasteFeedbackInput.value.trim(); if (!fb) return; dom.tasteFeedbackInput.value = ""; tools.postTasteAction({ action: "compile", feedback: fb }); });
  on(dom.btnTasteReset, "click", () => tools.postTasteAction({ action: "reset" }));

  document.addEventListener("change", (ev) => {
    const gitChk = ev.target && ev.target.closest && ev.target.closest("[data-git-select-path]");
    if (gitChk) { const p = gitChk.getAttribute("data-git-select-path"); if (p) { if (gitChk.checked) state.selectedGitPaths.add(p); else state.selectedGitPaths.delete(p); if (dom.gitCommitStatus) dom.gitCommitStatus.textContent = ""; git.updateGitCommitSelectionUi(); } return; }
    const chk = ev.target && ev.target.closest && ev.target.closest("[data-combine-check]");
    if (chk) { const nid = chk.getAttribute("data-combine-check"); if (nid) { if (chk.checked) state.selectedCombineIds.add(nid); else state.selectedCombineIds.delete(nid); sidebar.renderCombineRail(); } }
  });
  document.addEventListener("submit", async (ev) => {
    const ai = ev.target && ev.target.closest && ev.target.closest("[data-save-attach-inspector]");
    if (ai) {
      ev.preventDefault();
      const t = ai.querySelector('[name="title"]');
      const c = ai.querySelector('[name="content"]');
      attachments.saveAttachmentInspectorEdit(ai.getAttribute("data-save-attach-inspector") || "", t ? t.value : "", c ? c.value : "");
      return;
    }
    const ep = ev.target && ev.target.closest && ev.target.closest("[data-edit-pref-form]");
    if (ep) {
      ev.preventDefault();
      const tid = ep.getAttribute("data-edit-pref-form") || "";
      const stInp = ep.querySelector('input[name="statement"]');
      const scSel = ep.querySelector('[name="scope"]');
      const statement = stInp ? stInp.value.trim() : "";
      if (!tid || !statement) return;
      clearError();
      try {
        const d = await apiJson("/api/profile", { method: "PATCH", body: JSON.stringify({ trait_id: tid, statement, scope: (scSel && scSel.value.trim()) || "global" }) });
        if (d.profile && state.serverState) state.serverState.profile = d.profile;
        dispatchDrawer({ type: "CLOSE_PREF_EDIT" });
        prefs.renderFolioPreferences();
      } catch (e) { showError("Could not edit preference: " + e.message); }
      return;
    }
    const em = ev.target && ev.target.closest && ev.target.closest("[data-edit-memory-form]");
    if (em) { ev.preventDefault(); const inp = em.querySelector('input[name="text"]'); const txt = inp ? inp.value.trim() : ""; if (txt) memory.submitMemoryPatch({ action: "edit", record_table: em.getAttribute("data-edit-table") || "memory_items", record_id: em.getAttribute("data-edit-id") || "", text: txt }); return; }
    const rf = ev.target && ev.target.closest && ev.target.closest("[data-remember-form]");
    if (rf) { ev.preventDefault(); const st = rf.querySelector('input[name="statement"]'); const sc = rf.querySelector('[name="scope"]'); sidebar.rememberTurnAsRule(Number(rf.getAttribute("data-remember-form")), st ? st.value : "", (sc && sc.value.trim()) || "global"); }
  });
  document.addEventListener("click", (ev) => {
    if (state.drawer.popover === "thread" && dom.threadSwitcherWrap && !dom.threadSwitcherWrap.contains(ev.target)) sidebar.closeThreadPopover();
    if (state.drawer.popover === "workspace" && dom.workspaceSwitcherWrap && !dom.workspaceSwitcherWrap.contains(ev.target)) sidebar.closeWorkspacePopover();
    if (state.drawer.popover === "attach" && dom.attachWrap && !dom.attachWrap.contains(ev.target)) memory.closeAttachPopover();
    if (state.drawer.mobileSidebarOpen && dom.sidebar && !dom.sidebar.contains(ev.target) && (!dom.btnMobileNav || !dom.btnMobileNav.contains(ev.target))) {
      dispatchDrawer({ type: "CLOSE_MOBILE_SIDEBAR" });
    }
    const previewLink = ev.target && ev.target.closest && ev.target.closest("a[data-open-preview-url]");
    if (previewLink && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && !ev.altKey && ev.button === 0) {
      ev.preventDefault();
      preview.openArtifactPreview(previewLink.dataset.openPreviewPath || "", previewLink.dataset.openPreviewUrl || "");
      return;
    }
    const target = ev.target.closest("button");
    if (!target) return;
    for (const [key, handler] of CLICK_ACTIONS) {
      if (target.dataset[key] !== undefined && (EMPTY_ALLOWED_KEYS.has(key) || target.dataset[key])) {
        handler(target);
        return;
      }
    }
  });
  document.addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); if (!state.onboardingOpen) { if (state.drawer.popover === "cmdk") cmdk.closeCmdk(); else cmdk.openCmdk(); } return; }
    if ((ev.metaKey || ev.ctrlKey) && ev.shiftKey && ev.key.toLowerCase() === "f") { ev.preventDefault(); if (!state.onboardingOpen) cmdk.openCmdk(); return; }
    if (ev.key === "Escape") {
      if (state.onboardingOpen && !state.onboardingSaving) { onboarding.closeOnboardingSheet(); return; }
      const res = dispatchDrawer({ type: "ESCAPE" });
      if (res.effects.some((e) => e.type === "escape_passthrough")) {
        if (state.folioOpen) closeFolio();
        else if (state.viewTopic) sidebar.setViewTopic(null);
      }
    }
  });
}

wireEvents();
attention.initAttention();
refreshState();
observer.connectEventObserver();

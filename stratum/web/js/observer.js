// Level 2: Authenticated fetch() SSE observer for `/api/events` with `X-Stratum-Session-Token`
// + `Last-Event-ID` monotonic replay, reconnect backoff, `"Reconnecting..."` indicator,
// and `visibilitychange` / `online` / `focus` reconciliation (P2 & P4).

import { createWorkstreamState } from "./machines.js";
import { parseSseStream } from "./format.js";
import { buildAuthHeaders, dom, handleAuthStatus, hooks, state, updateWhisperBar } from "./store.js";

let _abortCtrl = null;
let _reconnectTimer = null;
let _backoffMs = 500;
let _stopped = false;
let _lifecycleWired = false;

function createObserverRail() {
  return {
    folded: false, complete: false, error: false, summary: "Working...",
    steps: [
      { id: "route", label: "Topic", state: "active", receipt: "" },
      { id: "tools", label: "Tools", state: "pending", receipt: "" },
      { id: "checks", label: "Checks", state: "pending", receipt: "" },
    ],
  };
}

export function createObserverRun(runId, info) {
  const d = info || {};
  const localKey = "obs_" + runId;
  const runObj = {
    localKey,
    runId,
    isObserver: true,
    threadId: d.thread_id || state.activeThreadId || "main",
    userText: String(d.user_text || d.message || ""),
    topicId: d.node_id || d.topic_id || null,
    ephemeral: Boolean(d.ephemeral),
    nodeTitle: d.node_title || d.topic_title || d.title || "Active task",
    turnId: d.turn_id || null,
    executionTier: d.execution_tier || "work",
    hasTools: Boolean(d.has_tools),
    hasWorkspaceTools: Boolean(d.has_workspace_tools || d.execution_tier === "work"),
    toolCount: Number(d.tool_count || 0),
    fromDockedPane: false,
    phase: d.phase || "working...",
    thoughtText: String(d.thought_text || ""),
    replyText: String(d.reply_text || ""),
    ws: createWorkstreamState(),
    error: null,
    rail: createObserverRail(),
  };
  state.activeStreams.set(localKey, runObj);
  return runObj;
}

export function reconcileActiveRuns(activeRuns) {
  const list = Array.isArray(activeRuns) ? activeRuns : [];
  const activeIds = new Set(list.map((r) => r && r.run_id).filter(Boolean));
  let changed = false;
  state.activeStreams.forEach((run, key) => {
    if (run && run.isObserver && run.runId && !activeIds.has(run.runId)) {
      state.activeStreams.delete(key);
      state.dirtyStreams.delete(key);
      changed = true;
    }
  });
  list.forEach((info) => {
    const rid = info && info.run_id;
    if (!rid) return;
    let existing = null;
    state.activeStreams.forEach((r) => { if (r && r.runId === rid) existing = r; });
    if (existing) return;
    createObserverRun(rid, info);
    changed = true;
  });
  if (changed) {
    if (hooks.syncComposerStopButton) hooks.syncComposerStopButton();
    if (hooks.syncJumpTailButton) hooks.syncJumpTailButton();
  }
}

function setReconnectingUi(isReconnecting) {
  state.reconnecting = Boolean(isReconnecting);
  if (dom.body) dom.body.dataset.reconnecting = String(state.reconnecting);
  if (state.reconnecting) updateWhisperBar("Reconnecting...");
  else updateWhisperBar();
}

function handleObserverFrame(evName, parsed, eventId) {
  if (eventId) state.lastEventId = String(eventId);
  if (evName === "observer_ready") {
    if (parsed && Array.isArray(parsed.active_runs)) reconcileActiveRuns(parsed.active_runs);
    return;
  }
  if (evName === "state_changed") {
    if (hooks.refreshState) hooks.refreshState(state.selectedPack);
    return;
  }
  const rid = parsed && parsed.run_id;
  if (!rid) return;
  let run = null;
  state.activeStreams.forEach((r) => { if (r && r.runId === rid) run = r; });
  if (run && !run.isObserver) return; // Locally owned fetch stream handles this run
  if (!run) {
    if (evName === "done" || evName === "error") {
      if (hooks.refreshState) hooks.refreshState(state.selectedPack);
      return;
    }
    run = createObserverRun(rid, parsed);
    if (hooks.renderActiveTaskStrip) hooks.renderActiveTaskStrip();
    if (hooks.renderTimeline) hooks.renderTimeline();
    updateWhisperBar();
    if (hooks.syncComposerStopButton) hooks.syncComposerStopButton();
  }
  if (hooks.applySseEvent) hooks.applySseEvent(run, evName, parsed);
  if (evName === "done" || evName === "error") {
    state.activeStreams.delete(run.localKey);
    state.dirtyStreams.delete(run.localKey);
    if (hooks.syncComposerStopButton) hooks.syncComposerStopButton();
    if (hooks.syncJumpTailButton) hooks.syncJumpTailButton();
    if (run.threadId && run.threadId !== state.activeThreadId) {
      if (hooks.refreshThreadsMeta) hooks.refreshThreadsMeta();
    } else if (hooks.refreshState) {
      hooks.refreshState(state.selectedPack);
    }
  }
}

function scheduleReconnect() {
  if (_stopped || _reconnectTimer) return;
  setReconnectingUi(true);
  const delay = _backoffMs;
  _backoffMs = Math.min(8000, Math.round(_backoffMs * 1.7));
  _reconnectTimer = window.setTimeout(() => {
    _reconnectTimer = null;
    startObserverLoop();
  }, delay);
}

async function startObserverLoop() {
  if (_stopped || _abortCtrl) return;
  const ctrl = new AbortController();
  _abortCtrl = ctrl;
  try {
    const extra = { Accept: "text/event-stream" };
    if (state.lastEventId) extra["Last-Event-ID"] = state.lastEventId;
    const res = await fetch("/api/events", {
      method: "GET",
      headers: buildAuthHeaders(extra, false),
      signal: ctrl.signal,
    });
    if (res.status === 401 || res.status === 403) {
      const errData = await res.json().catch(() => ({}));
      const errMsg = (errData && errData.error) || "Session expired after server restart. Reload the page to continue.";
      _stopped = true;
      state.observerConnected = false;
      _abortCtrl = null;
      setReconnectingUi(false);
      handleAuthStatus(403, errMsg);
      return;
    }
    if (!res.ok || !res.body) throw new Error("Observer HTTP " + res.status);
    state.observerConnected = true;
    _backoffMs = 500;
    if (state.reconnecting) setReconnectingUi(false);
    await parseSseStream(res, (evName, parsed, evId) => handleObserverFrame(evName, parsed, evId));
    if (!_stopped && !ctrl.signal.aborted) {
      state.observerConnected = false;
      _abortCtrl = null;
      scheduleReconnect();
    }
  } catch (_err) {
    state.observerConnected = false;
    if (_abortCtrl === ctrl) _abortCtrl = null;
    if (!_stopped && !ctrl.signal.aborted) scheduleReconnect();
  }
}

export function reconcileOnForeground() {
  if (_stopped) return;
  if (hooks.refreshState) hooks.refreshState(state.selectedPack);
  if (!state.observerConnected) {
    if (_reconnectTimer) { window.clearTimeout(_reconnectTimer); _reconnectTimer = null; }
    _backoffMs = 500;
    startObserverLoop();
  }
}

export function disconnectEventObserver() {
  _stopped = true;
  if (_reconnectTimer) { window.clearTimeout(_reconnectTimer); _reconnectTimer = null; }
  if (_abortCtrl) { _abortCtrl.abort(); _abortCtrl = null; }
  state.observerConnected = false;
}

export function connectEventObserver() {
  if (typeof window === "undefined" || typeof fetch !== "function") return;
  _stopped = false;
  if (!_lifecycleWired) {
    _lifecycleWired = true;
    window.addEventListener("beforeunload", () => disconnectEventObserver(), { once: true });
    window.addEventListener("online", () => reconcileOnForeground());
    window.addEventListener("focus", () => {
      if (!state.observerConnected || state.reconnecting) reconcileOnForeground();
    });
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") reconcileOnForeground();
    });
  }
  startObserverLoop();
}

// Level 2: Cmd+K Command Palette & Global History/Rules Search (`Cmd+Shift+F`).
// Governed by `drawerMachine` (`popover: "cmdk"`).

import { escapeHtml, formatSafeToken } from "./format.js";
import {
  apiJson,
  buildAuthHeaders,
  dispatchDrawer,
  dom,
  getLensesList,
  getThreadTitleById,
  hooks,
  prefersReducedMotion,
  showError,
  state,
} from "./store.js";

export async function triggerThreadExport(threadId, fmt) {
  const tid = threadId || state.activeThreadId || "main";
  const ext = fmt === "json" ? "json" : "md";
  const url = "/api/threads/" + encodeURIComponent(tid) + "/export?format=" + ext;
  try {
    const res = await fetch(url, { method: "GET", headers: buildAuthHeaders({}, false) });
    if (!res.ok) throw new Error("Export failed with HTTP " + res.status);
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.setAttribute("download", "thread-" + tid + "." + ext);
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(objUrl), 1500);
  } catch (err) {
    showError("Could not export thread: " + ((err && err.message) || "Request failed"));
  }
}

export async function jumpToSearchHit(hit) {
  if (!hit || typeof hit !== "object") return;
  if (hit.thread_id && hit.thread_id !== state.activeThreadId) await hooks.switchThread(hit.thread_id);
  if (hit.kind === "rule") { hooks.openFolio("memory"); return; }
  if (hit.kind === "topic" && hit.topic_id) { hooks.setViewTopic(hit.topic_id); return; }
  if (state.viewTopic && hit.topic_id && state.viewTopic !== hit.topic_id) hooks.setViewTopic(hit.topic_id);
  if (hit.turn_id && dom.chatInner) {
    const turnNum = Number(hit.turn_id);
    let el = dom.chatInner.querySelector('[data-turn-id="' + turnNum + '"]');
    if (!el && turnNum > 0) {
      try {
        const tid = state.activeThreadId || "main";
        const data = await apiJson("/api/timeline?thread_id=" + encodeURIComponent(tid) + "&around_turn=" + encodeURIComponent(String(turnNum)) + "&limit=80");
        if (data && Array.isArray(data.events) && data.events.length && state.serverState) {
          state.serverState.timeline = data.events;
          state.serverState.timeline_has_more = Boolean(data.has_more);
          state.serverState.timeline_oldest_turn = Number(data.oldest_turn || 0);
          if (hooks.renderTimeline) hooks.renderTimeline();
          el = dom.chatInner.querySelector('[data-turn-id="' + turnNum + '"]');
        }
      } catch (_err) {
        // Fallback to currently loaded window
      }
    }
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ behavior: prefersReducedMotion ? "auto" : "smooth", block: "center" });
    }
  }
}

export function buildCmdkItems(query) {
  const q = String(query || "").trim().toLowerCase();
  const items = [];
  const threads = state.threads || [];
  const nodes = (state.serverState && state.serverState.nodes) || [];
  const timeline = (state.serverState && state.serverState.timeline) || [];
  const lastTurn = timeline.length ? timeline[timeline.length - 1] : null;
  const curTid = state.activeThreadId || "main";

  items.push({ kind: "action", id: "new-thread", title: "New thread", hint: "Thread", run: () => hooks.createNewThread("") });
  items.push({ kind: "action", id: "toggle-ephemeral", title: state.ephemeralMode ? "Turn off Off the record mode" : "Turn on Off the record mode (nothing saved)", hint: "Privacy", run: () => hooks.setEphemeralMode(!state.ephemeralMode) });
  items.push({ kind: "action", id: "toggle-plan", title: state.planMode ? "Turn off Plan mode" : "Turn on Plan mode (read-only)", hint: "Plan", run: () => hooks.setPlanMode(!state.planMode) });
  items.push({ kind: "action", id: "toggle-relay", title: state.relayMode ? "Turn off Relay mode" : "Turn on Relay mode (Explore -> Build -> Verify -> Review)", hint: "Relay", run: () => hooks.setRelayMode(!state.relayMode) });

  const recentWs = (state.serverState && state.serverState.workspace && Array.isArray(state.serverState.workspace.recent)) ? state.serverState.workspace.recent : [];
  recentWs.forEach((ws) => {
    if (ws && ws.workspace_id && !ws.active) {
      items.push({ kind: "workspace", id: "ws-" + ws.workspace_id, title: "Workspace: " + (ws.name || ws.workspace_id), hint: ws.display_path || "Switch workspace", run: () => hooks.switchWorkspace({ workspace_id: ws.workspace_id }) });
    }
  });
  if (state.selectedCombineIds.size >= 2) {
    items.push({ kind: "action", id: "combine-selected", title: "Combine " + state.selectedCombineIds.size + " selected topics into thread", hint: "Combine", run: () => hooks.combineSelectedTopics() });
  }
  const activeMeta = threads.find((t) => t.thread_id === state.activeThreadId);
  if (activeMeta && activeMeta.parent_thread_id) {
    items.push({ kind: "action", id: "fold-thread-back", title: "Fold summary back to " + getThreadTitleById(activeMeta.parent_thread_id), hint: "Thread", run: () => hooks.foldActiveThreadBack() });
  }
  threads.filter((t) => !t.archived).forEach((t) => {
    items.push({ kind: "thread", id: "thread-" + t.thread_id, title: t.title || t.thread_id, hint: t.thread_id === state.activeThreadId ? "Active thread" : "Switch thread", run: () => hooks.switchThread(t.thread_id) });
  });
  nodes.filter((n) => n.index_visible !== false && n.visibility !== "ephemeral" && n.relation !== "relay_stage").forEach((n) => {
    items.push({ kind: "topic", id: "topic-" + n.node_id, title: n.title || n.node_id, hint: "View topic (" + (n.turn_count || 0) + " turns)", run: () => hooks.setViewTopic(n.node_id) });
    items.push({ kind: "topic-promote", id: "promote-" + n.node_id, title: "Open " + (n.title || n.node_id) + " in own thread", hint: "Promote", run: () => hooks.promoteNodeToThread(n.node_id) });
  });
  items.push({
    kind: "lens", id: "lens-counterweights",
    title: "Second opinion: Counterweights (parallel opposing lenses)",
    hint: "Compare opposing lenses in parallel",
    run: () => hooks.runCounterweights({ turnId: lastTurn ? lastTurn.turn_id : null, nodeId: state.viewTopic || (lastTurn && (lastTurn.node_id || lastTurn.topic_id)) || "general" }),
  });
  getLensesList().forEach((l) => {
    items.push({
      kind: "lens", id: "lens-" + l.lens_id, title: "Second opinion: " + (l.label || l.lens_id), hint: l.description || l.summary || "Isolated review",
      run: () => hooks.runSecondOpinion({ turnId: lastTurn ? lastTurn.turn_id : null, nodeId: state.viewTopic || (lastTurn && (lastTurn.node_id || lastTurn.topic_id)) || "general", lensId: l.lens_id }),
    });
  });
  items.push({ kind: "inspect", id: "inspect-memory", title: "Inspect: Memory & Topics", hint: "Inspect", run: () => hooks.openFolio("memory") });
  items.push({ kind: "inspect", id: "inspect-prefs", title: "Inspect: Voice & Working Preferences", hint: "Inspect", run: () => { hooks.openFolio("preferences"); if (!state.promptsData) hooks.loadPrompts(); } });
  items.push({ kind: "inspect", id: "inspect-tools", title: "Inspect: Tools, Connections & Internals", hint: "Inspect", run: () => hooks.openFolio("tools") });

  const gitSum = state.serverState && state.serverState.git_summary;
  if (gitSum && gitSum.is_git_repo && Number(gitSum.dirty_count || 0) > 0) {
    items.push({ kind: "action", id: "view-git-diff", title: "View workspace git diff (" + Number(gitSum.dirty_count) + " changed)", hint: gitSum.branch || "Git", run: () => hooks.openGitDiff("") });
  }
  items.push({ kind: "action", id: "export-thread-md", title: "Export active thread (Markdown)", hint: "Export .md", run: () => triggerThreadExport(curTid, "md") });
  items.push({ kind: "action", id: "export-thread-json", title: "Export active thread (JSON)", hint: "Export .json", run: () => triggerThreadExport(curTid, "json") });

  let localMatches;
  if (!q) {
    localMatches = items.slice(0, 14);
  } else {
    const tokens = q.split(/\s+/).filter(Boolean);
    localMatches = items.filter((it) => {
      const hay = (it.title + " " + it.hint).toLowerCase();
      return tokens.every((tok) => hay.indexOf(tok) !== -1);
    }).slice(0, 10);
  }

  const trimmed = String(query || "").trim();
  if (trimmed.length >= 2 && state.cmdkSearchQuery === trimmed && state.cmdkSearchHits.length) {
    const hitItems = state.cmdkSearchHits.map((h, i) => ({
      kind: "search_hit",
      id: "search-" + i + "-" + (h.thread_id || "") + "-" + (h.turn_id || ""),
      title: h.title || h.topic_title || h.thread_title || "Match",
      snippet: h.snippet || "",
      hint: (h.thread_title || h.thread_id || "Thread") + (h.turn_id ? " #" + h.turn_id : ""),
      run: () => jumpToSearchHit(h),
    }));
    return localMatches.concat(hitItems);
  }
  return localMatches;
}

export function scheduleCmdkSearch(rawQuery) {
  if (state.cmdkSearchTimer) { window.clearTimeout(state.cmdkSearchTimer); state.cmdkSearchTimer = null; }
  const trimmed = String(rawQuery || "").trim();
  if (trimmed.length < 2) {
    state.cmdkSearchQuery = "";
    state.cmdkSearchHits = [];
    renderCmdkList();
    return;
  }
  const reqSeq = ++state.cmdkSearchSeq;
  state.cmdkSearchTimer = window.setTimeout(async () => {
    state.cmdkSearchTimer = null;
    try {
      const data = await apiJson("/api/search?q=" + encodeURIComponent(trimmed) + "&limit=12");
      if (state.drawer.popover !== "cmdk" || state.cmdkSearchSeq !== reqSeq) return;
      state.cmdkSearchQuery = trimmed;
      state.cmdkSearchHits = Array.isArray(data && data.hits) ? data.hits : [];
      renderCmdkList();
    } catch (_err) {
      if (state.drawer.popover !== "cmdk" || state.cmdkSearchSeq !== reqSeq) return;
      state.cmdkSearchQuery = trimmed;
      state.cmdkSearchHits = [];
      renderCmdkList();
    }
  }, 80);
}

export function renderCmdkList() {
  if (!dom.cmdkList) return;
  state.cmdkItems = buildCmdkItems(state.cmdkQuery);
  if (state.cmdkSelectedIdx >= state.cmdkItems.length || state.cmdkSelectedIdx < 0) state.cmdkSelectedIdx = 0;
  if (!state.cmdkItems.length) {
    dom.cmdkList.innerHTML = '<li class="nav-empty">No matching threads, topics, history, or actions.</li>';
    return;
  }
  let insertedSearchHeader = false;
  dom.cmdkList.innerHTML = state.cmdkItems.map((it, idx) => {
    let prefix = "";
    if (it.kind === "search_hit" && !insertedSearchHeader) {
      insertedSearchHeader = true;
      prefix = '<li class="cmdk-section-label">History &amp; Rules</li>';
    }
    const snippetHtml = it.snippet ? '<span class="cmdk-item-snippet">' + escapeHtml(formatSafeToken(it.snippet)) + "</span>" : "";
    return (
      prefix +
      '<li><button type="button" class="cmdk-item" data-selected="' + String(idx === state.cmdkSelectedIdx) + '" data-cmdk-idx="' + idx + '">' +
      '<span class="cmdk-item-main"><span>' + escapeHtml(formatSafeToken(it.title)) + "</span>" + snippetHtml + "</span>" +
      '<span class="cmdk-item-hint">' + escapeHtml(formatSafeToken(it.hint)) + "</span></button></li>"
    );
  }).join("");
}

export function openCmdk() {
  if (!dom.cmdkBackdrop || !dom.cmdkInput) return;
  state.cmdkQuery = "";
  state.cmdkSelectedIdx = 0;
  state.cmdkSearchQuery = "";
  state.cmdkSearchHits = [];
  dom.cmdkInput.value = "";
  dispatchDrawer({ type: "OPEN_POPOVER", popover: "cmdk" });
  renderCmdkList();
  dom.cmdkInput.focus();
}

export function closeCmdk() {
  dispatchDrawer({ type: "CLOSE_POPOVER", popover: "cmdk" });
}

export function executeCmdkItem(idx) {
  const item = state.cmdkItems[idx];
  closeCmdk();
  if (item && typeof item.run === "function") item.run();
}

// Level 2: Memory & Topics Folio tab, Attachments popover, Timeline pagination.
// Mutually exclusive Edit / History / Forget drawers are governed by `drawerMachine`.

import { escapeHtml, formatSafeToken, formatTaintSources, isNodeExternalTainted } from "./format.js";
import {
  apiJson,
  clearError,
  dispatchDrawer,
  dom,
  hooks,
  setInlineFormError,
  showError,
  state,
  updateWhisperBar,
} from "./store.js";

function renderForgetInlineDrawer(targetKind, targetId, labelText) {
  const md = state.drawer.memoryDrawer;
  if (md.kind !== "forget" || md.key !== targetKind + ":" + targetId) return "";
  return (
    '<div class="memory-inline-drawer"><span class="section-note">Choose how to remove this item:</span><div class="inline-actions">' +
    '<button type="button" class="chip-btn" data-confirm-forget="forget_memory" data-forget-kind="' + escapeHtml(targetKind) + '" data-forget-id="' + escapeHtml(targetId) + '" data-forget-label="' + escapeHtml(labelText || "") + '"' + (state.memoryBusy ? " disabled" : "") + ">Forget from memory</button>" +
    '<button type="button" class="chip-btn" data-tone="danger" data-confirm-forget="hard_redact" data-forget-kind="' + escapeHtml(targetKind) + '" data-forget-id="' + escapeHtml(targetId) + '" data-forget-label="' + escapeHtml(labelText || "") + '"' + (state.memoryBusy ? " disabled" : "") + ">Forget &amp; scrub history</button>" +
    '<button type="button" class="action-link" data-cancel-forget="true">Cancel</button></div></div>'
  );
}

function renderMemoryEditInlineForm(recordTable, recordId, currentText) {
  const md = state.drawer.memoryDrawer;
  if (md.kind !== "edit" || md.key !== recordTable + ":" + recordId) return "";
  return (
    '<form class="memory-inline-drawer" data-edit-memory-form="true" data-edit-table="' + escapeHtml(recordTable) + '" data-edit-id="' + escapeHtml(recordId) + '" autocomplete="off">' +
    '<input type="text" name="text" class="text-control" value="' + escapeHtml(formatSafeToken(currentText || "")) + '" aria-label="Edit saved memory text">' +
    '<div class="inline-actions"><button type="submit" class="btn-primary btn-compact"' + (state.memoryBusy ? " disabled" : "") + ">Save</button>" +
    '<button type="button" class="action-link" data-cancel-edit-memory="true">Cancel</button></div></form>'
  );
}

function renderMemoryHistoryInline(memoryId) {
  const md = state.drawer.memoryDrawer;
  if (!memoryId || md.kind !== "history" || md.key !== String(memoryId)) return "";
  const entry = state.memoryHistoryMap.get(memoryId);
  if (!entry || entry.loading) return '<div class="memory-inline-drawer"><span class="section-sub">Loading history...</span></div>';
  if (entry.error) return '<div class="memory-inline-drawer"><span class="section-sub">' + escapeHtml(formatSafeToken(entry.error)) + "</span></div>";
  const items = Array.isArray(entry.items) ? entry.items : [];
  if (!items.length) return '<div class="memory-inline-drawer"><span class="section-sub">No earlier revisions recorded.</span></div>';
  const liHtml = items.map((it) =>
    "<li><strong>" + escapeHtml(formatSafeToken(it.status || "active")) + "</strong>: " + escapeHtml(formatSafeToken(it.text || "")) +
    (it.source_turn_id ? " (Turn #" + Number(it.source_turn_id) + ")" : "") + "</li>"
  ).join("");
  return '<div class="memory-inline-drawer"><ul class="memory-history-list">' + liHtml + "</ul></div>";
}

export function renderFolioMemory() {
  const s = state.serverState;
  if (!s) return;
  const md = state.memoryData;

  const pendingList = md && Array.isArray(md.pending_review) ? md.pending_review : [];
  if (dom.memoryPendingSection && dom.folioPendingList) {
    if (pendingList.length) {
      dom.memoryPendingSection.hidden = false;
      if (dom.pendingReviewCount) dom.pendingReviewCount.textContent = pendingList.length + " pending";
      dom.folioPendingList.innerHTML = pendingList.map((item) => {
        const recTable = String(item.record_table || "memory_items");
        const recId = String(item.record_id || "");
        const body = formatSafeToken(item.text || "");
        return (
          '<li class="detail-item"><div class="memory-item-col"><strong>' + escapeHtml(formatSafeToken(item.title || item.kind || "Suggested item")) + "</strong>" +
          (body ? "<span>" + escapeHtml(body) + "</span>" : "") + '</div><div class="item-actions">' +
          '<button type="button" class="chip-btn" data-memory-patch="approve" data-patch-table="' + escapeHtml(recTable) + '" data-patch-id="' + escapeHtml(recId) + '">Approve</button>' +
          '<button type="button" class="action-link" data-memory-patch="dismiss" data-patch-table="' + escapeHtml(recTable) + '" data-patch-id="' + escapeHtml(recId) + '">Dismiss</button></div></li>'
        );
      }).join("");
    } else {
      dom.memoryPendingSection.hidden = true;
      dom.folioPendingList.innerHTML = "";
    }
  }

  const memRules = md && Array.isArray(md.shared_rules) ? md.shared_rules : [];
  const legacyPinned = s.pinned_constraints || [];
  dom.pinnedCountLabel.textContent = (memRules.length || legacyPinned.length) + " active";
  if (memRules.length) {
    dom.folioPinnedList.innerHTML = memRules.map((r) => {
      const mid = String(r.memory_id || "");
      const txt = formatSafeToken(r.text || "");
      return (
        '<li class="detail-item"><div class="memory-item-col"><span><strong>' + escapeHtml(formatSafeToken(r.scope || "workspace")) + "</strong>: " + escapeHtml(txt) + "</span>" +
        renderMemoryEditInlineForm("memory_items", mid, r.text) + renderForgetInlineDrawer("memory_item", mid, txt) +
        '</div><div class="item-actions"><button type="button" class="action-link" data-open-edit-memory="memory_items:' + escapeHtml(mid) + '">Edit</button>' +
        '<button type="button" class="action-link" data-open-forget="memory_item:' + escapeHtml(mid) + '">Forget</button></div></li>'
      );
    }).join("");
  } else {
    dom.folioPinnedList.innerHTML = legacyPinned.length
      ? legacyPinned.slice(-20).reverse().map((c) =>
          '<li class="detail-item"><span><strong>' + escapeHtml(formatSafeToken(c.topic_id)) + "</strong>: " + escapeHtml(formatSafeToken(c.text)) + '</span>' +
          '<button type="button" class="action-link" data-drop-fact-node="' + escapeHtml(c.topic_id) + '" data-drop-fact-text="' + escapeHtml(c.text) + '">Drop</button></li>'
        ).join("")
      : '<li class="detail-item">Rules, deadlines, and limits stated in conversation appear here.</li>';
  }

  const artifacts = md && Array.isArray(md.artifacts) ? md.artifacts : [];
  const nodes = s.nodes || [];
  const allFiles = [];
  const allCheckpoints = [];
  nodes.forEach((n) => {
    (n.files_remembered || []).forEach((f) => allFiles.push({ ...f, nodeTitle: n.title }));
    (n.checkpoints || []).forEach((cp, idx) => allCheckpoints.push({ nodeTitle: n.title, idx: idx + 1, text: cp }));
  });
  const artifactRows = artifacts.map((a) => {
    const nid = String(a.note_id || "");
    const title = formatSafeToken(a.title || a.source_uri || "Reference");
    const thesis = formatSafeToken(a.thesis || "");
    const statusHtml = a.stale_on_disk
      ? '<span class="stale-badge">Changed on disk</span><button type="button" class="action-link" data-refresh-note="' + escapeHtml(nid) + '">Refresh</button>'
      : '<span class="section-sub">Up to date</span>';
    return (
      '<li class="detail-item"><div class="memory-item-col"><div><strong>' + escapeHtml(title) + "</strong></div>" +
      (thesis ? '<div class="section-sub">' + escapeHtml(thesis.slice(0, 180)) + "</div>" : "") + renderForgetInlineDrawer("note", nid, title) +
      '</div><div class="item-actions">' + statusHtml + '<button type="button" class="action-link" data-open-forget="note:' + escapeHtml(nid) + '">Forget</button></div></li>'
    );
  });
  const fileRows = allFiles.map((f) =>
    '<li class="detail-item"><span class="mono">' + escapeHtml(formatSafeToken(f.path)) + " (" + escapeHtml(formatSafeToken((f.ranges || []).join(", "))) + ")</span>" +
    (f.stale_on_disk ? '<span class="stale-badge">Changed on disk</span>' : '<span class="section-sub">Verified</span>') + "</li>"
  );
  const combined = artifactRows.concat(fileRows);
  dom.folioFilesList.innerHTML = combined.length
    ? combined.join("")
    : '<li class="detail-item">Attached references and files inspected during work appear here with freshness tracking.</li>';

  const memFacts = md && Array.isArray(md.facts) ? md.facts : [];
  const traces = (s.timeline || []).filter((e) => e.trace_path);
  dom.memorySummaryMeta.textContent = (memFacts.length || allCheckpoints.length) + " saved | " + traces.length + " logs";
  const factRows = memFacts.map((f) => {
    const mid = String(f.memory_id || "");
    const txt = formatSafeToken(f.text || "");
    const scope = formatSafeToken(f.scope || "");
    return (
      '<li class="detail-item"><div class="memory-item-col"><span>' + (scope ? "<strong>" + escapeHtml(scope) + "</strong>: " : "") + escapeHtml(txt) + "</span>" +
      renderMemoryEditInlineForm("memory_items", mid, f.text) + renderMemoryHistoryInline(mid) + renderForgetInlineDrawer("memory_item", mid, txt) +
      '</div><div class="item-actions"><button type="button" class="action-link" data-open-edit-memory="memory_items:' + escapeHtml(mid) + '">Edit</button>' +
      '<button type="button" class="action-link" data-toggle-memory-history="' + escapeHtml(mid) + '" data-history-subject="' + escapeHtml(formatSafeToken(f.subject_key || "")) + '">History</button>' +
      '<button type="button" class="action-link" data-open-forget="memory_item:' + escapeHtml(mid) + '">Forget</button></div></li>'
    );
  });
  if (!factRows.length) {
    allCheckpoints.forEach((f) => factRows.push('<li class="detail-item"><span><strong>' + escapeHtml(formatSafeToken(f.nodeTitle)) + " summary #" + f.idx + "</strong>: " + escapeHtml(formatSafeToken(f.text.slice(0, 220))) + "</span></li>"));
  }
  traces.slice(-5).reverse().forEach((tr) => {
    factRows.push('<li class="detail-item"><span>Turn ' + Number(tr.turn_id || 0) + " (" + escapeHtml(formatSafeToken(tr.node_title || tr.topic_id)) + ') tool trace</span><button type="button" class="action-link" data-view-trace="' + escapeHtml(tr.trace_path) + '">View raw log</button></li>');
  });
  dom.folioFactsList.innerHTML = factRows.length ? factRows.join("") : '<li class="detail-item">Key facts, decisions, and archived tool logs appear here automatically.</li>';

  const openLoops = md && Array.isArray(md.open_loops) ? md.open_loops : [];
  if (dom.openLoopsCountLabel) dom.openLoopsCountLabel.textContent = openLoops.length + " open";
  if (dom.folioOpenLoopsList) {
    dom.folioOpenLoopsList.innerHTML = openLoops.length
      ? openLoops.map((lp) => {
          const cid = String(lp.commitment_id || "");
          const title = formatSafeToken(lp.title || "Open loop");
          const parts = [lp.due_at ? "Due " + formatSafeToken(lp.due_at) : "", lp.waiting_on ? "Waiting on " + formatSafeToken(lp.waiting_on) : "", lp.progress_note ? formatSafeToken(lp.progress_note) : ""].filter(Boolean);
          const promoteBtn = lp.kind === "artifact_deadline" ? '<button type="button" class="action-link" data-memory-patch="promote_deadline" data-patch-table="commitments" data-patch-id="' + escapeHtml(cid) + '">Promote</button>' : "";
          return (
            '<li class="detail-item"><div class="memory-item-col"><strong>' + escapeHtml(title) + "</strong>" +
            (parts.length ? '<span class="section-sub">' + escapeHtml(parts.join(" | ")) + "</span>" : "") + renderForgetInlineDrawer("commitment", cid, title) +
            '</div><div class="item-actions"><button type="button" class="action-link" data-memory-patch="complete" data-patch-table="commitments" data-patch-id="' + escapeHtml(cid) + '">Done</button>' +
            promoteBtn + '<button type="button" class="action-link" data-open-forget="commitment:' + escapeHtml(cid) + '">Forget</button></div></li>'
          );
        }).join("")
      : '<li class="detail-item">Open commitments and follow-ups appear here automatically.</li>';
  }

  const memoryNodes = nodes.filter((t) => t.visibility !== "ephemeral" && t.relation !== "relay_stage");
  if (dom.folioTopicCards) {
    dom.folioTopicCards.innerHTML = memoryNodes.length
      ? memoryNodes.map((t) => {
          const extRow = isNodeExternalTainted(t)
            ? '<div class="msg-meta-right"><span class="taint-badge">External data read</span><span class="section-sub mono">' + escapeHtml(formatTaintSources(t.taint_sources)) + "</span></div>"
            : "";
          return (
            '<div class="topic-card"><div class="topic-card-head"><button type="button" class="topic-card-title" data-topic-id="' + escapeHtml(t.node_id) + '">' + escapeHtml(formatSafeToken(t.title)) + "</button>" +
            '<div class="item-actions"><button type="button" class="action-link" data-promote-node="' + escapeHtml(t.node_id) + '">Open in own thread</button>' +
            '<button type="button" class="action-link" data-pin-node="' + escapeHtml(t.node_id) + '" data-pin-next="' + String(!t.pinned_to_index) + '">' + (t.pinned_to_index ? "Unpin" : "Pin") + "</button></div></div>" +
            '<span class="topic-card-meta mono">' + t.turn_count + " turns | " + (t.modified_files || []).length + " modified files</span>" + extRow + "</div>"
          );
        }).join("")
      : '<div class="detail-item">No topics yet.</div>';
  }
}

export async function loadMemory() {
  if (state.memoryLoading) return;
  state.memoryLoading = true;
  try {
    const params = [];
    if (state.activeThreadId) params.push("thread_id=" + encodeURIComponent(state.activeThreadId));
    if (state.viewTopic) params.push("node_id=" + encodeURIComponent(state.viewTopic));
    state.memoryData = await apiJson("/api/memory" + (params.length ? "?" + params.join("&") : ""));
  } catch (_err) {
    // Keep existing snapshot on transient error
  } finally {
    state.memoryLoading = false;
    if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "memory") renderFolioMemory();
  }
}

export async function loadEarlierTimeline() {
  if (state.loadingEarlierTimeline || !state.serverState || !state.serverState.timeline_has_more) return;
  const oldest = Number(state.serverState.timeline_oldest_turn || 0);
  if (!oldest) return;
  state.loadingEarlierTimeline = true;
  hooks.renderTimeline();
  const prevScrollHeight = dom.chatScroll ? dom.chatScroll.scrollHeight : 0;
  try {
    const data = await apiJson("/api/timeline?thread_id=" + encodeURIComponent(state.activeThreadId || "main") + "&before_turn=" + encodeURIComponent(String(oldest)) + "&limit=80");
    if (data && Array.isArray(data.events) && state.serverState) {
      state.serverState.timeline = data.events.concat(Array.isArray(state.serverState.timeline) ? state.serverState.timeline : []);
      state.serverState.timeline_has_more = Boolean(data.has_more);
      state.serverState.timeline_oldest_turn = Number(data.oldest_turn || 0);
    }
  } catch (err) {
    showError("Could not load earlier messages: " + err.message);
  } finally {
    state.loadingEarlierTimeline = false;
    hooks.renderTimeline();
    if (dom.chatScroll && prevScrollHeight > 0) {
      const delta = dom.chatScroll.scrollHeight - prevScrollHeight;
      if (delta > 0) dom.chatScroll.scrollTop += delta;
    }
  }
}

export async function fetchMemoryHistory(memoryId, subjectKey) {
  if (!memoryId) return;
  state.memoryHistoryMap.set(memoryId, { loading: true, items: [], error: "" });
  renderFolioMemory();
  try {
    const params = ["memory_id=" + encodeURIComponent(memoryId)];
    if (subjectKey) params.push("subject_key=" + encodeURIComponent(subjectKey));
    const data = await apiJson("/api/memory/history?" + params.join("&"));
    state.memoryHistoryMap.set(memoryId, { loading: false, items: Array.isArray(data && data.items) ? data.items : [], error: "" });
  } catch (err) {
    state.memoryHistoryMap.set(memoryId, { loading: false, items: [], error: (err && err.message) || "Could not load history." });
  }
  if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "memory") renderFolioMemory();
}

export async function submitMemoryForget(mode, targetKind, targetId, labelText) {
  if (!targetKind || !targetId || state.memoryBusy) return;
  clearError();
  state.memoryBusy = true;
  renderFolioMemory();
  try {
    const data = await apiJson("/api/memory/forget", {
      method: "POST",
      body: JSON.stringify({
        mode: mode === "hard_redact" ? "hard_redact" : "forget_memory",
        target_kind: targetKind,
        target_id: targetId,
        label: labelText || "",
        thread_id: state.activeThreadId || "main",
      }),
    });
    dispatchDrawer({ type: "CLOSE_MEMORY_DRAWER" });
    state.memoryHistoryMap.clear();
    if (targetKind === "note" && hooks.removePendingAttachment) hooks.removePendingAttachment(targetId);
    if (data && data.memory) state.memoryData = data.memory;
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else renderFolioMemory();
    updateWhisperBar(mode === "hard_redact" ? "Forgotten and scrubbed from history" : "Forgotten from memory");
  } catch (err) {
    showError("Could not forget item: " + err.message);
  } finally {
    state.memoryBusy = false;
    if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "memory") renderFolioMemory();
  }
}

export async function submitMemoryPatch(payload) {
  if (!payload || state.memoryBusy) return;
  clearError();
  state.memoryBusy = true;
  renderFolioMemory();
  try {
    const data = await apiJson("/api/memory/item", { method: "PATCH", body: JSON.stringify(payload) });
    dispatchDrawer({ type: "CLOSE_MEMORY_DRAWER" });
    if (data && data.memory) state.memoryData = data.memory;
    renderFolioMemory();
  } catch (err) {
    showError("Could not update memory item: " + err.message);
  } finally {
    state.memoryBusy = false;
    if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "memory") renderFolioMemory();
  }
}

export async function refreshStaleArtifact(noteId) {
  if (!noteId || state.memoryBusy) return;
  clearError();
  state.memoryBusy = true;
  try {
    const data = await apiJson("/api/memory/attach", {
      method: "POST",
      body: JSON.stringify({ source_type: "file", refresh_note_id: noteId, thread_id: state.activeThreadId || "main", node_id: state.viewTopic || "" }),
    });
    if (data && data.memory) state.memoryData = data.memory;
    renderFolioMemory();
    updateWhisperBar("Refreshed reference from disk");
  } catch (err) {
    showError("Could not refresh reference: " + err.message);
  } finally {
    state.memoryBusy = false;
  }
}

export function setAttachSourceType(nextType) {
  const isOffline = Boolean(state.serverState && state.serverState.offline);
  let resolved = nextType === "text" || nextType === "url" ? nextType : "file";
  if (isOffline && resolved === "url") resolved = "file";
  state.attachSourceType = resolved;
  if (dom.btnAttachUrlTab) {
    dom.btnAttachUrlTab.disabled = isOffline;
    dom.btnAttachUrlTab.title = isOffline ? "Link attachments are disabled in offline mode" : "";
  }
  if (dom.attachSourceTabs) {
    dom.attachSourceTabs.querySelectorAll("[data-attach-source]").forEach((btn) => {
      btn.dataset.active = String(btn.getAttribute("data-attach-source") === resolved);
    });
  }
  if (dom.attachFieldFile) dom.attachFieldFile.hidden = resolved !== "file";
  if (dom.attachFieldText) dom.attachFieldText.hidden = resolved !== "text";
  if (dom.attachFieldUrl) dom.attachFieldUrl.hidden = resolved !== "url";
  setInlineFormError(dom.attachError, "");
}

export function openAttachPopover() {
  if (!dom.attachPopover || !dom.btnAttachToggle || state.ephemeralMode) return;
  dispatchDrawer({ type: "OPEN_POPOVER", popover: "attach" });
  setAttachSourceType(state.attachSourceType || "file");
  if (hooks.loadWorkspaceFiles) hooks.loadWorkspaceFiles(dom.attachPathInput ? dom.attachPathInput.value : "");
  if (state.attachSourceType === "file" && dom.attachPathInput) dom.attachPathInput.focus();
  else if (state.attachSourceType === "text" && dom.attachContentInput) dom.attachContentInput.focus();
  else if (state.attachSourceType === "url" && dom.attachUrlInput) dom.attachUrlInput.focus();
}

export function closeAttachPopover() {
  setInlineFormError(dom.attachError, "");
  dispatchDrawer({ type: "CLOSE_POPOVER", popover: "attach" });
}

export function renderComposerAttachments() {
  if (hooks.renderComposerAttachments && hooks.renderComposerAttachments !== renderComposerAttachments) {
    hooks.renderComposerAttachments();
    return;
  }
  if (!dom.composerAttachments) return;
  dom.composerAttachments.hidden = state.ephemeralMode || !state.pendingAttachments.length;
}

export async function submitAttachment() {
  if (state.attachBusy || state.ephemeralMode) return;
  const src = state.attachSourceType || "file";
  const body = { source_type: src, thread_id: state.activeThreadId || "main", node_id: state.viewTopic || "", pin_to_topic: true, ephemeral: Boolean(state.ephemeralMode) };
  if (src === "file") {
    const p = dom.attachPathInput ? dom.attachPathInput.value.trim() : "";
    if (!p) { setInlineFormError(dom.attachError, "Enter a workspace file path."); if (dom.attachPathInput) dom.attachPathInput.focus(); return; }
    body.path = p;
  } else if (src === "text") {
    const txt = dom.attachContentInput ? dom.attachContentInput.value.trim() : "";
    if (!txt) { setInlineFormError(dom.attachError, "Paste some text to attach."); if (dom.attachContentInput) dom.attachContentInput.focus(); return; }
    body.content = txt;
    const title = dom.attachTitleInput ? dom.attachTitleInput.value.trim() : "";
    if (title) body.title = title;
  } else {
    const url = dom.attachUrlInput ? dom.attachUrlInput.value.trim() : "";
    if (!url || !/^https:\/\//i.test(url)) { setInlineFormError(dom.attachError, "Enter a valid https:// URL."); if (dom.attachUrlInput) dom.attachUrlInput.focus(); return; }
    body.url = url;
  }
  setInlineFormError(dom.attachError, "");
  state.attachBusy = true;
  if (dom.btnAttachSubmit) dom.btnAttachSubmit.disabled = true;
  try {
    const data = await apiJson("/api/memory/attach", { method: "POST", body: JSON.stringify(body) });
    const note = data && data.note;
    if (note && note.note_id && !state.pendingAttachments.some((x) => x.note_id === note.note_id)) {
      const byteLen = Number((body.content && body.content.length) || note.byte_len || note.char_len || 0);
      const entry = hooks.hydrateAttachmentFromNote
        ? hooks.hydrateAttachmentFromNote(note, { source_type: src, content: body.content || "", path: body.path || "", source_uri: body.url || note.source_uri || "", bytes: byteLen })
        : {
            note_id: note.note_id,
            title: note.title || note.source_uri || note.note_id,
            source_type: src,
            content: body.content || "",
            path: body.path || "",
            source_uri: body.url || note.source_uri || "",
            bytes: byteLen,
            est_tokens: Number(note.est_tokens || (byteLen > 0 ? Math.max(1, Math.round(byteLen / 4)) : 0)),
          };
      state.pendingAttachments.push(entry);
      renderComposerAttachments();
    }
    if (data && data.memory) {
      state.memoryData = data.memory;
      if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "memory") renderFolioMemory();
    }
    if (dom.attachPathInput) dom.attachPathInput.value = "";
    if (dom.attachTitleInput) dom.attachTitleInput.value = "";
    if (dom.attachContentInput) dom.attachContentInput.value = "";
    if (dom.attachUrlInput) dom.attachUrlInput.value = "";
    closeAttachPopover();
    updateWhisperBar("Attached reference");
  } catch (err) {
    setInlineFormError(dom.attachError, (err && err.message) || "Could not attach reference.");
  } finally {
    state.attachBusy = false;
    if (dom.btnAttachSubmit) dom.btnAttachSubmit.disabled = false;
  }
}

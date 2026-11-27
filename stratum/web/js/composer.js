// Level 2: Daily-driver multi-line composer, draft persistence, prompt recall/reuse,
// direct composer Stop control, workspace file picker, drag-and-drop & paste attachments (P1).

import { MEDIA_MAX_TURN_ITEMS, classifyLocalFile, escapeHtml, extractClipboardFiles, formatSafeToken } from "./format.js";
import {
  apiJson,
  clearError,
  dispatchQueue,
  dom,
  getActiveThreadStreams,
  hooks,
  saveUiState,
  scheduleDraftSave,
  setInlineFormError,
  showError,
  state,
  updateWhisperBar,
} from "./store.js";

const LARGE_PASTE_THRESHOLD = 4000;

export function autoResizeTextarea(el, maxPx) {
  if (!el) return;
  const cap = Number(maxPx || 180);
  el.style.height = "auto";
  const next = Math.min(cap, Math.max(24, el.scrollHeight || 24));
  el.style.height = next + "px";
}

export function getDraftForThread(threadId) {
  const tid = String(threadId || state.activeThreadId || "main");
  const drafts = state.uiState && state.uiState.drafts;
  return drafts && typeof drafts[tid] === "string" ? drafts[tid] : "";
}

export function setComposerDraft(text, opts) {
  if (!dom.promptInput) return;
  const val = String(text || "");
  dom.promptInput.value = val;
  autoResizeTextarea(dom.promptInput, 180);
  if (!(opts && opts.skipSave)) scheduleDraftSave(state.activeThreadId || "main", val);
  if (opts && opts.focus) {
    dom.promptInput.focus();
    dom.promptInput.setSelectionRange(val.length, val.length);
  }
}

export function restoreDraftForThread(threadId) {
  if (!dom.promptInput) return;
  state.promptHistoryIdx = -1;
  state.promptHistoryBackup = "";
  const saved = getDraftForThread(threadId);
  dom.promptInput.value = saved;
  autoResizeTextarea(dom.promptInput, 180);
}

export function restoreFailedDraft(text) {
  if (!dom.promptInput) return;
  const val = String(text || "");
  if (!val) return;
  if (!dom.promptInput.value.trim()) {
    setComposerDraft(val, { focus: true });
  }
}

export function clearSavedDraftNow(threadId) {
  const tid = String(threadId || state.activeThreadId || "main");
  if (state.draftSaveTimer) { window.clearTimeout(state.draftSaveTimer); state.draftSaveTimer = null; }
  if (state.uiState && state.uiState.drafts) delete state.uiState.drafts[tid];
  saveUiState({ thread_id: tid, draft: "" });
}

export function syncComposerStopButton() {
  const active = getActiveThreadStreams().filter((r) => Boolean(r && r.runId));
  if (dom.btnComposerStop) {
    dom.btnComposerStop.hidden = active.length === 0;
    if (active.length) dom.btnComposerStop.dataset.stopRunId = String(active[active.length - 1].runId);
    else delete dom.btnComposerStop.dataset.stopRunId;
  }
  if (dom.btnQueueNext) {
    dom.btnQueueNext.hidden = active.length === 0 || Boolean(state.steerTarget && state.steerTarget.runId);
  }
}

export function renderQueueAndFailedBars() {
  const q = state.queue || { items: [], paused: false, pauseReason: "", failedTurn: null };
  if (dom.failedTurnBar) {
    const ft = q.failedTurn;
    if (!ft) {
      dom.failedTurnBar.hidden = true;
      dom.failedTurnBar.innerHTML = "";
    } else {
      const attCount = Array.isArray(ft.attachments) ? ft.attachments.length : 0;
      const attTxt = attCount ? " (" + attCount + " attachment" + (attCount > 1 ? "s" : "") + " preserved)" : "";
      dom.failedTurnBar.hidden = false;
      dom.failedTurnBar.innerHTML =
        '<div class="failed-turn-row"><span><strong>Turn failed:</strong> ' + escapeHtml(formatSafeToken(ft.error || "Request failed")) +
        escapeHtml(attTxt) + '</span><div class="inline-actions">' +
        '<button type="button" class="chip-btn" data-retry-failed-turn="true">Retry</button>' +
        '<button type="button" class="action-link" data-dismiss-failed-turn="true">Dismiss</button></div></div>';
    }
  }
  if (dom.queueBar) {
    if (!q.items || !q.items.length) {
      dom.queueBar.hidden = true;
      dom.queueBar.innerHTML = "";
    } else {
      dom.queueBar.hidden = false;
      const head =
        '<div class="queue-bar-head"><span><strong>Queued follow-ups (' + q.items.length + ")</strong>" +
        (q.paused ? " &middot; " + escapeHtml(formatSafeToken(q.pauseReason || "Paused")) : "") +
        '</span><div class="inline-actions">' +
        (q.paused ? '<button type="button" class="chip-btn" data-resume-queue="true">Resume</button>' : "") +
        '<button type="button" class="action-link" data-clear-queue="true">Clear</button></div></div>';
      const rows = q.items.map((it) =>
        '<div class="queue-item"><span>' + escapeHtml(formatSafeToken(String(it.text || "").slice(0, 120))) +
        '</span><button type="button" class="action-link" data-remove-queued="' + escapeHtml(it.id) + '">Remove</button></div>'
      ).join("");
      dom.queueBar.innerHTML = head + rows;
    }
  }
}

export function submitComposerIntent(forceQueue) {
  const raw = dom.promptInput ? dom.promptInput.value : "";
  const trimmed = raw.trim();
  if (!trimmed) {
    if (!state.ephemeralMode && state.pendingAttachments.length > 0) {
      const noun = state.pendingAttachments.length === 1 ? "attachment" : "attachments";
      updateWhisperBar("Add a short question or instruction to send with your " + noun + ".");
      if (dom.promptInput) dom.promptInput.focus();
    }
    return;
  }
  const res = dispatchQueue({
    type: "SUBMIT_INTENT",
    hasActiveRun: getActiveThreadStreams().length > 0,
    hasSteerTarget: Boolean(state.steerTarget && state.steerTarget.runId),
    forceQueue: Boolean(forceQueue),
    text: trimmed,
    attachments: state.ephemeralMode ? [] : state.pendingAttachments.slice(),
    topicId: state.viewTopic || null,
    threadId: state.activeThreadId || "main",
  });
  const sendEff = res.effects.find((e) => e.type === "send_now" || e.type === "steer");
  if (sendEff) {
    if (hooks.sendMessage) hooks.sendMessage(raw, { fromComposer: true });
    return;
  }
  if (dom.promptInput) {
    dom.promptInput.value = "";
    dom.promptInput.style.height = "auto";
  }
  clearSavedDraftNow(state.activeThreadId || "main");
  if (state.pendingAttachments.length) {
    state.pendingAttachments = [];
    if (hooks.renderComposerAttachments) hooks.renderComposerAttachments();
  }
  updateWhisperBar("Queued follow-up (" + state.queue.items.length + ")");
}

export function retryFailedTurn() {
  const res = dispatchQueue({ type: "RETRY_FAILED" });
  const eff = res.effects.find((e) => e.type === "retry_failed");
  if (eff && eff.failedTurn && hooks.sendMessage) {
    hooks.sendMessage(eff.failedTurn.text, {
      fromQueue: true,
      queuedAttachments: eff.failedTurn.attachments || [],
      explicitTopic: eff.failedTurn.topicId || null,
    });
  }
}

export function resumeQueuedTurns() {
  const res = dispatchQueue({ type: "RESUME_QUEUE", hasActiveRun: getActiveThreadStreams().length > 0 });
  const eff = res.effects.find((e) => e.type === "dispatch_queued");
  if (eff && eff.item && hooks.sendMessage) {
    hooks.sendMessage(eff.item.text, {
      fromQueue: true,
      queuedAttachments: eff.item.attachments || [],
      explicitTopic: eff.item.topicId || null,
    });
  }
}

export async function editAndBranchUserTurn(turnId) {
  const tl = (state.serverState && Array.isArray(state.serverState.timeline)) ? state.serverState.timeline : [];
  const match = tl.find((ev) => ev && ev.role === "user" && Number(ev.turn_id) === Number(turnId));
  if (!match || !match.text) return;
  clearError();
  try {
    const data = await apiJson("/api/turns/" + encodeURIComponent(String(turnId)) + "/split", {
      method: "POST",
      body: JSON.stringify({ thread_id: state.activeThreadId || "main" }),
    });
    if (data && data.state && hooks.applyServerStateObject) hooks.applyServerStateObject(data.state);
    if (data && data.new_node_id && hooks.setViewTopic) hooks.setViewTopic(data.new_node_id);
  } catch (_err) {
    // Even if split isn't needed on a 1-turn node, still load prompt non-destructively into composer
  }
  setComposerDraft(String(match.text), { focus: true });
  updateWhisperBar("Branched turn into composer (original preserved)");
}

export function continueTruncatedTurn(turnId) {
  const tl = (state.serverState && Array.isArray(state.serverState.timeline)) ? state.serverState.timeline : [];
  const match = tl.find((ev) => ev && ev.role === "assistant" && Number(ev.turn_id) === Number(turnId));
  const topicId = match ? (match.node_id || match.topic_id || null) : null;
  if (hooks.sendMessage) {
    hooks.sendMessage("Continue exactly where you stopped without repeating earlier text.", {
      explicitTopic: topicId,
    });
  }
}

export async function stopActiveComposerRun() {
  const active = getActiveThreadStreams().filter((r) => Boolean(r && r.runId));
  const target = active.length ? active[active.length - 1] : null;
  if (!target || !target.runId) return;
  target.phase = "stopping...";
  if (hooks.renderActiveTaskStrip) hooks.renderActiveTaskStrip();
  updateWhisperBar("Stopping...");
  try {
    await apiJson("/api/runs/" + encodeURIComponent(target.runId) + "/cancel", {
      method: "POST",
      body: JSON.stringify({ preserve_partial: true }),
    });
  } catch (err) {
    showError("Could not stop active run: " + err.message);
  }
}

function getUserPromptsInThread() {
  const tl = (state.serverState && Array.isArray(state.serverState.timeline)) ? state.serverState.timeline : [];
  return tl.filter((ev) => ev && ev.role === "user" && String(ev.text || "").trim()).map((ev) => String(ev.text));
}

export function handleComposerKeydown(ev, formEl, isMain) {
  if (!ev || ev.isComposing || ev.keyCode === 229) return;
  if (isMain && hooks.handleAtMentionKeydown && hooks.handleAtMentionKeydown(ev)) return;
  const el = ev.target;
  if (ev.key === "Enter" && !ev.shiftKey) {
    ev.preventDefault();
    if (formEl && typeof formEl.requestSubmit === "function") formEl.requestSubmit();
    else if (formEl) formEl.dispatchEvent(new Event("submit", { cancelable: true, bubbles: true }));
    return;
  }
  if (!isMain || !el) return;
  if (ev.key === "ArrowUp" && el.selectionStart === 0 && el.selectionEnd === 0) {
    const prompts = getUserPromptsInThread();
    if (!prompts.length) return;
    if (state.promptHistoryIdx === -1 && el.value.trim() !== "") return;
    ev.preventDefault();
    if (state.promptHistoryIdx === -1) state.promptHistoryBackup = el.value;
    state.promptHistoryIdx = Math.min(prompts.length - 1, state.promptHistoryIdx + 1);
    const chosen = prompts[prompts.length - 1 - state.promptHistoryIdx];
    setComposerDraft(chosen, { skipSave: false });
    el.setSelectionRange(chosen.length, chosen.length);
  } else if (ev.key === "ArrowDown" && state.promptHistoryIdx >= 0 && el.selectionStart === el.value.length) {
    const prompts = getUserPromptsInThread();
    ev.preventDefault();
    state.promptHistoryIdx -= 1;
    const nextVal = state.promptHistoryIdx < 0
      ? state.promptHistoryBackup
      : prompts[prompts.length - 1 - state.promptHistoryIdx] || "";
    setComposerDraft(nextVal, { skipSave: false });
    el.setSelectionRange(nextVal.length, nextVal.length);
  }
}

export function reuseUserTurn(turnId) {
  const tl = (state.serverState && Array.isArray(state.serverState.timeline)) ? state.serverState.timeline : [];
  const match = tl.find((ev) => ev && ev.role === "user" && Number(ev.turn_id) === Number(turnId));
  if (!match || !match.text) return;
  setComposerDraft(String(match.text), { focus: true });
  updateWhisperBar("Loaded prompt into composer");
}

export async function attachLocalFileObject(file, opts) {
  if (!file) return;
  const o = opts || {};
  const reportErr = (msg) => {
    if (typeof o.onError === "function") o.onError(msg);
    else showError(msg);
  };
  if (state.ephemeralMode) {
    reportErr("Attachments are disabled while Off the record.");
    return;
  }
  if (!o.suppressClearError) clearError();
  const check = classifyLocalFile(file);
  if (check.kind === "rejected") {
    reportErr(check.error);
    return;
  }
  if (check.kind === "media") {
    if (hooks.uploadMediaFileObject) await hooks.uploadMediaFileObject(file, o);
    return;
  }
  const name = formatSafeToken(file.name || "attached-file");
  try {
    const text = await file.text();
    if (!text.trim()) { reportErr("Selected file is empty."); return; }
    const data = await apiJson("/api/memory/attach", {
      method: "POST",
      body: JSON.stringify({
        source_type: "text",
        title: name,
        content: text,
        thread_id: state.activeThreadId || "main",
        node_id: state.viewTopic || "",
        pin_to_topic: true,
        ephemeral: Boolean(state.ephemeralMode),
      }),
    });
    const note = data && data.note;
    if (note && note.note_id && !state.pendingAttachments.some((x) => x.note_id === note.note_id)) {
      state.pendingAttachments.push({
        note_id: note.note_id,
        title: note.title || name,
        source_type: "text",
        doc_type: "text",
        content: text,
        bytes: file.size || text.length,
        est_tokens: Math.max(1, Math.round(text.length / 4)),
      });
      if (hooks.renderComposerAttachments) hooks.renderComposerAttachments();
    }
    if (data && data.memory) {
      state.memoryData = data.memory;
      if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "memory" && hooks.renderFolioMemory) {
        hooks.renderFolioMemory();
      }
    }
    if (hooks.closeAttachPopover) hooks.closeAttachPopover();
    updateWhisperBar("Attached " + name);
  } catch (err) {
    reportErr("Could not attach file: " + err.message);
  }
}

export async function attachLocalFileBatch(fileList) {
  const files = Array.from(fileList || []).filter(Boolean);
  if (!files.length) return;
  if (state.ephemeralMode) {
    showError("Attachments are disabled while Off the record.");
    return;
  }
  clearError();
  const errors = [];
  if (files.length > MEDIA_MAX_TURN_ITEMS) {
    errors.push("Only the first " + MEDIA_MAX_TURN_ITEMS + " files were processed (" + files.length + " selected).");
  }
  const batch = files.slice(0, MEDIA_MAX_TURN_ITEMS);
  for (let i = 0; i < batch.length; i += 1) {
    await attachLocalFileObject(batch[i], {
      suppressClearError: true,
      onError: (msg) => {
        if (msg && !errors.includes(msg)) errors.push(msg);
      },
    });
  }
  if (errors.length) showError(errors.join(" "));
}

export async function handleComposerPaste(ev) {
  if (!ev || !ev.clipboardData) return;
  const files = extractClipboardFiles(ev.clipboardData);
  if (files.length > 0) {
    ev.preventDefault();
    await attachLocalFileBatch(files);
    return;
  }
  if (state.ephemeralMode) return;
  const pasted = ev.clipboardData.getData("text/plain") || "";
  if (pasted.length >= LARGE_PASTE_THRESHOLD) {
    ev.preventDefault();
    if (hooks.promptLargePasteChoice) hooks.promptLargePasteChoice(pasted);
  }
}

export async function handleComposerDrop(ev) {
  if (!ev) return;
  ev.preventDefault();
  if (dom.composerBox) dom.composerBox.dataset.dragover = "false";
  const files = ev.dataTransfer && ev.dataTransfer.files;
  if (!files || !files.length) return;
  await attachLocalFileBatch(files);
}

export function renderAttachFileList() {
  if (!dom.attachFileList) return;
  const files = Array.isArray(state.workspaceFiles) ? state.workspaceFiles : [];
  if (!files.length) {
    dom.attachFileList.innerHTML = "";
    return;
  }
  dom.attachFileList.innerHTML = files.slice(0, 18).map((p) => {
    const safe = formatSafeToken(p);
    return '<button type="button" class="attach-file-item mono" data-pick-attach-file="' + escapeHtml(p) + '">' + escapeHtml(safe) + "</button>";
  }).join("");
}

export async function loadWorkspaceFiles(query) {
  if (!dom.attachFileList) return;
  try {
    const q = String(query || "").trim();
    const data = await apiJson("/api/workspace/files?limit=30" + (q ? "&q=" + encodeURIComponent(q) : ""));
    state.workspaceFiles = Array.isArray(data && data.files) ? data.files : [];
    renderAttachFileList();
  } catch (_err) {
    state.workspaceFiles = [];
    renderAttachFileList();
  }
}

export function pickAttachWorkspaceFile(relPath) {
  if (dom.attachPathInput) {
    dom.attachPathInput.value = relPath;
    setInlineFormError(dom.attachError, "");
    dom.attachPathInput.focus();
  }
}

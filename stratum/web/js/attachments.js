// Level 2: Pre-send text & multimodal (image/PDF) attachment chips with approximate byte/token weight,
// click-to-inspect thumbnails/metadata, non-hijacking large-paste choice (>= 4000 chars), and `@` autocomplete (P1).

import {
  MEDIA_MAX_TURN_BYTES,
  MEDIA_MAX_TURN_ITEMS,
  SAFE_RASTER_MIMES,
  classifyLocalFile,
  escapeHtml,
  formatByteSize,
  formatSafeToken,
} from "./format.js";
import { apiJson, buildAuthHeaders, clearError, dom, hooks, showError, state, updateWhisperBar } from "./store.js";

export const LARGE_PASTE_THRESHOLD = 4000;

export function estimateTokens(rawText, byteSize) {
  const chars = typeof rawText === "string" && rawText.length > 0 ? rawText.length : Number(byteSize || 0);
  if (!Number.isFinite(chars) || chars <= 0) return 0;
  return Math.max(1, Math.round(chars / 4));
}

export function formatWeightLabel(item) {
  if (!item || typeof item !== "object") return "";
  const bytes = Number(item.bytes || item.byte_len || item.size_bytes || (typeof item.content === "string" ? item.content.length : 0));
  const toks = Number(item.est_tokens || estimateTokens(item.content || "", bytes));
  const sizeLabel = formatByteSize(bytes);
  if (!toks && !sizeLabel) return "";
  return toks ? "~" + toks.toLocaleString() + " tok" + (sizeLabel ? " | " + sizeLabel : "") : sizeLabel;
}

export function revokeAttachmentUrl(att) {
  if (att && typeof att.objectUrl === "string" && att.objectUrl.startsWith("blob:")) {
    try { URL.revokeObjectURL(att.objectUrl); } catch (_err) { /* ignore */ }
    att.objectUrl = "";
  }
}

export function revokeAttachmentList(list) {
  if (!Array.isArray(list)) return;
  list.forEach(revokeAttachmentUrl);
}

export function clearPendingAttachments(opts) {
  if (!(opts && opts.preserveUrls)) revokeAttachmentList(state.pendingAttachments);
  state.pendingAttachments = [];
  state.inspectedAttachId = null;
  renderComposerAttachments();
}

export function removePendingAttachment(noteId) {
  const targetId = String(noteId || "");
  if (!targetId) return;
  const kept = [];
  state.pendingAttachments.forEach((a) => {
    if (a && a.note_id === targetId) revokeAttachmentUrl(a);
    else kept.push(a);
  });
  state.pendingAttachments = kept;
  if (state.inspectedAttachId === targetId) state.inspectedAttachId = null;
  renderComposerAttachments();
}

function arrayBufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  const chunk = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + chunk, bytes.length)));
  }
  return window.btoa(binary);
}

export function isMediaAttachment(item) {
  return Boolean(item && (item.doc_type === "image" || item.doc_type === "pdf"));
}

export async function ensureMediaPreviewBlob(item) {
  if (!item || item.doc_type !== "image" || !SAFE_RASTER_MIMES.has(item.mime_type || "")) return;
  if (item.objectUrl || item._loadingBlob) return;
  const mediaUrl = String(item.media_url || "");
  if (!mediaUrl.startsWith("/api/artifacts/media/")) return;
  item._loadingBlob = true;
  try {
    const res = await fetch(mediaUrl, { method: "GET", headers: buildAuthHeaders({}, false) });
    if (!res.ok) return;
    const ct = String(res.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (!SAFE_RASTER_MIMES.has(ct)) return;
    const blob = await res.blob();
    const stillPending = state.pendingAttachments.some((a) => a === item || a.note_id === item.note_id);
    if (!stillPending) return;
    const url = URL.createObjectURL(blob);
    item.objectUrl = url;
    renderComposerAttachments();
  } catch (_err) {
    // Non-fatal: chip and metadata still work without inline preview
  } finally {
    item._loadingBlob = false;
  }
}

export function hydrateAttachmentFromNote(note, extra) {
  const ex = extra || {};
  const docType = note && (note.doc_type === "image" || note.doc_type === "pdf") ? note.doc_type : (ex.doc_type || "text");
  const bytes = Number((note && (note.byte_len || note.char_len)) || ex.bytes || (typeof ex.content === "string" ? ex.content.length : 0));
  const estTok = Number((note && (note.est_tokens || note.token_est)) || ex.est_tokens || estimateTokens(ex.content || "", bytes));
  const att = {
    note_id: String((note && note.note_id) || ex.note_id || ""),
    title: String((note && note.title) || ex.title || (note && note.source_uri) || "Attachment"),
    source_type: ex.source_type || (docType === "image" || docType === "pdf" ? "media" : "text"),
    doc_type: docType,
    mime_type: String((note && note.mime_type) || ex.mime_type || ""),
    content: typeof ex.content === "string" ? ex.content : "",
    path: String(ex.path || ""),
    source_uri: String((note && note.source_uri) || ex.source_uri || ""),
    bytes,
    est_tokens: estTok,
    width: note && typeof note.width === "number" ? note.width : null,
    height: note && typeof note.height === "number" ? note.height : null,
    page_count: note && typeof note.page_count === "number" ? note.page_count : null,
    media_url: String((note && note.media_url) || ""),
    objectUrl: typeof ex.objectUrl === "string" && ex.objectUrl.startsWith("blob:") ? ex.objectUrl : "",
  };
  if (att.doc_type === "image" && !att.objectUrl && att.media_url) {
    ensureMediaPreviewBlob(att);
  }
  return att;
}

export async function uploadMediaFileObject(file, opts) {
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
  const existingMedia = state.pendingAttachments.filter(isMediaAttachment);
  if (existingMedia.length >= MEDIA_MAX_TURN_ITEMS) {
    reportErr("You can attach up to " + MEDIA_MAX_TURN_ITEMS + " images or PDFs per turn.");
    return;
  }
  const existingBytes = existingMedia.reduce((acc, a) => acc + Number(a.bytes || 0), 0);
  if (existingBytes + Number(file.size || 0) > MEDIA_MAX_TURN_BYTES) {
    reportErr("Total media attachments exceed the 16 MB per-turn limit.");
    return;
  }

  const fallbackName = check.docType === "pdf"
    ? "document.pdf"
    : "screenshot." + (check.mimeType === "image/jpeg" ? "jpg" : check.mimeType === "image/webp" ? "webp" : "png");
  const safeName = formatSafeToken(file.name || fallbackName) || fallbackName;
  try {
    const buf = await file.arrayBuffer();
    if (!buf || buf.byteLength <= 0) {
      reportErr("Selected file is empty.");
      return;
    }
    const dataB64 = arrayBufferToBase64(buf);
    const data = await apiJson("/api/memory/attach", {
      method: "POST",
      body: JSON.stringify({
        source_type: "media",
        filename: safeName,
        mime_type: check.mimeType,
        data_b64: dataB64,
        title: safeName,
        thread_id: state.activeThreadId || "main",
        node_id: state.viewTopic || "",
        pin_to_topic: true,
        ephemeral: Boolean(state.ephemeralMode),
      }),
    });
    const note = data && data.note;
    if (note && note.note_id && !state.pendingAttachments.some((x) => x.note_id === note.note_id)) {
      let localObjUrl = "";
      if (note.doc_type === "image" && SAFE_RASTER_MIMES.has(note.mime_type || "")) {
        localObjUrl = URL.createObjectURL(new Blob([buf], { type: note.mime_type }));
      }
      state.pendingAttachments.push(hydrateAttachmentFromNote(note, {
        source_type: "media",
        title: safeName,
        bytes: note.byte_len || buf.byteLength,
        objectUrl: localObjUrl,
      }));
      renderComposerAttachments();
    }
    if (data && data.memory) {
      state.memoryData = data.memory;
      if (state.folioOpen && state.folioMode === "inspect" && state.folioTab === "memory" && hooks.renderFolioMemory) {
        hooks.renderFolioMemory();
      }
    }
    if (hooks.closeAttachPopover) hooks.closeAttachPopover();
    updateWhisperBar("Attached " + safeName);
  } catch (err) {
    reportErr((err && err.message) || "Could not attach media file.");
  }
}

export function renderComposerAttachments() {
  renderLargePasteBar();
  if (!dom.composerAttachments) return;
  if (state.ephemeralMode || !state.pendingAttachments.length) {
    dom.composerAttachments.hidden = true;
    dom.composerAttachments.innerHTML = "";
    state.inspectedAttachId = null;
    renderAttachmentInspector();
    return;
  }
  dom.composerAttachments.hidden = false;
  dom.composerAttachments.innerHTML = state.pendingAttachments.map((a) => {
    const weight = formatWeightLabel(a);
    const active = state.inspectedAttachId === a.note_id;
    let badgeHtml = "";
    if (a.doc_type === "image" && a.objectUrl && a.objectUrl.startsWith("blob:") && SAFE_RASTER_MIMES.has(a.mime_type || "")) {
      badgeHtml = '<img class="attach-chip-thumb" src="' + escapeHtml(a.objectUrl) + '" alt="">';
    } else if (a.doc_type === "image") {
      badgeHtml = '<span class="attach-chip-kind mono">IMG</span>';
    } else if (a.doc_type === "pdf") {
      badgeHtml = '<span class="attach-chip-kind mono">PDF</span>';
    }
    return (
      '<span class="topic-target-chip attach-chip" data-inspected="' + String(active) + '" data-doc-type="' + escapeHtml(a.doc_type || "text") + '">' +
      '<button type="button" class="attach-chip-inspect" data-inspect-attachment="' + escapeHtml(a.note_id) + '" title="Click to inspect before sending">' +
      badgeHtml +
      '<span>' + escapeHtml(formatSafeToken(a.title || a.note_id)) + "</span>" +
      (weight ? '<span class="attach-chip-weight mono">' + escapeHtml(weight) + "</span>" : "") +
      "</button>" +
      '<button type="button" class="chip-clear" data-remove-attachment="' + escapeHtml(a.note_id) + '" aria-label="Remove attachment">&times;</button></span>'
    );
  }).join("");
  renderAttachmentInspector();
}

export function renderAttachmentInspector() {
  if (!dom.attachChipInspector) return;
  if (!state.inspectedAttachId || state.ephemeralMode) {
    dom.attachChipInspector.hidden = true;
    dom.attachChipInspector.innerHTML = "";
    return;
  }
  const item = state.pendingAttachments.find((a) => a.note_id === state.inspectedAttachId);
  if (!item) {
    state.inspectedAttachId = null;
    dom.attachChipInspector.hidden = true;
    dom.attachChipInspector.innerHTML = "";
    return;
  }

  const weight = formatWeightLabel(item);
  const headHtml =
    '<div class="attach-inspector-head">' +
    '<strong>' + escapeHtml(formatSafeToken(item.title || item.note_id)) + "</strong>" +
    '<span class="section-sub mono">' + escapeHtml(weight || item.source_type || "reference") + "</span>" +
    '<button type="button" class="action-link" data-close-attach-inspector="true">Close</button></div>';

  dom.attachChipInspector.hidden = false;

  if (item.doc_type === "image") {
    const dimLabel = item.width && item.height ? item.width + "x" + item.height + " px" : "";
    const metaParts = [item.mime_type || "image", dimLabel, weight].filter(Boolean);
    const hasBlob = item.objectUrl && item.objectUrl.startsWith("blob:") && SAFE_RASTER_MIMES.has(item.mime_type || "");
    if (!hasBlob && item.media_url) ensureMediaPreviewBlob(item);
    dom.attachChipInspector.innerHTML =
      headHtml +
      '<div class="attach-inspector-media">' +
      (hasBlob
        ? '<img class="attach-inspector-thumb" src="' + escapeHtml(item.objectUrl) + '" alt="' + escapeHtml(formatSafeToken(item.title || "Attached image")) + '">'
        : '<span class="section-sub">Loading image preview...</span>') +
      '<div class="attach-inspector-meta-col"><span class="section-sub mono">' + escapeHtml(metaParts.join(" | ")) + "</span>" +
      '<div class="inline-actions">' +
      '<button type="button" class="chip-btn" data-open-media-preview="' + escapeHtml(item.note_id) + '">Open larger</button>' +
      '<button type="button" class="action-link" data-remove-attachment="' + escapeHtml(item.note_id) + '">Remove</button>' +
      "</div></div></div>";
    return;
  }

  if (item.doc_type === "pdf") {
    const pageLabel = item.page_count ? item.page_count + (item.page_count === 1 ? " page" : " pages") : "PDF document";
    const metaParts = [pageLabel, formatByteSize(item.bytes), item.est_tokens ? "~" + Number(item.est_tokens).toLocaleString() + " tok" : ""].filter(Boolean);
    dom.attachChipInspector.innerHTML =
      headHtml +
      '<div class="attach-pdf-meta">' +
      '<span class="attach-chip-kind mono">PDF</span>' +
      '<span class="section-sub mono">' + escapeHtml(metaParts.join(" | ")) + "</span></div>" +
      '<div class="inline-actions"><button type="button" class="action-link" data-remove-attachment="' + escapeHtml(item.note_id) + '">Remove</button></div>';
    return;
  }

  const editable = typeof item.content === "string" && item.source_type === "text";
  dom.attachChipInspector.innerHTML =
    headHtml +
    (editable
      ? '<form class="attach-inspector-form" data-save-attach-inspector="' + escapeHtml(item.note_id) + '">' +
        '<input type="text" class="text-control" name="title" value="' + escapeHtml(formatSafeToken(item.title || "")) + '" aria-label="Attachment title">' +
        '<textarea class="code-textarea" name="content" rows="4" aria-label="Attachment content">' + escapeHtml(item.content || "") + "</textarea>" +
        '<div class="inline-actions"><button type="submit" class="btn-primary btn-compact">Update attachment</button>' +
        '<button type="button" class="action-link" data-remove-attachment="' + escapeHtml(item.note_id) + '">Remove</button></div></form>'
      : '<div class="section-sub">' + escapeHtml(formatSafeToken(item.source_uri || item.path || "Workspace reference attached for this turn.")) + "</div>" +
        '<div class="inline-actions"><button type="button" class="action-link" data-remove-attachment="' + escapeHtml(item.note_id) + '">Remove</button></div>');
}

export function openAttachmentInFolioPreview(noteId) {
  const item = state.pendingAttachments.find((a) => a.note_id === String(noteId || ""));
  if (!item || item.doc_type !== "image") return;
  if (hooks.openMediaAttachmentPreview) hooks.openMediaAttachmentPreview(item);
}

export function toggleAttachmentInspector(noteId) {
  state.inspectedAttachId = state.inspectedAttachId === noteId ? null : String(noteId || "");
  renderComposerAttachments();
}

export function closeAttachmentInspector() {
  state.inspectedAttachId = null;
  renderComposerAttachments();
}

export async function saveAttachmentInspectorEdit(noteId, newTitle, newContent) {
  const idx = state.pendingAttachments.findIndex((a) => a.note_id === noteId);
  if (idx < 0) return;
  const cleaned = String(newContent || "").trim();
  if (!cleaned) { showError("Attachment content cannot be empty."); return; }
  clearError();
  try {
    const data = await apiJson("/api/memory/attach", {
      method: "POST",
      body: JSON.stringify({
        source_type: "text",
        title: String(newTitle || "").trim() || state.pendingAttachments[idx].title || "Note",
        content: cleaned,
        thread_id: state.activeThreadId || "main",
        node_id: state.viewTopic || "",
        pin_to_topic: true,
        ephemeral: Boolean(state.ephemeralMode),
      }),
    });
    const note = data && data.note;
    if (note && note.note_id) {
      state.pendingAttachments[idx] = {
        note_id: note.note_id,
        title: note.title || newTitle || note.note_id,
        source_type: "text",
        doc_type: "text",
        content: cleaned,
        bytes: cleaned.length,
        est_tokens: estimateTokens(cleaned),
      };
      state.inspectedAttachId = null;
      renderComposerAttachments();
      updateWhisperBar("Updated attachment");
    }
  } catch (err) {
    showError("Could not update attachment: " + err.message);
  }
}

export function renderLargePasteBar() {
  if (!dom.largePasteBar) return;
  const lp = state.pendingLargePaste;
  if (!lp || !lp.text || state.ephemeralMode) {
    dom.largePasteBar.hidden = true;
    dom.largePasteBar.innerHTML = "";
    return;
  }
  const tokLabel = "~" + estimateTokens(lp.text).toLocaleString() + " tok";
  dom.largePasteBar.hidden = false;
  dom.largePasteBar.innerHTML =
    '<div class="large-paste-info"><span>Large paste detected (' + lp.text.length.toLocaleString() + " chars, " + tokLabel + ").</span>" +
    '<div class="inline-actions">' +
    '<button type="button" class="chip-btn" data-large-paste-action="attach">Attach as note</button>' +
    '<button type="button" class="chip-btn" data-large-paste-action="inline">Keep inline</button>' +
    '<button type="button" class="action-link" data-large-paste-action="dismiss">Dismiss</button>' +
    "</div></div>";
}

export function promptLargePasteChoice(pastedText) {
  state.pendingLargePaste = { text: String(pastedText || "") };
  renderLargePasteBar();
}

export async function resolveLargePasteAction(action) {
  const lp = state.pendingLargePaste;
  state.pendingLargePaste = null;
  renderLargePasteBar();
  if (!lp || !lp.text || action === "dismiss") return;
  if (action === "inline") {
    if (dom.promptInput) {
      const el = dom.promptInput;
      const start = el.selectionStart || el.value.length;
      const end = el.selectionEnd || el.value.length;
      const next = el.value.slice(0, start) + lp.text + el.value.slice(end);
      if (hooks.setComposerDraft) hooks.setComposerDraft(next, { focus: true });
      else el.value = next;
    }
    return;
  }
  if (action === "attach") {
    if (state.ephemeralMode) {
      showError("Attachments are disabled while Off the record.");
      return;
    }
    clearError();
    try {
      const data = await apiJson("/api/memory/attach", {
        method: "POST",
        body: JSON.stringify({
          source_type: "text",
          title: "Pasted note (" + lp.text.length.toLocaleString() + " chars)",
          content: lp.text,
          thread_id: state.activeThreadId || "main",
          node_id: state.viewTopic || "",
          pin_to_topic: true,
          ephemeral: Boolean(state.ephemeralMode),
        }),
      });
      const note = data && data.note;
      if (note && note.note_id && !state.pendingAttachments.some((x) => x.note_id === note.note_id)) {
        state.pendingAttachments.push(hydrateAttachmentFromNote(note, {
          source_type: "text",
          content: lp.text,
          bytes: lp.text.length,
          est_tokens: estimateTokens(lp.text),
        }));
        renderComposerAttachments();
      }
      updateWhisperBar("Attached large paste as note");
    } catch (err) {
      showError("Could not attach pasted text: " + err.message);
    }
  }
}

let _atTimer = null;
let _atSeq = 0;

export function closeAtMentionMenu() {
  state.atMention = { open: false, items: [], selectedIdx: 0, startPos: -1, query: "" };
  if (dom.atMentionMenu) {
    dom.atMentionMenu.hidden = true;
    dom.atMentionMenu.innerHTML = "";
  }
}

export function renderAtMentionMenu() {
  if (!dom.atMentionMenu) return;
  const am = state.atMention;
  if (!am || !am.open || !am.items.length) {
    dom.atMentionMenu.hidden = true;
    dom.atMentionMenu.innerHTML = "";
    return;
  }
  dom.atMentionMenu.hidden = false;
  dom.atMentionMenu.innerHTML = am.items.map((relPath, idx) =>
    '<button type="button" class="at-mention-item mono" data-selected="' + String(idx === am.selectedIdx) +
    '" data-pick-at-mention="' + escapeHtml(relPath) + '">' + escapeHtml(formatSafeToken(relPath)) + "</button>"
  ).join("");
}

export function handleAtMentionInput(textareaEl) {
  if (!textareaEl || !dom.atMentionMenu) return;
  const caret = textareaEl.selectionStart || 0;
  const before = textareaEl.value.slice(0, caret);
  const match = before.match(/(?:^|\s)@([A-Za-z0-9._/-]{0,60})$/);
  if (!match) {
    if (state.atMention && state.atMention.open) closeAtMentionMenu();
    return;
  }
  const query = match[1] || "";
  const startPos = caret - query.length - 1;
  state.atMention.startPos = startPos;
  state.atMention.query = query;
  if (_atTimer) window.clearTimeout(_atTimer);
  const reqSeq = ++_atSeq;
  _atTimer = window.setTimeout(async () => {
    _atTimer = null;
    try {
      const data = await apiJson("/api/workspace/files?limit=12" + (query ? "&q=" + encodeURIComponent(query) : ""));
      if (reqSeq !== _atSeq) return;
      const files = Array.isArray(data && data.files) ? data.files : [];
      state.atMention = { open: files.length > 0, items: files, selectedIdx: 0, startPos, query };
      renderAtMentionMenu();
    } catch (_err) {
      closeAtMentionMenu();
    }
  }, 90);
}

export async function pickAtMentionFile(relPath) {
  const el = dom.promptInput;
  const am = state.atMention;
  if (el && am && am.startPos >= 0) {
    const caret = el.selectionStart || el.value.length;
    const next = el.value.slice(0, am.startPos) + "@" + relPath + " " + el.value.slice(caret);
    if (hooks.setComposerDraft) hooks.setComposerDraft(next, { focus: true });
    else el.value = next;
  }
  closeAtMentionMenu();
  if (!state.ephemeralMode && relPath) {
    try {
      const data = await apiJson("/api/memory/attach", {
        method: "POST",
        body: JSON.stringify({
          source_type: "file",
          path: relPath,
          thread_id: state.activeThreadId || "main",
          node_id: state.viewTopic || "",
          pin_to_topic: true,
          ephemeral: Boolean(state.ephemeralMode),
        }),
      });
      const note = data && data.note;
      if (note && note.note_id && !state.pendingAttachments.some((x) => x.note_id === note.note_id)) {
        state.pendingAttachments.push(hydrateAttachmentFromNote(note, {
          source_type: "file",
          title: note.title || relPath,
          path: relPath,
        }));
        renderComposerAttachments();
      }
    } catch (_err) {
      // Non-fatal: @path stays in prompt text even if attach fails
    }
  }
}

export function handleAtMentionKeydown(ev) {
  const am = state.atMention;
  if (!am || !am.open || !am.items.length) return false;
  if (ev.key === "ArrowDown") {
    ev.preventDefault();
    am.selectedIdx = (am.selectedIdx + 1) % am.items.length;
    renderAtMentionMenu();
    return true;
  }
  if (ev.key === "ArrowUp") {
    ev.preventDefault();
    am.selectedIdx = (am.selectedIdx - 1 + am.items.length) % am.items.length;
    renderAtMentionMenu();
    return true;
  }
  if (ev.key === "Enter" || ev.key === "Tab") {
    ev.preventDefault();
    const chosen = am.items[am.selectedIdx] || am.items[0];
    if (chosen) pickAtMentionFile(chosen);
    return true;
  }
  if (ev.key === "Escape") {
    ev.preventDefault();
    closeAtMentionMenu();
    return true;
  }
  return false;
}

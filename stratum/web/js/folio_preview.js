// Level 2: In-App Folio Artifact Preview Pane (P4 #268).
// Renders .md via renderMarkdown() (with Raw toggle & Copy), .txt/.json formatted,
// images inline, and .html inside a CSP-sandboxed iframe (+ optional Open in new tab).

import { SAFE_RASTER_MIMES, escapeHtml, formatSafeMultiline, formatSafeToken, renderMarkdown } from "./format.js";
import { buildAuthHeaders, dom, hooks, state } from "./store.js";

function fileExt(pathStr) {
  const s = String(pathStr || "").trim().toLowerCase();
  const idx = s.lastIndexOf(".");
  return idx > 0 ? s.slice(idx + 1) : "";
}

function revokeOwnedPreviewBlob(ps) {
  if (ps && ps.ownsBlobUrl && typeof ps.url === "string" && ps.url.startsWith("blob:")) {
    try { URL.revokeObjectURL(ps.url); } catch (_err) { /* ignore */ }
    ps.url = "";
    ps.ownsBlobUrl = false;
  }
}

function isSafeImagePreviewUrl(urlStr) {
  const s = String(urlStr || "");
  return s.startsWith("/api/preview/") || s.startsWith("blob:");
}

export function copyTextWithFeedback(rawText, btnEl, origLabel) {
  const fallback = origLabel || (btnEl ? btnEl.textContent : "Copy");
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
    if (btnEl) {
      btnEl.textContent = "Copy unavailable";
      window.setTimeout(() => { btnEl.textContent = fallback; }, 1400);
    }
    return;
  }
  navigator.clipboard.writeText(String(rawText || ""))
    .then(() => {
      if (!btnEl) return;
      btnEl.textContent = "Copied";
      window.setTimeout(() => { btnEl.textContent = fallback; }, 1200);
    })
    .catch(() => {
      if (!btnEl) return;
      btnEl.textContent = "Copy failed";
      window.setTimeout(() => { btnEl.textContent = fallback; }, 1400);
    });
}

export function renderPreviewPane() {
  if (!dom.previewPane || !state.folioOpen || state.folioMode !== "preview") return;
  const ps = state.previewState;
  if (!ps) {
    if (dom.folioTitle) dom.folioTitle.textContent = "Preview";
    if (dom.previewMeta) dom.previewMeta.innerHTML = "";
    if (dom.previewBody) dom.previewBody.innerHTML = '<div class="detail-item">Select an artifact preview to inspect it here.</div>';
    return;
  }

  const safePath = formatSafeToken(ps.path || "Artifact");
  const safeUrl = String(ps.url || "");
  if (dom.folioTitle) dom.folioTitle.textContent = safePath;

  const actions = [];
  if (ps.kind === "markdown" && !ps.loading && !ps.error) {
    actions.push('<button type="button" class="chip-btn" data-toggle-preview-raw="true">' + (ps.showRaw ? "Rendered" : "Raw") + "</button>");
  }
  if ((ps.kind === "markdown" || ps.kind === "text") && !ps.loading && !ps.error) {
    actions.push('<button type="button" class="action-link" data-copy-preview="true">Copy</button>');
  }
  if (ps.kind === "html" && safeUrl.startsWith("/api/preview/")) {
    actions.push('<a class="action-link preview-ext-link" href="' + escapeHtml(safeUrl) + '" target="_blank" rel="noopener noreferrer">Open in new tab</a>');
  }

  if (dom.previewMeta) {
    dom.previewMeta.innerHTML =
      '<span class="section-sub mono">' + escapeHtml(safePath) + '</span>' +
      '<div class="item-actions">' + actions.join("") + "</div>";
  }

  if (!dom.previewBody) return;
  if (ps.loading) {
    dom.previewBody.innerHTML = '<div class="detail-item">Loading preview...</div>';
    return;
  }
  if (ps.error) {
    dom.previewBody.innerHTML = '<div class="detail-item" data-severity="error">' + escapeHtml(formatSafeToken(ps.error)) + "</div>";
    return;
  }
  if (ps.kind === "image") {
    if (!isSafeImagePreviewUrl(safeUrl)) {
      dom.previewBody.innerHTML = '<div class="detail-item" data-severity="error">Unsupported image preview source.</div>';
      return;
    }
    dom.previewBody.innerHTML =
      '<div class="preview-image-wrap"><img class="preview-image" src="' + escapeHtml(safeUrl) + '" alt="' + escapeHtml(safePath) + '"></div>';
    return;
  }
  if (ps.kind === "html") {
    dom.previewBody.innerHTML =
      '<iframe class="preview-pane-frame" title="' + escapeHtml(safePath) + '" sandbox="allow-scripts" referrerpolicy="no-referrer" src="' + escapeHtml(safeUrl) + '"></iframe>';
    return;
  }
  if (ps.kind === "markdown" && !ps.showRaw) {
    dom.previewBody.innerHTML = '<div class="msg-body md-body preview-md-doc">' + renderMarkdown(ps.content || "") + "</div>";
    return;
  }
  let shown = String(ps.content || "");
  if (ps.ext === "json" && !ps.showRaw) {
    try { shown = JSON.stringify(JSON.parse(shown), null, 2); } catch (_err) { /* keep raw */ }
  }
  dom.previewBody.innerHTML = '<pre class="code-viewer mono preview-raw-code">' + escapeHtml(formatSafeMultiline(shown)) + "</pre>";
}

export async function openArtifactPreview(relPath, previewUrl) {
  const safeUrl = String(previewUrl || "");
  if (!safeUrl.startsWith("/api/preview/")) return;
  revokeOwnedPreviewBlob(state.previewState);
  const ext = fileExt(relPath);
  const kind = ext === "md" || ext === "markdown"
    ? "markdown"
    : ext === "html" || ext === "htm"
    ? "html"
    : /^(?:png|jpe?g|webp|gif|svg)$/.test(ext)
    ? "image"
    : "text";

  const ps = { path: String(relPath || "artifact"), url: safeUrl, ext, kind, showRaw: false, loading: kind === "markdown" || kind === "text", error: "", content: "", ownsBlobUrl: false };
  state.previewState = ps;
  hooks.openPreviewPane();

  if (kind === "image" || kind === "html") {
    renderPreviewPane();
    return;
  }
  try {
    const res = await fetch(safeUrl);
    if (!res.ok) throw new Error("Preview failed with HTTP " + res.status);
    const txt = await res.text();
    if (state.previewState !== ps) return;
    ps.loading = false;
    ps.content = txt;
    renderPreviewPane();
  } catch (err) {
    if (state.previewState !== ps) return;
    ps.loading = false;
    ps.error = (err && err.message) || "Could not load preview.";
    renderPreviewPane();
  }
}

export async function openMediaAttachmentPreview(item) {
  if (!item || item.doc_type !== "image" || !SAFE_RASTER_MIMES.has(item.mime_type || "")) return;
  revokeOwnedPreviewBlob(state.previewState);
  const label = String(item.title || item.note_id || "Attached image");
  const hasExistingBlob = typeof item.objectUrl === "string" && item.objectUrl.startsWith("blob:");
  const mediaUrl = String(item.media_url || "");
  if (!hasExistingBlob && !mediaUrl.startsWith("/api/artifacts/media/")) return;

  const ps = {
    path: label,
    url: hasExistingBlob ? item.objectUrl : "",
    ext: fileExt(label),
    kind: "image",
    showRaw: false,
    loading: !hasExistingBlob,
    error: "",
    content: "",
    ownsBlobUrl: false,
  };
  state.previewState = ps;
  hooks.openPreviewPane();
  if (hasExistingBlob) {
    renderPreviewPane();
    return;
  }
  try {
    const res = await fetch(mediaUrl, { method: "GET", headers: buildAuthHeaders({}, false) });
    if (!res.ok) throw new Error("Image preview failed with HTTP " + res.status);
    const ct = String(res.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (!SAFE_RASTER_MIMES.has(ct)) throw new Error("Unsupported image content type.");
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    if (state.previewState !== ps) {
      try { URL.revokeObjectURL(objUrl); } catch (_err) { /* ignore */ }
      return;
    }
    ps.loading = false;
    ps.url = objUrl;
    ps.ownsBlobUrl = true;
    renderPreviewPane();
  } catch (err) {
    if (state.previewState !== ps) return;
    ps.loading = false;
    ps.error = (err && err.message) || "Could not load image preview.";
    renderPreviewPane();
  }
}

export function clearPreviewState() {
  revokeOwnedPreviewBlob(state.previewState);
  state.previewState = null;
}

export function togglePreviewRaw() {
  if (!state.previewState || state.previewState.kind !== "markdown") return;
  state.previewState.showRaw = !state.previewState.showRaw;
  renderPreviewPane();
}

export function copyPreviewContent(btnEl) {
  if (!state.previewState || !state.previewState.content) return;
  copyTextWithFeedback(state.previewState.content, btnEl, "Copy");
}

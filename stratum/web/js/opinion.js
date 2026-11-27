// Level 2: Right-Folio Second Opinion & Parallel Multi-Lens Counterweights view (#opinion-pane).
// Supports single-lens isolated review and 1-click parallel opposing lenses with structured synthesis
// and existing `Fold findings back` integration. Zero new top-level chrome.

import { appendThoughtDelta, escapeHtml, formatMs, formatSafeToken, renderMarkdown } from "./format.js";
import {
  apiJson,
  buildAuthHeaders,
  clearError,
  dispatchDrawer,
  dom,
  getLensesList,
  handleAuthStatus,
  hooks,
  readSseResponse,
  showError,
  state,
  updateWhisperBar,
} from "./store.js";

function renderCounterweightsBody(op) {
  const lenses = Array.isArray(op.lenses) ? op.lenses : [];
  const rowsHtml = lenses.length
    ? '<div class="cw-lens-list" data-cw-lenses="true">' +
      lenses.map((l) => {
        const st = l.status || "pending";
        const dotKind = st === "completed" ? "done" : st === "error" ? "approval" : "running";
        const metaParts = [];
        if (st === "completed") {
          metaParts.push("done");
          if (typeof l.elapsedMs === "number" && l.elapsedMs > 0) metaParts.push(formatMs(l.elapsedMs));
          if (typeof l.toolCalls === "number" && l.toolCalls > 0) metaParts.push(l.toolCalls + " tools");
        } else if (st === "error") {
          metaParts.push("failed");
        } else if (st === "running") {
          metaParts.push("reviewing...");
        } else {
          metaParts.push("queued");
        }
        return (
          '<div class="cw-lens-row" data-cw-lens="' + escapeHtml(l.lensId) + '" data-status="' + escapeHtml(st) + '">' +
          '<span class="active-task-info"><span class="status-dot" data-dot="' + dotKind + '"></span>' +
          '<span>' + escapeHtml(formatSafeToken(l.label || l.lensId)) + "</span></span>" +
          '<span class="section-sub mono cw-lens-meta">' + escapeHtml(metaParts.join(" | ")) + "</span></div>"
        );
      }).join("") + "</div>"
    : "";

  const failedList = lenses.filter((l) => l.status === "error");
  const partialNotice = !op.error && failedList.length > 0 && op.replyText
    ? '<div class="cw-notice" data-severity="warning">' +
      escapeHtml(
        failedList.length + (failedList.length === 1 ? " lens" : " lenses") +
        " could not finish (" + failedList.map((f) => formatSafeToken(f.label || f.lensId)).join(", ") +
        "). Synthesis covers the remaining lenses."
      ) + "</div>"
    : "";

  let synthHtml;
  if (op.error) {
    synthHtml = '<div class="detail-item" data-severity="error">' + escapeHtml("Error: " + formatSafeToken(op.error)) + "</div>";
  } else if (op.replyText) {
    synthHtml = '<div class="msg-body md-body cw-synthesis">' + renderMarkdown(op.replyText) + "</div>";
  } else {
    const doneCount = lenses.filter((l) => l.status === "completed" || l.status === "error").length;
    const loadingCopy = op.phase === "synthesizing findings..."
      ? "Comparing findings across opposing lenses..."
      : "Running " + (lenses.length || 3) + " opposing lenses in parallel (" + doneCount + "/" + (lenses.length || 3) + " complete)...";
    synthHtml = '<p class="md-p">' + escapeHtml(loadingCopy) + "</p>";
  }

  const detailItems = lenses.filter((l) => (l.status === "completed" && l.replyText) || (l.status === "error" && l.error));
  const detailsHtml = detailItems.length
    ? '<div class="cw-lens-details">' +
      detailItems.map((l) => {
        const badge = l.status === "error" ? "failed" : (typeof l.elapsedMs === "number" && l.elapsedMs > 0 ? formatMs(l.elapsedMs) : "done");
        const inner = l.status === "error"
          ? '<p class="md-p">' + escapeHtml(formatSafeToken(l.error || "Lens failed to complete.")) + "</p>"
          : renderMarkdown(l.replyText || "");
        return (
          '<details class="thought-disclosure cw-lens-detail" data-cw-detail="' + escapeHtml(l.lensId) + '">' +
          '<summary>' + escapeHtml(formatSafeToken(l.label || l.lensId)) + ' <span class="section-sub mono">(' + escapeHtml(badge) + ")</span></summary>" +
          '<div class="thought-body md-body">' + inner + "</div></details>"
        );
      }).join("") + "</div>"
    : "";

  return rowsHtml + partialNotice + synthHtml + detailsHtml;
}

export function renderOpinionPane() {
  if (!dom.opinionPane || !state.folioOpen || state.folioMode !== "opinion") return;
  const op = state.opinionState;
  if (!op) {
    if (dom.folioTitle) dom.folioTitle.textContent = "Second Opinion";
    if (dom.opinionMeta) dom.opinionMeta.innerHTML = "";
    if (dom.opinionBody) dom.opinionBody.innerHTML = '<div class="detail-item">Pick a lens from any turn menu or Cmd+K.</div>';
    if (dom.opinionStats) dom.opinionStats.textContent = "";
    if (dom.btnFoldOpinionBack) dom.btnFoldOpinionBack.hidden = true;
    return;
  }

  const isCw = op.mode === "counterweights";
  if (dom.folioTitle) dom.folioTitle.textContent = formatSafeToken(op.lensLabel || (isCw ? "Counterweights" : "Second Opinion"));

  if (dom.opinionMeta) {
    const dot = '<span class="status-dot" data-dot="' + (op.running ? "running" : op.error ? "approval" : "done") + '"></span>';
    const failedCount = isCw ? (op.lenses || []).filter((l) => l.status === "error").length : 0;
    const doneLabel = isCw
      ? (failedCount > 0 ? "partial review complete (" + failedCount + " failed)" : "parallel review complete")
      : "review complete";
    const statusText = op.running
      ? escapeHtml(formatSafeToken(op.phase || "reviewing..."))
      : (op.error ? "error" : (op.folded ? "folded into topic" : doneLabel));
    const rightHtml = isCw
      ? '<span class="section-sub">Fresh eyes, parallel review</span>'
      : '<span class="inline-actions"><span class="section-sub">Fresh eyes, zero prior bias</span>' +
        '<button type="button" class="chip-btn" data-run-counterweights="true"' +
        (op.targetTurnId ? ' data-cw-turn="' + Number(op.targetTurnId) + '"' : "") +
        ' data-cw-node="' + escapeHtml(op.targetNodeId || state.viewTopic || "general") + '"' +
        (op.running ? " disabled" : "") + ' title="Run opposing lenses in parallel and compare findings">Run Counterweights</button></span>';
    dom.opinionMeta.innerHTML = '<span class="active-task-info">' + dot + "<span>" + statusText + "</span></span>" + rightHtml;
  }

  if (dom.opinionBody) {
    if (isCw) {
      dom.opinionBody.innerHTML = renderCounterweightsBody(op);
    } else {
      const thoughtHtml = op.thoughtText
        ? '<details class="thought-disclosure"><summary>Reasoning summary</summary><div class="thought-body md-body">' + renderMarkdown(op.thoughtText) + "</div></details>"
        : "";
      const bodyHtml = op.error
        ? '<p class="md-p">' + escapeHtml("Error: " + formatSafeToken(op.error)) + "</p>"
        : (op.replyText ? renderMarkdown(op.replyText) : '<p class="md-p">Reviewing draft...</p>');
      dom.opinionBody.innerHTML = thoughtHtml + '<div class="msg-body md-body">' + bodyHtml + "</div>";
    }
  }

  if (dom.opinionStats) {
    const parts = [];
    if (typeof op.costUsd === "number") parts.push("$" + op.costUsd.toFixed(4));
    if (typeof op.cacheHitPct === "number") parts.push("cache " + op.cacheHitPct.toFixed(0) + "%");
    if (typeof op.elapsedMs === "number" && op.elapsedMs > 0) parts.push(formatMs(op.elapsedMs));
    dom.opinionStats.textContent = parts.join(" | ");
  }
  if (dom.btnFoldOpinionBack) {
    dom.btnFoldOpinionBack.hidden = Boolean(op.running || op.error || !op.replyText || op.folded || !op.targetNodeId);
  }
}

let opinionRafId = null;
function scheduleOpinionRender() {
  if (opinionRafId !== null) return;
  opinionRafId = window.requestAnimationFrame(() => { opinionRafId = null; renderOpinionPane(); });
}

export async function runSecondOpinion(opts) {
  const lensId = opts && opts.lensId;
  if (!lensId) return;
  clearError();
  dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" });
  hooks.renderTimeline();

  const lensObj = getLensesList().find((l) => l.lens_id === lensId);
  const op = {
    mode: "single",
    running: true, phase: "reviewing...", threadId: state.activeThreadId || "main",
    lensId, lensLabel: (lensObj && lensObj.label) || lensId,
    targetTurnId: opts.turnId || null, targetNodeId: opts.nodeId || state.viewTopic || "general",
    thoughtText: "", replyText: "", costUsd: null, cacheHitPct: null, elapsedMs: null,
    lenses: [], folded: false, error: null,
  };
  state.opinionState = op;
  hooks.openOpinionPane();

  const payload = { thread_id: op.threadId, lens_id: lensId };
  if (opts.turnId) payload.turn_id = Number(opts.turnId);
  if (opts.nodeId) payload.node_id = opts.nodeId;
  if (opts.customQuestion) payload.custom_question = opts.customQuestion;
  try {
    const res = await fetch("/api/second-opinion", { method: "POST", headers: buildAuthHeaders({}, true), body: JSON.stringify(payload) });
    if (!res.ok || !res.body) {
      const errData = await res.json().catch(() => ({}));
      const errMsg = errData.error || "Second opinion failed with HTTP " + res.status;
      if (handleAuthStatus(res.status, errMsg)) return;
      throw new Error(errMsg);
    }
    await readSseResponse(res, (evName, data) => {
      if (state.opinionState !== op || !data || typeof data !== "object") return;
      if (evName === "second_opinion_started") {
        op.phase = "reviewing...";
        if (data.lens_label) op.lensLabel = data.lens_label;
        if (data.target_node_id) op.targetNodeId = data.target_node_id;
        if (data.target_turn_id) op.targetTurnId = data.target_turn_id;
        scheduleOpinionRender();
      } else if (evName === "thought_delta") {
        op.thoughtText = appendThoughtDelta(op.thoughtText, data.text);
        scheduleOpinionRender();
      } else if (evName === "text_delta") {
        op.phase = "writing findings...";
        op.replyText += data.text || "";
        scheduleOpinionRender();
      } else if (evName === "error") {
        op.error = data.message || "Second opinion failed.";
        op.running = false;
        renderOpinionPane();
      } else if (evName === "done") {
        op.running = false;
        if (data.reply_text) op.replyText = data.reply_text;
        if (data.lens_label) op.lensLabel = data.lens_label;
        if (data.target_node_id) op.targetNodeId = data.target_node_id;
        if (data.target_turn_id) op.targetTurnId = data.target_turn_id;
        if (typeof data.cost_usd === "number") op.costUsd = data.cost_usd;
        if (typeof data.cache_hit_pct === "number") op.cacheHitPct = data.cache_hit_pct;
        if (typeof data.elapsed_ms === "number") op.elapsedMs = data.elapsed_ms;
        if (data.timings && hooks.recordTimingEntry) hooks.recordTimingEntry(data.timings);
        renderOpinionPane();
      }
    });
  } catch (err) {
    if (state.opinionState === op) { op.running = false; op.error = err.message || "Second opinion failed."; renderOpinionPane(); }
  } finally {
    if (state.opinionState === op && op.running) { op.running = false; renderOpinionPane(); }
  }
}

function upsertCwLens(op, item) {
  if (!item || !item.lens_id) return null;
  let entry = op.lenses.find((l) => l.lensId === item.lens_id);
  if (!entry) {
    entry = {
      lensId: item.lens_id,
      label: item.label || item.lens_label || item.lens_id,
      status: "pending",
      replyText: "",
      error: "",
      costUsd: null,
      cacheHitPct: null,
      elapsedMs: null,
      toolCalls: 0,
    };
    op.lenses.push(entry);
  }
  if (item.label || item.lens_label) entry.label = item.label || item.lens_label;
  return entry;
}

export async function runCounterweights(opts) {
  const o = opts || {};
  clearError();
  dispatchDrawer({ type: "SET_TURN_MENU", kind: "none" });
  hooks.renderTimeline();

  const knownLenses = getLensesList();
  const chosenIds = Array.isArray(o.lensIds) && o.lensIds.length >= 2 ? o.lensIds.slice(0, 3) : knownLenses.slice(0, 3).map((l) => l.lens_id);
  const initialLenses = chosenIds.map((id) => {
    const found = knownLenses.find((l) => l.lens_id === id);
    return {
      lensId: id,
      label: (found && found.label) || id,
      status: "pending",
      replyText: "",
      error: "",
      costUsd: null,
      cacheHitPct: null,
      elapsedMs: null,
      toolCalls: 0,
    };
  });

  const op = {
    mode: "counterweights",
    running: true,
    phase: "starting parallel lenses...",
    threadId: state.activeThreadId || "main",
    lensId: "counterweights",
    lensLabel: "Counterweights (" + initialLenses.length + " lenses)",
    targetTurnId: o.turnId || null,
    targetNodeId: o.nodeId || state.viewTopic || "general",
    thoughtText: "",
    replyText: "",
    costUsd: null,
    cacheHitPct: null,
    elapsedMs: null,
    lenses: initialLenses,
    folded: false,
    error: null,
  };
  state.opinionState = op;
  hooks.openOpinionPane();

  const payload = { mode: "counterweights", thread_id: op.threadId };
  if (Array.isArray(o.lensIds) && o.lensIds.length >= 2) payload.lens_ids = o.lensIds.slice(0, 3);
  if (o.turnId) payload.turn_id = Number(o.turnId);
  if (o.nodeId) payload.node_id = o.nodeId;
  if (o.customQuestion) payload.custom_question = o.customQuestion;

  try {
    const res = await fetch("/api/second-opinion", { method: "POST", headers: buildAuthHeaders({}, true), body: JSON.stringify(payload) });
    if (!res.ok || !res.body) {
      const errData = await res.json().catch(() => ({}));
      const errMsg = errData.error || "Counterweights failed with HTTP " + res.status;
      if (handleAuthStatus(res.status, errMsg)) return;
      throw new Error(errMsg);
    }
    await readSseResponse(res, (evName, data) => {
      if (state.opinionState !== op || !data || typeof data !== "object") return;
      if (evName === "accepted") {
        op.phase = "running parallel lenses...";
        scheduleOpinionRender();
      } else if (evName === "counterweights_started") {
        if (data.target_node_id) op.targetNodeId = data.target_node_id;
        if (data.target_turn_id) op.targetTurnId = data.target_turn_id;
        if (Array.isArray(data.lenses) && data.lenses.length) {
          op.lenses = data.lenses.map((l) => ({
            lensId: l.lens_id,
            label: l.label || l.lens_id,
            status: "running",
            replyText: "",
            error: "",
            costUsd: null,
            cacheHitPct: null,
            elapsedMs: null,
            toolCalls: 0,
          }));
          op.lensLabel = "Counterweights (" + op.lenses.length + " lenses)";
        }
        op.phase = "running lenses (0/" + op.lenses.length + ")...";
        renderOpinionPane();
      } else if (evName === "counterweight_lens_started") {
        const entry = upsertCwLens(op, data);
        if (entry && entry.status === "pending") entry.status = "running";
        scheduleOpinionRender();
      } else if (evName === "counterweight_lens_completed") {
        const entry = upsertCwLens(op, data);
        if (entry) {
          entry.status = data.status === "error" ? "error" : "completed";
          entry.replyText = String(data.reply_text || "");
          entry.error = String(data.error || "");
          if (typeof data.cost_usd === "number") entry.costUsd = data.cost_usd;
          if (typeof data.cache_hit_pct === "number") entry.cacheHitPct = data.cache_hit_pct;
          if (typeof data.elapsed_ms === "number") entry.elapsedMs = data.elapsed_ms;
          if (typeof data.tool_calls === "number") entry.toolCalls = data.tool_calls;
        }
        const doneCount = op.lenses.filter((l) => l.status === "completed" || l.status === "error").length;
        op.phase = "running lenses (" + doneCount + "/" + op.lenses.length + ")...";
        renderOpinionPane();
      } else if (evName === "counterweights_synthesizing") {
        op.phase = "synthesizing findings...";
        renderOpinionPane();
      } else if (evName === "text_delta") {
        op.phase = "writing synthesis...";
        op.replyText += data.text || "";
        scheduleOpinionRender();
      } else if (evName === "error") {
        op.error = data.message || "Counterweights failed.";
        op.running = false;
        renderOpinionPane();
      } else if (evName === "done") {
        op.running = false;
        if (data.status === "error" && !op.error) op.error = data.error || data.message || "All lenses failed.";
        if (data.reply_text) op.replyText = data.reply_text;
        if (data.lens_label) op.lensLabel = data.lens_label;
        if (data.target_node_id) op.targetNodeId = data.target_node_id;
        if (data.target_turn_id) op.targetTurnId = data.target_turn_id;
        if (typeof data.cost_usd === "number") op.costUsd = data.cost_usd;
        if (typeof data.cache_hit_pct === "number") op.cacheHitPct = data.cache_hit_pct;
        if (typeof data.elapsed_ms === "number") op.elapsedMs = data.elapsed_ms;
        if (Array.isArray(data.lens_results)) {
          data.lens_results.forEach((lr) => {
            const entry = upsertCwLens(op, lr);
            if (!entry) return;
            entry.status = lr.status === "error" ? "error" : "completed";
            if (lr.reply_text) entry.replyText = lr.reply_text;
            if (lr.error) entry.error = lr.error;
            if (typeof lr.elapsed_ms === "number") entry.elapsedMs = lr.elapsed_ms;
            if (typeof lr.tool_calls === "number") entry.toolCalls = lr.tool_calls;
          });
        }
        if (Array.isArray(data.failed_lenses)) {
          data.failed_lenses.forEach((fl) => {
            const entry = upsertCwLens(op, fl);
            if (!entry) return;
            entry.status = "error";
            if (fl.error) entry.error = fl.error;
          });
        }
        renderOpinionPane();
      }
    });
  } catch (err) {
    if (state.opinionState === op) { op.running = false; op.error = err.message || "Counterweights failed."; renderOpinionPane(); }
  } finally {
    if (state.opinionState === op && op.running) { op.running = false; renderOpinionPane(); }
  }
}

export async function foldOpinionBack() {
  const op = state.opinionState;
  if (!op || !op.replyText || op.folded) return;
  clearError();
  try {
    const data = await apiJson("/api/second-opinion/fold-back", {
      method: "POST",
      body: JSON.stringify({
        thread_id: state.activeThreadId || "main",
        target_node_id: op.targetNodeId || state.viewTopic || "general",
        target_turn_id: op.targetTurnId || null,
        lens_label: op.lensLabel || op.lensId,
        findings_text: op.replyText,
      }),
    });
    op.folded = true;
    if (data.state) hooks.applyServerStateObject(data.state);
    renderOpinionPane();
    updateWhisperBar(op.mode === "counterweights" ? "Folded Counterweights synthesis into topic" : "Folded second opinion into topic");
  } catch (err) { showError("Could not fold findings back: " + err.message); }
}

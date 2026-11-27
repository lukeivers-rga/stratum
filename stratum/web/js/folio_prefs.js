// Level 2: Preferences Folio tab (Voice & Working Preferences) + Engine Internals (Timings, Usage, Core Prompt).
// Dead Demo 3 & Demo 4 benchmark cards have been cleanly pruned.

import { escapeHtml, formatMs, formatSafeToken, renderLintItemsHtml } from "./format.js";
import { apiJson, dom, hooks, state } from "./store.js";

export function renderVoiceEditor() {
  if (!dom.voicePresetList) return;
  const pdata = state.promptsData || (state.serverState && state.serverState.prompts) || null;
  if (!pdata || !Array.isArray(pdata.personas)) {
    dom.voicePresetList.innerHTML = '<div class="detail-item">Voice presets load when connected.</div>';
    return;
  }
  const activeSlug = pdata.active_persona || "chief_of_staff";
  const activeObj = pdata.personas.find((p) => p.slug === activeSlug) || pdata.personas[0] || null;
  if (dom.voiceActiveBadge && activeObj) dom.voiceActiveBadge.textContent = activeObj.name || activeObj.slug;

  dom.voicePresetList.innerHTML = pdata.personas.map((p) => {
    const isActive = p.slug === activeSlug;
    const customBadge = p.source === "override" ? '<span class="voice-preset-badge">Customized</span>' : "";
    return (
      '<button type="button" class="voice-preset-card" role="radio" aria-checked="' + String(isActive) + '" data-active="' + String(isActive) + '" data-select-persona="' + escapeHtml(p.slug) + '">' +
      '<div class="voice-preset-head"><span class="voice-preset-name">' + escapeHtml(p.name || p.slug) + "</span>" + customBadge + "</div>" +
      (p.summary ? '<span class="voice-preset-summary">' + escapeHtml(p.summary) + "</span>" : "") + "</button>"
    );
  }).join("");

  if (activeObj && dom.voiceEditorTextarea && !state.voiceDirty && typeof activeObj.content === "string") {
    dom.voiceEditorTextarea.value = activeObj.content;
  }
  if (dom.btnResetVoice) dom.btnResetVoice.hidden = !(activeObj && activeObj.source === "override");
  if (dom.voiceSaveStatus) dom.voiceSaveStatus.textContent = state.voiceSaveMsg || "";
  if (dom.voiceLintList) dom.voiceLintList.innerHTML = renderLintItemsHtml(state.voiceLintOverride || (activeObj && activeObj.lint) || null);
}

export function syncScopeSuggestions(extraScopes) {
  if (!dom.scopeSuggestionsList) return;
  const set = new Set(["global", "code", "ui", "architecture", "writing"]);
  (Array.isArray(extraScopes) ? extraScopes : []).forEach((s) => {
    const v = String(s || "").trim().toLowerCase();
    if (v) set.add(v);
  });
  const traits = (state.serverState && state.serverState.profile && state.serverState.profile.traits) || [];
  traits.forEach((t) => {
    const v = String((t && t.scope) || "").trim().toLowerCase();
    if (v) set.add(v);
  });
  dom.scopeSuggestionsList.innerHTML = Array.from(set)
    .map((sc) => '<option value="' + escapeHtml(sc) + '"></option>')
    .join("");
}

export function renderFolioPreferences() {
  if (hooks.renderConnectionSummary) hooks.renderConnectionSummary();
  renderVoiceEditor();
  syncScopeSuggestions(state.serverState && state.serverState.scopes);
  const s = state.serverState;
  if (!s || !s.profile) return;
  const prof = s.profile;
  dom.chkPauseLearning.checked = Boolean(prof.auto_learning_paused);
  const traits = prof.traits || [];
  dom.prefCountLabel.textContent = traits.length + " rules";
  const editingId = state.drawer && state.drawer.prefEditId ? String(state.drawer.prefEditId) : "";
  dom.folioPrefsList.innerHTML = traits.length
    ? traits.map((t) => {
        const tid = String(t.trait_id || "");
        const exp = t.days_until_expiry !== null && t.days_until_expiry !== undefined ? " | expires in " + t.days_until_expiry + "d" : "";
        const turns = (t.evidence_turn_ids || []).length ? " | turns " + t.evidence_turn_ids.join(",") : "";
        const isEditing = editingId === tid;
        const editFormHtml = isEditing
          ? '<form class="pref-edit-form" data-edit-pref-form="' + escapeHtml(tid) + '" autocomplete="off">' +
            '<input type="text" name="statement" class="text-control" value="' + escapeHtml(formatSafeToken(t.statement || "")) + '" aria-label="Edit preference statement">' +
            '<div class="inline-actions">' +
            '<input type="text" name="scope" class="text-control scope-input" list="scope-suggestions-list" value="' + escapeHtml(formatSafeToken(t.scope || "global")) + '" aria-label="Preference scope">' +
            '<button type="submit" class="btn-primary btn-compact">Save</button>' +
            '<button type="button" class="action-link" data-cancel-edit-pref="true">Cancel</button>' +
            "</div></form>"
          : "";
        return (
          '<li class="detail-item"><div class="memory-item-col"><div><strong>[' + escapeHtml(t.scope) + " &middot; " + escapeHtml(t.status) + "]</strong> " + escapeHtml(t.statement) + "</div>" +
          '<div class="section-sub mono">conf ' + Number(t.confidence || 0).toFixed(2) + exp + turns + "</div>" + editFormHtml + '</div><div class="item-actions">' +
          '<button type="button" class="action-link" data-open-edit-pref="' + escapeHtml(tid) + '">Edit</button>' +
          (t.status === "provisional" ? '<button type="button" class="action-link" data-pref-status="confirmed" data-pref-id="' + escapeHtml(tid) + '">Confirm</button>' : "") +
          (t.status !== "pinned" ? '<button type="button" class="action-link" data-pref-status="pinned" data-pref-id="' + escapeHtml(tid) + '">Pin</button>' : "") +
          '<button type="button" class="action-link" data-pref-delete="' + escapeHtml(tid) + '">Delete</button></div></li>'
        );
      }).join("")
    : '<li class="detail-item">No saved preferences yet. Preferences build quietly from corrections or you can add one above.</li>';
}

export function renderCorePromptEditor() {
  if (!dom.corePromptMeta) return;
  const core = state.promptsData && state.promptsData.core;
  if (!core) return;
  dom.corePromptMeta.textContent =
    (core.source || "default") + " | work ~" + Number(core.est_work_tokens || 0).toLocaleString() + " tok | fast ~" + Number(core.est_fast_tokens || 0) + " tok";
  if (dom.chkIncludeRefManual) dom.chkIncludeRefManual.checked = state.promptsData.include_reference_manual !== false;
  if (dom.coreEditorTextarea && !state.coreDirty && typeof core.content === "string") dom.coreEditorTextarea.value = core.content;
  if (dom.btnResetCore) dom.btnResetCore.hidden = core.source !== "override";
  if (dom.coreSaveStatus) dom.coreSaveStatus.textContent = state.coreSaveMsg || "";
  if (dom.coreLintList) dom.coreLintList.innerHTML = renderLintItemsHtml(state.coreLintOverride || core.lint || null);
}

export function renderTimingWaterfall() {
  if (!dom.timingHeaderMeta || !dom.timingKpiGrid || !dom.timingWaterfallRows) return;
  const list = state.timings || [];
  if (!list.length) {
    dom.timingHeaderMeta.textContent = "No turns yet";
    if (dom.timingTurnChips) dom.timingTurnChips.innerHTML = "";
    dom.timingKpiGrid.innerHTML = "";
    dom.timingWaterfallRows.innerHTML = '<div class="detail-item">Send a turn to inspect route, TTFT, LLM, tool, and review timings.</div>';
    return;
  }
  const idx = Math.min(Math.max(0, state.selectedTimingIdx), list.length - 1);
  const t = list[idx];
  const totalMs = Math.max(1, Number(t.total_ms || 0));
  const tier = t.execution_tier || (t.router_decision && t.router_decision.execution_tier) || "work";
  const modelName = t.model || (t.hops && t.hops[0] && t.hops[0].model) || "-";
  dom.timingHeaderMeta.textContent = tier + " | " + modelName + " | " + formatMs(t.total_ms);

  if (dom.timingTurnChips) {
    dom.timingTurnChips.innerHTML = list.slice(0, 8).map((entry, i) =>
      '<button type="button" class="timing-chip mono" data-active="' + String(i === idx) + '" data-timing-idx="' + i + '">' +
      escapeHtml("T" + (entry.turn_id || (list.length - i)) + " " + formatMs(entry.total_ms) + " " + (entry.execution_tier || "work")) + "</button>"
    ).join("");
  }

  const cachePct = typeof t.cache_hit_pct === "number" ? t.cache_hit_pct.toFixed(1) + "%" : "-";
  const costStr = typeof t.cost_usd === "number" ? "$" + Number(t.cost_usd).toFixed(4) : "$0.0000";
  dom.timingKpiGrid.innerHTML =
    '<div class="metric-cell"><span class="metric-label">Total / Route</span><span class="metric-val mono">' + formatMs(t.total_ms) + " / " + formatMs(t.route_ms) + "</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Tools / Review</span><span class="metric-val mono">' + formatMs(t.tool_ms) + " / " + formatMs(t.review_ms) + "</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Cache Hit</span><span class="metric-val mono" data-tone="safe">' + escapeHtml(cachePct) + "</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Turn Cost</span><span class="metric-val mono">' + escapeHtml(costStr) + "</span></div>";

  const rows = [];
  const routeMs = Number(t.route_ms || 0);
  const rd = t.router_decision || {};
  const routePct = Math.min(100, Math.max(2, Math.round((routeMs / totalMs) * 100)));
  const routeMeta = [rd.topic_action || "", rd.target_node_id ? "node=" + rd.target_node_id : "", rd.used_llm ? "llm-router" : "0-llm", rd.reason || ""].filter(Boolean).join(" | ");
  rows.push(
    '<div class="waterfall-row"><div class="waterfall-head"><span class="waterfall-label mono">Route (' + escapeHtml(tier) + ')</span><span class="waterfall-ms mono">' + formatMs(routeMs) + '</span></div>' +
    '<div class="waterfall-track"><span class="waterfall-bar" data-kind="route" style="width:' + routePct + '%"></span></div>' +
    (routeMeta ? '<div class="waterfall-meta mono">' + escapeHtml(routeMeta) + "</div>" : "") + "</div>"
  );

  (Array.isArray(t.hops) ? t.hops : []).forEach((h, hi) => {
    if (!h || typeof h !== "object") return;
    const ttft = Number(h.ttft_ms || 0);
    const llm = Number(h.llm_ms || 0);
    const ttftPct = ttft > 0 ? Math.min(100, Math.max(2, Math.round((ttft / totalMs) * 100))) : 0;
    const genPct = llm > 0 ? Math.min(100 - ttftPct, Math.max(2, Math.round((Math.max(0, llm - ttft) / totalMs) * 100))) : 0;
    const hopIn = Number(h.input_tokens || 0);
    const hopCached = Number(h.cached_tokens || 0);
    const meta = [h.model || modelName, "ttft " + formatMs(ttft), "cache " + hopCached.toLocaleString() + "/" + hopIn.toLocaleString() + " (" + (hopIn > 0 ? Math.round((hopCached / hopIn) * 100) : 0) + "%)", "thought " + Number(h.thought_tokens || 0).toLocaleString(), "out " + Number(h.output_tokens || 0).toLocaleString(), "$" + Number(h.cost_usd || 0).toFixed(4)].join(" | ");
    rows.push(
      '<div class="waterfall-row"><div class="waterfall-head"><span class="waterfall-label mono">LLM Hop #' + (h.hop || (hi + 1)) + '</span><span class="waterfall-ms mono">' + formatMs(llm) + "</span></div>" +
      '<div class="waterfall-track">' + (ttftPct > 0 ? '<span class="waterfall-bar" data-kind="ttft" style="width:' + ttftPct + '%"></span>' : "") + (genPct > 0 ? '<span class="waterfall-bar" data-kind="llm" style="width:' + genPct + '%"></span>' : "") + "</div>" +
      '<div class="waterfall-meta mono">' + escapeHtml(meta) + "</div></div>"
    );
  });

  (Array.isArray(t.tools) ? t.tools : []).forEach((tl) => {
    if (!tl || typeof tl !== "object") return;
    const ms = Number(tl.elapsed_ms || 0);
    rows.push(
      '<div class="waterfall-row"><div class="waterfall-head"><span class="waterfall-label mono">Tool: ' + escapeHtml(tl.name || "tool") + (tl.is_error ? " (error)" : "") + '</span><span class="waterfall-ms mono">' + formatMs(ms) + "</span></div>" +
      '<div class="waterfall-track"><span class="waterfall-bar" data-kind="' + (tl.is_error ? "error" : "tool") + '" style="width:' + Math.min(100, Math.max(2, Math.round((ms / totalMs) * 100))) + '%"></span></div></div>'
    );
  });

  const revMs = Number(t.review_ms || 0);
  if (revMs > 0) {
    rows.push(
      '<div class="waterfall-row"><div class="waterfall-head"><span class="waterfall-label mono">Recipient Check</span><span class="waterfall-ms mono">' + formatMs(revMs) + "</span></div>" +
      '<div class="waterfall-track"><span class="waterfall-bar" data-kind="review" style="width:' + Math.min(100, Math.max(2, Math.round((revMs / totalMs) * 100))) + '%"></span></div></div>'
    );
  }
  dom.timingWaterfallRows.innerHTML = rows.join("");
}

export function renderUsageHistory() {
  if (!dom.usageSummaryMeta || !dom.usageKpiGrid || !dom.usageBreakdownList) return;
  const u = state.usageData;
  if (!u) {
    dom.usageSummaryMeta.textContent = state.usageLoading ? "Loading..." : "No usage yet";
    dom.usageKpiGrid.innerHTML = "";
    dom.usageBreakdownList.innerHTML = '<li class="detail-item">Usage and cache history loads when Engine Internals is open.</li>';
    return;
  }
  const cachePct = Number(u.overall_cache_hit_pct || 0);
  dom.usageSummaryMeta.textContent = Number(u.total_entries || 0) + " calls | " + cachePct.toFixed(1) + "% cached";
  dom.usageKpiGrid.innerHTML =
    '<div class="metric-cell"><span class="metric-label">Total Spend</span><span class="metric-val mono">$' + Number(u.total_spent_usd || 0).toFixed(4) + "</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Overall Cache Hit</span><span class="metric-val mono" data-tone="safe">' + cachePct.toFixed(1) + "%</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Input Tokens</span><span class="metric-val mono">' + Number(u.total_input_tokens || 0).toLocaleString() + "</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Cached Tokens</span><span class="metric-val mono">' + Number(u.total_cached_tokens || 0).toLocaleString() + "</span></div>";

  const rows = [];
  (Array.isArray(u.by_provider) ? u.by_provider : []).forEach((p) => {
    rows.push('<li class="detail-item"><span><strong>' + escapeHtml(formatSafeToken(p.label || p.provider || "provider")) + '</strong> <span class="section-sub mono">(' + Number(p.calls || 0) + ' calls)</span></span><span class="mono">$' + Number(p.spent_usd || 0).toFixed(4) + " | " + Number(p.cache_hit_pct || 0).toFixed(0) + "% cache</span></li>");
  });
  (Array.isArray(u.by_model) ? u.by_model : []).slice(0, 6).forEach((m) => {
    rows.push('<li class="detail-item"><span class="mono">' + escapeHtml(formatSafeToken(m.model || "model")) + '</span><span class="section-sub mono">' + Number(m.calls || 0) + "x | $" + Number(m.spent_usd || 0).toFixed(4) + " | " + Number(m.cache_hit_pct || 0).toFixed(0) + "%</span></li>");
  });
  (Array.isArray(u.by_tier) ? u.by_tier : []).forEach((t) => {
    rows.push('<li class="detail-item"><span>Tier: <strong class="mono">' + escapeHtml(formatSafeToken(t.tier || "work")) + "</strong> (" + Number(t.turns || 0) + ' turns)</span><span class="section-sub mono">' + formatMs(t.avg_wall_ms || 0) + " avg | " + Number(t.cache_hit_pct || 0).toFixed(0) + "%</span></li>");
  });
  (Array.isArray(u.daily) ? u.daily : []).slice(-5).reverse().forEach((d) => {
    rows.push('<li class="detail-item"><span class="mono">' + escapeHtml(formatSafeToken(d.date || "")) + '</span><span class="section-sub mono">' + Number(d.calls || 0) + " calls | $" + Number(d.spent_usd || 0).toFixed(4) + " | " + Number(d.cache_hit_pct || 0).toFixed(0) + "%</span></li>");
  });
  dom.usageBreakdownList.innerHTML = rows.length ? rows.join("") : '<li class="detail-item">No recorded turns yet.</li>';
}

export function renderEngineInternals() {
  dom.internalsDrawer.hidden = !state.showInternals;
  if (!state.showInternals || !state.serverState) return;
  const s = state.serverState;
  const stack = s.stack || {};
  const budget = s.budget || {};
  const lt = s.last_turn_metrics || {};
  dom.packSelect.innerHTML = (s.packs || [])
    .map((p) => '<option value="' + escapeHtml(p.slug) + '"' + (p.slug === stack.pack_slug ? " selected" : "") + ">" + escapeHtml(p.slug) + "</option>")
    .join("");
  const realPrefix = Number(stack.est_real_prefix_tokens || stack.est_total_prefix_tokens || 0);
  const cacheFloorMet = stack.cache_floor_met !== undefined ? Boolean(stack.cache_floor_met) : realPrefix >= 6400;
  const estSmallT2 = Number(stack.est_cached_on_small_turn2 || Math.max(0, realPrefix - 2049));
  dom.stackKpiGrid.innerHTML =
    '<div class="metric-cell"><span class="metric-label">Real Prefix</span><span class="metric-val mono">' + realPrefix.toLocaleString() + " tok</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Cache Floor (6.4K)</span><span class="metric-val mono" data-tone="' + (cacheFloorMet ? "safe" : "warn") + '">' + (cacheFloorMet ? "met" : "below") + " (" + estSmallT2.toLocaleString() + " T2)</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Active Persona</span><span class="metric-val mono">' + escapeHtml(stack.active_persona || (s.prompts && s.prompts.active_persona) || "chief_of_staff") + "</span></div>" +
    '<div class="metric-cell"><span class="metric-label">Last Cache Hit</span><span class="metric-val mono" data-tone="safe">' + (typeof lt.cache_hit_pct === "number" ? lt.cache_hit_pct.toFixed(1) + "%" : "ready") + "</span></div>";

  dom.budgetLedgerFile.textContent = budget.ledger_path || "budget_ledger.json";
  const spent = Number(budget.total_spent_usd || 0);
  const cap = Math.max(0.01, Number(budget.global_cap_usd || 20));
  dom.budgetBarFill.style.width = Math.min(100, Math.round((spent / cap) * 100)) + "%";
  dom.budgetStatsRow.innerHTML = "<span>Spent $" + spent.toFixed(4) + " / $" + cap.toFixed(2) + "</span><span>Left $" + Number(budget.remaining_global_usd || 0).toFixed(4) + "</span>";
  dom.folioBridgeViewer.textContent = s.bridge_markdown || "";
  dom.zoneAViewer.textContent = stack.zone_a || "";

  renderTimingWaterfall();
  renderUsageHistory();
  renderCorePromptEditor();
}

export function patchPromptsIntoServerState(data) {
  if (!data || !state.serverState) return;
  if (state.serverState.stack) {
    if (data.active_persona) state.serverState.stack.active_persona = data.active_persona;
    if (typeof data.cache_floor_met === "boolean") state.serverState.stack.cache_floor_met = data.cache_floor_met;
    if (typeof data.est_real_prefix_tokens === "number") state.serverState.stack.est_real_prefix_tokens = data.est_real_prefix_tokens;
    if (typeof data.est_cached_on_small_turn2 === "number") state.serverState.stack.est_cached_on_small_turn2 = data.est_cached_on_small_turn2;
  }
  if (state.serverState.prompts && data.active_persona) state.serverState.prompts.active_persona = data.active_persona;
  if (state.serverState.onboarding && data.active_persona) state.serverState.onboarding.active_persona = data.active_persona;
  if (state.showInternals && state.folioOpen && state.folioMode === "inspect" && state.folioTab === "tools") renderEngineInternals();
}

export function mergeTimingsList(entries) {
  if (!Array.isArray(entries) || !entries.length) return;
  state.timings = entries.filter(Boolean).slice().reverse();
  if (state.selectedTimingIdx >= state.timings.length) state.selectedTimingIdx = 0;
}

export function recordTimingEntry(entry) {
  if (!entry || typeof entry !== "object") return;
  const key = (entry.run_id || "") + ":" + (entry.turn_id || "");
  const idx = state.timings.findIndex((x) => ((x.run_id || "") + ":" + (x.turn_id || "")) === key && key !== ":");
  if (idx !== -1) state.timings[idx] = entry;
  else {
    state.timings.unshift(entry);
    if (state.timings.length > 50) state.timings.length = 50;
    state.selectedTimingIdx = 0;
  }
  if (state.showInternals) renderTimingWaterfall();
}

export async function loadPrompts() {
  if (state.promptsLoading) return;
  state.promptsLoading = true;
  try {
    state.promptsData = await apiJson("/api/prompts");
    if (state.folioOpen && state.folioTab === "preferences") renderVoiceEditor();
    if (state.folioOpen && state.folioTab === "tools" && state.showInternals) renderCorePromptEditor();
  } catch (_err) {
    if (state.folioOpen && state.folioTab === "preferences") renderVoiceEditor();
  } finally { state.promptsLoading = false; }
}

export async function loadTimings() {
  try {
    const data = await apiJson("/api/timings?limit=50");
    if (Array.isArray(data.entries)) mergeTimingsList(data.entries);
    else if (data.latest) recordTimingEntry(data.latest);
    if (state.showInternals) renderTimingWaterfall();
  } catch (_err) { /* Optional endpoint */ }
}

export async function loadUsage() {
  if (state.usageLoading) return;
  state.usageLoading = true;
  try {
    state.usageData = await apiJson("/api/usage");
    if (state.showInternals) renderUsageHistory();
  } catch (_err) {
    if (state.showInternals) renderUsageHistory();
  } finally { state.usageLoading = false; }
}

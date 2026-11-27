// Level 2: Tools Folio tab (MCP apps, Permissions/Folders, Skills, Terrain/Code/UI audits).
// Second Opinion & Counterweights views live in `opinion.js`.

import {
  UI_PREVIEW_CSP,
  buildSandboxedSrcdoc,
  escapeHtml,
  formatSafeToken,
} from "./format.js";
import {
  apiJson,
  clearError,
  dom,
  hooks,
  setInlineFormError,
  showError,
  state,
} from "./store.js";

function formatPolicyPresetLabel(slug) {
  if (slug === "read_only") return "Read-Only";
  if (slug === "ask_all") return "Ask Every Action";
  return "Smart Guard";
}

export function renderPermissionsAndFolders(s) {
  const ws = s && s.workspace && typeof s.workspace === "object" ? s.workspace : {};
  const pol = s && s.policy && typeof s.policy === "object" ? s.policy : null;

  if (dom.sandboxModeBadge) {
    dom.sandboxModeBadge.dataset.mode = String((pol && pol.sandbox_mode) || ws.sandbox_mode || "app_only");
    dom.sandboxModeBadge.textContent = formatSafeToken(String((pol && pol.sandbox_label) || ws.sandbox_label || "App-layer jail"));
  }
  const effPreset = String((pol && pol.preset) || "smart_guard");
  const globalPreset = String((pol && pol.global_preset) || effPreset);
  if (dom.policyPresetGroup) {
    dom.policyPresetGroup.querySelectorAll("[data-policy-preset]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.getAttribute("data-policy-preset") === globalPreset));
    });
  }
  if (dom.policyNarrowedNote) {
    if (pol && pol.global_preset && pol.global_preset !== effPreset) {
      dom.policyNarrowedNote.textContent = "Global: " + formatPolicyPresetLabel(globalPreset) + " | Project narrows this workspace to " + formatPolicyPresetLabel(effPreset) + ".";
      dom.policyNarrowedNote.hidden = false;
    } else {
      dom.policyNarrowedNote.textContent = "";
      dom.policyNarrowedNote.hidden = true;
    }
  }

  const mounts = Array.isArray(ws.extra_mounts) ? ws.extra_mounts : [];
  if (dom.folioMountsCount) dom.folioMountsCount.textContent = mounts.length + " mounted";
  if (dom.folioMountsList) {
    dom.folioMountsList.innerHTML = mounts.length
      ? mounts.map((m) => {
          const mode = m.mode === "rw" ? "rw" : "ro";
          const dpath = formatSafeToken(m.display_path || "");
          return (
            '<li class="detail-item"><div><div class="rule-badges"><strong>' + escapeHtml(formatSafeToken(m.alias || "mount")) +
            '</strong><span class="mount-mode-badge mono" data-mode="' + mode + '">' + (mode === "rw" ? "Read-write" : "Read-only") + "</span></div>" +
            (dpath ? '<div class="section-sub mono">' + escapeHtml(dpath) + "</div>" : "") +
            '</div><button type="button" class="action-link" data-remove-mount="' + escapeHtml(m.alias || "") + '">Remove</button></li>'
          );
        }).join("")
      : '<li class="detail-item">Only the active workspace is accessible.</li>';
  }

  const rules = pol && Array.isArray(pol.rules)
    ? pol.rules
    : (s.permissions || []).map((p) => ({ id: "session:allow:" + p, source: "session", effect: "allow", pattern: p, label: p, revocable: true }));
  if (dom.folioPermissionsList) {
    dom.folioPermissionsList.innerHTML = rules.length
      ? rules.map((r) => {
          const rawSrc = String(r.source || "session");
          const safeSrc = rawSrc === "floor" || rawSrc === "global" || rawSrc === "project" ? rawSrc : "session";
          const srcLabel = safeSrc === "floor" ? "Floor" : safeSrc === "global" ? "Global" : safeSrc === "project" ? "Project" : "Session";
          const revokeBtn = r.revocable
            ? (r.id && pol
                ? '<button type="button" class="action-link" data-remove-policy-rule="' + escapeHtml(r.id) + '">Remove</button>'
                : '<button type="button" class="action-link" data-revoke-perm="' + escapeHtml(r.pattern || "") + '">Revoke</button>')
            : "";
          return (
            '<li class="detail-item"><div><div class="rule-badges"><span class="rule-source-badge mono" data-source="' + safeSrc + '">' + srcLabel +
            '</span><span class="section-sub mono">' + (String(r.effect || "allow") === "deny" ? "Deny" : "Allow") + '</span></div>' +
            '<div class="mono">' + escapeHtml(formatSafeToken(r.label || r.pattern || "")) + "</div></div>" + revokeBtn + "</li>"
          );
        }).join("")
      : '<li class="detail-item">No custom rules yet.</li>';
  }
}

export async function setGlobalPolicyPreset(preset) {
  if (!preset || state.policyBusy) return;
  clearError();
  const prev = state.serverState && state.serverState.policy ? (state.serverState.policy.global_preset || state.serverState.policy.preset || "smart_guard") : "smart_guard";
  if (state.serverState && state.serverState.policy) {
    state.serverState.policy.global_preset = preset;
    renderPermissionsAndFolders(state.serverState);
  }
  state.policyBusy = true;
  try {
    const data = await apiJson("/api/permissions", { method: "POST", body: JSON.stringify({ action: "set_preset", preset }) });
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else if (data && data.policy && state.serverState) { state.serverState.policy = data.policy; renderPermissionsAndFolders(state.serverState); }
  } catch (err) {
    if (state.serverState && state.serverState.policy) { state.serverState.policy.global_preset = prev; renderPermissionsAndFolders(state.serverState); }
    showError("Could not update safety preset: " + err.message);
  } finally { state.policyBusy = false; }
}

export async function addExtraMount(pathVal, modeVal, aliasVal) {
  const cleanedPath = String(pathVal || "").trim();
  if (!cleanedPath) { setInlineFormError(dom.mountFormError, "Enter a folder path to mount."); if (dom.mountPathInput) dom.mountPathInput.focus(); return; }
  setInlineFormError(dom.mountFormError, "");
  if (dom.btnAddMount) dom.btnAddMount.disabled = true;
  try {
    const data = await apiJson("/api/workspaces/mounts", {
      method: "POST",
      body: JSON.stringify({ action: "add", path: cleanedPath, mode: modeVal === "rw" ? "rw" : "ro", alias: String(aliasVal || "").trim() }),
    });
    if (dom.mountPathInput) dom.mountPathInput.value = "";
    if (dom.mountAliasInput) dom.mountAliasInput.value = "";
    if (dom.mountModeSelect) dom.mountModeSelect.value = "ro";
    if (dom.addMountDetails) dom.addMountDetails.open = false;
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
  } catch (err) { setInlineFormError(dom.mountFormError, (err && err.message) || "Could not add folder."); }
  finally { if (dom.btnAddMount) dom.btnAddMount.disabled = false; }
}

export async function removeExtraMount(alias) {
  if (!alias) return;
  clearError();
  try {
    const data = await apiJson("/api/workspaces/mounts", { method: "POST", body: JSON.stringify({ action: "remove", alias }) });
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
  } catch (err) { showError("Could not remove folder: " + err.message); }
}

export async function addGlobalRule(effectVal, patternVal) {
  const cleaned = String(patternVal || "").trim();
  if (!cleaned) { setInlineFormError(dom.ruleFormError, "Enter a command pattern (e.g. git push *)."); if (dom.rulePatternInput) dom.rulePatternInput.focus(); return; }
  setInlineFormError(dom.ruleFormError, "");
  if (dom.btnAddRule) dom.btnAddRule.disabled = true;
  try {
    const data = await apiJson("/api/permissions", {
      method: "POST",
      body: JSON.stringify({ action: "add_rule", effect: effectVal === "allow" ? "allow" : "deny", pattern: cleaned }),
    });
    if (dom.rulePatternInput) dom.rulePatternInput.value = "";
    if (dom.addRuleDetails) dom.addRuleDetails.open = false;
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
  } catch (err) { setInlineFormError(dom.ruleFormError, (err && err.message) || "Could not add rule."); }
  finally { if (dom.btnAddRule) dom.btnAddRule.disabled = false; }
}

export async function removePolicyRule(ruleId) {
  if (!ruleId) return;
  clearError();
  try {
    const data = await apiJson("/api/permissions", { method: "POST", body: JSON.stringify({ action: "remove_rule", rule_id: ruleId }) });
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
  } catch (err) { showError("Could not remove rule: " + err.message); }
}

export function renderMcpAppPanel() {
  if (!dom.mcpAppSection || !dom.mcpAppFrame) return;
  if (!state.mcpAppVisible || !state.mcpApps.length) {
    dom.mcpAppSection.hidden = true;
    if (state.lastMcpFrameKey) { dom.mcpAppFrame.srcdoc = ""; state.lastMcpFrameKey = ""; }
    if (dom.mcpAppMsgBar) dom.mcpAppMsgBar.hidden = true;
    return;
  }
  const app = state.mcpApps[state.activeMcpAppIdx] || state.mcpApps[state.mcpApps.length - 1];
  const resources = Array.isArray(app.resources) ? app.resources : [];
  const res = resources[state.activeMcpResourceIdx] || resources[0] || { uri: "ui://inline", html: "", mimeType: "text/html" };
  const serverName = app.server || res.server || "external tool";

  dom.mcpAppSection.hidden = false;
  if (dom.mcpAppOriginTitle) dom.mcpAppOriginTitle.textContent = "External app output from " + serverName + " - sandboxed";
  if (dom.mcpAppOriginBar) {
    dom.mcpAppOriginBar.textContent = "Source: " + serverName + (app.tool ? " (" + app.tool + ")" : "") + " | Resource: " + (res.uri || "ui://inline") + " | Isolated frame (no workspace access)";
  }
  if (dom.mcpAppResourceTabs) {
    dom.mcpAppResourceTabs.hidden = resources.length <= 1;
    dom.mcpAppResourceTabs.innerHTML = resources.length > 1
      ? resources.map((r, i) => '<button type="button" class="timing-chip mono" data-active="' + String(i === state.activeMcpResourceIdx) + '" data-mcp-res-idx="' + i + '">' + escapeHtml(r.uri || ("view-" + (i + 1))) + "</button>").join("")
      : "";
  }
  dom.mcpAppFrame.setAttribute("sandbox", "allow-scripts");
  dom.mcpAppFrame.setAttribute("referrerpolicy", "no-referrer");
  const frameKey = state.activeMcpAppIdx + ":" + state.activeMcpResourceIdx + ":" + String(res.html || "").length;
  if (state.lastMcpFrameKey !== frameKey) {
    dom.mcpAppFrame.srcdoc = buildSandboxedSrcdoc(res.html || "");
    state.lastMcpFrameKey = frameKey;
  }
  if (dom.mcpAppMsgBar && dom.mcpAppMsgPreview) {
    if (state.pendingMcpAppMessage && state.pendingMcpAppMessage.text) {
      dom.mcpAppMsgBar.hidden = false;
      dom.mcpAppMsgPreview.textContent = "External app (" + formatSafeToken(state.pendingMcpAppMessage.server) + ") wants to send: " + formatSafeToken(state.pendingMcpAppMessage.text).slice(0, 120);
    } else {
      dom.mcpAppMsgBar.hidden = true;
    }
  }
}

export function renderFolioTools() {
  renderMcpAppPanel();
  const s = state.serverState;
  if (!s) return;

  const mcpServers = (s.mcp && s.mcp.servers) || [];
  if (dom.folioMcpList) {
    dom.folioMcpList.innerHTML = mcpServers.length
      ? mcpServers.map((srv) => {
          const proto = srv.protocol_mode === "legacy" ? "legacy (" + srv.protocol_version + ")" : (srv.protocol_version || "2026-07-28");
          const errNote = srv.last_error ? '<div class="section-sub">' + escapeHtml(srv.last_error.slice(0, 120)) + "</div>" : "";
          return (
            '<li class="detail-item"><div><div><strong>' + escapeHtml(srv.name) + '</strong> <span class="section-sub mono">(' + escapeHtml(srv.status || "idle") + ")</span></div>" +
            '<div class="section-sub mono">' + escapeHtml(srv.transport) + " | " + escapeHtml(proto) + " | " + Number(srv.cached_tool_count || 0) + " tools</div>" + errNote + "</div></li>"
          );
        }).join("")
      : '<li class="detail-item">No external connections configured. Add connections in your user config directory or pass --mcp-config.</li>';
  }
  renderPermissionsAndFolders(s);
  if (hooks.renderGitChanges) hooks.renderGitChanges();

  const skills = s.skills || [];
  const lint = s.skills_lint || { passed: true, errors: [] };
  dom.skillsLintBadge.textContent = skills.length + " skills | " + (lint.passed ? "valid" : lint.errors.length + " issues");
  dom.folioSkillsList.innerHTML = skills.length
    ? skills.map((sk) => {
        const st = sk.stats || {};
        return '<li class="detail-item"><div><strong>' + escapeHtml(sk.title) + '</strong><div class="section-sub mono">' + escapeHtml(sk.slug) + " | gate: " + escapeHtml((sk.mechanical_gate && sk.mechanical_gate.kind) || "check") + " | runs: " + (st.use_count || 0) + " (pass " + (st.pass_count || 0) + ")</div></div></li>";
      }).join("")
    : '<li class="detail-item">No skills loaded.</li>';

  if (state.codeAuditResult) {
    const r = state.codeAuditResult.report;
    dom.codeAuditBadge.textContent = (r.passed ? "PASS " : "FAIL ") + r.arch_score + "/100";
    dom.codeAuditKpis.innerHTML =
      '<div class="metric-cell"><span class="metric-label">Score</span><span class="metric-val mono" data-tone="' + (r.passed ? "safe" : "danger") + '">' + r.arch_score + "/100</span></div>" +
      '<div class="metric-cell"><span class="metric-label">Files</span><span class="metric-val mono">' + r.files_scanned + "</span></div>";
    dom.codeAuditViolations.innerHTML = r.violations.length
      ? r.violations.map((v) => '<li class="detail-item" data-severity="' + escapeHtml(v.severity) + '"><span><strong class="mono">' + escapeHtml(v.location) + "</strong>: " + escapeHtml(v.message) + "</span></li>").join("")
      : '<li class="detail-item" data-severity="ok">Zero structural issues across ' + r.files_scanned + " files.</li>";
  }
  if (state.terrainResult) {
    const r = state.terrainResult.report;
    dom.terrainKpis.innerHTML =
      '<div class="metric-cell"><span class="metric-label">Files</span><span class="metric-val mono">' + r.total_files + "</span></div>" +
      '<div class="metric-cell"><span class="metric-label">Scan Time</span><span class="metric-val mono">' + r.elapsed_ms + "ms</span></div>";
    dom.terrainMarkdownViewer.hidden = false;
    dom.terrainMarkdownViewer.textContent = state.terrainResult.markdown || "";
  }
  if (s.taste) {
    const rows = [];
    ((s.taste.attractors && s.taste.attractors.checks) || []).forEach((c) => {
      rows.push('<li class="detail-item"><span>Keep: ' + escapeHtml(c.description) + '</span><button type="button" class="action-link" data-remove-attractor="' + escapeHtml(c.token_id) + '">Remove</button></li>');
    });
    (s.taste.repellors || []).forEach((r) => {
      rows.push('<li class="detail-item"><span>Avoid: ' + escapeHtml(r.barrier) + '</span><button type="button" class="action-link" data-remove-repellor="' + escapeHtml(r.rule_id) + '">Remove</button></li>');
    });
    dom.tasteRulesList.innerHTML = rows.length ? rows.join("") : '<li class="detail-item">Default style checks active.</li>';
  }
  if (state.uiAuditResult) {
    const r = state.uiAuditResult.report;
    dom.uiAuditScoreBadge.textContent = (r.passed ? "PASS " : "FAIL ") + r.ui_gate_score + "/100";
    dom.uiAuditViolations.innerHTML = r.violations.length
      ? r.violations.map((v) => '<li class="detail-item" data-severity="' + escapeHtml(v.severity) + '"><span>' + escapeHtml(v.message) + "</span></li>").join("")
      : '<li class="detail-item" data-severity="ok">Style check passed 100/100 with zero issues.</li>';
  }
  if (hooks.renderEngineInternals) hooks.renderEngineInternals();
}

export async function runTerrain(targetPath) {
  clearError();
  const pathVal = targetPath || dom.terrainPathInput.value.trim() || ".";
  dom.terrainPathInput.value = pathVal;
  try {
    state.terrainResult = await apiJson("/api/terrain", { method: "POST", body: JSON.stringify({ path: pathVal }) });
    hooks.openFolio("tools");
    renderFolioTools();
  } catch (err) { showError("Project map scan failed: " + err.message); }
}

export async function runAuditCode(targetPath) {
  clearError();
  const pathVal = targetPath || dom.terrainPathInput.value.trim() || "stratum";
  try {
    state.codeAuditResult = await apiJson("/api/audit-code", { method: "POST", body: JSON.stringify({ path: pathVal }) });
    hooks.openFolio("tools");
    renderFolioTools();
  } catch (err) { showError("Code check failed: " + err.message); }
}

export async function runUiAudit() {
  clearError();
  const html = dom.uiHtmlEditor.value;
  if (!html.trim()) { showError("Paste HTML to preview and check first."); return; }
  dom.uiPreviewFrame.srcdoc = buildSandboxedSrcdoc(html, UI_PREVIEW_CSP);
  try {
    state.uiAuditResult = await apiJson("/api/audit-ui", { method: "POST", body: JSON.stringify({ html, use_taste_profile: dom.chkUseTaste.checked }) });
    renderFolioTools();
  } catch (err) { showError("Style check failed: " + err.message); }
}

export async function postTasteAction(payload) {
  clearError();
  try {
    const data = await apiJson("/api/taste", { method: "POST", body: JSON.stringify(payload) });
    if (state.serverState) { state.serverState.taste = data.taste; state.serverState.taste_zone_a = data.zone_a_block; }
    renderFolioTools();
    if (dom.uiHtmlEditor.value.trim()) await runUiAudit();
  } catch (err) { showError("Style rule error: " + err.message); }
}

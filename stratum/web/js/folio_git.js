// Level 2: Diff pane, Turn/File Rollback (driven by `rollbackMachine`), and Git status/commit/branch.

import { escapeHtml, formatSafeToken } from "./format.js";
import {
  apiJson,
  clearError,
  dispatchRollback,
  dom,
  hooks,
  setInlineFormError,
  showError,
  state,
  updateWhisperBar,
} from "./store.js";

export function renderUnifiedDiffHtml(diffText) {
  const raw = String(diffText || "");
  if (!raw.trim()) return '<div class="diff-line" data-kind="meta">No text diff available for this file.</div>';
  return raw.replace(/\r\n?/g, "\n").split("\n").map((line) => {
    let kind = "ctx";
    if (line.startsWith("+++") || line.startsWith("---")) kind = "meta";
    else if (line.startsWith("@@")) kind = "hunk";
    else if (line.startsWith("+")) kind = "add";
    else if (line.startsWith("-")) kind = "del";
    return '<div class="diff-line" data-kind="' + kind + '">' + escapeHtml(formatSafeToken(line)) + "</div>";
  }).join("");
}

export function renderDiffPane() {
  if (!dom.diffPane || !state.folioOpen || state.folioMode !== "diff") return;
  const ds = state.diffState;
  if (!ds) {
    if (dom.folioTitle) dom.folioTitle.textContent = "Diff";
    if (dom.diffMeta) dom.diffMeta.innerHTML = "";
    if (dom.diffConflictHost) dom.diffConflictHost.hidden = true;
    if (dom.diffFileBar) dom.diffFileBar.innerHTML = "";
    if (dom.diffBody) dom.diffBody.innerHTML = '<div class="diff-line" data-kind="meta">Select a turn or changed file to inspect its diff.</div>';
    return;
  }
  const isTurn = ds.kind === "turn";
  if (dom.folioTitle) dom.folioTitle.textContent = isTurn ? "Turn #" + ds.turnId + " Diff" : "Workspace Diff";
  if (ds.loading) {
    if (dom.diffMeta) dom.diffMeta.innerHTML = '<span class="section-sub">Loading diff...</span>';
    if (dom.diffConflictHost) dom.diffConflictHost.hidden = true;
    if (dom.diffFileBar) dom.diffFileBar.innerHTML = "";
    if (dom.diffBody) dom.diffBody.innerHTML = '<div class="diff-line" data-kind="meta">Loading...</div>';
    return;
  }
  if (ds.error) {
    if (dom.diffMeta) dom.diffMeta.innerHTML = '<span class="section-sub">Could not load diff</span>';
    if (dom.diffConflictHost) dom.diffConflictHost.hidden = true;
    if (dom.diffFileBar) dom.diffFileBar.innerHTML = "";
    if (dom.diffBody) dom.diffBody.innerHTML = '<div class="diff-line" data-kind="del">' + escapeHtml(formatSafeToken(ds.error)) + "</div>";
    return;
  }

  const payload = ds.data || {};
  const files = Array.isArray(payload.files) ? payload.files : [];
  const activeFile = files.find((f) => f.path === ds.selectedPath) || files[0] || null;
  if (activeFile && ds.selectedPath !== activeFile.path) ds.selectedPath = activeFile.path;

  const rb = state.rollback;
  const rollingBack = rb.phase === "pending" && rb.turnId === ds.turnId;
  const activeConflicts = isTurn && rb.phase === "conflict_409" && rb.turnId === ds.turnId && Array.isArray(rb.conflicts) && rb.conflicts.length
    ? rb.conflicts
    : null;

  if (dom.diffMeta) {
    if (isTurn) {
      const undoAllBtn = !payload.rolled_back && files.length
        ? '<button type="button" class="chip-btn" data-undo-turn="' + Number(ds.turnId) + '"' + (rollingBack ? " disabled" : "") + ">Undo all</button>"
        : '<span class="section-sub mono">' + (payload.rolled_back ? "Undone" : "No changes") + "</span>";
      dom.diffMeta.innerHTML = '<span class="mono">' + files.length + ' files (<span class="diff-stat-add">+' + Number(payload.added || 0) + '</span> / <span class="diff-stat-del">-' + Number(payload.removed || 0) + "</span>)</span>" + undoAllBtn;
    } else {
      dom.diffMeta.innerHTML = '<span class="mono">' + escapeHtml(formatSafeToken(payload.branch || "working tree")) + " | " + files.length + ' changed</span><button type="button" class="action-link" data-view-git-diff="">Refresh</button>';
    }
  }

  if (dom.diffConflictHost) {
    if (activeConflicts) {
      const listHtml = activeConflicts.map((c) =>
        '<li><strong class="mono">' + escapeHtml(formatSafeToken((c && c.path) || "file")) + "</strong>: " +
        escapeHtml(formatSafeToken((c && c.reason) || "Changed on disk since this turn")) + "</li>"
      ).join("");
      dom.diffConflictHost.hidden = false;
      dom.diffConflictHost.innerHTML =
        '<div class="conflict-card"><strong>Newer edits detected on disk</strong>' +
        '<div class="section-note">Undo paused so newer edits are not overwritten:</div>' +
        '<ul class="md-list">' + listHtml + '</ul><div class="conflict-actions">' +
        '<button type="button" class="chip-btn" data-tone="danger" data-confirm-force-rollback="true"' + (rollingBack ? " disabled" : "") + ">Overwrite anyway</button>" +
        '<button type="button" class="action-link" data-cancel-force-rollback="true">Cancel</button></div></div>';
    } else {
      dom.diffConflictHost.hidden = true;
      dom.diffConflictHost.innerHTML = "";
    }
  }

  if (dom.diffFileBar) {
    if (!files.length) {
      dom.diffFileBar.innerHTML = '<span class="section-sub">No file diffs to display.</span>';
    } else {
      const chipsHtml = files.map((f) => {
        const selected = activeFile && activeFile.path === f.path;
        return (
          '<button type="button" class="timing-chip mono" data-active="' + String(selected) + '" data-select-diff-file="' + escapeHtml(f.path || "") + '">' +
          escapeHtml(formatSafeToken(f.path || "")) + " +" + Number(f.added || 0) + "/-" + Number(f.removed || 0) + (f.rolled_back ? " (undone)" : "") + "</button>"
        );
      }).join("");
      const undoFileBtn = isTurn && activeFile && !activeFile.rolled_back
        ? '<button type="button" class="action-link" data-undo-turn-file="' + escapeHtml(activeFile.path || "") + '"' + (rollingBack ? " disabled" : "") + ">Undo file</button>"
        : "";
      dom.diffFileBar.innerHTML = chipsHtml + undoFileBtn;
    }
  }

  if (dom.diffBody) {
    dom.diffBody.innerHTML = activeFile ? renderUnifiedDiffHtml(activeFile.diff) : '<div class="diff-line" data-kind="meta">No file changes in this view.</div>';
  }
}

export async function openTurnDiff(turnId, opts) {
  const tid = Number(turnId || 0);
  if (!tid) return;
  const o = opts || {};
  const reqSeq = ++state.diffReqSeq;
  const threadId = state.activeThreadId || "main";
  const ds = { kind: "turn", turnId: tid, threadId, loading: true, error: "", data: null, selectedPath: o.selectedPath || "" };
  state.diffState = ds;
  hooks.openDiffPane();
  try {
    const data = await apiJson("/api/turns/" + encodeURIComponent(String(tid)) + "/diff?thread=" + encodeURIComponent(threadId));
    if (state.diffReqSeq !== reqSeq || state.diffState !== ds) return;
    ds.loading = false;
    ds.data = data;
    renderDiffPane();
  } catch (err) {
    if (state.diffReqSeq !== reqSeq || state.diffState !== ds) return;
    ds.loading = false;
    ds.error = (err && err.message) || "Could not load turn diff.";
    renderDiffPane();
  }
}

export async function openGitDiff(pathFilter) {
  const reqSeq = ++state.diffReqSeq;
  const ds = { kind: "git", turnId: null, threadId: state.activeThreadId || "main", loading: true, error: "", data: null, selectedPath: String(pathFilter || "") };
  state.diffState = ds;
  hooks.openDiffPane();
  try {
    const data = await apiJson("/api/git/diff" + (pathFilter ? "?path=" + encodeURIComponent(pathFilter) : ""));
    if (state.diffReqSeq !== reqSeq || state.diffState !== ds) return;
    ds.loading = false;
    ds.data = data;
    renderDiffPane();
  } catch (err) {
    if (state.diffReqSeq !== reqSeq || state.diffState !== ds) return;
    ds.loading = false;
    ds.error = (err && err.message) || "Could not load workspace diff.";
    renderDiffPane();
  }
}

async function executeRollbackEffect(eff) {
  const { attempt, turnId: tid, paths, force } = eff;
  renderDiffPane();
  const body = { thread_id: state.activeThreadId || "main", force: Boolean(force) };
  if (Array.isArray(paths) && paths.length) body.paths = paths;
  try {
    const data = await apiJson("/api/turns/" + encodeURIComponent(String(tid)) + "/rollback", {
      method: "POST",
      body: JSON.stringify(body),
    });
    if (data && data.git) state.gitStatus = data.git;
    dispatchRollback({ type: "SUCCESS", attempt });
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
    if (state.folioOpen && state.folioMode === "diff" && state.diffState && state.diffState.kind === "turn" && state.diffState.turnId === tid) {
      openTurnDiff(tid, { selectedPath: state.diffState.selectedPath });
    }
    const n = (Array.isArray(data.restored) ? data.restored.length : 0) + (Array.isArray(data.deleted) ? data.deleted.length : 0);
    updateWhisperBar("Undid " + n + " file" + (n === 1 ? "" : "s") + " from turn #" + tid);
  } catch (err) {
    if (err && err.status === 409 && err.data && Array.isArray(err.data.conflicts)) {
      dispatchRollback({ type: "CONFLICT_409", attempt, conflicts: err.data.conflicts });
      if (state.folioOpen && state.folioMode === "diff" && state.diffState && state.diffState.kind === "turn" && state.diffState.turnId === tid) {
        renderDiffPane();
      } else {
        openTurnDiff(tid, { selectedPath: Array.isArray(paths) && paths.length ? paths[0] : "" });
      }
      return;
    }
    dispatchRollback({ type: "ERROR", attempt, message: (err && err.message) || "Request failed" });
    renderDiffPane();
    showError("Could not undo turn #" + tid + ": " + ((err && err.message) || "Request failed"));
  }
}

export async function rollbackTurn(turnId, paths, force) {
  clearError();
  const res = dispatchRollback({ type: "REQUEST", turnId, paths, force });
  const postEff = res.effects.find((e) => e.type === "post_rollback");
  if (postEff) await executeRollbackEffect(postEff);
}

export async function confirmForceRollback() {
  clearError();
  const res = dispatchRollback({ type: "CONFIRM_FORCE" });
  const postEff = res.effects.find((e) => e.type === "post_rollback");
  if (postEff) await executeRollbackEffect(postEff);
}

export function cancelForceRollback() {
  dispatchRollback({ type: "CANCEL_CONFLICT" });
  renderDiffPane();
}

export async function loadGitStatus(forceRefresh) {
  if (state.gitLoading) return;
  state.gitLoading = true;
  try {
    const data = await apiJson(forceRefresh ? "/api/git/status?refresh=1" : "/api/git/status");
    state.gitStatus = data;
    const livePaths = new Set((Array.isArray(data.files) ? data.files : []).map((f) => f.path));
    Array.from(state.selectedGitPaths).forEach((p) => { if (!livePaths.has(p)) state.selectedGitPaths.delete(p); });
  } catch (_err) {
    // Keep existing summary on failure
  } finally {
    state.gitLoading = false;
    renderGitChanges();
  }
}

export function updateGitCommitSelectionUi() {
  const count = state.selectedGitPaths.size;
  if (dom.gitSelectedCount) dom.gitSelectedCount.textContent = count + (count === 1 ? " file selected" : " files selected");
  if (dom.btnGitCommit) dom.btnGitCommit.disabled = state.gitBusy || count === 0;
}

export function renderGitChanges() {
  if (!dom.gitStatusBadge || !dom.gitNonrepoNote || !dom.gitRepoBody) return;
  const g = state.gitStatus || (state.serverState && state.serverState.git_summary) || null;
  if (!g) {
    dom.gitStatusBadge.textContent = "Checking";
    dom.gitNonrepoNote.hidden = true;
    dom.gitRepoBody.hidden = true;
    return;
  }
  if (!g.is_git_repo) {
    dom.gitStatusBadge.textContent = "No Git";
    if (dom.btnRefreshGit) dom.btnRefreshGit.hidden = true;
    dom.gitNonrepoNote.hidden = false;
    dom.gitRepoBody.hidden = true;
    return;
  }
  if (dom.btnRefreshGit) dom.btnRefreshGit.hidden = false;
  dom.gitNonrepoNote.hidden = true;
  dom.gitRepoBody.hidden = false;
  const dirty = Number(g.dirty_count || 0);
  dom.gitStatusBadge.textContent = formatSafeToken(g.branch || "HEAD") + " | " + (dirty > 0 ? dirty + " changed" : "clean");

  const files = state.gitStatus && Array.isArray(state.gitStatus.files) ? state.gitStatus.files : [];
  const livePaths = new Set(files.map((f) => f.path));
  Array.from(state.selectedGitPaths).forEach((p) => { if (!livePaths.has(p)) state.selectedGitPaths.delete(p); });
  if (dom.gitFilesList) {
    if (!state.gitStatus && state.gitLoading) dom.gitFilesList.innerHTML = '<li class="detail-item">Loading changed files...</li>';
    else if (!files.length) dom.gitFilesList.innerHTML = '<li class="detail-item">Working tree clean.</li>';
    else {
      dom.gitFilesList.innerHTML = files.map((f) => {
        const pSafe = formatSafeToken(f.path || "");
        const stSafe = formatSafeToken(f.status || (f.untracked ? "untracked" : "modified"));
        return (
          '<li class="detail-item"><label class="git-file-row">' +
          '<input type="checkbox" class="git-file-chk" data-git-select-path="' + escapeHtml(f.path || "") + '"' + (state.selectedGitPaths.has(f.path) ? " checked" : "") + ">" +
          '<span class="git-file-path mono" title="' + escapeHtml(pSafe) + '">' + escapeHtml(pSafe) + '</span></label>' +
          '<div class="item-actions"><span class="section-sub mono">' + escapeHtml(stSafe) + " +" + Number(f.added || 0) + "/-" + Number(f.removed || 0) + "</span>" +
          '<button type="button" class="action-link" data-view-git-diff="' + escapeHtml(f.path || "") + '">Diff</button></div></li>'
        );
      }).join("");
    }
  }
  if (dom.gitBranchChips) {
    const branches = state.gitStatus && Array.isArray(state.gitStatus.branches) ? state.gitStatus.branches : [];
    dom.gitBranchChips.innerHTML = branches.map((b) =>
      '<button type="button" class="timing-chip mono" data-active="' + String(b === g.branch) + '" data-pick-git-branch="' + escapeHtml(b) + '">' + escapeHtml(formatSafeToken(b)) + "</button>"
    ).join("");
  }
  updateGitCommitSelectionUi();
}

export async function submitGitCommit() {
  if (state.gitBusy) return;
  const paths = Array.from(state.selectedGitPaths);
  const msg = dom.gitCommitMsg ? dom.gitCommitMsg.value.trim() : "";
  if (!paths.length) { setInlineFormError(dom.gitCommitError, "Select at least one file above to commit."); return; }
  if (!msg) { setInlineFormError(dom.gitCommitError, "Enter a short commit message."); if (dom.gitCommitMsg) dom.gitCommitMsg.focus(); return; }
  if (msg.indexOf("\u2014") !== -1) { setInlineFormError(dom.gitCommitError, "Replace em dashes with hyphens or colons in commit messages."); return; }
  setInlineFormError(dom.gitCommitError, "");
  if (dom.gitCommitStatus) dom.gitCommitStatus.textContent = "Committing...";
  state.gitBusy = true;
  updateGitCommitSelectionUi();
  try {
    const data = await apiJson("/api/git/commit", { method: "POST", body: JSON.stringify({ message: msg, paths }) });
    if (dom.gitCommitMsg) dom.gitCommitMsg.value = "";
    state.selectedGitPaths.clear();
    if (data && data.git) state.gitStatus = data.git;
    if (dom.gitCommitStatus) {
      const sha = formatSafeToken(data && data.commit_sha ? data.commit_sha : "");
      dom.gitCommitStatus.textContent = sha ? "Committed " + sha : "Committed.";
    }
    if (dom.gitCommitDetails) dom.gitCommitDetails.open = false;
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
    updateWhisperBar("Committed " + paths.length + " file" + (paths.length === 1 ? "" : "s"));
  } catch (err) {
    if (dom.gitCommitStatus) dom.gitCommitStatus.textContent = "";
    setInlineFormError(dom.gitCommitError, (err && err.message) || "Commit failed.");
  } finally {
    state.gitBusy = false;
    updateGitCommitSelectionUi();
  }
}

export async function submitGitBranch() {
  if (state.gitBusy) return;
  const name = dom.gitBranchInput ? dom.gitBranchInput.value.trim() : "";
  if (!name) { setInlineFormError(dom.gitBranchError, "Enter a branch name."); if (dom.gitBranchInput) dom.gitBranchInput.focus(); return; }
  const create = Boolean(dom.chkGitBranchCreate && dom.chkGitBranchCreate.checked);
  setInlineFormError(dom.gitBranchError, "");
  state.gitBusy = true;
  if (dom.btnGitBranch) dom.btnGitBranch.disabled = true;
  try {
    const data = await apiJson("/api/git/branch", { method: "POST", body: JSON.stringify({ name, create }) });
    if (dom.gitBranchInput) dom.gitBranchInput.value = "";
    if (dom.chkGitBranchCreate) dom.chkGitBranchCreate.checked = false;
    if (dom.btnGitBranch) dom.btnGitBranch.textContent = "Switch";
    if (dom.gitBranchDetails) dom.gitBranchDetails.open = false;
    if (data && data.git) state.gitStatus = data.git;
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
    updateWhisperBar("Switched to branch " + formatSafeToken((data && data.branch) || name));
  } catch (err) {
    setInlineFormError(dom.gitBranchError, (err && err.message) || "Could not switch branch.");
  } finally {
    state.gitBusy = false;
    if (dom.btnGitBranch) dom.btnGitBranch.disabled = false;
  }
}

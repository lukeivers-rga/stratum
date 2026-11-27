// Level 1 shared store, DOM cache, HTTP/SSE transport, and cross-module hook registry.
// Imports ONLY Level 0 modules (`machines.js`, `format.js`) to keep the module DAG strictly acyclic.

import {
  approvalMachine,
  createApprovalState,
  createDrawerState,
  createRollbackState,
  drawerMachine,
  rollbackMachine,
} from "./machines.js";
import { createQueueState, queueMachine } from "./queue_machine.js";
import { isPreviewablePath, parseSseStream } from "./format.js";

export const prefersReducedMotion =
  typeof window !== "undefined" &&
  window.matchMedia &&
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export const CAPABILITY_LABELS = {
  NETWORK: { label: "Network", tone: "danger" },
  EXEC: { label: "Runs code", tone: "warn" },
  DELETE: { label: "Deletes files", tone: "danger" },
  OUTSIDE_WS: { label: "Outside workspace", tone: "danger" },
  MCP: { label: "External tool", tone: "warn" },
};

export const RELAY_ROLE_LABELS = { explorer: "Explore", worker: "Build", verifier: "Verify", reviewer: "Review" };

export const DEFAULT_LENSES = [
  { lens_id: "reliability_engineer", label: "Skeptical Reliability Engineer", description: "Pressure-tests failure modes, races, rollback cliffs, and edge cases." },
  { lens_id: "security_auditor", label: "Security Auditor", description: "Hunts concrete exploit paths, trust-boundary leaks, and fail-open checks." },
  { lens_id: "plain_english_editor", label: "Plain-English Editor", description: "Sharpens buried verdicts, unclear tradeoffs, and hidden defaults." },
];

export const state = {
  theme: "graphite",
  folioOpen: false,
  folioTab: "memory",
  folioMode: "inspect",
  showInternals: false,
  lens: "balanced",
  relayMode: false,
  planMode: false,
  ephemeralMode: false,
  ephemeralTurns: [],
  activeThreadId: "main",
  threads: [],
  renamingThreadId: null,
  selectedCombineIds: new Set(),
  lastMergeSummaryByThread: new Map(),
  lenses: [],
  rememberErrorMsg: "",
  selectedRelayPip: new Map(),
  opinionState: null,
  cmdkQuery: "",
  cmdkSelectedIdx: 0,
  cmdkItems: [],
  cmdkSearchHits: [],
  cmdkSearchQuery: "",
  cmdkSearchTimer: null,
  cmdkSearchSeq: 0,
  viewTopic: null,
  dockedTopicId: null,
  dockedStreamKey: null,
  peekStreamKeys: new Set(),
  collapsedTurns: new Set(),
  steerTarget: null,
  selectedPack: "permanent_ops",
  serverState: null,
  activeStreams: new Map(),
  arrivals: [],
  leaseConflicts: [],
  openOriginalDraftTurns: new Set(),
  lastRails: new Map(),
  lastThoughts: new Map(),
  lastWorkstreams: new Map(),
  lastPreviews: new Map(),
  terrainResult: null,
  codeAuditResult: null,
  uiAuditResult: null,
  promptsData: null,
  promptsLoading: false,
  voiceDirty: false,
  voiceSaveMsg: "",
  voiceLintOverride: null,
  coreDirty: false,
  coreSaveMsg: "",
  coreLintOverride: null,
  mcpApps: [],
  mcpAppVisible: false,
  activeMcpAppIdx: 0,
  activeMcpResourceIdx: 0,
  lastMcpFrameKey: "",
  pendingMcpAppMessage: null,
  timings: [],
  selectedTimingIdx: 0,
  streamRafId: null,
  dirtyStreams: new Map(),
  dirtyStrip: false,
  onboardingOpen: false,
  onboardingMode: "first_run",
  onboardingDismissedOnce: false,
  onboardingSelectedPersona: "chief_of_staff",
  onboardingSelectedProvider: "gemini",
  onboardingSaving: false,
  workspaceBusy: false,
  policyBusy: false,
  diffState: null,
  diffReqSeq: 0,
  gitStatus: null,
  gitLoading: false,
  gitBusy: false,
  selectedGitPaths: new Set(),
  usageData: null,
  usageLoading: false,
  attachSourceType: "file",
  attachBusy: false,
  pendingAttachments: [],
  memoryData: null,
  memoryLoading: false,
  memoryBusy: false,
  memoryHistoryMap: new Map(),
  loadingEarlierTimeline: false,
  uiState: { theme: "", drafts: {} },
  initialUiHydrated: false,
  draftSaveTimer: null,
  observerSource: null,
  observerConnected: false,
  lastEventId: "",
  reconnecting: false,
  pendingLargePaste: null,
  inspectedAttachId: null,
  atMention: { open: false, items: [], selectedIdx: 0, startPos: -1, query: "" },
  workspaceFiles: [],
  promptHistoryIdx: -1,
  promptHistoryBackup: "",
  lastSubmitSig: "",
  lastSubmitAt: 0,
  previewState: null,
  // Pure state-machine instances
  drawer: createDrawerState(),
  approvals: createApprovalState(),
  rollback: createRollbackState(),
  queue: createQueueState(),
};

const $ = (id) => document.getElementById(id);

export const dom = {
  body: document.body,
  html: document.documentElement,
  workspaceSwitcherWrap: $("workspace-switcher-wrap"),
  workspacePill: $("workspace-pill"),
  workspacePillLabel: $("workspace-pill-label"),
  workspaceSwitcherPopover: $("workspace-switcher-popover"),
  workspaceCurrentPath: $("workspace-current-path"),
  workspaceRecentList: $("workspace-recent-list"),
  workspacePathForm: $("workspace-path-form"),
  workspacePathInput: $("workspace-path-input"),
  btnWorkspaceOpen: $("btn-workspace-open"),
  btnWorkspaceCreate: $("btn-workspace-create"),
  workspacePopoverError: $("workspace-popover-error"),
  offlineModeBadge: $("offline-mode-badge"),
  apiStatusBadge: $("api-status-badge"),
  btnThemeToggle: $("btn-theme-toggle"),
  btnInspect: $("btn-inspect"),
  btnMobileNav: $("btn-mobile-nav"),
  apiKeyBanner: $("api-key-banner"),
  apiKeyBannerCopy: $("api-key-banner-copy"),
  btnBannerSetupKey: $("btn-banner-setup-key"),
  btnDismissApiBanner: $("btn-dismiss-api-banner"),
  projectTrustBanner: $("project-trust-banner"),
  projectTrustBannerCopy: $("project-trust-banner-copy"),
  btnTrustProject: $("btn-trust-project"),
  btnRestrictProject: $("btn-restrict-project"),
  errorBanner: $("error-banner"),
  errorBannerCopy: $("error-banner-copy"),
  btnReloadSession: $("btn-reload-session"),
  btnDismissError: $("btn-dismiss-error"),
  sidebar: $("sidebar"),
  threadSwitcherWrap: $("thread-switcher-wrap"),
  btnThreadSwitcher: $("btn-thread-switcher"),
  threadSwitcherDot: $("thread-switcher-dot"),
  threadSwitcherTitle: $("thread-switcher-title"),
  threadSwitcherPopover: $("thread-switcher-popover"),
  threadList: $("thread-list"),
  threadNewForm: $("thread-new-form"),
  threadNewInput: $("thread-new-input"),
  linkExportMd: $("link-export-md"),
  linkExportJson: $("link-export-json"),
  threadArchivedWrap: $("thread-archived-wrap"),
  threadArchivedSummary: $("thread-archived-summary"),
  threadArchivedList: $("thread-archived-list"),
  btnViewAllTopics: $("btn-view-all-topics"),
  sidebarTopicCount: $("sidebar-topic-count"),
  sidebarTopicList: $("sidebar-topic-list"),
  olderTopicsWrap: $("older-topics-wrap"),
  olderTopicsSummary: $("older-topics-summary"),
  sidebarOlderList: $("sidebar-older-list"),
  combineTopicsBar: $("combine-topics-bar"),
  combineCountLabel: $("combine-count-label"),
  btnCombineTopics: $("btn-combine-topics"),
  btnCombineClear: $("btn-combine-clear"),
  childThreadBar: $("child-thread-bar"),
  childThreadInfo: $("child-thread-info"),
  btnFoldThreadBack: $("btn-fold-thread-back"),
  activeTaskStrip: $("active-task-strip"),
  topicViewBar: $("topic-view-bar"),
  btnTopicViewAll: $("btn-topic-view-all"),
  topicViewTitle: $("topic-view-title"),
  topicViewMeta: $("topic-view-meta"),
  btnTopicViewPromote: $("btn-topic-view-promote"),
  btnTopicViewDock: $("btn-topic-view-dock"),
  btnTopicViewPin: $("btn-topic-view-pin"),
  btnTopicViewInspect: $("btn-topic-view-inspect"),
  mergeGuardHost: $("merge-guard-host"),
  chatScroll: $("chat-scroll"),
  chatInner: $("chat-inner"),
  arrivalStrip: $("arrival-strip"),
  gateCardHost: $("gate-card-host"),
  whisperBar: $("whisper-bar"),
  whisperPhase: $("whisper-phase"),
  whisperStats: $("whisper-stats"),
  btnEphemeralToggle: $("btn-ephemeral-toggle"),
  btnPlanToggle: $("btn-plan-toggle"),
  btnRelayToggle: $("btn-relay-toggle"),
  composerForm: $("composer-form"),
  composerBox: $("composer-box"),
  failedTurnBar: $("failed-turn-bar"),
  queueBar: $("queue-bar"),
  largePasteBar: $("large-paste-bar"),
  attachChipInspector: $("attach-chip-inspector"),
  atMentionMenu: $("at-mention-menu"),
  btnJumpTail: $("btn-jump-tail"),
  btnQueueNext: $("btn-queue-next"),
  scopeSuggestionsList: $("scope-suggestions-list"),
  attachWrap: $("attach-wrap"),
  btnAttachToggle: $("btn-attach-toggle"),
  attachPopover: $("attach-popover"),
  attachSourceTabs: $("attach-source-tabs"),
  btnAttachUrlTab: $("btn-attach-url-tab"),
  attachFieldFile: $("attach-field-file"),
  attachFieldText: $("attach-field-text"),
  attachFieldUrl: $("attach-field-url"),
  attachPathInput: $("attach-path-input"),
  attachFileList: $("attach-file-list"),
  attachLocalFile: $("attach-local-file"),
  attachTitleInput: $("attach-title-input"),
  attachContentInput: $("attach-content-input"),
  attachUrlInput: $("attach-url-input"),
  attachError: $("attach-error"),
  btnAttachCancel: $("btn-attach-cancel"),
  btnAttachSubmit: $("btn-attach-submit"),
  composerAttachments: $("composer-attachments"),
  promptInput: $("prompt-input"),
  btnComposerStop: $("btn-composer-stop"),
  btnSend: $("btn-send"),
  steerTargetChip: $("steer-target-chip"),
  steerTargetLabel: $("steer-target-label"),
  btnClearSteerTarget: $("btn-clear-steer-target"),
  topicTargetChip: $("topic-target-chip"),
  topicTargetLabel: $("topic-target-label"),
  btnClearTopicTarget: $("btn-clear-topic-target"),
  rightFolio: $("right-folio"),
  folioTitle: $("folio-title"),
  btnFolioSwitchInspect: $("btn-folio-switch-inspect"),
  btnFolioRefresh: $("btn-folio-refresh"),
  btnFolioClose: $("btn-folio-close"),
  dockedTaskPane: $("docked-task-pane"),
  dockedTaskMeta: $("docked-task-meta"),
  dockedTaskScroll: $("docked-task-scroll"),
  dockedTaskBody: $("docked-task-body"),
  dockedTaskGate: $("docked-task-gate"),
  dockedTaskForm: $("docked-task-form"),
  dockedTaskInput: $("docked-task-input"),
  btnDockedSend: $("btn-docked-send"),
  opinionPane: $("opinion-pane"),
  opinionMeta: $("opinion-meta"),
  opinionScroll: $("opinion-scroll"),
  opinionBody: $("opinion-body"),
  opinionStats: $("opinion-stats"),
  btnFoldOpinionBack: $("btn-fold-opinion-back"),
  diffPane: $("diff-pane"),
  diffMeta: $("diff-meta"),
  diffConflictHost: $("diff-conflict-host"),
  diffFileBar: $("diff-file-bar"),
  diffScroll: $("diff-scroll"),
  diffBody: $("diff-body"),
  previewPane: $("preview-pane"),
  previewMeta: $("preview-meta"),
  previewScroll: $("preview-scroll"),
  previewBody: $("preview-body"),
  cmdkBackdrop: $("cmdk-backdrop"),
  cmdkInput: $("cmdk-input"),
  cmdkList: $("cmdk-list"),
  memoryPendingSection: $("memory-pending-section"),
  pendingReviewCount: $("pending-review-count"),
  folioPendingList: $("folio-pending-list"),
  pinnedCountLabel: $("pinned-count-label"),
  folioPinnedList: $("folio-pinned-list"),
  btnRefreshMap: $("btn-refresh-map"),
  folioTopicCards: $("folio-topic-cards"),
  folioFilesList: $("folio-files-list"),
  memorySummaryMeta: $("memory-summary-meta"),
  folioFactsList: $("folio-facts-list"),
  openLoopsCountLabel: $("open-loops-count-label"),
  folioOpenLoopsList: $("folio-open-loops-list"),
  traceLogViewer: $("trace-log-viewer"),
  prefConnectionSummary: $("pref-connection-summary"),
  btnOpenSetupSheet: $("btn-open-setup-sheet"),
  onboardingBackdrop: $("onboarding-backdrop"),
  onboardingTitle: $("onboarding-title"),
  onboardingSubtitle: $("onboarding-subtitle"),
  onboardingWorkspacePill: $("onboarding-workspace-pill"),
  onboardingForm: $("onboarding-form"),
  onboardingProviderSelect: $("onboarding-provider-select"),
  onboardingCacheBadge: $("onboarding-cache-badge"),
  onboardingModelInput: $("onboarding-model-input"),
  onboardingBaseurlField: $("onboarding-baseurl-field"),
  onboardingBaseurlInput: $("onboarding-baseurl-input"),
  onboardingKeyField: $("onboarding-key-field"),
  onboardingKeyLabel: $("onboarding-key-label"),
  onboardingKeyStatus: $("onboarding-key-status"),
  onboardingKeyInput: $("onboarding-key-input"),
  onboardingKeyHint: $("onboarding-key-hint"),
  onboardingCapInput: $("onboarding-cap-input"),
  onboardingCapPresets: $("onboarding-cap-presets"),
  onboardingVoiceList: $("onboarding-voice-list"),
  onboardingError: $("onboarding-error"),
  btnOnboardingSecondary: $("btn-onboarding-secondary"),
  btnOnboardingSubmit: $("btn-onboarding-submit"),
  voiceActiveBadge: $("voice-active-badge"),
  voicePresetList: $("voice-preset-list"),
  voiceEditorTextarea: $("voice-editor-textarea"),
  btnSaveVoice: $("btn-save-voice"),
  btnResetVoice: $("btn-reset-voice"),
  voiceSaveStatus: $("voice-save-status"),
  voiceLintList: $("voice-lint-list"),
  chkPauseLearning: $("chk-pause-learning"),
  prefStatementInput: $("pref-statement-input"),
  prefScopeSelect: $("pref-scope-select"),
  btnAddPref: $("btn-add-pref"),
  prefCountLabel: $("pref-count-label"),
  folioPrefsList: $("folio-prefs-list"),
  mcpAppSection: $("mcp-app-section"),
  mcpAppOriginTitle: $("mcp-app-origin-title"),
  btnCloseMcpApp: $("btn-close-mcp-app"),
  mcpAppOriginBar: $("mcp-app-origin-bar"),
  mcpAppResourceTabs: $("mcp-app-resource-tabs"),
  mcpAppFrame: $("mcp-app-frame"),
  mcpAppMsgBar: $("mcp-app-msg-bar"),
  mcpAppMsgPreview: $("mcp-app-msg-preview"),
  btnSendMcpAppMsg: $("btn-send-mcp-app-msg"),
  btnDismissMcpAppMsg: $("btn-dismiss-mcp-app-msg"),
  btnRefreshMcp: $("btn-refresh-mcp"),
  folioMcpList: $("folio-mcp-list"),
  sandboxModeBadge: $("sandbox-mode-badge"),
  policyPresetGroup: $("policy-preset-group"),
  policyNarrowedNote: $("policy-narrowed-note"),
  folioMountsCount: $("folio-mounts-count"),
  folioMountsList: $("folio-mounts-list"),
  addMountDetails: $("add-mount-details"),
  addMountForm: $("add-mount-form"),
  mountPathInput: $("mount-path-input"),
  mountModeSelect: $("mount-mode-select"),
  mountAliasInput: $("mount-alias-input"),
  btnAddMount: $("btn-add-mount"),
  mountFormError: $("mount-form-error"),
  btnClearPermissions: $("btn-clear-permissions"),
  folioPermissionsList: $("folio-permissions-list"),
  addRuleDetails: $("add-rule-details"),
  addRuleForm: $("add-rule-form"),
  ruleEffectSelect: $("rule-effect-select"),
  rulePatternInput: $("rule-pattern-input"),
  btnAddRule: $("btn-add-rule"),
  ruleFormError: $("rule-form-error"),
  gitChangesSection: $("git-changes-section"),
  gitStatusBadge: $("git-status-badge"),
  btnRefreshGit: $("btn-refresh-git"),
  gitNonrepoNote: $("git-nonrepo-note"),
  gitRepoBody: $("git-repo-body"),
  gitFilesList: $("git-files-list"),
  gitCommitDetails: $("git-commit-details"),
  gitCommitForm: $("git-commit-form"),
  gitSelectedCount: $("git-selected-count"),
  gitCommitMsg: $("git-commit-msg"),
  btnGitCommit: $("btn-git-commit"),
  gitCommitStatus: $("git-commit-status"),
  gitCommitError: $("git-commit-error"),
  gitBranchDetails: $("git-branch-details"),
  gitBranchForm: $("git-branch-form"),
  gitBranchChips: $("git-branch-chips"),
  gitBranchInput: $("git-branch-input"),
  btnGitBranch: $("btn-git-branch"),
  chkGitBranchCreate: $("chk-git-branch-create"),
  gitBranchError: $("git-branch-error"),
  skillsLintBadge: $("skills-lint-badge"),
  folioSkillsList: $("folio-skills-list"),
  terrainPathInput: $("terrain-path-input"),
  btnRunTerrain: $("btn-run-terrain"),
  btnRunAuditCode: $("btn-run-audit-code"),
  codeAuditBadge: $("code-audit-badge"),
  codeAuditKpis: $("code-audit-kpis"),
  codeAuditViolations: $("code-audit-violations"),
  terrainKpis: $("terrain-kpis"),
  terrainMarkdownViewer: $("terrain-markdown-viewer"),
  uiAuditScoreBadge: $("ui-audit-score-badge"),
  uiPreviewFrame: $("ui-preview-frame"),
  btnRunUiAudit: $("btn-run-ui-audit"),
  chkUseTaste: $("chk-use-taste"),
  uiHtmlEditor: $("ui-html-editor"),
  uiAuditViolations: $("ui-audit-violations"),
  tasteFeedbackInput: $("taste-feedback-input"),
  btnCompileTaste: $("btn-compile-taste"),
  btnTasteReset: $("btn-taste-reset"),
  tasteRulesList: $("taste-rules-list"),
  chkEngineInternals: $("chk-engine-internals"),
  internalsDrawer: $("internals-drawer"),
  packSelect: $("pack-select"),
  stackKpiGrid: $("stack-kpi-grid"),
  budgetLedgerFile: $("budget-ledger-file"),
  budgetBarFill: $("budget-bar-fill"),
  budgetStatsRow: $("budget-stats-row"),
  contextSparkline: $("context-sparkline"),
  timingHeaderMeta: $("timing-header-meta"),
  timingTurnChips: $("timing-turn-chips"),
  timingKpiGrid: $("timing-kpi-grid"),
  timingWaterfallRows: $("timing-waterfall-rows"),
  usageHistorySection: $("usage-history-section"),
  usageSummaryMeta: $("usage-summary-meta"),
  usageKpiGrid: $("usage-kpi-grid"),
  usageBreakdownList: $("usage-breakdown-list"),
  corePromptMeta: $("core-prompt-meta"),
  coreEditorDetails: $("core-editor-details"),
  coreEditorTextarea: $("core-editor-textarea"),
  chkIncludeRefManual: $("chk-include-ref-manual"),
  btnSaveCore: $("btn-save-core"),
  btnResetCore: $("btn-reset-core"),
  coreSaveStatus: $("core-save-status"),
  coreLintList: $("core-lint-list"),
  folioBridgeViewer: $("folio-bridge-viewer"),
  zoneAViewer: $("zone-a-viewer"),
};

// Cross-module callback registry wired once in app.js (prevents any import cycles)
export const hooks = {};

export function dispatchDrawer(event) {
  const res = drawerMachine(state.drawer, event);
  state.drawer = res.state;
  res.effects.forEach((eff) => {
    if (eff.type === "sync_popovers") syncPopoverVisibility();
    else if (eff.type === "sync_mobile_sidebar") {
      dom.body.dataset.sidebarMobile = eff.open ? "open" : "closed";
      if (dom.btnMobileNav) dom.btnMobileNav.setAttribute("aria-expanded", String(Boolean(eff.open)));
    } else if (eff.type === "fetch_memory_history" && hooks.fetchMemoryHistory) {
      hooks.fetchMemoryHistory(eff.memoryId, eff.subjectKey);
    } else if (eff.type === "render_memory" && hooks.renderFolioMemory) hooks.renderFolioMemory();
    else if (eff.type === "render_prefs" && hooks.renderFolioPreferences) hooks.renderFolioPreferences();
    else if (eff.type === "render_timeline" && hooks.renderTimeline) hooks.renderTimeline();
  });
  return res;
}

export async function saveUiState(patch) {
  try {
    const data = await apiJson("/api/ui-state", { method: "PUT", body: JSON.stringify(patch || {}) });
    if (data && data.ui_state && typeof data.ui_state === "object") state.uiState = data.ui_state;
  } catch (_err) {
    // Non-blocking persistence fallback
  }
}

export function scheduleDraftSave(threadId, text) {
  const tid = String(threadId || state.activeThreadId || "main");
  const val = String(text || "");
  if (!state.uiState || typeof state.uiState !== "object") state.uiState = { theme: "", drafts: {} };
  if (!state.uiState.drafts || typeof state.uiState.drafts !== "object") state.uiState.drafts = {};
  if (val) state.uiState.drafts[tid] = val;
  else delete state.uiState.drafts[tid];
  if (state.draftSaveTimer) window.clearTimeout(state.draftSaveTimer);
  state.draftSaveTimer = window.setTimeout(() => {
    state.draftSaveTimer = null;
    saveUiState({ thread_id: tid, draft: val });
  }, 240);
}

export function syncPopoverVisibility() {
  const active = state.drawer.popover;
  if (dom.threadSwitcherPopover) dom.threadSwitcherPopover.hidden = active !== "thread";
  if (dom.btnThreadSwitcher) dom.btnThreadSwitcher.setAttribute("aria-expanded", String(active === "thread"));
  if (active !== "thread") state.renamingThreadId = null;
  if (dom.workspaceSwitcherPopover) dom.workspaceSwitcherPopover.hidden = active !== "workspace";
  if (dom.workspacePill) dom.workspacePill.setAttribute("aria-expanded", String(active === "workspace"));
  if (dom.attachPopover) dom.attachPopover.hidden = active !== "attach";
  if (dom.btnAttachToggle) dom.btnAttachToggle.setAttribute("aria-expanded", String(active === "attach"));
  if (dom.cmdkBackdrop) dom.cmdkBackdrop.hidden = active !== "cmdk";
  if (active !== "cmdk" && state.cmdkSearchTimer) { clearTimeout(state.cmdkSearchTimer); state.cmdkSearchTimer = null; }
}

export function dispatchApproval(event) { const res = approvalMachine(state.approvals, event); state.approvals = res.state; return res; }
export function dispatchRollback(event) { const res = rollbackMachine(state.rollback, event); state.rollback = res.state; return res; }

export function dispatchQueue(event) {
  const res = queueMachine(state.queue, event);
  state.queue = res.state;
  res.effects.forEach((eff) => {
    if (eff.type === "render_queue" && hooks.renderQueueAndFailedBars) hooks.renderQueueAndFailedBars();
  });
  return res;
}

export function getSessionToken() {
  const meta = document.querySelector('meta[name="stratum-session-token"]');
  return meta ? String(meta.getAttribute("content") || "").trim() : "";
}

export function buildAuthHeaders(extraHeaders, isMutating) {
  const headers = Object.assign({}, extraHeaders || {});
  const token = getSessionToken();
  if (token) headers["X-Stratum-Session-Token"] = token;
  if (isMutating && !Object.keys(headers).some((k) => k.toLowerCase() === "content-type")) {
    headers["Content-Type"] = "application/json";
  }
  return headers;
}

export function showError(msg, opts) {
  dom.errorBannerCopy.textContent = msg;
  if (dom.btnReloadSession) dom.btnReloadSession.hidden = !(opts && opts.showReload);
  dom.errorBanner.hidden = false;
}

export function clearError() {
  dom.errorBanner.hidden = true;
  dom.errorBannerCopy.textContent = "";
  if (dom.btnReloadSession) dom.btnReloadSession.hidden = true;
}

export function handleAuthStatus(status, errMsg) {
  if (status === 403 && /token|session|expired|restart|origin/i.test(errMsg || "")) {
    showError(errMsg || "Session expired after server restart. Reload the page to continue.", { showReload: true });
    return true;
  }
  return false;
}

export async function apiJson(url, options) {
  const opts = Object.assign({}, options || {});
  const method = String(opts.method || "GET").toUpperCase();
  const isMutating = method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";
  opts.headers = buildAuthHeaders(opts.headers, isMutating);
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errMsg = data.error || "Request failed with HTTP " + res.status;
    handleAuthStatus(res.status, errMsg);
    const err = new Error(errMsg);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export function readSseResponse(res, onEvent) {
  return parseSseStream(res, onEvent, showError);
}

export function buildPreviewUrl(relPath) {
  if (!isPreviewablePath(relPath)) return "";
  const tok = state.serverState && state.serverState.preview_token ? String(state.serverState.preview_token) : "";
  if (!tok) return "";
  const encoded = String(relPath).split("/").filter((seg) => seg.length > 0).map(encodeURIComponent).join("/");
  return "/api/preview/" + encoded + "?pt=" + encodeURIComponent(tok);
}

export function setInlineFormError(el, msg) {
  if (!el) return;
  const text = String(msg || "").trim();
  el.textContent = text;
  el.hidden = !text;
}

export function getNodeById(nodeId) {
  return ((state.serverState && state.serverState.nodes) || []).find((n) => n.node_id === nodeId) || null;
}

export function getActiveThreadStreams() {
  const out = [];
  state.activeStreams.forEach((r) => {
    if (!r.threadId || r.threadId === state.activeThreadId) out.push(r);
  });
  return out;
}

export function getThreadTitleById(threadId) {
  const match = (state.threads || []).find((t) => t.thread_id === threadId);
  return (match && match.title) || threadId || "Main thread";
}

export function isRunDocked(run) {
  if (!run || !state.folioOpen || state.folioMode !== "task") return false;
  if (state.dockedStreamKey && run.localKey === state.dockedStreamKey) return true;
  if (state.dockedTopicId && run.topicId && run.topicId === state.dockedTopicId) return true;
  return false;
}

export function getLensesList() {
  return Array.isArray(state.lenses) && state.lenses.length ? state.lenses : DEFAULT_LENSES;
}

export function updateWhisperBar(phaseOverride) {
  const runningCount = getActiveThreadStreams().length;
  dom.body.dataset.running = String(runningCount > 0);
  dom.whisperBar.dataset.running = String(runningCount > 0);
  if (phaseOverride) dom.whisperPhase.textContent = phaseOverride;
  else if (state.reconnecting) dom.whisperPhase.textContent = "Reconnecting...";
  else dom.whisperPhase.textContent = runningCount > 0 ? runningCount + " active task" + (runningCount > 1 ? "s" : "") : "Ready";
  const s = state.serverState;
  const m = s && s.metrics;
  if (!m) return;
  const parts = [m.total_turns + " turns", (m.visible_topic_count || m.topic_count || 0) + " topics"];
  const latestTiming = Array.isArray(state.timings) && state.timings.length ? state.timings[0] : null;
  const lastHop = latestTiming && Array.isArray(latestTiming.hops) && latestTiming.hops.length ? latestTiming.hops[latestTiming.hops.length - 1] : null;
  const usedTok = Number((lastHop && lastHop.input_tokens) || m.working_tokens || m.peak_context_tokens || 0);
  const ctxWin = Number(s.context_window || 0);
  const ctxPct = Number(m.context_window_pct || (ctxWin > 0 && usedTok > 0 ? (usedTok / ctxWin) * 100 : 0));
  if (Number.isFinite(ctxPct) && ctxPct > 0) parts.push("ctx " + (ctxPct < 1 ? "<1" : Math.round(ctxPct)) + "%");
  const cachePct = latestTiming && typeof latestTiming.cache_hit_pct === "number"
    ? latestTiming.cache_hit_pct
    : (typeof m.cache_hit_pct === "number" ? m.cache_hit_pct : null);
  if (cachePct !== null && Number.isFinite(cachePct) && cachePct > 0) parts.push("cache " + Math.round(cachePct) + "%");
  const spentRaw = s && s.budget ? (s.budget.total_spent_usd !== undefined ? s.budget.total_spent_usd : s.budget.spent_usd) : null;
  const spent = typeof spentRaw === "number" ? spentRaw : null;
  if (spent !== null && Number.isFinite(spent) && spent > 0) parts.push("$" + spent.toFixed(spent < 0.01 ? 4 : 3));
  dom.whisperStats.textContent = parts.join(" | ");
}

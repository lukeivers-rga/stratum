// Level 2: Provider onboarding, API key & spending-cap setup sheet, and connection summary.
// Preserves M1-07..M1-10 contract invariants verbatim.

import { escapeHtml, formatSafeToken } from "./format.js";
import {
  apiJson,
  dispatchDrawer,
  dom,
  hooks,
  state,
  updateWhisperBar,
} from "./store.js";

const DEFAULT_PROVIDERS_CATALOG = [
  { id: "gemini", label: "Gemini", default_model: "gemini-4-neon", default_fast_model: "gemini-4-flash-lite", default_base_url: "", requires_api_key: true, api_key_env: "GEMINI_API_KEY", is_local: false, cache_support: { mode: "implicit_95", label: "Implicit 95%-off KV cache" } },
  { id: "anthropic", label: "Anthropic", default_model: "claude-sonnet-4-5", default_fast_model: "claude-3-5-haiku-latest", default_base_url: "", requires_api_key: true, api_key_env: "ANTHROPIC_API_KEY", is_local: false, cache_support: { mode: "explicit_ephemeral_90", label: "Explicit ephemeral 90%-off cache" } },
  { id: "openai", label: "OpenAI", default_model: "gpt-4.1", default_fast_model: "gpt-4.1-mini", default_base_url: "", requires_api_key: true, api_key_env: "OPENAI_API_KEY", is_local: false, cache_support: { mode: "automatic_50_90", label: "Automatic prompt caching" } },
  { id: "openrouter", label: "OpenRouter", default_model: "anthropic/claude-sonnet-4", default_fast_model: "google/gemini-2.5-flash", default_base_url: "", requires_api_key: true, api_key_env: "OPENROUTER_API_KEY", is_local: false, cache_support: { mode: "automatic_50_90", label: "Provider-dependent prompt caching" } },
  { id: "ollama", label: "Ollama (local)", default_model: "llama3.2", default_fast_model: "llama3.2", default_base_url: "http://127.0.0.1:11434/v1", requires_api_key: false, api_key_env: "", is_local: true, cache_support: { mode: "local_kv_zero_cost", label: "Local KV cache ($0.00)" } },
  { id: "lmstudio", label: "LM Studio (local)", default_model: "local-model", default_fast_model: "local-model", default_base_url: "http://127.0.0.1:1234/v1", requires_api_key: false, api_key_env: "", is_local: true, cache_support: { mode: "local_kv_zero_cost", label: "Local KV cache ($0.00)" } },
];

const DEFAULT_VOICE_PRESETS = [
  { slug: "chief_of_staff", name: "Chief of Staff", summary: "Calm, verdict-first partner for daily work." },
  { slug: "terse_engineer", name: "Terse Staff Engineer", summary: "Ultra-concise technical answers, code first." },
  { slug: "sparring_partner", name: "Research & Strategy Sparring Partner", summary: "Challenges assumptions and sharpens decisions." },
];

const API_KEY_SOURCE_LABELS = {
  env: "Environment variable",
  keychain: "macOS Keychain",
  secret_service: "Linux Secret Service",
  dpapi: "Windows DPAPI (encrypted local store)",
  file: "Protected local config",
  custom: "Connected backend",
  local_no_key: "Local ($0.00)",
  missing: "Offline",
};

export function getProvidersCatalog() {
  const ob = state.serverState && state.serverState.onboarding;
  if (ob && Array.isArray(ob.providers) && ob.providers.length) return ob.providers;
  return DEFAULT_PROVIDERS_CATALOG;
}

export function getProviderMeta(providerId) {
  const catalog = getProvidersCatalog();
  return catalog.find((p) => p && p.id === providerId) || catalog[0] || DEFAULT_PROVIDERS_CATALOG[0];
}

export function getOnboardingInfo() {
  const s = state.serverState || {};
  const ob = s.onboarding && typeof s.onboarding === "object" ? s.onboarding : null;
  const apiKey = s.api_key && typeof s.api_key === "object" ? s.api_key : {};
  const budget = s.budget && typeof s.budget === "object" ? s.budget : {};
  const prompts = s.prompts && typeof s.prompts === "object" ? s.prompts : {};
  const providerId = String((ob && ob.provider) || apiKey.provider || "gemini");
  const provMeta = getProviderMeta(providerId);
  const requiresKey = ob && ob.requires_api_key !== undefined
    ? Boolean(ob.requires_api_key)
    : (provMeta ? provMeta.requires_api_key !== false : true);
  const configured = !requiresKey ? true : (ob ? Boolean(ob.api_key_configured) : Boolean(apiKey.configured));
  const source = String((ob && ob.api_key_source) || apiKey.source || (!requiresKey ? "local_no_key" : (configured ? "keychain" : "missing")));
  const capNum = Number(ob && ob.global_cap_usd !== undefined ? ob.global_cap_usd : budget.global_cap_usd);
  return {
    needs_onboarding: ob ? Boolean(ob.needs_onboarding) : false,
    completed: ob ? Boolean(ob.completed || ob.completed_at) : configured,
    provider: providerId,
    provider_label: String((ob && ob.provider_label) || (provMeta && provMeta.label) || "Gemini"),
    model: String((ob && ob.model) || (provMeta && provMeta.default_model) || "gemini-4-neon"),
    fast_model: String((ob && ob.fast_model) || (provMeta && provMeta.default_fast_model) || ""),
    base_url: String((ob && ob.base_url) || (provMeta && provMeta.default_base_url) || ""),
    api_key_env: String((ob && ob.api_key_env) || apiKey.api_key_env || (provMeta && provMeta.api_key_env) || "GEMINI_API_KEY"),
    requires_api_key: requiresKey,
    api_key_configured: configured,
    api_key_source: source,
    cache_support: (ob && ob.cache_support) || (provMeta && provMeta.cache_support) || { mode: "implicit_95", label: "" },
    storage_backend: String((ob && ob.storage_backend) || "keychain"),
    storage_label: String((ob && ob.storage_label) || "your OS keychain"),
    workspace_name: String((ob && ob.workspace_name) || (s.workspace && s.workspace.name) || s.workspace_name || "workspace"),
    global_cap_usd: Number.isFinite(capNum) && capNum >= 0.5 ? capNum : 20.0,
    active_persona: String(
      (ob && ob.active_persona) ||
      (state.promptsData && state.promptsData.active_persona) ||
      prompts.active_persona ||
      (s.stack && s.stack.active_persona) ||
      "chief_of_staff"
    ),
  };
}

export function getVoicePresetsList() {
  if (state.promptsData && Array.isArray(state.promptsData.personas) && state.promptsData.personas.length) {
    return state.promptsData.personas;
  }
  if (state.serverState && state.serverState.prompts && Array.isArray(state.serverState.prompts.personas) && state.serverState.prompts.personas.length) {
    return state.serverState.prompts.personas;
  }
  return DEFAULT_VOICE_PRESETS;
}

export function formatKeySourceLabel(source, storageBackend, storageLabel) {
  const key = String(source || "missing");
  if (storageLabel && key === String(storageBackend || "")) {
    return storageLabel;
  }
  return API_KEY_SOURCE_LABELS[key] || "Connected";
}

export function syncApiKeyBannerVisibility() {
  if (!dom.apiKeyBanner) return;
  const s = state.serverState;
  const apiKey = s && s.api_key && typeof s.api_key === "object" ? s.api_key : {};
  const apiCfg = Boolean(apiKey.configured) || apiKey.requires_api_key === false;
  if (apiCfg || state.onboardingOpen || dom.apiKeyBanner.dataset.dismissed === "true") {
    dom.apiKeyBanner.hidden = true;
    return;
  }
  if (dom.apiKeyBannerCopy) {
    dom.apiKeyBannerCopy.textContent =
      apiKey.message ||
      apiKey.hint ||
      "API key is not configured. Local project map, code checks, and style preview still run offline.";
  }
  dom.apiKeyBanner.hidden = false;
}

export function renderConnectionSummary() {
  if (!dom.prefConnectionSummary) return;
  const info = getOnboardingInfo();
  const sourceText = !info.requires_api_key
    ? "Local ($0.00)"
    : info.api_key_configured
    ? formatKeySourceLabel(info.api_key_source, info.storage_backend, info.storage_label)
    : "Offline";
  const provText = formatSafeToken(info.provider_label) + (info.model ? " (" + formatSafeToken(info.model) + ")" : "");
  const upd = state.serverState && state.serverState.update_available;
  const updText = upd && upd.latest_version
    ? " | Update available: v" + formatSafeToken(upd.latest_version) + " (" + formatSafeToken(upd.upgrade_command || "pip install -U git+https://github.com/lukeivers/stratum.git") + ")"
    : "";
  dom.prefConnectionSummary.textContent = provText + " | " + formatSafeToken(sourceText) + " | $" + info.global_cap_usd.toFixed(2) + " cap" + updText;
}

export function renderOnboardingProviderFields(providerId, opts) {
  const info = getOnboardingInfo();
  const prov = getProviderMeta(providerId || info.provider);
  const isSameProvider = prov.id === info.provider;
  const keepCurrentModel = Boolean(opts && opts.preserveActiveModel) && isSameProvider;
  const isLocal = Boolean(prov.is_local) || prov.requires_api_key === false;
  const keyConfigured = isLocal
    ? true
    : (prov.api_key_configured !== undefined ? Boolean(prov.api_key_configured) : (isSameProvider ? info.api_key_configured : false));
  const source = isLocal
    ? "local_no_key"
    : String(prov.api_key_source || (isSameProvider ? info.api_key_source : (keyConfigured ? "keychain" : "missing")));
  const envName = String(prov.api_key_env || (isSameProvider ? info.api_key_env : "API_KEY"));
  const provLabel = formatSafeToken(prov.label || prov.id);

  if (dom.onboardingCacheBadge) dom.onboardingCacheBadge.textContent = formatSafeToken((prov.cache_support && prov.cache_support.label) || "");
  if (dom.onboardingModelInput) {
    dom.onboardingModelInput.value = keepCurrentModel && info.model ? info.model : (prov.default_model || "");
    dom.onboardingModelInput.placeholder = prov.default_model || "Model name";
  }
  if (dom.onboardingBaseurlField) dom.onboardingBaseurlField.hidden = !isLocal;
  if (dom.onboardingBaseurlInput) {
    dom.onboardingBaseurlInput.value = isLocal ? (keepCurrentModel && info.base_url ? info.base_url : (prov.default_base_url || "")) : "";
    dom.onboardingBaseurlInput.placeholder = prov.default_base_url || "http://127.0.0.1:11434/v1";
  }

  const isEnvKey = !isLocal && keyConfigured && source === "env";
  const activeSourceLabel = formatKeySourceLabel(source, info.storage_backend, info.storage_label);
  if (dom.onboardingKeyInput) {
    dom.onboardingKeyInput.value = "";
    dom.onboardingKeyInput.hidden = isLocal;
    dom.onboardingKeyInput.placeholder = isEnvKey
      ? "Optional fallback key for shells without " + envName
      : keyConfigured
      ? "Leave blank to keep current key"
      : "Paste your " + provLabel + " API key";
  }
  if (dom.onboardingKeyLabel) {
    dom.onboardingKeyLabel.textContent = isLocal
      ? provLabel + " connection"
      : isEnvKey
      ? "Save fallback " + provLabel + " API key"
      : keyConfigured
      ? "Replace " + provLabel + " API key"
      : provLabel + " API key";
  }
  if (dom.onboardingKeyStatus) {
    dom.onboardingKeyStatus.textContent = isLocal ? "Local ($0.00)" : keyConfigured ? "Connected via " + formatSafeToken(activeSourceLabel) : "Not set";
  }
  if (dom.onboardingKeyHint) {
    dom.onboardingKeyHint.textContent = isLocal
      ? "No API key needed (runs locally at $0.00)."
      : isEnvKey
      ? formatSafeToken(envName) + " in your shell environment takes precedence over saved keys. Saving here stores a fallback in " +
        formatSafeToken(info.storage_label || "your OS keychain") + "; unset " + formatSafeToken(envName) + " in your shell to switch."
      : keyConfigured
      ? "Already detected from " + formatSafeToken(activeSourceLabel) + ". Enter a new key only to replace it."
      : "Saved in " + formatSafeToken(info.storage_label || "your OS keychain") + ", never in your workspace.";
  }
}

export function setOnboardingError(msg) {
  if (!dom.onboardingError) return;
  const cleaned = String(msg || "").trim();
  dom.onboardingError.textContent = cleaned;
  dom.onboardingError.hidden = !cleaned;
}

export function updateOnboardingCapPresetHighlight() {
  if (!dom.onboardingCapPresets || !dom.onboardingCapInput) return;
  const val = Number(dom.onboardingCapInput.value);
  dom.onboardingCapPresets.querySelectorAll("[data-onboarding-cap]").forEach((btn) => {
    const preset = Number(btn.getAttribute("data-onboarding-cap"));
    btn.dataset.active = String(Number.isFinite(val) && Math.abs(val - preset) < 0.001);
  });
}

export function renderOnboardingVoiceList() {
  if (!dom.onboardingVoiceList) return;
  const activeSlug = state.onboardingSelectedPersona || "chief_of_staff";
  dom.onboardingVoiceList.innerHTML = getVoicePresetsList().map((p) => {
    const slug = String(p.slug || "");
    const isActive = slug === activeSlug;
    const summary = formatSafeToken(p.summary || "");
    return (
      '<button type="button" class="voice-preset-card" role="radio" aria-checked="' + String(isActive) + '" data-active="' + String(isActive) + '" data-onboarding-persona="' + escapeHtml(slug) + '">' +
      '<div class="voice-preset-head"><span class="voice-preset-name">' + escapeHtml(formatSafeToken(p.name || slug)) + "</span></div>" +
      (summary ? '<span class="voice-preset-summary">' + escapeHtml(summary) + "</span>" : "") + "</button>"
    );
  }).join("");
}

function setOnboardingBusy(busy) {
  state.onboardingSaving = Boolean(busy);
  if (dom.btnOnboardingSubmit) dom.btnOnboardingSubmit.disabled = state.onboardingSaving;
  if (dom.btnOnboardingSecondary) dom.btnOnboardingSecondary.disabled = state.onboardingSaving;
}

export function openOnboardingSheet(mode) {
  if (!dom.onboardingBackdrop) return;
  dispatchDrawer({ type: "CLOSE_POPOVER" });
  const info = getOnboardingInfo();
  const resolvedMode = mode || (info.needs_onboarding ? "first_run" : "edit");
  state.onboardingMode = resolvedMode;
  state.onboardingOpen = true;
  state.onboardingSelectedPersona = info.active_persona || "chief_of_staff";
  state.onboardingSelectedProvider = info.provider || "gemini";
  setOnboardingBusy(false);
  setOnboardingError("");

  const isFirstRun = resolvedMode === "first_run";
  if (dom.onboardingTitle) dom.onboardingTitle.textContent = isFirstRun ? "Set up Stratum" : "Connection & Spending Cap";
  if (dom.onboardingSubtitle) {
    dom.onboardingSubtitle.textContent = isFirstRun
      ? "Choose your provider, set a spending cap, and pick a starting voice."
      : "Update your provider, API key, spending cap, or default voice.";
  }
  if (dom.onboardingWorkspacePill) dom.onboardingWorkspacePill.textContent = formatSafeToken(info.workspace_name || "workspace");
  if (dom.onboardingProviderSelect) {
    dom.onboardingProviderSelect.innerHTML = getProvidersCatalog()
      .map((p) => '<option value="' + escapeHtml(p.id) + '">' + escapeHtml(formatSafeToken(p.label || p.id)) + "</option>")
      .join("");
    dom.onboardingProviderSelect.value = state.onboardingSelectedProvider;
  }
  renderOnboardingProviderFields(state.onboardingSelectedProvider, { preserveActiveModel: true });
  if (dom.onboardingCapInput) dom.onboardingCapInput.value = String(info.global_cap_usd);
  updateOnboardingCapPresetHighlight();
  renderOnboardingVoiceList();
  if (dom.btnOnboardingSubmit) dom.btnOnboardingSubmit.textContent = isFirstRun ? "Start" : "Save";
  if (dom.btnOnboardingSecondary) dom.btnOnboardingSecondary.textContent = isFirstRun ? "Explore offline" : "Cancel";
  dom.onboardingBackdrop.hidden = false;
  syncApiKeyBannerVisibility();

  const activeProv = getProviderMeta(state.onboardingSelectedProvider);
  const needsKeyInput = activeProv.requires_api_key !== false && !info.api_key_configured;
  if (needsKeyInput && dom.onboardingKeyInput && !dom.onboardingKeyInput.hidden) dom.onboardingKeyInput.focus();
  else if (dom.onboardingCapInput) dom.onboardingCapInput.focus();
}

export function closeOnboardingSheet() {
  if (!dom.onboardingBackdrop) return;
  if (dom.onboardingKeyInput) dom.onboardingKeyInput.value = "";
  state.onboardingOpen = false;
  state.onboardingDismissedOnce = true;
  setOnboardingBusy(false);
  setOnboardingError("");
  dom.onboardingBackdrop.hidden = true;
  syncApiKeyBannerVisibility();
}

export async function submitOnboarding(skipApiKey) {
  if (state.onboardingSaving) return;
  const info = getOnboardingInfo();
  const providerId = (dom.onboardingProviderSelect && dom.onboardingProviderSelect.value) || state.onboardingSelectedProvider || info.provider || "gemini";
  const prov = getProviderMeta(providerId);
  const isLocal = Boolean(prov.is_local) || prov.requires_api_key === false;
  const provConfigured = isLocal
    ? true
    : (prov.api_key_configured !== undefined ? Boolean(prov.api_key_configured) : (prov.id === info.provider ? info.api_key_configured : false));
  const rawKey = !isLocal && dom.onboardingKeyInput ? dom.onboardingKeyInput.value.trim() : "";
  const modelVal = dom.onboardingModelInput ? dom.onboardingModelInput.value.trim() : (prov.default_model || "");
  const baseUrlVal = isLocal && dom.onboardingBaseurlInput ? dom.onboardingBaseurlInput.value.trim() : "";

  const capNum = Number(dom.onboardingCapInput ? dom.onboardingCapInput.value : info.global_cap_usd);
  if (!Number.isFinite(capNum) || capNum < 0.5 || capNum > 10000) {
    setOnboardingError("Enter a spending cap between $0.50 and $10,000.");
    if (dom.onboardingCapInput) dom.onboardingCapInput.focus();
    return;
  }
  if (isLocal && baseUrlVal && !/^https?:\/\//i.test(baseUrlVal)) {
    setOnboardingError("Enter a valid loopback URL starting with http:// or https://.");
    if (dom.onboardingBaseurlInput) dom.onboardingBaseurlInput.focus();
    return;
  }
  if (!skipApiKey && !isLocal && !provConfigured && !rawKey && state.onboardingMode === "first_run") {
    setOnboardingError("Paste an API key above, switch to a local provider, or click Explore offline.");
    if (dom.onboardingKeyInput) dom.onboardingKeyInput.focus();
    return;
  }

  if (dom.onboardingKeyInput) dom.onboardingKeyInput.value = "";

  const activePersona = state.onboardingSelectedPersona || info.active_persona || "chief_of_staff";
  const payload = {
    provider: providerId,
    model: modelVal || prov.default_model || "",
    api_key: skipApiKey || isLocal ? "" : rawKey,
    global_cap_usd: capNum,
    active_persona: activePersona,
    skip: Boolean(skipApiKey),
    skip_api_key: Boolean(skipApiKey),
  };
  if (isLocal && baseUrlVal) payload.base_url = baseUrlVal;

  setOnboardingError("");
  setOnboardingBusy(true);
  try {
    const data = await apiJson("/api/onboarding/complete", { method: "POST", body: JSON.stringify(payload) });
    if (state.promptsData && activePersona && state.promptsData.active_persona !== activePersona) {
      state.promptsData.active_persona = activePersona;
      state.voiceDirty = false;
      state.voiceLintOverride = null;
      state.voiceSaveMsg = "";
    }
    closeOnboardingSheet();
    if (data && data.state) hooks.applyServerStateObject(data.state);
    else await hooks.refreshState(state.selectedPack);
    updateWhisperBar(skipApiKey ? "Offline mode ready" : "Setup saved");
  } catch (err) {
    setOnboardingBusy(false);
    setOnboardingError((err && err.message) || "Could not save settings.");
  }
}

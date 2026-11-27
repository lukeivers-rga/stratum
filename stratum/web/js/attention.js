// Level 2: Passive unfocused tab title + inline SVG data-URI favicon state +
// BroadcastChannel-deduplicated opt-in browser notifications (P2).

const BASE_TITLE = "Stratum";
const CHANNEL_NAME = "stratum-attention";

const FAVICON_COLORS = {
  idle: "#73706a",
  running: "#c98b34",
  approval: "#d4842a",
  done: "#4a8f63",
  error: "#c94c4c",
};

let _channel = null;
let _seenNotifyKeys = new Set();
let _currentKind = "idle";
let _notificationsOptIn = false;

function buildFaviconHref(color) {
  const svg =
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">' +
    '<rect width="16" height="16" rx="4" fill="#1b1a18"/>' +
    '<circle cx="8" cy="8" r="4.5" fill="' + color + '"/></svg>';
  return "data:image/svg+xml," + encodeURIComponent(svg);
}

function setFaviconKind(kind) {
  if (typeof document === "undefined" || !document.head) return;
  let link = document.querySelector('link[rel="icon"]');
  if (!link) {
    link = document.createElement("link");
    link.rel = "icon";
    document.head.appendChild(link);
  }
  link.href = buildFaviconHref(FAVICON_COLORS[kind] || FAVICON_COLORS.idle);
}

function recordSeenKey(key) {
  if (!key) return;
  _seenNotifyKeys.add(key);
  if (_seenNotifyKeys.size > 60) {
    const first = _seenNotifyKeys.values().next().value;
    if (first !== undefined) _seenNotifyKeys.delete(first);
  }
}

export function isDocumentHidden() {
  return typeof document !== "undefined" && (Boolean(document.hidden) || document.visibilityState === "hidden");
}

export function clearAttention() {
  _currentKind = "idle";
  if (typeof document !== "undefined") document.title = BASE_TITLE;
  setFaviconKind("idle");
}

export function signalAttention(kind, detail, dedupeKey) {
  const k = kind === "approval" || kind === "done" || kind === "error" || kind === "running" ? kind : "idle";
  _currentKind = k;
  setFaviconKind(k);
  if (typeof document === "undefined") return;
  if (!isDocumentHidden() && k !== "running") {
    document.title = BASE_TITLE;
    return;
  }
  const prefix = k === "approval"
    ? "[Action needed] "
    : k === "error"
    ? "[Error] "
    : k === "done"
    ? "[Ready] "
    : k === "running"
    ? "[Working] "
    : "";
  document.title = prefix + BASE_TITLE;

  if (k === "running" || !isDocumentHidden() || !_notificationsOptIn) return;
  if (typeof Notification === "undefined" || Notification.permission !== "granted") return;
  const key = String(dedupeKey || (k + ":" + (detail || "")));
  if (_seenNotifyKeys.has(key)) return;
  recordSeenKey(key);
  if (_channel) {
    try { _channel.postMessage({ type: "notified", key }); } catch (_err) { /* ignore */ }
  }
  try {
    new Notification(prefix.trim() || BASE_TITLE, {
      body: String(detail || "Stratum update"),
      tag: key,
    });
  } catch (_err) {
    // Non-fatal in headless or restricted contexts
  }
}

export async function requestAttentionNotifications() {
  if (typeof Notification === "undefined") return "unsupported";
  if (Notification.permission === "granted") {
    _notificationsOptIn = true;
    return "granted";
  }
  if (Notification.permission === "denied") return "denied";
  try {
    const perm = await Notification.requestPermission();
    _notificationsOptIn = perm === "granted";
    return perm;
  } catch (_err) {
    return "denied";
  }
}

export function initAttention() {
  if (typeof window === "undefined" || typeof document === "undefined") return;
  setFaviconKind("idle");
  if (typeof BroadcastChannel === "function" && !_channel) {
    try {
      _channel = new BroadcastChannel(CHANNEL_NAME);
      _channel.onmessage = (ev) => {
        if (ev && ev.data && ev.data.type === "notified" && ev.data.key) recordSeenKey(String(ev.data.key));
      };
    } catch (_err) {
      _channel = null;
    }
  }
  const onFocusOrVisible = () => {
    if (!isDocumentHidden() && _currentKind !== "running") clearAttention();
  };
  window.addEventListener("focus", onFocusOrVisible);
  document.addEventListener("visibilitychange", onFocusOrVisible);
}

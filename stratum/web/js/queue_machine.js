// Level 0 pure state machine (zero DOM) for composer send | steer | queue separation,
// auto-pausing queued follow-ups on error/budget/approval, and lossless failed-turn retry (P1).

let _queueSeq = 0;

function nextQueueId() {
  _queueSeq += 1;
  return "q_" + _queueSeq;
}

export function createQueueState() {
  return {
    items: [],
    paused: false,
    pauseReason: "",
    failedTurn: null,
  };
}

export function queueMachine(prev, event) {
  const s = prev || createQueueState();
  const ev = event || {};
  const clone = (patch) => Object.assign({}, s, { items: s.items.slice() }, patch || {});

  if (ev.type === "SUBMIT_INTENT") {
    const text = String(ev.text || "").trim();
    if (!text) return { state: s, effects: [] };
    const attachments = Array.isArray(ev.attachments) ? ev.attachments.slice() : [];
    const topicId = ev.topicId ? String(ev.topicId) : null;
    if (ev.hasSteerTarget) {
      return { state: s, effects: [{ type: "steer", text }] };
    }
    if (ev.forceQueue && ev.hasActiveRun) {
      const item = {
        id: String(ev.id || nextQueueId()),
        text,
        attachments,
        topicId,
        threadId: String(ev.threadId || "main"),
      };
      return {
        state: clone({ items: s.items.concat([item]) }),
        effects: [{ type: "render_queue" }],
      };
    }
    return {
      state: clone({ failedTurn: null }),
      effects: [{ type: "send_now", text, attachments, topicId }],
    };
  }

  if (ev.type === "ENQUEUE") {
    const text = String(ev.text || "").trim();
    if (!text) return { state: s, effects: [] };
    const item = {
      id: String(ev.id || nextQueueId()),
      text,
      attachments: Array.isArray(ev.attachments) ? ev.attachments.slice() : [],
      topicId: ev.topicId ? String(ev.topicId) : null,
      threadId: String(ev.threadId || "main"),
    };
    return {
      state: clone({ items: s.items.concat([item]) }),
      effects: [{ type: "render_queue" }],
    };
  }

  if (ev.type === "REMOVE_QUEUED") {
    const id = String(ev.id || "");
    const nextItems = s.items.filter((x) => x.id !== id);
    const paused = nextItems.length > 0 ? s.paused : false;
    const pauseReason = nextItems.length > 0 ? s.pauseReason : "";
    return {
      state: clone({ items: nextItems, paused, pauseReason }),
      effects: [{ type: "render_queue" }],
    };
  }

  if (ev.type === "CLEAR_QUEUE") {
    return {
      state: clone({ items: [], paused: false, pauseReason: "" }),
      effects: [{ type: "render_queue" }],
    };
  }

  if (ev.type === "PAUSE_QUEUE") {
    if (!s.items.length) return { state: s, effects: [] };
    const reason = String(ev.reason || "Paused queued follow-ups").trim();
    return {
      state: clone({ paused: true, pauseReason: reason }),
      effects: [{ type: "render_queue" }],
    };
  }

  if (ev.type === "RESUME_QUEUE") {
    if (!s.items.length) {
      return { state: clone({ paused: false, pauseReason: "" }), effects: [{ type: "render_queue" }] };
    }
    if (ev.hasActiveRun) {
      return { state: clone({ paused: false, pauseReason: "" }), effects: [{ type: "render_queue" }] };
    }
    const [head, ...rest] = s.items;
    return {
      state: clone({ items: rest, paused: false, pauseReason: "" }),
      effects: [{ type: "render_queue" }, { type: "dispatch_queued", item: head }],
    };
  }

  if (ev.type === "RUN_IDLE") {
    if (s.paused || !s.items.length) return { state: s, effects: [] };
    const [head, ...rest] = s.items;
    return {
      state: clone({ items: rest }),
      effects: [{ type: "render_queue" }, { type: "dispatch_queued", item: head }],
    };
  }

  if (ev.type === "RECORD_FAILED") {
    const text = String(ev.text || "").trim();
    if (!text) return { state: s, effects: [] };
    const failedTurn = {
      text,
      attachments: Array.isArray(ev.attachments) ? ev.attachments.slice() : [],
      topicId: ev.topicId ? String(ev.topicId) : null,
      threadId: String(ev.threadId || "main"),
      error: String(ev.error || "Request failed"),
    };
    const shouldPause = s.items.length > 0;
    return {
      state: clone({
        failedTurn,
        paused: shouldPause ? true : s.paused,
        pauseReason: shouldPause ? "Paused because the previous turn failed." : s.pauseReason,
      }),
      effects: [{ type: "render_queue" }],
    };
  }

  if (ev.type === "RETRY_FAILED") {
    if (!s.failedTurn) return { state: s, effects: [] };
    const payload = Object.assign({}, s.failedTurn, {
      attachments: (s.failedTurn.attachments || []).slice(),
    });
    return {
      state: clone({ failedTurn: null }),
      effects: [{ type: "render_queue" }, { type: "retry_failed", failedTurn: payload }],
    };
  }

  if (ev.type === "DISMISS_FAILED") {
    if (!s.failedTurn) return { state: s, effects: [] };
    return {
      state: clone({ failedTurn: null }),
      effects: [{ type: "render_queue" }],
    };
  }

  if (ev.type === "RESET") {
    return { state: createQueueState(), effects: [{ type: "render_queue" }] };
  }

  return { state: s, effects: [] };
}

# Architecture & 3-Layer Downhill Spine (Zone B)

> **Purpose:** This document is Zone B of the 3-Layer Downhill Development Stack. It translates the frozen product promises in `PRODUCT.md` (Zone A) into explicit structural representations (DAG layers, pure state machines, persistence contracts, security choke points, and verification coverage) so implementation and tests (Zone C) fall downhill cleanly and stay minimal.

## 1. The 3-Layer Downhill Development Process

```text
  Left-to-Right (Generation flows downhill)
  --------------------------------------------------------------------->
  [ Zone A: PRODUCT.md ]  -->  [ Zone B: ARCHITECTURE.md & Contracts ]  -->  [ Zone C: Code & Living Tests ]
  Frozen user promise,          DAG layers, pure state machines,              Disposable modules & tests
  ergonomics, anti-goals        persistence schemas, security choke,          that implement & verify
                                coverage matrix                               Zone A + Zone B
  <---------------------------------------------------------------------
  Right-to-Left (Subtractive Alignment)
  Every file, route, UI control, and test in Zone C must trace upward to Zone A + Zone B.
  Anything orphaned, superseded, or misaligned is removed rather than worked around.
```

### Operating Laws
1. **Product-First Diagnosis:** Audit gaps by reading `PRODUCT.md` against the live system rather than patching isolated symptoms ad hoc.
2. **Representation Before Code:** Before writing multi-file fixes, update Zone B (state machines, data/persistence schemas, route contracts, and module boundaries) so implementation is mechanical and concise.
3. **Right-to-Left Subtraction:** Whenever a change lands or an alignment pass runs, explicitly prune obsolete code, historical demos, stray artifacts, and superseded/duplicate tests that no longer trace to `PRODUCT.md`.
4. **Structural Completeness Over Arbitrary Caps:** Keep modules cohesive and cleanly layered (`audit-code` structural gates: Python `<= 650` lines, JS `<= 650` lines, CSS `<= 1,500` lines, zero import cycles, zero silent exception handlers).

## 2. Structural Spine (Current System Contracts)

### Backend DAG (`stratum/`)
- **L0 Pure Contracts & Security:** `contracts.py`, `contracts_runtime.py`, `security.py` (single security choke point for path confinement, symlink checks, hard-blocked paths, BiDi/secret scrubbing, and OS sandbox denial classification), `proc_guard.py` (`setpgid` process-group ownership, cancel teardown via `os.killpg`, crash orphan reaping), `budget.py` (pricing + `MODEL_CONTEXT_WINDOWS`), `gates.py`, `ui_gate.py`.
- **L1 Storage, Physics & Resilience:** `perimeter.py` (strict `Host`/`Origin` + ephemeral per-boot `X-Stratum-Session-Token` check for all localhost HTTP/SSE endpoints), `media.py` (magic-byte-verified image/PDF intake, pixel-bomb & size caps, token estimation, perimeter-guarded media serving, and multi-provider multimodal wire adapters), `update_check.py` (non-blocking, opt-out 24h-cached PyPI `stratum-ai` version check, disabled on `--offline` or `STRATUM_NO_UPDATE_CHECK=1`, no redirects, zero telemetry), `fold_physics.py` (KV-cache breakeven + context-window folding physics + behavioral `ProgressCircuitBreaker`), `transcript_repair.py` (orphaned tool-call repair, cross-provider signature stripping, safety-rejection isolation), `provider_retry.py` (`Retry-After`-aware bounded backoff + prefill-vs-stream timeout separation), `threads.py`, `thread_projections.py` (event-sourced projections + durable `TimelineEvent` fields: `thought_text`, `workstream_steps`, `previewable_files`, `truncated`), `memory_store.py`, `profile_stack.py`, `skills.py`, `taste.py`, `terrain.py`.
- **L2 Execution & Orchestration:** `providers.py`, `provider_anthropic.py`, `engine.py`, `folding.py`, `phase_folding.py`, `permanent_thread.py`, `thread_router.py`, `thread_turns.py`, `thread_turn_exec.py`, `relay.py`, `second_opinion.py`, `counterweights.py` (parallel 2-3 lens unanchored Counterweights fan-out reusing frozen Tier-1 KV-cache prefix + 2-phase `BudgetLedger` reservations + calm synthesis), `mcp_client.py`, `mcp_server.py`.
- **L3 Server & CLI Surfaces:** `server_runtime.py`, `server_ops.py`, `server_preview.py` (content-inspected safe preview + secret-path denylist), `server_streams.py` (detached server-owned run workers + monotonic `Last-Event-ID` SSE observer bus), `http_routes.py` (declarative route table, `GET /api/events`, `PUT /api/ui-state`, `GET /api/workspace/files`, `GET /api/timeline?around_turn=`, `GET /api/artifacts/media/<note_id>`), `server.py`, `cli.py`, `ctl_client.py`.

### Frontend DAG (`stratum/web/`)
- **Zero-build native ES modules (`web/js/`, zero external CDN fonts/scripts, zero `localStorage`/`sessionStorage`, every `.js <= 650L`):**
  - **L0 Pure Logic (zero DOM):** `machines.js` (`drawerMachine`, `approvalMachine`, `workstreamMachine`, `rollbackMachine`), `queue_machine.js` (composer `send | steer | queue` mode, auto-pausing follow-up queue on error/budget/approval, lossless failed-turn retry payload), `format.js` (full XSS-safe Markdown `h1..h6`/nested lists/checklists/strikethrough/emphasis/tables + zero-dep LaTeX/math typography + content-type preview helpers + BiDi/CSP helpers).
  - **L1 State & Transport:** `store.js` (client state, DOM cache, authenticated `apiJson` sending `X-Stratum-Session-Token` on ALL `/api/*` methods, debounced `/api/ui-state` draft/theme sync).
  - **L2 Surface Modules:** `composer.js` (auto-growing multi-line `<textarea>`, `Shift+Enter`, draft retention/recall, Stop/Steer vs. Queue-Next, Retry-from-error, Edit & Branch, clipboard paste/drop/picker dispatch), `attachments.js` (click-to-inspect/edit text & multimodal image/PDF chips with pre-send thumbnails, size/token weight, raw-paste override on `>= 4000` chars, inline `@` workspace file autocomplete), `opinion.js` (Second Opinion single-lens + 1-click parallel multi-lens Counterweights view & `Fold findings back` inside `#opinion-pane`), `attention.js` (passive unfocused tab title/favicon state + `BroadcastChannel`-deduplicated opt-in `Notification`), `sidebar.js`, `approvals.js`, `timeline.js` (unclamped reading flow, Jump-to-live-tail, durable reasoning/tool/preview hydration, full-message/code copy, `max_tokens` one-click `Continue`), `streams.js` (authenticated `fetch` SSE + `Last-Event-ID` replay + `visibilitychange`/`online`/`focus` reconciliation + visible `"Reconnecting..."` indicator), `folio_memory.js`, `folio_prefs.js`, `folio_git.js`, `folio_tools.js`, `onboarding.js`, `cmdk.js` (full-text search with `around_turn` jump + authenticated Blob export).
  - **L3 Entrypoint:** `app.js` (hook wiring, delegated events, layered `Escape` handling, hydration).

## 3. Active Product-Alignment Contracts (Zone B)

1. **P1 Authoring, Draft Safety, Queue/Steer & Transparent Attachments:**
   - `#prompt-input` and `#docked-task-input` are auto-growing `<textarea>` controls (`Enter` submits, `Shift+Enter` newline, IME-safe).
   - Unsent drafts and theme persist server-side via `PUT /api/ui-state` (`.thread_state/ui_state.json`, returned in `/api/state.ui_state`) keeping `localStorage`/`sessionStorage` strictly empty (`0` keys). Failed turns (HTTP or mid-stream SSE error) preserve prompt text + attachments and expose one-click lossless `Retry`. Prior user turns expose `Reuse` and non-destructive `Edit & branch`.
   - When a run is active, `queue_machine.js` cleanly separates `Stop`/`Steer` from `Queue next`; queued follow-ups automatically pause on errors, budget limits, or pending approval gates rather than firing blindly.
   - `attachments.js` makes pre-send chips click-to-inspect/edit with approximate byte/token weight, offers raw-paste override on large pastes (`>= 4000` chars), and provides inline `@` workspace file autocomplete (`GET /api/workspace/files`).
   - **Multimodal Context Intake (`media.py`, `attachments.js`, `composer.js`, `engine.py`, `provider_anthropic.py`, `providers.py`):**
     - Supports clipboard paste (`Cmd+V` via `clipboardData.files` + `clipboardData.items`), drag-and-drop, workspace file attach, and local file picker for `.png`, `.jpg`/`.jpeg`, `.webp` (`<= 5 MiB`, max 16,384px edge / 40M pixels) and `.pdf` (`<= 10 MiB`), max 6 media items / 16 MiB raw per turn. JSON body ceiling widens to `16 MiB` exclusively on `/api/memory/attach` and `/api/artifacts/attach` (all other routes stay `2 MiB`).
     - Server validates magic bytes (`PNG`/`JPEG`/`WEBP`/`%PDF-`) and rejects declared-vs-sniffed MIME mismatches, `.svg`/`.html`/`.js` uploads, and pixel bombs. Raw media bytes persist atomically (`0o600`) under `state_dir/artifacts/<note_id><ext>` (never duplicated as base64 in `nodes/*.json` or `events.jsonl`) and unlink on `Forget`/`hard_redact`.
     - `GET /api/artifacts/media/<note_id>` enforces full loopback `Host`/`Origin` + `X-Stratum-Session-Token` perimeter auth, regex `^sn_[a-f0-9]{8,16}$`, symlink-free realpath jail, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Content-Security-Policy: default-src 'none'; sandbox`. Pre-send thumbnails in `attachments.js` use revoked `blob:` URLs strictly for verified raster image MIMEs (never raw `data:` SVG/HTML).
     - Off-the-Record (`ephemeralMode`) privacy parity: both UI and backend reject persistent media attachment writes while Off the record (zero bytes written to `artifacts/`, `memory.sqlite`, `nodes/`, or `events.jsonl`).
     - Canonical harness content blocks (`{"type": "image"|"document", "mime_type": ..., "data": "<b64>"}`) are injected just-in-time on Step 0 with explicit data-only untrusted-content framing, estimated with multimodal token counts in `BudgetedBackend` (never `len(base64)/4`), and forwarded natively to Gemini Interactions (`image`/`document`), Anthropic Messages (`base64` `image`/`document`), and OpenAI Chat Completions (`image_url` / `file`), with graceful non-crashing text fallback on text-only/local endpoints.
2. **P2 Durable Observability, Attention, & Resource Legibility:**
   - `/api/chat` and `/api/relay` execute on detached server-owned worker threads publishing into `ActiveRunRegistry`'s monotonic `event_id` ring buffer (retaining terminal `done`/`error` events after completion). `_format_sse` emits `id: <seq>\n`, and `GET /api/events` replays missed events from `Last-Event-ID`.
   - Frontend connects `/api/events` via authenticated `fetch` SSE (sending `X-Stratum-Session-Token` + `Last-Event-ID`), reconciles on `visibilitychange`/`online`/`focus`, and displays a calm `"Reconnecting..."` state on transient drops.
   - `attention.js` signals `approval`/`done`/`error` via tab title/favicon while hidden and deduplicates opt-in browser notifications across tabs via `BroadcastChannel`.
   - `#whisper-bar` quietly shows active context-window %, KV-cache hit %, and live run spend. Output truncations (`finish_reason="length"` / `stop_reason="max_tokens"`) propagate `truncated=True` (`halt_reason="max_tokens"`) and render a one-click `Continue` action.
   - Assistant `TimelineEvent` records persist `thought_text`, `workstream_steps`, `previewable_files`, and `truncated` to `events.jsonl`.
3. **P3 Technical Readability, Retrieval & Lossless Export:**
   - `format.js` renders full safe Markdown (`h1..h6`, nested lists, checklists, strikethrough, emphasis, tables, blockquotes, fenced code) plus zero-dep LaTeX/math. Code blocks and full messages offer verified one-click Copy.
   - `search_export.py` indexes full turn text (no `[:4000]` cap). `GET /api/timeline?around_turn=<N>` enables `cmdk.js` cross-thread jump to turns outside the initial 80-turn page. Exports preserve `thought_text`, `workstream_steps`, `previewable_files`, and `relay_summary` without mutating fenced code blocks.
4. **P4 Perimeter, Process Ownership, Scoped OCC & Rendered Continuity:**
   - `perimeter.py` enforces strict loopback `Host`/`Origin` + ephemeral per-boot `X-Stratum-Session-Token` (`<meta name="stratum-session-token">`) on ALL `GET`/`POST`/`PUT`/`PATCH`/`DELETE` `/api/*` and `/api/events` (with `/api/health` restricted to minimal liveness + `Host` check, and `/api/preview/` using its dedicated read-only `pt` token + strict `Host` + opaque-origin CSP).
   - **Identity, Config & Hard-Block Parity (`secrets.py`, `workspaces.py`, `sandbox.py`, `update_check.py`):** Writes live under `~/.config/stratum` (`STRATUM_CONFIG_DIR`), `~/.local/state/stratum` (`STRATUM_STATE_DIR`), Keychain account `-a stratum`, and `.stratum/permissions.json`. Keychain/config reads fall back read-only to legacy `-a stack-harness` / `~/.config/stack-harness` when no explicit `config_dir` or `STRATUM_CONFIG_DIR` is set. Hard-block walls and subprocess env scrubbers protect BOTH `stratum` AND legacy `stack-harness` paths/env vars. Optional PyPI update check (`https://pypi.org/pypi/stratum-ai/json`, 24h cached in `<config_dir>/update_check.json`, no redirects, short timeout, zero telemetry) is strictly disabled under `--offline`, `STRATUM_NO_UPDATE_CHECK=1`, or test `backend_factory`, and surfaces only as a quiet 1-line note when a newer release exists.
   - `proc_guard.py` runs shell/test commands, `git`, and stdio MCP servers in owned process groups (`start_new_session=True`), polls `cancel_token`, tears down full groups via `os.killpg`, and persists owned PGIDs for crash orphan reaping on server startup.
   - `tools_fs.py` keys `read_ledger` by canonical `os.path.realpath` and rejects overwrites/edits of existing files whose disk content hash drifts or was never read (clean `STALE_FILE_CONTENT` conflict receipt; never clobbers external edits, never mutates `.git`).
   - `server_preview.py` uses safe content/UTF-8 inspection + `is_secret_relpath` denylist (no narrow 10-extension cage) so any readable workspace file opens in-app inside the right Folio (`data-folio-mode="preview"`).
5. **P5 Responsive & Accessible Visual Craft:**
   - Mobile sidebar drawer (`<= 960px`) participates in `drawerMachine` (exclusive with Inspect, outside-click & `Escape` dismiss). `.topbar` and `.topic-view-bar` adapt cleanly at `<= 640px`. Theme initializes from `ui_state.theme` or `prefers-color-scheme`.
6. **P6 Real-Physics Execution, Self-Healing Integrity & Zero Artificial Cages:**
   - **Cache-Aware Folding Physics (`fold_physics.py`):** Fold mid-turn ONLY on genuine context-window pressure (`working_tokens >= 0.80 * active_model_context_window`). At natural cognitive boundaries (work-unit completion / topic switch / post-turn idle), fold iff economic breakeven holds: `k_rem * (fold_tokens - summary_tokens) * rate_cached > summary_tokens * rate_cache_write + distill_cost` AND `summary_tokens < fold_tokens`. Never bust warm KV caches at a net economic loss on fixed 35K/step/tool counters.
   - **Self-Healing Transcripts (`transcript_repair.py`):** Auto-repair orphaned `function_call` steps with synthetic interrupted `function_result`, strip/normalize vendor-specific `thought.signature` across provider boundaries, and isolate upstream safety rejections without corrupting thread state.
   - **Typed Recovery & Behavioral Breakers (`provider_retry.py`, `fold_physics.py`):** Bounded `Retry-After`-aware backoff on `429`/`502`/`503`/`504`/`529` with automatic primary recovery; separate `prefill_timeout_s` vs. `stream_idle_timeout_s`; `ProgressCircuitBreaker` halts on observable non-progress (repeating identical tool-call fingerprints regardless of `is_error`, alternating `A->B->A->B` ping-pong, `>= 5` consecutive errors, repeated `fold_aborted`) instead of arbitrary step limits.
   - **Zero Artificial Cages:** Decouple model/effort from tool availability (remove brittle `_WORK_TIER_CUE_RE` / 180-char tool stripping); allow composable Relay stage plans (no fixed 4-stage lock or arbitrary `[:2800]` truncation); unify open normalized scopes on `ScopeRegistry`; enforce untrusted quarantine/envelopes sharply at `>= T3_EXTERNAL_UNTRUSTED` rather than penalizing trusted local workspace files (`T2_LOCAL_WORKSPACE`).
   - **Parallel Multi-Lens Counterweights (`counterweights.py`, `second_opinion.py`, `opinion.js`):**
     - Lives strictly inside the existing `Second opinion...` flow (`#opinion-pane`, turn lens picker, and `Cmd+K`; zero new top-level chrome, zero Equilibrium Puck, strictly 3 Folio tabs).
     - `POST /api/second-opinion` accepts `mode: "counterweights"` with optional `lens_ids` (2 to 3 distinct known lenses; defaults to `reliability_engineer`, `security_auditor`, `plain_english_editor`).
     - Compiles the frozen Tier-1 `system_instruction` once and fans out parallel unanchored lenses (`ThreadPoolExecutor`, `base_prefix_steps=[]`, `unanchored=True` Cross-Topic Bridge suppression) so every lens shares the byte-identical Tier-1 KV-cache prefix.
     - Each `readonly` lens receives its own fresh `WorkspaceTools` instance hard-locked to `LOCAL_READONLY_LENS_TOOLS` (`read_file`, `list_files`, `grep`, `readonly=True`, `disable_web_search=True`, `mcp_registry=None`, zero exfil tools). All parallel calls share the parent `run_id` over file-locked 2-phase `BudgetLedger` reservations.
     - Tolerates partial lens failure cleanly, synthesizes surviving lenses inside nonce-fenced `<lens_report>` envelopes into three calm sections (`Agreements`, `Sharpest Disagreements`, `Blind Spots & Open Risks`, zero em dashes), and feeds existing `Fold findings back` (`T2+` nonce-fenced `<archived_data>` quarantine).
     - Inert Stage 4 museum stubs (`CounterweightSpec`, `StageSpec.counterweights`, `isolated_worktree` write-scope literal) are pruned from `contracts_runtime.py` and `contracts.py`.

## 4. Product-to-Verification Coverage Matrix

Every `PRODUCT.md` invariant must maintain live automated verification in Zone C:

| Zone A Invariant | Zone B Structural Owner | Zone C Verification Surface |
| --- | --- | --- |
| **P1. Authoring & Input Ergonomics** | `web/js/composer.js`, `attachments.js`, `queue_machine.js`, `media.py`, `PUT /api/ui-state`, `GET /api/workspace/files`, `GET /api/artifacts/media/<note_id>` | Real-browser E2E (`tests/test_e2e_workflows_*.py`, `tests/test_e2e_option_a.py`) + `tests/test_ui_machines.mjs` + `tests/test_option_a_backend.py` |
| **P2. Live Observability, Attention & Durability** | `workstreamMachine`, `attention.js`, `ActiveRunRegistry` monotonic `Last-Event-ID` bus, `server_streams.py`, durable `TimelineEvent` | Backend observer/replay/truncation tests + real-browser reload & live-stream E2E tests |
| **P3. Technical Readability, Search & Export** | `web/js/format.js`, `search_export.py`, `GET /api/timeline?around_turn=`, `cmdk.js` | `node --test tests/test_ui_machines.mjs` + search/export/jump unit & E2E tests |
| **P4. Memory, Reversibility, Perimeter & Process Safety** | `perimeter.py`, `proc_guard.py`, `security.py`, `tools_fs.py` canonical OCC, `server_preview.py`, `folio_prefs.js` | Perimeter 401/403, PGID teardown/reaper, OCC conflict, content-preview & E2E tests |
| **P5. Visual Craft & Accessibility** | `styles.css`, `drawerMachine` mobile exclusivity, `audit_ui_html` | `audit_ui_html` + `audit-code` + narrow-viewport E2E checks |
| **P6. Real-Physics Execution, Counterweights & Self-Healing Integrity** | `fold_physics.py`, `transcript_repair.py`, `provider_retry.py`, `thread_router.py`, `relay.py`, `counterweights.py`, `web/js/opinion.js`, `ScopeRegistry` | Cache-breakeven, non-progress breaker, transcript repair, `Retry-After`, Counterweights parallel/KV-cache/budget & cage-removal tests |

## 5. Subtractive Audit Protocol

Before closing any milestone or product-alignment pass:
1. Inventory all top-level directories, scripts, docs, and `tests/` files against `PRODUCT.md`.
2. Flag any artifact whose sole purpose is historical PoC preservation, superseded behavior, or duplicate coverage.
3. Verify zero broken references, zero lost invariant coverage, and passing gates (`pytest -q tests`, `node --test tests/test_ui_machines.mjs`, `audit-code stratum`, `audit_ui_html`) after removal.

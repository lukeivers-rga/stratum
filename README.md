# Stratum

An open-source, Apache-2.0, multi-provider AI workspace and agent harness (`stratum-ai` / `https://github.com/lukeivers/stratum`) built around **3-Zone Context Stacks**, **Lossless Phase Folding**, **Mechanical AST/UI Repellor Gates**, **OS-Sandboxed Tool Execution**, **Git-Native Turn Rollback**, **Multimodal Context Intake**, **Parallel Counterweights**, and **Permanent Topic-Scoped Threads**.

Zero third-party Python dependencies beyond `google-genai >= 3.5.0` (standard library HTTP/SSE transport for Anthropic, OpenAI, OpenRouter, Ollama, and LM Studio; stdlib SQLite FTS5 global search; stdlib `http.server` localhost Web Studio).

```mermaid
flowchart LR
    U[Human Prompt] --> R[Front-Door Router]
    R --> T[Permanent Thread Store]
    T --> S[3-Zone Context Stack]
    S --> P[Multi-Provider Adapter]
    P --> G[Approval + OS Sandbox Tools]
    G --> D[Per-Turn Snapshot & OCC Rollback]
    G --> M[Mechanical AST / UI Gates]
    M --> F[Lossless Sidecar Phase Fold]
    F --> T
```

## Quick Start

```bash
# 1. Launch the localhost Web Studio in any workspace (uvx or pip)
uvx --from stratum-ai stratum serve --workspace .

# Or install from PyPI / source
pip install stratum-ai
stratum serve --workspace .
```

First run opens the setup sheet in your browser where you pick a provider (Gemini, Anthropic, OpenAI, OpenRouter, or zero-cost local Ollama / LM Studio), optionally save your API key in your OS secret store (macOS Keychain, Linux Secret Service, Windows DPAPI, or `0600` local fallback), and set a cumulative USD spending cap.

### Zero-Spend Offline CLI Utilities

```bash
# Scan workspace terrain (<100ms, 0 file reads, $0.00)
stratum terrain .

# Run deterministic Python AST architecture audit
stratum audit-code stratum

# Lint skill packs and inspect cumulative budget ledger
stratum skills lint
stratum budget
```

## What Stratum Includes

1. **3-Zone Context Stacks & KV-Cache-Stable Prefixes (`stratum/stacks.py`, `terrain.py`)**
   - Compiles `Zone A` (durable or 30-day provisional craft packs with explicit attractors and repellors), `Zone B` (`.gitignore`-aware `<100ms` metadata-only terrain map), and `Zone C` (mechanical verification gates and scope-local scars) into a frozen Tier-1 prefix.
   - Exploits native provider caching honestly without faking metrics: implicit 95%-off KV caching on Gemini (`>= 6,145` tok), explicit `cache_control: {"type": "ephemeral"}` breakpoints on Anthropic (`system` + final tool), automatic prefix caching telemetry on OpenAI/OpenRouter, and `$0.00` local inference on Ollama and LM Studio.
2. **Permanent Threads & Multi-Path Composable Topics (`permanent_thread.py`, `threads.py`, `compose.py`, `counterweights.py`, `relay.py`)**
   - Decouples the append-only Human Timeline (`events.jsonl`) from Topic-Scoped Virtual Contexts (`nodes/<id>.json`) with silent lossless sidecar phase folding so peak context stays flat `O(1)`.
   - Supports concurrent topic lanes, `Relay` multi-stage pipelines (`explorer -> worker -> verifier -> reviewer`), `Second opinion` single-lens and parallel multi-lens `Counterweights` reviews, `Combine topics`, `Open in own thread`, and `Fold back`.
3. **Multi-Workspace Switching, 3-Layer Permissions & OS Sandboxing (`workspaces.py`, `permissions.py`, `sandbox.py`, `approvals.py`)**
   - Out-of-workspace state isolation under `~/.local/state/stratum/<sha16>/`, read-only/read-write extra mounts, and permanent hard-blocks on credentials (`~/.ssh`, `~/.aws`, `.env*`, secret stores, `.git`, `.stratum`).
   - 3-layer Global + Project permissions (project tightening applies immediately; widening rules are SHA+preset quarantined until explicitly trusted) plus OS-level subprocess confinement via macOS `sandbox-exec` (Seatbelt) and Linux `bwrap` (Bubblewrap).
   - Plan / Dry-Run mode locks writes and shell execution without breaking the frozen Tier-1 KV cache.
4. **Git-Native Daily Workflows & Per-Turn OCC Rollback (`git_ops.py`)**
   - `.gitignore`-aware `compile_terrain_map()`, `list_files()`, and `grep()` (both inside and outside Git repos).
   - Content-hashed pre-edit snapshots per turn with unified diffs and atomic all-or-nothing `sha256` OCC rollback (`409 Conflict` when disk files changed after the turn unless explicitly forced), working identically in non-Git folders.
   - Safe human-triggered Git controls (branch switch/create, explicit-path commits only, trojan `.git/config` hook/fsmonitor neutralization; zero `push`, `reset --hard`, `commit --amend`, or `add -A`).
5. **Multi-Provider Adapters, Multimodal Context, Global Search, Export & Usage History (`providers.py`, `media.py`, `search_export.py`)**
   - Pure-stdlib adapters for Gemini, Anthropic, OpenAI, OpenRouter, Ollama, and LM Studio with redirect blocking (`_NoRedirectHandler`), DNS-resolved SSRF checks, multimodal image/PDF forwarding, and secret-scrubbed error reporting.
   - Workspace-scoped SQLite FTS5 global search (`Cmd+K` / `Cmd+Shift+F`, `<15ms` warm), secret-scrubbed Markdown/JSON thread export, and provider/model/tier cost and cache-hit history (`GET /api/usage`).
6. **MCP `2026-07-28` Client & Server (`mcp_client.py`, `mcp_server.py`)**
   - Dual-role MCP support (connect external stdio/HTTP MCP servers with manifest SHA pinning and secret-elicitation guards, or expose `stratum mcp-server` to external editors).
7. **Workspace Bi-Temporal Memory, Stack-Notes & Offline Research Mode (`memory_store.py`, `stack_notes.py`, `memory_recall.py`, `security.py`)**
   - Single stdlib SQLite WAL + Porter FTS5 workspace memory (`memory.sqlite`, `0600`) with Pre-Compiled Artifact Stack-Notes, 5-Wall Anti-Laundering gates, `Forget` / `Hard Redact` tombstones, `Off the record` zero-disk mode, sandboxed artifact preview (`/api/preview/`), and `--offline` / `--max-steps` / `DOMAIN_STACK.md` air-gapped deep-research mode.

## Verified Empirical Benchmarks

Every benchmark below ran live against the Gemini 4 Interactions API (`gemini-4-neon` + `gemini-3.5-flash-lite`) with per-run cache isolation nonces, zero rigged spoilers, and full primary + sidecar cost accounting:

| Benchmark Domain | Standard Harness Baseline | Stratum | Verified Outcome |
| :--- | :--- | :--- | :--- |
| **1. 140-File M&A Data Room** (743 KB, 8 hidden landmines) | `A_append`: 100/100 (8/8), 7 steps, 92.9K peak tok, 18.6K out+thought, 146.0s, **$0.5891** | `S_stack_phase`: **100/100 (8/8)**, **5 steps**, **39.1K peak tok**, **12.1K out+thought**, **110.0s**, **$0.4525** | **-23% cost, -25% time, -35% thinking burn, -58% peak context, 0 repeated reads** |
| **2. UI Repellor + Live Taste Loop** (2-screen editorial ledger) | `A_standard_ui`: S1 84/100 (2 viol), S2 82/100 (1 viol, leaked `box-shadow`), 92% taste, 407.7s, **$0.9984** | `R_ui_repellor`: **S1 100/100 (0 viol)**, **S2 100/100 (0 viol)**, **100% taste**, 0 repair turns, **314.9s**, **$0.6846** | **0 violations on both screens, -72% input tok, -31% cost, -23% time** |
| **3. Exemplar Code Arch + AST Gate** (crash-safe `taskflow/`, 18 hidden tests) | `A_standard_code`: 18/18 behavior, **3/100 AST score** (6 silent swallows, 100-line fn), 853 LOC, 19 steps, 269.8s, **$0.7202** | `S_arch_exemplar`: **18/18 behavior**, **100/100 AST score** (**0 violations**, max 36-line fn), **692 LOC**, **9 steps**, **178.1s**, **$0.5071** | **+97 AST pts, 0 silent excepts, -64% max fn lines, -53% steps, -34% time, -30% cost** |
| **4. 24-Turn Permanent Thread** (167K raw tok, 3 projects, 8 constraints) | `A_standard_compact`: **12.5/100 recall** (2/8 topic, **0/8** Turn-24 cross-topic), 124.2K peak, 42.5K Turn-24 in, 1.67M total in, **$2.9171** | `P_permanent_stack`: **100/100 recall** (**8/8** topic, **8/8** Turn-24 cross-topic), **76.4K peak**, **4.4K Turn-24 in**, **958K total in**, **$3.2602** | **+87.5 recall pts (12.5 -> 100), -89.6% Turn-24 input (flat O(1)), -43% total input** |

## Honest Scope & Current Limitations

- **Web Search Sidecar:** Built-in `web_search` grounding currently uses Gemini Search Grounding; on non-Gemini providers (`anthropic`, `openai`, `openrouter`, `ollama`, `lmstudio`), `web_search` degrades cleanly offline unless an external search MCP server is connected.
- **OS Subprocess Sandbox:** Enforced at the kernel level on macOS (`sandbox-exec`) and Linux (`bwrap`); on Windows or Linux systems without `bwrap`, shell execution falls back to `app_only` path jails + approval gates with an explicit status badge.
- **Opt-Out Update Check:** Stratum performs a lightweight, zero-telemetry PyPI check (`stratum-ai`) cached for 24 hours and shows a quiet 1-line note in `Inspect -> Working Preferences` only when a newer stable release exists; automatically disabled under `--offline` or `STRATUM_NO_UPDATE_CHECK=1`.
- **Offline Verification Suite:** Running `pytest -q tests` exercises all core, security, sandbox, git, provider, search, export, and UI contract tests at `$0.00` live API spend.

## Development & Verification

```bash
# Run full offline test suite ($0.00 API spend)
pytest -q tests

# Run mechanical architecture (<=650L Python/JS + CSS ceilings), UI, skill, and JS state-machine gates
python3 -m stratum audit-code stratum
python3 -m stratum skills lint
for f in stratum/web/js/*.js; do node --check "$f"; done
node --test tests/test_ui_machines.mjs
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md) for contribution guidelines, security disclosure, and release history.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

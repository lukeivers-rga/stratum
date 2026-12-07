# Stratum

[![CI](https://github.com/lukeivers/stratum/actions/workflows/ci.yml/badge.svg)](https://github.com/lukeivers/stratum/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)
[![Zero Core Deps](https://img.shields.io/badge/core_dependencies-0-brightgreen.svg)](pyproject.toml)

Stratum (`stratum-harness` / [github.com/lukeivers/stratum](https://github.com/lukeivers/stratum)) is a working, Apache-2.0 reference harness for testing three specific ideas about how LLM agents handle long-running context:

1. **Decoupled conversation vs. working context:** Keep one permanent human timeline on disk while isolating active model context per topic, so long sessions do not rot from compaction amnesia and you do not have to juggle 40 disposable chat tabs.
2. **Real-physics context folding:** Do not fold mid-turn on arbitrary token counts. Only fold inside a turn when approaching the active model's real context window, and only compact at phase boundaries when measured-usage KV-cache breakeven math (`fold_physics.py`) shows re-caching actually pays back.
3. **Cache-stable structured context + independent verification:** Keep stable domain/workspace knowledge and rules pinned in a byte-identical prefix (`DOMAIN_STACK.md`, workspace map, tool schemas), and verify hard outputs with fresh, unanchored critics (`Second opinion`) that carry zero sunk-cost history from the main thread.

**What this is (and is not):** Stratum is not trying to replace Claude Code, Codex, OpenCode, or your IDE. It is a real, runnable, small-footprint localhost workbench built so you can inspect these mechanics in plain Python and vanilla JavaScript, run your own side-by-side tests, and take whatever ideas actually hold up.

```mermaid
flowchart LR
    U[Human Prompt] --> R[Topic Router]
    R --> T[Append-Only Timeline + Topic Contexts]
    T --> S[Cache-Stable Prefix + Live Workspace Map]
    S --> P[Multi-Provider Adapter]
    P --> G[Approval + OS Sandbox Tools]
    G --> D[Per-Turn Snapshot & Atomic Rollback]
    G --> V[Fresh Unanchored Critics + Local Checks]
    V --> F[KV-Cache Breakeven Phase Fold]
    F --> T
```

## Quick Start

```bash
# Run the localhost Web UI directly from GitHub (zero required third-party deps)
uvx --from git+https://github.com/lukeivers/stratum.git stratum serve --workspace .

# Or install from GitHub (Anthropic, OpenAI, OpenRouter, Ollama, LM Studio)
pip install git+https://github.com/lukeivers/stratum.git
stratum serve --workspace .

# Add the optional Gemini SDK extra if using Google Gemini models
pip install "stratum-harness[gemini] @ git+https://github.com/lukeivers/stratum.git"
```

First run opens a browser setup sheet where you pick a provider (Gemini, Anthropic including Claude 5, OpenAI, OpenRouter, or zero-cost local Ollama / LM Studio), optionally store your key in your OS secret store (macOS Keychain, Linux Secret Service, Windows DPAPI, or `0600` local file fallback), and set a hard USD spending cap.

### Zero-Spend Offline CLI Utilities

```bash
# Generate a metadata-only workspace map (<100ms, 0 file reads, $0.00)
stratum terrain .

# Run static Python / JS structure & cycle audit
stratum audit-code stratum

# Inspect skills and cumulative USD spend ledger
stratum skills lint
stratum budget
```

## Core Mechanics Worth Inspecting

1. **Permanent Timeline + Topic-Scoped Working Context (`permanent_thread.py`, `threads.py`, `compose.py`)**
   - Every turn appends to one durable human timeline (`events.jsonl`), while each active topic maintains its own bounded working context (`nodes/<id>.json`).
   - Supports mid-stream steering and parallel topic forks (no silent input queuing), plus `Split from here`, `Combine topics`, `Open in own thread`, and `Fold back`.
2. **Real-Physics KV-Cache Folding (`fold_physics.py`, `phase_folding.py`, `transcript_repair.py`)**
   - Tracks active model context windows and measured provider token/cache usage across turns, folding at phase boundaries only when KV-cache breakeven math (including inter-turn KV warmth) shows re-caching saves net cost instead of firing on hardcoded token limits.
   - Uses native provider caching transparently without inflating metrics: Gemini implicit KV caching, Anthropic explicit `cache_control: {"type": "ephemeral"}` breakpoints (including Claude 5 pricing/windows), OpenAI/OpenRouter automatic prefix telemetry, and `$0.00` local Ollama / LM Studio inference.
   - Repairs interrupted or malformed tool-call transcripts automatically before retrying and halts degenerate tool/error loops via `ProgressCircuitBreaker`.
3. **Cache-Stable Domain Stacks & Inspectable Local Memory (`stacks.py`, `terrain.py`, `memory_store.py`, `stack_notes.py`)**
   - Auto-loads workspace `DOMAIN_STACK.md` (pre-compiled domain knowledge and invariants) plus a `<100ms` `.gitignore`-aware metadata map into the stable prefix.
   - Stores workspace memory in one local SQLite WAL + FTS5 database (`memory.sqlite`, `0600`) with bi-temporal supersession, open loops, pre-compiled file notes, `Forget` / `Hard Redact` tombstones, and an `Off the record` zero-disk mode.
4. **Unanchored Multi-Angle Critique & Staged Pipelines (`second_opinion.py`, `counterweights.py`, `relay.py`)**
   - Run a single independent critic or parallel multi-lens critics (`Second opinion`) in fresh contexts that see only the artifact/claim under review, never the main thread's sunk-cost reasoning.
   - Run staged `explorer -> worker -> verifier -> reviewer` pipelines where each stage inherits only a compact handoff rather than the full prior trace.
5. **Local Safety, Rollback & Interop (`sandbox.py`, `permissions.py`, `git_ops.py`, `mcp_client.py`, `mcp_server.py`)**
   - Kernel-level subprocess confinement on macOS (`sandbox-exec`) and Linux (`bwrap`), out-of-workspace state storage (`~/.local/state/stratum/<sha16>/`), permanent hard-blocks on credential directories (`~/.ssh`, `~/.aws`, `.env*`, `.git`), and `--offline` air-gapped research mode.
   - Content-hashed per-turn file snapshots with unified diffs and atomic `sha256` optimistic-concurrency rollback (works even outside Git repos), plus safe human-triggered Git branch/commit controls.
   - Dual-role MCP support: connect external stdio/HTTP MCP servers or expose `stratum mcp-server` to external tools.
   - Pure-stdlib runtime with zero required third-party dependencies (`dependencies = []`) for Anthropic, OpenAI, OpenRouter, Ollama, and LM Studio; `google-genai >= 3.5.0` is an optional extra.
   - Budget-aware execution (`budget.py`, `folding.py`): clamps per-call `max_output_tokens` dynamically to remaining USD headroom, injects a wrap-up nudge at 85% budget utilization, and persists partial deliverables cleanly if a hard cap triggers mid-loop.

## Evaluations: Controlled Ablations & Real Failure Lessons

### 1. What Broke in Real Live Testing (Why We Built Real-Physics Folding)
In our first blind, offline, post-cutoff mathematical rediscovery A/B test (**Erdos Problem #443**, `arXiv:2607.25928`, live Gemini 4 Neon), our early heuristic folded aggressively at a hardcoded `35,000`-token threshold mid-run. That premature folding broke implicit KV-cache reuse (`87.3%` cache hit, `$2.96`) and let a raw, unstacked Gemini 4 Neon baseline (`$2.42` API-equiv) edge it out on both cost and constant sharpness.

That live failure directly led to replacing heuristic token cutoffs with `fold_physics.py` (real model context windows, measured-usage accounting, inter-turn KV-cache warmth, and breakeven math) and self-healing transcripts (`transcript_repair.py`).

### 2. Self-Authored Controlled Ablations (Early Mechanism Checks)
Before testing on live post-cutoff problems, we ran self-authored controlled ablations on Gemini 4 (`gemini-4-neon` + `gemini-3.5-flash-lite`) with per-run cache isolation nonces and full primary + sidecar accounting. Treat these as controlled mechanism checks against a naive append/compaction baseline, not third-party leaderboard claims:

| Controlled Ablation | Naive Baseline | Stratum Mechanism | Measured Delta |
| :--- | :--- | :--- | :--- |
| **140-File Document Audit** (743 KB, 8 planted contradictions) | 8/8 found, 7 steps, 92.9K peak tok, 146s, `$0.589` | 8/8 found, **5 steps**, **39.1K peak tok**, **110s**, **`$0.453`** | -23% cost, -58% peak context, 0 repeated reads |
| **Crash-Safe Python Module** (18 hidden behavior tests + AST audit) | 18/18 tests, **3/100 AST score** (6 silent `except`s, 100L fn), 19 steps, `$0.720` | 18/18 tests, **100/100 AST score** (0 violations, max 36L fn), **9 steps**, **`$0.507`** | +97 AST pts, -53% steps, -30% cost |
| **24-Turn Multi-Topic Thread** (167K raw tok, 3 projects, 8 rules) | 12.5% cross-topic recall (0/8 at Turn 24), 124.2K peak, 42.5K Turn-24 in, `$2.917` | **100% recall** (8/8 at Turn 24), **76.4K peak**, **4.4K Turn-24 in**, `$3.260` | Flat Turn-24 working context (-89.6%), +87.5 recall pts (+11.8% spend for sidecar extraction) |

## Honest Scope & Limitations

- **Reference harness, not an IDE:** Uses Python stdlib `http.server` + vanilla ES modules (no build step, no interactive PTY terminal, no LSP integration).
- **API-key-based (or local models):** Requires provider API keys for cloud models (or free local Ollama / LM Studio); does not use subscription OAuth tokens.
- **Web search sidecar:** Built-in `web_search` currently uses Gemini Search Grounding; on non-Gemini providers it stays offline unless an external search MCP server is connected.
- **OS sandbox coverage:** Kernel-level subprocess confinement runs on macOS (`sandbox-exec`) and Linux (`bwrap`); Windows and Linux hosts without `bwrap` fall back to path jails and explicit approval gates.
- **Opt-out update check:** Performs a cached 24-hour zero-telemetry GitHub Releases check (`lukeivers/stratum`) shown quietly inside `Inspect -> Working Preferences`; automatically disabled under `--offline` or `STRATUM_NO_UPDATE_CHECK=1`.

## Development & Verification

```bash
# Clone and install editable with dev dependencies
git clone https://github.com/lukeivers/stratum.git
cd stratum
uv venv .venv && source .venv/bin/activate
uv pip install -e ".[dev]"

# Run full offline test suite ($0.00 API spend, includes headless Chromium E2E)
pytest -q tests

# Run static code, skill, and frontend state-machine checks
python3 -m stratum audit-code stratum
python3 -m stratum skills lint
for f in stratum/web/js/*.js; do node --check "$f"; done
node --test tests/test_ui_machines.mjs
```

## Documentation & Governance

- [PRODUCT.md](PRODUCT.md) - Zone A frozen product invariants and non-goals
- [ARCHITECTURE.md](ARCHITECTURE.md) - Zone B module DAG, persistence contracts, and coverage matrix
- [CONTRIBUTING.md](CONTRIBUTING.md) - Setup, offline gates, and contribution workflow
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) - Contributor Covenant v2.1
- [SECURITY.md](SECURITY.md) - Threat model and private vulnerability reporting
- [CHANGELOG.md](CHANGELOG.md) - Release history (Keep a Changelog)
- [docs/milestone-scars.md](docs/milestone-scars.md) - Permanent adversarial regression ledger

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution details.

# Security Policy

## Threat Model & Built-In Defenses

`Stratum` is a local-first agent runtime designed for single-user localhost execution (`127.0.0.1`). It treats untrusted workspace files, web search outputs, and remote MCP payloads as potentially adversarial data and enforces defense in depth:

1. **Indirect Prompt Injection & Taint Ratchet (`T0..T3`):** External data from web search, MCP servers, and untrusted repository artifacts is wrapped in per-run cryptographic nonce envelopes and ratchets turn taint so untrusted content cannot silently auto-promote into persistent rules, personas, or durable skills.
2. **Immutable Path Wall & Anti-Trojan-Repo Isolation:** User identity prompts, personas, MCP configuration, onboarding preferences, and fallback secret files live strictly outside the target workspace (`~/.config/stratum/`), never inside `workspace_root`. Workspace symlinks and hardlinks escaping `workspace_root` or targeting protected harness files (`secrets.json`, `onboarding.json`, `budget_ledger.json`, `.env*`, packaged assets) are hard-blocked.
3. **4-Tier Shell Risk Classifier & Subprocess Scrubbing:** Shell commands pass through a deterministic Tier 0-3 classifier blocking destructive/exfiltration patterns, credential CLI extraction (`security`, `secret-tool`), and BiDi/invisible spoofing characters. Every subprocess inherits a scrubbed environment with API keys, tokens, and harness config overrides stripped.
4. **Localhost Auth & Cross-Origin Protection:** All mutating HTTP endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) and authenticated `/api/*` reads require a per-process `X-Stratum-Session-Token` (stored at `0600` in runtime state), strict loopback `Host`/`Origin` validation (fail-closed on missing/spoofed headers), and `Content-Type: application/json`.
5. **Cross-Platform Secret Handling:** Provider API keys (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`) are resolved in order from environment variables, native OS credential stores (macOS Keychain, Linux Secret Service via `secret-tool`, Windows DPAPI), or an atomic `0600` fallback file under `~/.config/stratum/`. Raw keys are never echoed in HTTP responses, SSE streams, exceptions, logs, or browser storage.

## Supported Versions

Security fixes are maintained on the latest `1.x` release line on `main`.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` on the repository). Include:

- A concise description of the vulnerability and affected file/endpoint.
- Minimal offline reproduction steps (no live keys or personal data).
- Proposed mitigation if you have one.

We aim to acknowledge reports within 48 hours and coordinate a fix and disclosure timeline promptly.

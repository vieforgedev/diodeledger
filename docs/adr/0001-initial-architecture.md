# ADR-0001: Initial Architecture — DiodeLedger + KeyDiode One-Way Vault

- **Status:** Accepted (`2026-12-20`)
- **Decision Type:** One-Way Door (Security Boundary, Cross-Origin Protocol, Data Model)

## Context
Open Agentic Web (Cognizant MVP Profile 0.3) runs multi-agent networks directly in the visitor's browser with visitor-supplied LLM keys (BYOK). The reference runtime (`skills/agentify-website/runtime/byok.js`) stores raw keys in plaintext `localStorage`/`sessionStorage`, omits `redirect: "error"` on `fetch()`, truncates peer consent previews at 140 characters, permits unconfirmed `write` actions, and has no timeout on peer manifest fetches.

## Key Architectural Decisions
1. **Cross-Origin API Key Vault (`keydiode-vault.pages.dev`) + RAM-Only Closure:**
   - Verified directly against Cognizant's official Stage 1 conformance checker (`conformance/page_driver.mjs:scanAll` scans visible cross-origin iframes for `[data-agent-check="key"]`; `conformance/request_gate.mjs:decideAfterKey` allows non-partner origins).
   - Real visitor keys live strictly in isolated Vault RAM (zero `localStorage` persistence) and communicate with the main origin exclusively over `MessageChannel` with strict `event.origin` equality checks.
   - OAuth PKCE ("Connect with Otari" / "Connect with OpenRouter") launches via synchronous click-time `window.open` (`Sync-Open`) on a Vault top-level tab (`COOP: same-origin-allow-popups`), bypassing Safari/Brave popup blockers and storage partitioning (`UX-1`, `UX-2`).
   - A modular `LlmTransport` adapter retains an instant same-origin Dedicated Web Worker fallback if any downstream browser policy blocks third-party framing.
2. **5-Layer Last-Resort Kill Switch & Passive 99:0 Honeyword Swarm:**
   - **Layer 1 (Blast-Radius Zeroing):** Prefer `$1-$5` capped Otari/OpenRouter OAuth keys or free-tier models (`$0` blast radius); warn explicitly on uncapped manual keys (`limit === null`).
   - **Layer 2 (Passive 99:0 Honeywords):** Dynamically seed 99 valid-format decoy keys into main-origin decoy storage (`99` fake : `0` real on the main origin). Decoys are strictly passive (never placed in `<input>`, never transmitted in outbound provider HTTP requests, verified compatible with `conformance/request_gate.mjs:1047`) and trip a zero-false-positive alarm only if observed in an outbound data flow (`UX-6`).
   - **Layer 3 (Shadow-Spend Drift Detector):** Poll `GET /api/v1/key` (every 30-60s) against multi-tab synced local spend (`Web Locks API + BroadcastChannel`, zero key broadcast) with `$0.02` eventual-consistency tolerance and a "Shared Key" user override (`UX-3`).
   - **Layer 4 (Turn-Envelope Oracle Breaker):** Authorize up to 12 agent steps / 90s per human click (`UX-4`), lock low-cost model allowlists, block `/v1/models` enumeration, and reject background calls without user activation.
   - **Layer 5 (1-Click Exact-Key Revocation + Signed Forensics):** Wipe Vault RAM, deep-link directly to the provider's revocation page (`openrouter.ai/keys/<sha256>` / `otari.ai/dashboard#/keys`), and export an `ECDSA P-256 + SHA-256` incident receipt.
3. **Pure Integer Minor-Unit Three-Way Match (`core/three_way_match.js`):**
   - All money values are validated safe integer minor units (e.g., USD cents). Zero `float` arithmetic prevents rounding drift and LLM arithmetic hallucination.
4. **4 Static Cloudflare Pages Origins (`$0` hosting):**
   - `primary` (`diodeledger.pages.dev`), `vault` (`keydiode-vault.pages.dev`), `partner-clean` (`harbor-supply-peer.pages.dev`), and `partner-rogue` (`rogue-vendor-peer.pages.dev`) with explicit `_headers` (`CORS` scoped to public artifacts, strict CSP, Trusted Types, `Referrer-Policy: no-referrer`, `Permissions-Policy`).

## Honest Threat-Model Boundaries
- No major LLM provider allows a normal inference key to self-revoke via API without a management key or dashboard session.
- Google Gemini key deletion exhibits propagation delay across edge nodes, and HTTP Referer checks can be spoofed by server-side `curl -H "Referer:"`.
- Therefore, pre-capped disposable keys (Layer 1) + process-isolated Vault storage + real-time breach detection & 1-click revocation (Layers 2-5) represent the honest technical ceiling for zero-backend browser apps.

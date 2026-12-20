# SPEC_1_PAGE.md — DiodeLedger + KeyDiode (Open Agentic Web Challenge · MVP Profile 0.3)

## 1. Problem Statement & Winning Thesis
The **Open Agentic Web** enables ordinary static websites to host multi-agent networks that run directly in a visitor's browser using the visitor's own LLM credentials (**BYOK**) and collaborate across origins. However, Cognizant's own MVP Profile 0.3 specification (§4) and reference runtime expose a critical unsolved security gap: raw visitor API keys are persisted in plaintext `localStorage`/`sessionStorage` on the main origin, consent cards truncate peer requests at 140 characters, `write` actions run without confirmation, peer fetches have no timeout, and no site isolates visitor keys or defends against post-exfiltration **LLMjacking**.

**DiodeLedger** solves both a real-world commercial pain point and the #1 security barrier of the Open Agentic Web in one cohesive product:
- **Real-World Commercial Surface (Three-Way Invoice Reconciliation):** Small businesses and procurement teams reconcile **Purchase Orders (PO) <-> Delivery Receipts <-> Supplier Invoices** across independent websites using zero-trust **integer minor-unit arithmetic** (eliminating float drift, line-math hallucinations, price-spike padding, short-shipped billing, and duplicate replay invoices) while sealing approved dossiers with **Web Crypto ECDSA P-256 + SHA-256** receipts.
- **Core Technical Innovation (`@diodeledger/key-diode` — One-Way BYOK API Key Vault + 5-Layer Last-Resort Kill Switch):** Isolates real visitor API keys inside a dedicated **Cross-Origin Vault Origin** (`keydiode-vault.pages.dev`, Chrome Site Isolation process boundary, RAM-only storage, `redirect: "error"`, `credentials: "omit"`, strict provider allowlist), plants a **99:0 Passive Honeyword Swarm** in main-origin decoy storage, enforces **Shadow-Spend Usage-Drift Detection** (`GET /api/v1/key`), **Turn-Envelope Oracle Breakers**, **1-Click Exact-Key Revocation**, and **Silent-Until-Hit UX (`UX-1..UX-7`)**.

## 2. Inputs, Outputs & Explicit Non-Goals
- **Inputs:**
  - Synthetic Purchase Order, Delivery Receipt, and Supplier Invoice records (or pasted text/JSON) with 3 instant **zero-key** demo scenarios (Clean Match, Price-Spike + Math Fraud, Compromised Rogue Vendor Attack).
  - Optional visitor LLM credentials via 1-click platform picker inside the isolated Vault Origin: **Mozilla Otari OAuth PKCE** (`$1-$5` cap), **OpenRouter OAuth PKCE** (free-model default / USD cap), or manual OpenAI-compatible BYOK.
  - Cross-origin peer catalog & delivery quotes fetched via Open Agentic Web `agent-manifest.json`, `.network.json`, `links.json`, and `bridge/action-bridge.html` behind full-payload (non-truncated) Consent Cards.
- **Outputs:**
  - Deterministic integer audit verdict (`AUTO_APPROVE`, `FLAG_FOR_REVIEW`, `REJECT_FRAUD`), exact cent-level variance breakdown, duplicate fingerprint check, and **ECDSA P-256 + SHA-256** tamper-evident receipt (detects 1-byte edits).
  - Live One-Way Security Telemetry (Vault isolation status, 99:0 Honeyword Tripwire, Shadow-Spend Drift indicator, blocked Rogue Peer attacks, and signed Forensic Breach Receipt on kill-switch activation).
  - Reusable MIT open-source library **`@diodeledger/key-diode`** + **1,500-scenario automated Red-Team suite** (`12` families x `125` deterministic attacks).
- **Explicit Non-Goals (Out of Scope):**
  - Direct bank ACH/wire money transfer or production ERP synchronization.
  - Server-side database hosting of user credentials or paid publisher-funded LLM proxy endpoints.
  - Enterprise multi-tenant SSO/RBAC or custom ML/OCR model training.
  - Claiming that client-side code can remotely delete an unlimited master key without provider dashboard/management auth (always state honest physical boundaries).

## 3. Pre-Mortem (5 Failure Modes That Could Break Live Judging or Real Users)
1. **Cognizant Stage 1 (`conformance/check_site.mjs`) Cannot Find Key Input or Fails `page.key`:**
   - *Mitigation:* Place `[data-agent-check="key"]` and `[data-agent-check="key-save"]` in a visible box (`width > 0 && height > 0`) verified by `page_driver.mjs:scanAll()`; keep 99 honeywords strictly passive (never transmitted in outbound provider HTTP requests, verified against `request_gate.mjs:1047`); run official `check_site.mjs` live on Node 22+ before submission.
2. **Safari/Brave Popup Blockers or Incognito Storage Partitioning Break OAuth PKCE / Vault (`UX-1`, `UX-2`):**
   - *Mitigation:* Open OAuth tab synchronously inside the click handler (`Sync-Open` before any `await`), serve `COOP: same-origin-allow-popups`, and keep active keys strictly in RAM closure (zero dependency on partitioned `localStorage`/`IndexedDB`).
3. **False-Positive Kill-Switch Lockouts on Multi-Tab, Shared Keys, or 4-Agent Rapid Bursts (`UX-3`, `UX-4`, `UX-6`):**
   - *Mitigation:* Synchronize multi-tab spend via `Web Locks API + BroadcastChannel` (never transmitting keys), apply `$0.02` eventual-consistency tolerance + "Shared key" override button, enforce Turn-Envelope budgets (`<= 12` steps / `90s` per human click) instead of per-request locks, and trigger Canary alarms only when a decoy string appears in an outbound flow (never in `<input>`).
4. **Malicious Peer Hangs Tab, Truncates Consent Payload, or Injects Invisible Unicode/Markdown Exfil:**
   - *Mitigation:* Hard `10s` `AbortController` timeout on all peer fetches, display 100% of peer request + Punycode origin on Consent Cards, strip `Unicode Tags (U+E0000-U+E007F)`/`BiDi`/`Zero-Width` via NFKC canonicalizer, enforce `img-src 'self' data:` and `0 innerHTML` + Trusted Types.
5. **Cloudflare Pages `_headers` Collision or Partner Site Goes Offline During Judging (`Jan 11-18, 2027`):**
   - *Mitigation:* Self-host all 4 static origins (`primary`, `vault`, `partner-clean`, `partner-rogue`) on Cloudflare Pages (`$0`) with verified `_headers` (`CORS` only on public `.json`/`bridge/`, strict CSP + Trusted Types, Cloudflare edge analytics injection disabled).

## 4. Measurable Acceptance Criteria
- [ ] **Batch 1 (Day-1 Core & 2-Tier Factory Pilot #2):** Zero-dependency pure ESM `@diodeledger/key-diode` + `core/three_way_match.js` + `factory_gate.py` (6/6 blocks) + `mit_clean_guard.py` (0 leaks) + `pre_push_check.py` PASS 100%.
- [ ] **Batch 2 (1,500-Scenario Adversarial Suite):** `1,500/1,500` deterministic Red-Team scenarios (`12` families x `125` cases covering OWASP `ASI01-10`, Dark Factory loops, BYOK theft, 99:0 honeywords, Shadow-Spend drift, and UX-1..UX-7 anti-false-positive checks) PASS in `< 6s`.
- [ ] **Batch 3 (4 Live Cloudflare Pages Origins + Stage 1 Conformance):** All 4 origins live over HTTPS (`$0`), official Cognizant `conformance/check_site.mjs` PASSES 100% (both scripted and live model call), zero console errors on Desktop `1440px` and Mobile `390px/360px`.
- [ ] **Batch 4 (Independent QA + Early Submission):** Independent Holdout & Proof-Station verification PASS, PR opened to `docs/agentic_websites.md`, `< 2`-minute human-narrated YouTube demo live, submitted on Devpost by `2027-01-09` (2 days ahead of `2027-01-11 23:00 VN` cutoff).

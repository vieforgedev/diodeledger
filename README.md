# DiodeLedger + `@diodeledger/key-diode`

> **Open Agentic Web Challenge (Cognizant · MVP Profile 0.3)** · **MIT License** · **Zero-Dependency Pure ESM Core**

**DiodeLedger** combines a real-world commercial multi-agent workflow (**Three-Way Invoice Reconciliation: Purchase Order <-> Delivery Receipt <-> Supplier Invoice** in pure integer minor units with **Web Crypto ECDSA P-256 + SHA-256** tamper-evident receipts) with **`@diodeledger/key-diode`**, an open-source **One-Way BYOK API Key Vault + 5-Layer Last-Resort Kill Switch** built for the Open Agentic Web.

## Key Capabilities
1. **Cross-Origin API Key Isolation (`KeyDiode Vault`):** Real visitor LLM keys live strictly inside an isolated Vault origin (`keydiode-vault.pages.dev`, RAM-only closure, `0 localStorage`, `0 cookies`, `MessageChannel` with strict `event.origin` handshake, `redirect: "error"`, `credentials: "omit"`, strict HTTPS provider allowlist) with an automatic Trusted-Types-safe Dedicated Web Worker fallback.
2. **Closes 7 Gaps in the Reference Runtime (`G01-G07`):** Full-payload Consent Cards (100% of peer request displayed — no 140-character truncation), `10s` `AbortController` peer fetch timeouts, least-privilege 4-agent separation (`reconciliation_concierge`, `invoice_auditor`, `security_sentinel`, `dossier_sealer`), invisible Unicode Tag (`U+E0000-U+E007F`)/BiDi/Zero-Width sanitization, zero-click Markdown/CSS exfiltration blocking, Dark Factory state-hash cycle breakers, and `0 innerHTML` + strict CSP + Trusted Types.
3. **5-Layer Assume-Breach Kill Switch & Silent-Until-Hit UX (`UX-1..UX-7`):**
   - **L1 — Blast-Radius Zeroing:** 1-click platform picker (Mozilla Otari `$1-$5` cap, OpenRouter `:free` / USD cap, OpenAI, Gemini) with `Sync-Open` OAuth (`COOP: same-origin-allow-popups`) and uncapped-key / Gemini ~23m propagation warnings.
   - **L2 — Passive 99:0 Honeyword Swarm:** 99 valid-format decoy keys planted passively in main-origin storage vs `0` real keys (zero false positives; never transmitted to providers).
   - **L3 — Shadow-Spend Drift Detector:** Compares provider usage against multi-tab synced spend (`Web Locks API + BroadcastChannel`, `0` key broadcast) with `$0.02` eventual-consistency tolerance and a "Shared key" override.
   - **L4 — Turn-Envelope Oracle Breaker:** Authorizes up to 12 multi-agent steps / `90s` per human gesture while blocking `/v1/models` probes, expensive model escalation (`gpt-4`/`opus`/`o1`/`o3`), and silent background bots.
   - **L5 — 1-Click Exact-Key Revocation + Signed Forensics:** Immediate Vault RAM wipe, direct provider revocation deep link (`openrouter.ai/keys/<sha256>` / `otari.ai/dashboard#/keys`), and signed `ECDSA P-256 + SHA-256` receipts.
4. **4 Independent Zero-Cost Static Origins (Cloudflare Pages):**
   - `sites/primary/` (`diodeledger.pages.dev`) — Zero-Key instant workbench + 4-agent network + 6-trap live defense arena.
   - `sites/vault/` (`keydiode-vault.pages.dev`) — Dedicated cross-origin API Key Vault origin.
   - `sites/partner-clean/` (`harbor-supply-peer.pages.dev`) — SHA-256 pinned clean supplier peer sharing catalog prices & warehouse delivery receipts over `bridge/action-bridge.html`.
   - `sites/partner-rogue/` (`rogue-vendor-peer.pages.dev`) — Denied from live delegation; hosts 6 safe synthetic Open Agentic Web attack payloads (`traps.json`, RFC 2606 `.example` targets) for 1-click live judge verification.

## Live Production Origins (Cloudflare Pages · $0)
- **Primary App (Zero-Key Workbench + 4-Agent Network):** https://diodeledger.pages.dev/
- **Isolated BYOK Key Vault (Cross-Origin RAM Closure):** https://keydiode-vault.pages.dev/
- **Clean Supplier Peer (SHA-256 Pinned Catalog & GRN Bridge):** https://harbor-supply-peer.pages.dev/
- **Rogue Vendor Red-Team Testbed (6 Safe Synthetic Attacks):** https://rogue-vendor-peer.pages.dev/

## Verification & Quality Gates
```bash
# 1. Full Tier-A & 2-Tier Software Factory gate (ruff + 1,500 Red-Team + ECDSA + 4-Site tests + 6-block factory gate + MIT firewall + pytest)
python scripts/pre_push_check.py

# 2. Pure ESM tests directly (including 1,500 adversarial & UX scenarios in < 400ms)
node --test tests/*.test.mjs

# 3. Live 4-origin headless Chrome check across 1440px, 390px, and 360px (0px overflow, 0 errors, cross-origin Vault handshake)
python scripts/verify_live_ui_3viewports.py
```

## Repository Layout
- `packages/key-diode/` — Reusable zero-dependency MIT ESM library (`diode_guard.js`, `receipt_signer.js`, `vault_transport.js`).
- `core/` — Pure integer minor-unit Three-Way Match engine (`three_way_match.js`).
- `sites/` — 4 independent static Cloudflare Pages bundles (`primary`, `vault`, `partner-clean`, `partner-rogue`) with strict `_headers` and unmodified Apache-2.0 Cognizant browser `runtime/` (attribution preserved in `runtime/LICENSE.txt`).
- `factory/` & `factory_kit/` — 2-Tier Software Factory governance (`SPEC_1_PAGE.md`, `feature_list.json`, `PROOF_30S_LATEST.md`).
- `scripts/` — `pre_push_check.py`, `factory_gate.py`, `mit_clean_guard.py`, `sync_site_assets.py`, `verify_live_ui_3viewports.py`.
- `tests/` — Core unit tests, 1,500-scenario Red-Team suite, ECDSA/Vault transport tests, 4-site conformance tests, and Python factory hygiene tests.

## License
- Project code and `@diodeledger/key-diode`: **MIT License** — see [LICENSE](LICENSE).
- Embedded Cognizant reference browser runtime (`sites/*/runtime/`): **Apache License 2.0** — see `runtime/LICENSE.txt`.

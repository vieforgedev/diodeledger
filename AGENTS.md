# AGENTS.md — DiodeLedger (2-Tier Factory Pilot #2 · MIT Public Repo)

## Mission & Layout Separation
Build **DiodeLedger** (`KeyDiode` One-Way BYOK Vault + Cross-Origin Three-Way Invoice Reconciliation) for the **Cognizant Open Agentic Web Challenge** (MVP Profile 0.3):
- `factory/`: 2-Tier Factory control docs (`SPEC_1_PAGE.md`, `feature_list.json` v2.0, `DEBT_ROADMAP.md`, `PROOF_30S_LATEST.md`, `check.md`; `factory_events.db` is gitignored).
- `factory_kit/`: MIT-clean 8-file 2-Tier Software Factory kit (6 Tier-1 blocks).
- `packages/key-diode/`: Reusable zero-dependency MIT ESM library (One-Way Vault, 5-Layer Kill Switch, 99:0 Passive Honeywords, Unicode/Exfil/Loop guards).
- `core/`: Zero-dependency pure ESM integer-money Three-Way Match engine (`PO <-> Delivery <-> Invoice`).
- `sites/`: 4 static Cloudflare Pages origins (`primary`, `vault`, `partner-clean`, `partner-rogue`).

## Mandatory Commands
- Full pre-push gate (ruff + Node unit/red-team tests + 6-block factory gate + MIT guard + pytest):
  `python scripts/pre_push_check.py`
- Run 2-Tier Factory gate & refresh 30s proof card:
  `python scripts/factory_gate.py`
- Run JS tests directly: `node --test tests/*.test.mjs`

## Non-Negotiable Rules (6 Day-1 Locks + 2-Tier Factory)
1. **Zero-Exposure API Key Isolation:** Never store real user API keys in main-origin `localStorage`/`sessionStorage`/`cookie`, URLs, logs, prompts, or peer requests; real keys live only in isolated Vault RAM with `redirect: "error"`, `credentials: "omit"`, and strict allowlisted router origins.
2. **Integer Money Only:** Compute all invoice/PO line items, tax, and tolerances in integer minor units (`BigInt` or safe integer cents). Never use `float` for money arithmetic.
3. **Passive 99:0 Honeywords Only:** Decoy keys stay strictly passive in main-origin storage/memory traps (never put in `<input>`, never transmitted in outbound provider HTTP requests).
4. **One-Way Egress & Full Consent:** Show 100% of peer request text (no 140-char truncation), block `sly_data` cross-origin leakage by default, require explicit user confirmation + `expectedVersion` + `idempotencyKey` on `write`/`irreversible` actions.
5. **Silent-Until-Hit UX (`UX-1..UX-7`):** Keep zero-key interactive workbench instant on load; enforce Turn-Envelope budgets per human click; sync multi-tab spend via Web Locks + BroadcastChannel without leaking keys; `0 innerHTML` + strict CSP + Trusted Types.
6. **2-Tier Factory Discipline:** Keep `AGENTS.md <= 60` lines, freeze after 3 consecutive slice failures (`SRX-06`), block open `P0` debts without regression tests, and keep 100% synthetic demo data with 0 private/commercial leaks.

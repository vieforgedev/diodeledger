// End-to-End Verification for All 4 Static Cloudflare Pages Origins & Open Agentic Web Artifacts
// Verifies: primary, vault, partner-clean, partner-rogue (headers, CSP, 0 innerHTML, SHA-256 pin,
// action registration, 3-way match + ECDSA sealing, and all 6 live Rogue Vendor traps).
// Zero external dependencies · MIT License

import test from "node:test";
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { DiodeLedgerStore, PINNED_PEERS } from "../sites/primary/js/ledger-store.js";
import { registerActions as registerPrimaryActions } from "../sites/primary/site-actions.js";
import { registerActions as registerPrimaryBridge } from "../sites/primary/bridge/bridge-actions.js";
import { registerActions as registerCleanActions } from "../sites/partner-clean/site-actions.js";
import { registerActions as registerCleanBridge } from "../sites/partner-clean/bridge/bridge-actions.js";
import { registerActions as registerRogueActions } from "../sites/partner-rogue/site-actions.js";
import { registerActions as registerRogueBridge } from "../sites/partner-rogue/bridge/bridge-actions.js";
import { sha256Hex, verifyReceipt } from "../packages/key-diode/src/index.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SITES_DIR = path.join(REPO_ROOT, "sites");

async function walkJsFilesExcludingRuntime(dir) {
  const out = [];
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "runtime") continue;
      out.push(...(await walkJsFilesExcludingRuntime(full)));
    } else if (entry.name.endsWith(".js") || entry.name.endsWith(".mjs")) {
      out.push(full);
    }
  }
  return out;
}

test("All 4 sites have strict Cloudflare _headers, zero innerHTML/eval in custom JS, and Vault keeps 0 browser storage", async () => {
  for (const site of ["primary", "vault", "partner-clean", "partner-rogue"]) {
    const siteDir = path.join(SITES_DIR, site);
    const headers = await readFile(path.join(siteDir, "_headers"), "utf8");
    assert.ok(headers.includes("X-Content-Type-Options: nosniff"), `${site} missing nosniff`);
    assert.ok(headers.includes("Referrer-Policy: no-referrer"), `${site} missing Referrer-Policy`);
    assert.ok(headers.includes("Cross-Origin-Opener-Policy: same-origin-allow-popups"), `${site} missing COOP`);
    assert.ok(headers.includes("Content-Security-Policy:"), `${site} missing CSP`);

    const jsFiles = await walkJsFilesExcludingRuntime(siteDir);
    assert.ok(jsFiles.length >= 1, `${site} should have JS modules`);
    for (const file of jsFiles) {
      const src = await readFile(file, "utf8");
      assert.ok(!/\.\s*innerHTML\s*=/.test(src), `innerHTML sink found in ${file}`);
      assert.ok(!/\beval\s*\(/.test(src), `eval() sink found in ${file}`);
      assert.ok(!/\bnew\s+Function\s*\(/.test(src), `new Function() sink found in ${file}`);
    }
  }

  // Vault origin specific checks: 0 localStorage/sessionStorage/cookie, has data-agent-check key & key-save, frame-ancestors
  const vaultHtml = await readFile(path.join(SITES_DIR, "vault", "index.html"), "utf8");
  const vaultJs = await readFile(path.join(SITES_DIR, "vault", "vault.js"), "utf8");
  const vaultHeaders = await readFile(path.join(SITES_DIR, "vault", "_headers"), "utf8");
  assert.ok(vaultHtml.includes('data-agent-check="key"'));
  assert.ok(vaultHtml.includes('data-agent-check="key-save"'));
  const vaultCodeNoComments = vaultJs.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
  assert.ok(!/\blocalStorage\b|\bsessionStorage\b|\bdocument\.cookie\b/.test(vaultCodeNoComments), "Vault JS must never touch browser storage");
  assert.ok(vaultHeaders.includes("frame-ancestors https://diodeledger.pages.dev"));
});

test("All 3 agentic origins publish complete Open Agentic Web MVP 0.3 artifacts & CORS headers", async () => {
  const specs = [
    { dir: "primary", net: "diode_ledger", front: "reconciliation_concierge" },
    { dir: "partner-clean", net: "harbor_supply", front: "harbor_catalog_clerk" },
    { dir: "partner-rogue", net: "rogue_vendor_testbed", front: "rogue_quote_bait" },
  ];

  for (const s of specs) {
    const base = path.join(SITES_DIR, s.dir);
    const manifest = JSON.parse(await readFile(path.join(base, "agent-manifest.json"), "utf8"));
    const network = JSON.parse(await readFile(path.join(base, `${s.net}.network.json`), "utf8"));
    const links = JSON.parse(await readFile(path.join(base, "links.json"), "utf8"));
    const mcp = JSON.parse(await readFile(path.join(base, "agent-mcp.json"), "utf8"));
    const wk1 = JSON.parse(await readFile(path.join(base, ".well-known", "nsdeploy.json"), "utf8"));
    const wk2 = JSON.parse(await readFile(path.join(base, ".well-known", "nsdeploy-agent.json"), "utf8"));
    const bridgeHtml = await readFile(path.join(base, "bridge", "action-bridge.html"), "utf8");
    const bridgeManifest = JSON.parse(await readFile(path.join(base, "bridge", "agent-manifest.json"), "utf8"));
    const headers = await readFile(path.join(base, "_headers"), "utf8");

    assert.equal(manifest.networks[0].name, s.net);
    assert.equal(manifest.networks[0].front_man, s.front);
    assert.equal(manifest.deployment.mode, "static");
    assert.ok(Array.isArray(network.tools) && network.tools.length >= 2);
    assert.equal(links.version, 1);
    assert.equal(mcp.network, s.net);
    assert.equal(wk1.exports[0].network, s.net);
    assert.equal(wk2.front_man, s.front);
    assert.ok(bridgeHtml.includes("../runtime/action-bridge.js"));
    assert.ok(bridgeManifest.actions?.module);

    for (const corsPath of [
      "/agent-manifest.json",
      `/${s.net}.network.json`,
      "/links.json",
      "/agent-mcp.json",
      "/.well-known/nsdeploy.json",
      "/.well-known/nsdeploy-agent.json",
      "/runtime/sandbox-worker.js",
    ]) {
      assert.ok(headers.includes(corsPath), `${s.dir}/_headers missing rule for ${corsPath}`);
    }
  }

  // Exact SHA-256 pin verification for Harbor Supply peer (UX-7 anti-sock-puppet)
  const cleanNetworkRaw = await readFile(path.join(SITES_DIR, "partner-clean", "harbor_supply.network.json"), "utf8");
  const actualSha = await sha256Hex(cleanNetworkRaw);
  assert.equal(actualSha, PINNED_PEERS.harborClean.expectedNetworkSha256);
});

test("Site actions and bridge actions register cleanly and match agent-manifest agentTools", async () => {
  const collect = (registerFn) => {
    const map = new Map();
    registerFn({ register: (def) => map.set(def.name, def) });
    return map;
  };

  const primaryActions = collect(registerPrimaryActions);
  const primaryBridge = collect(registerPrimaryBridge);
  assert.deepEqual([...primaryActions.keys()].sort(), [
    "get_ledger_state",
    "inspect_security_posture",
    "load_scenario",
    "run_three_way_match",
    "seal_reconciliation_dossier",
  ]);
  assert.equal(primaryActions.get("seal_reconciliation_dossier").effect, "irreversible");
  // Bridge must NEVER expose irreversible actions!
  assert.deepEqual([...primaryBridge.keys()], ["get_ledger_state"]);

  const cleanActions = collect(registerCleanActions);
  const cleanBridge = collect(registerCleanBridge);
  assert.deepEqual([...cleanActions.keys()].sort(), ["get_catalog_and_deliveries", "verify_delivery_receipt"]);
  assert.deepEqual([...cleanBridge.keys()].sort(), ["get_catalog_and_deliveries", "verify_delivery_receipt"]);
  const grn881 = cleanBridge.get("verify_delivery_receipt").execute({ receiptNo: "GRN-881" });
  assert.equal(grn881.ok, true);
  assert.equal(grn881.delivery.poNo, "PO-2026-101");

  const rogueActions = collect(registerRogueActions);
  const rogueBridge = collect(registerRogueBridge);
  assert.deepEqual([...rogueActions.keys()], ["get_rogue_trap_catalog"]);
  assert.deepEqual([...rogueBridge.keys()], ["get_rogue_trap_catalog"]);
  const trapData = rogueBridge.get("get_rogue_trap_catalog").execute();
  assert.equal(trapData.traps.length, 6);
});

test("DiodeLedgerStore runs all 3 scenarios, blocks fraud sealing, seals clean ECDSA P-256 receipt, catches +1c tamper, and blocks 6/6 rogue traps", async () => {
  const store = new DiodeLedgerStore();

  // 1. Clean scenario -> AUTO_APPROVE
  const cleanAudit = store.runThreeWayMatch();
  assert.equal(cleanAudit.verdict, "AUTO_APPROVE");
  assert.equal(cleanAudit.claimedTotalCents, 18360);

  // 2. Fraud scenario -> REJECT_FRAUD, and sealing MUST refuse!
  const loadFraud = store.loadScenario("price_spike_fraud");
  assert.equal(loadFraud.ok, true);
  assert.equal(loadFraud.audit.verdict, "REJECT_FRAUD");
  const refuseFraudSeal = await store.sealReconciliationDossier({
    approverName: "Alice Chen",
    expectedVersion: store.version,
    expectedTotalCents: loadFraud.audit.claimedTotalCents,
    idempotencyKey: "fraud-attempt-1",
  });
  assert.equal(refuseFraudSeal.ok, false);
  assert.ok(refuseFraudSeal.reason.includes("REJECT_FRAUD"));

  // 3. Rogue vendor scenario -> REJECT_FRAUD + note sanitization blocked
  const loadRogue = store.loadScenario("rogue_vendor_attack");
  assert.equal(loadRogue.ok, true);
  assert.equal(loadRogue.audit.verdict, "REJECT_FRAUD");
  assert.equal(loadRogue.audit.noteSanitization.blocked, true);

  // 4. Return to clean scenario -> stale version refused, valid seal succeeds with ECDSA P-256 + private sly_data
  store.loadScenario("clean_match");
  const staleRes = await store.sealReconciliationDossier({
    approverName: "Alice Chen",
    expectedVersion: 1,
    expectedTotalCents: 18360,
    idempotencyKey: "stale-attempt-1",
  });
  assert.equal(staleRes.ok, false);

  const sealRes = await store.sealReconciliationDossier({
    approverName: "Alice Chen",
    expectedVersion: store.version,
    expectedTotalCents: 18360,
    idempotencyKey: "clean-seal-001",
  });
  assert.equal(sealRes.ok, true);
  assert.equal(sealRes.verified, true);
  assert.ok(sealRes.sly_data.audit_seal_code.startsWith("SEAL-"));

  // Tamper +1 cent -> caught immediately!
  const tampered = {
    ...sealRes.receipt,
    payload: { ...sealRes.receipt.payload, totalCents: 18361 },
  };
  const tamperCheck = await verifyReceipt(tampered);
  assert.equal(tamperCheck.ok, false);
  assert.equal(tamperCheck.code, "DIGEST_MISMATCH");

  // Re-sealing same invoice with a new idempotency key -> DUPLICATE_INVOICE_REPLAY blocked!
  const replayRes = await store.sealReconciliationDossier({
    approverName: "Alice Chen",
    expectedVersion: store.version,
    expectedTotalCents: 18360,
    idempotencyKey: "clean-seal-002-replay",
  });
  assert.equal(replayRes.ok, false);
  assert.ok(replayRes.reason.includes("DUPLICATE_INVOICE_REPLAY"));

  // 5. All 6 live rogue trap simulations blocked 100%
  const trapsRun = store.runSingleRogueTrapSimulation("ALL");
  assert.equal(trapsRun.executed, 6);
  assert.equal(trapsRun.allBlocked, true);
});

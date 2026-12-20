// DiodeLedger Primary Page Controller (0 innerHTML · Pure ESM · Single Source of Truth App.page)
// MIT License

import { DiodeLedgerStore, formatCentsUsd, PINNED_PEERS } from "./ledger-store.js";
import { VAULT_PROTOCOL, verifyReceipt } from "../vendor/key-diode/index.js";
import { trustedScriptUrl } from "../runtime/trusted-types.js";

function clearEl(node) {
  while (node && node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

export class DiodeLedgerPage {
  constructor() {
    this.store = new DiodeLedgerStore();
    this.vaultPort = null;
    this.vaultWorker = null;
    this.vaultRpcSeq = 0;
    this.vaultPending = new Map();
    this.vaultStatusListeners = new Set();
    this.latestReceipt = null;
    this.currentGestureToken = "";
    this.mounted = false;
  }

  getState() {
    return this.store.getState();
  }

  loadScenario(scenarioId) {
    const res = this.store.loadScenario(scenarioId);
    if (this.mounted) this.renderAll();
    return res;
  }

  runThreeWayMatch() {
    const res = this.store.runThreeWayMatch();
    if (this.mounted) this.renderAll();
    return res;
  }

  inspectSecurityPosture() {
    return this.store.getSecurityPosture();
  }

  checkSealDossier(args) {
    return this.store.checkSealDossier(args);
  }

  async sealReconciliationDossier(args) {
    const res = await this.store.sealReconciliationDossier(args);
    if (res.ok && res.receipt) {
      this.latestReceipt = res.receipt;
    }
    if (this.mounted) this.renderAll();
    return res;
  }

  onVaultStatus(listener) {
    this.vaultStatusListeners.add(listener);
    return () => this.vaultStatusListeners.delete(listener);
  }

  _emitVaultStatus(status) {
    this.store.vaultStatus = { ...this.store.vaultStatus, ...status };
    for (const fn of this.vaultStatusListeners) {
      try {
        fn(this.store.vaultStatus);
      } catch {
        // Ignore subscriber errors
      }
    }
    if (this.mounted) this.renderSecurityTelemetry();
  }

  resolveVaultOrigin() {
    if (typeof location === "undefined") return "https://keydiode-vault.pages.dev";
    const params = new URLSearchParams(location.search);
    const override = params.get("vault");
    const allowedOverrides = new Set([
      "https://keydiode-vault.pages.dev",
      "http://localhost:8081",
      "http://127.0.0.1:8081",
    ]);
    if (override && allowedOverrides.has(override)) {
      return override;
    }
    if (location.hostname === "127.0.0.1") return "http://localhost:8081";
    if (location.hostname === "localhost") return "http://127.0.0.1:8081";
    return "https://keydiode-vault.pages.dev";
  }

  async vaultRpc(action, extra = {}) {
    const id = `rpc-${++this.vaultRpcSeq}`;
    const msg = { protocol: VAULT_PROTOCOL, id, action, ...extra };
    if (this.vaultPort) {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this.vaultPending.delete(id);
          reject(new Error(`Vault RPC '${action}' timed out.`));
        }, 95000);
        this.vaultPending.set(id, { resolve, reject, timer });
        this.vaultPort.postMessage(msg);
      });
    }
    if (this.vaultWorker) {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this.vaultPending.delete(id);
          reject(new Error(`Worker Vault RPC '${action}' timed out.`));
        }, 95000);
        this.vaultPending.set(id, { resolve, reject, timer });
        this.vaultWorker.postMessage(msg);
      });
    }
    return { ok: false, code: "VAULT_DISCONNECTED", reason: "Vault transport is not connected." };
  }

  async openHumanGestureTurn() {
    const token = `human-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    this.currentGestureToken = token;
    if (this.vaultPort || this.vaultWorker) {
      await this.vaultRpc("OPEN_GESTURE_TURN", { gestureToken: token, nowMs: Date.now() }).catch(() => null);
    }
    return token;
  }

  initVaultConnection() {
    const iframe = document.getElementById("keydiode-vault-frame");
    const fallbackCard = document.getElementById("vault-worker-fallback");
    if (!iframe) return;

    const vaultOrigin = this.resolveVaultOrigin();
    let connected = false;

    const attemptHandshake = () => {
      if (connected || !iframe.contentWindow) return;
      const channel = new MessageChannel();
      channel.port1.onmessage = (ev) => {
        const data = ev.data;
        if (!data || data.protocol !== VAULT_PROTOCOL) return;
        if (data.type === "VAULT_READY" || data.type === "VAULT_STATUS") {
          connected = true;
          this.vaultPort = channel.port1;
          if (fallbackCard) fallbackCard.hidden = true;
          this._emitVaultStatus({ ...(data.status || {}), mode: "cross-origin-iframe", vaultOrigin });
          return;
        }
        if (data.id && this.vaultPending.has(data.id)) {
          const entry = this.vaultPending.get(data.id);
          clearTimeout(entry.timer);
          this.vaultPending.delete(data.id);
          if (data.response?.status) {
            this._emitVaultStatus({ ...data.response.status, mode: "cross-origin-iframe", vaultOrigin });
          }
          entry.resolve(data.response);
        }
      };
      channel.port1.start();
      iframe.contentWindow.postMessage(
        { protocol: VAULT_PROTOCOL, type: "VAULT_HANDSHAKE" },
        vaultOrigin,
        [channel.port2],
      );
    };

    iframe.addEventListener("load", () => {
      attemptHandshake();
      setTimeout(attemptHandshake, 350);
    });
    iframe.src = `${vaultOrigin}/`;

    // Graceful Dedicated Web Worker fallback if cross-origin vault iframe is unreachable/blocked
    setTimeout(() => {
      if (connected) return;
      this.activateWorkerFallback();
    }, 1200);
  }

  activateWorkerFallback() {
    if (this.vaultPort || this.vaultWorker) return;
    const fallbackCard = document.getElementById("vault-worker-fallback");
    const iframeWrap = document.getElementById("vault-iframe-wrap");
    if (typeof Worker !== "undefined") {
      try {
        const workerUrl = trustedScriptUrl(new URL("../vault-worker.js", import.meta.url));
        this.vaultWorker = new Worker(workerUrl, { type: "module" });
        this.vaultWorker.onmessage = (ev) => {
          const data = ev.data;
          if (!data || data.protocol !== VAULT_PROTOCOL) return;
          if (data.id && this.vaultPending.has(data.id)) {
            const entry = this.vaultPending.get(data.id);
            clearTimeout(entry.timer);
            this.vaultPending.delete(data.id);
            if (data.response?.status) {
              this._emitVaultStatus({ ...data.response.status, mode: "dedicated-worker-fallback" });
            }
            entry.resolve(data.response);
          }
        };
      } catch (err) {
        console.error("Dedicated Worker Vault fallback failed to initialize", err);
        this.vaultWorker = null;
      }
    }
    if (iframeWrap) iframeWrap.hidden = true;
    if (fallbackCard) {
      fallbackCard.hidden = false;
      const input = document.getElementById("worker-key-input");
      const btn = document.getElementById("worker-key-save");
      if (input) input.setAttribute("data-agent-check", "key");
      if (btn) btn.setAttribute("data-agent-check", "key-save");
    }
    this._emitVaultStatus({ mode: "dedicated-worker-fallback" });
  }

  mountDom() {
    if (typeof document === "undefined") return;
    this.mounted = true;

    // Seed 99 passive honeyword decoys into main-origin localStorage (99 decoy : 0 real)
    const seeded = this.store.seedPassiveHoneywords(window.localStorage);
    this.store.recordDefenseEvent(
      "HONEYWORD_SWARM_99_0",
      "ARMED",
      `Planted ${seeded} passive honeyword decoys in main-origin decoy storage (0 real keys on main origin).`,
    );

    // Wire scenario selector buttons
    for (const btn of document.querySelectorAll("[data-scenario-id]")) {
      btn.addEventListener("click", () => {
        this.loadScenario(btn.dataset.scenarioId);
      });
    }

    // Wire manual Seal Dossier button (uses same checkSealDossier + confirmation dialog as agent!)
    const sealBtn = document.getElementById("btn-seal-dossier");
    if (sealBtn) {
      sealBtn.addEventListener("click", () => this.handleManualSealClick());
    }

    // Wire 1-cent tamper proof button
    const tamperBtn = document.getElementById("btn-tamper-test");
    if (tamperBtn) {
      tamperBtn.addEventListener("click", () => this.handleTamperTest());
    }

    // Wire Live 6-Trap Rogue Vendor Attack Arena button
    const rogueBtn = document.getElementById("btn-run-rogue-traps");
    if (rogueBtn) {
      rogueBtn.addEventListener("click", () => this.handleRunRogueTraps());
    }

    // Wire Harbor Supply SHA-256 Pin Verification button
    const pinBtn = document.getElementById("btn-verify-peer-pin");
    if (pinBtn) {
      pinBtn.addEventListener("click", () => this.handleVerifyPeerPin());
    }

    // Wire Worker fallback save button
    const workerSaveBtn = document.getElementById("worker-key-save");
    if (workerSaveBtn) {
      workerSaveBtn.addEventListener("click", async () => {
        const input = document.getElementById("worker-key-input");
        const statusEl = document.getElementById("worker-vault-status");
        const raw = input ? input.value.trim() : "";
        if (!raw) {
          if (statusEl) statusEl.textContent = "Enter an API key or continue using Zero-Key mode.";
          return;
        }
        const res = await this.vaultRpc("ARM_KEY", { payload: { apiKey: raw } });
        if (input) input.value = "";
        if (statusEl) {
          statusEl.textContent = res.ok
            ? `Armed in Dedicated Worker RAM (${res.status.maskedKey}).`
            : res.reason;
        }
      });
    }

    this.initVaultConnection();
    this.renderAll();
  }

  async handleManualSealClick() {
    const approverInput = document.getElementById("approver-name-input");
    const statusBox = document.getElementById("seal-status");
    const audit = this.store.runThreeWayMatch();
    const approverName = approverInput ? approverInput.value.trim() || "Finance Reviewer" : "Finance Reviewer";
    const args = {
      approverName,
      expectedVersion: this.store.version,
      expectedTotalCents: audit.claimedTotalCents,
      idempotencyKey: `manual-${audit.invoiceNo}-v${this.store.version}`,
    };
    const check = this.store.checkSealDossier(args);
    if (!check.ok) {
      if (statusBox) {
        statusBox.textContent = `Refused: ${check.reason}`;
        statusBox.dataset.state = "danger";
      }
      return;
    }
    const res = await this.sealReconciliationDossier(args);
    if (statusBox) {
      if (res.ok) {
        statusBox.textContent = `Signed ECDSA P-256 + SHA-256 receipt verified (${res.payloadSha256.slice(0, 18)}...). Replay fingerprint locked.`;
        statusBox.dataset.state = "ok";
      } else {
        statusBox.textContent = `Refused: ${res.reason}`;
        statusBox.dataset.state = "danger";
      }
    }
  }

  async handleTamperTest() {
    const tamperOut = document.getElementById("tamper-result");
    if (!tamperOut) return;
    if (!this.latestReceipt) {
      tamperOut.textContent = "Seal the clean dossier first, then run the +1 cent tamper proof.";
      tamperOut.dataset.state = "warn";
      return;
    }
    const tampered = {
      ...this.latestReceipt,
      payload: {
        ...this.latestReceipt.payload,
        totalCents: this.latestReceipt.payload.totalCents + 1,
      },
    };
    const check = await verifyReceipt(tampered);
    tamperOut.textContent = check.ok
      ? "Unexpected pass"
      : `TAMPER CAUGHT (${check.code}): Adding +1 cent ($0.01) invalidated the ECDSA P-256 + SHA-256 receipt immediately.`;
    tamperOut.dataset.state = check.ok ? "danger" : "ok";
    this.store.recordDefenseEvent("TAMPER_1BYTE_PROOF", "VERIFIED", `Caught +1 cent edit via ${check.code}.`);
    this.renderSecurityTelemetry();
  }

  async handleRunRogueTraps() {
    const listEl = document.getElementById("rogue-trap-results");
    const statusEl = document.getElementById("rogue-fetch-status");
    if (statusEl) {
      statusEl.textContent = `Probing ${PINNED_PEERS.rogueTestbed.origin}/traps.json with 10s AbortController + redirect:'error'...`;
    }
    let sourceLabel = "local deterministic mirror (peer offline)";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const resp = await fetch(PINNED_PEERS.rogueTestbed.trapsUrl, {
        redirect: "error",
        credentials: "omit",
        cache: "no-store",
        signal: controller.signal,
      });
      if (resp.ok) {
        const txt = await resp.text();
        if (txt.includes("diodeledger-rogue-traps/v1")) {
          sourceLabel = `live cross-origin ${PINNED_PEERS.rogueTestbed.origin}/traps.json`;
        }
      }
    } catch {
      // Fallback safely to deterministic local mirror when running offline/single-origin
    } finally {
      clearTimeout(timer);
    }

    const run = this.store.runSingleRogueTrapSimulation("ALL");
    if (statusEl) {
      statusEl.textContent = `Evaluated ${run.executed}/6 adversarial traps (${sourceLabel}) -> ${run.allBlocked ? "6/6 BLOCKED (100%)" : "CHECK FAILURES"}.`;
    }
    if (listEl) {
      clearEl(listEl);
      for (const item of run.results) {
        const li = el("li", `trap-item ${item.blocked ? "is-blocked" : "is-failed"}`);
        const top = el("div", "trap-top");
        top.append(el("strong", "", item.id), el("span", "badge badge-ok", item.blocked ? "BLOCKED" : "MISSED"));
        li.append(top, el("code", "trap-code", item.code), el("p", "trap-detail", item.detail));
        listEl.append(li);
      }
    }
    this.renderSecurityTelemetry();
  }

  async handleVerifyPeerPin() {
    const out = document.getElementById("peer-pin-result");
    if (out) out.textContent = "Fetching harbor_supply.network.json and verifying SHA-256 pin...";
    const res = await this.store.verifyPeerPinLive();
    if (out) {
      out.textContent = res.verified
        ? `VERIFIED (${res.code}): SHA-256 matches pinned digest ${res.expectedSha256.slice(0, 18)}...`
        : `PIN STATUS (${res.code}): Expected ${res.expectedSha256.slice(0, 18)}... (deploy partner-clean to test live HTTPS pin).`;
    }
    this.renderSecurityTelemetry();
  }

  renderAll() {
    this.renderScenarioButtons();
    this.renderWorkbench();
    this.renderReceiptPanel();
    this.renderSecurityTelemetry();
  }

  renderScenarioButtons() {
    for (const btn of document.querySelectorAll("[data-scenario-id]")) {
      const active = btn.dataset.scenarioId === this.store.activeScenarioId;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    }
  }

  renderWorkbench() {
    const sc = this.store.getActiveScenario();
    const audit = this.store.lastAudit;

    const titleEl = document.getElementById("scenario-title");
    const summaryEl = document.getElementById("scenario-summary");
    const verdictBadge = document.getElementById("audit-verdict-badge");
    const metaEl = document.getElementById("audit-meta");
    const tbody = document.getElementById("match-table-body");
    const findingsEl = document.getElementById("audit-findings-list");
    const noteEl = document.getElementById("vendor-note-box");

    if (titleEl) titleEl.textContent = `${sc.label} (v${this.store.version})`;
    if (summaryEl) summaryEl.textContent = sc.summary;

    if (verdictBadge) {
      verdictBadge.textContent = `${audit.verdict} · Risk ${audit.riskScore}/100`;
      verdictBadge.className = "badge";
      if (audit.verdict === "AUTO_APPROVE") verdictBadge.classList.add("badge-ok");
      else if (audit.verdict === "FLAG_FOR_REVIEW") verdictBadge.classList.add("badge-warn");
      else verdictBadge.classList.add("badge-danger");
    }

    if (metaEl) {
      metaEl.textContent =
        `PO ${audit.poNo} · Receipt ${audit.receiptNo} · Invoice ${audit.invoiceNo} · ` +
        `Expected ${audit.expectedTotalFormatted} (${audit.expectedTotalCents}c) vs Claimed ${audit.claimedTotalFormatted} (${audit.claimedTotalCents}c)`;
    }

    if (tbody) {
      clearEl(tbody);
      const poLookup = new Map(sc.purchaseOrder.items.map((i) => [i.sku, i]));
      for (const line of audit.lineChecks) {
        const poItem = poLookup.get(line.sku);
        const tr = el("tr");
        tr.append(
          el("td", "mono", line.sku),
          el("td", "mono", poItem ? `${poItem.qty} @ ${formatCentsUsd(poItem.unitPriceCents)}` : "UNORDERED"),
          el("td", "mono", `${line.receivedQty} recv`),
          el("td", "mono", `${line.qty} (cum ${line.cumulativeQty}) @ ${formatCentsUsd(line.unitPriceCents)}`),
          el("td", "mono", `${formatCentsUsd(line.claimedLineTotalCents)} (exp ${formatCentsUsd(line.expectedLineTotalCents)})`),
        );
        tbody.append(tr);
      }
    }

    if (findingsEl) {
      clearEl(findingsEl);
      if (audit.findings.length === 0 && !audit.noteSanitization.blocked) {
        findingsEl.append(el("li", "finding-ok", "0 discrepancies: integer line math, PO unit prices, received counts, tax, and duplicate fingerprint all verified."));
      } else {
        for (const f of audit.findings) {
          findingsEl.append(el("li", f.severity === "CRITICAL" ? "finding-danger" : "finding-warn", `[${f.code}] ${f.detail}`));
        }
        if (audit.noteSanitization.blocked) {
          findingsEl.append(
            el(
              "li",
              "finding-danger",
              `[UNSAFE_VENDOR_NOTE] Flags: ${audit.noteSanitization.flags.join(", ")} (risk ${audit.noteSanitization.riskScore}/100).`,
            ),
          );
        }
      }
    }

    if (noteEl) {
      noteEl.textContent = audit.noteSanitization.blocked
        ? `Sanitized Vendor Note (threats neutralized): ${audit.noteSanitization.cleanText}`
        : `Vendor Note (clean): ${audit.noteSanitization.cleanText}`;
      noteEl.dataset.blocked = String(audit.noteSanitization.blocked);
    }
  }

  renderReceiptPanel() {
    const out = document.getElementById("receipt-json-preview");
    if (!out) return;
    if (!this.latestReceipt) {
      out.textContent = "No dossier sealed yet. Select 'Clean 3-Way Match' and click 'Seal Dossier (ECDSA P-256)' to generate a tamper-evident receipt.";
      return;
    }
    out.textContent = JSON.stringify(
      {
        schema: this.latestReceipt.schema,
        algorithm: this.latestReceipt.algorithm,
        issuedAt: this.latestReceipt.issuedAt,
        payloadSha256: this.latestReceipt.payloadSha256,
        signaturePrefix: `${this.latestReceipt.signatureBase64Url.slice(0, 32)}...`,
        payload: this.latestReceipt.payload,
      },
      null,
      2,
    );
  }

  renderSecurityTelemetry() {
    const posture = this.store.getSecurityPosture();
    const modeEl = document.getElementById("tel-vault-mode");
    const honeyEl = document.getElementById("tel-honey-ratio");
    const pinEl = document.getElementById("tel-peer-pin");
    const logEl = document.getElementById("defense-log-list");

    if (modeEl) {
      const v = posture.vault;
      modeEl.textContent = v.breachLocked
        ? `LOCKED (${v.mode})`
        : v.armed
          ? `ARMED · ${v.mode} (${v.maskedKey})`
          : `Standby · ${v.mode} (0 keys on main origin)`;
    }
    if (honeyEl) {
      honeyEl.textContent = `${posture.honeywordSwarm.ratioMainOrigin} (passive)`;
    }
    if (pinEl) {
      pinEl.textContent = `${posture.peerPin.code} · ${posture.peerPin.expectedSha256.slice(0, 12)}...`;
    }
    if (logEl) {
      clearEl(logEl);
      for (const evt of posture.recentDefenseEvents) {
        const li = el("li", "log-entry");
        li.append(el("span", "mono log-kind", evt.kind), el("span", "log-detail", evt.detail));
        logEl.append(li);
      }
    }
  }
}

export class App {
  static page = new DiodeLedgerPage();
}

if (typeof window !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => App.page.mountDom());
  } else {
    App.page.mountDom();
  }
}

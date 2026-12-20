// KeyDiode Cross-Origin API Key Vault Controller (RAM-only closure · 0 localStorage · 0 cookies · 0 innerHTML)
// MIT License

import {
  ALLOWED_LLM_PROVIDERS,
  attachVaultPortHandshake,
  createIsolatedVaultCore,
  createMultiTabSpendSync,
  detectProviderFromKey,
  launchOAuthSyncOpen,
} from "./vendor/key-diode/index.js";

const ALLOWED_PARENT_ORIGINS = [
  "https://diodeledger.pages.dev",
  "http://127.0.0.1:8080",
  "http://localhost:8080",
];

const isLocalDev = location.hostname === "127.0.0.1" || location.hostname === "localhost";
const spendSync = createMultiTabSpendSync();
const vaultCore = createIsolatedVaultCore({
  allowLocalDev: isLocalDev,
  spendSync,
});

const els = {
  pill: document.getElementById("vault-pill"),
  keyInput: document.getElementById("vault-key-input"),
  modelSelect: document.getElementById("vault-model-select"),
  saveBtn: document.getElementById("vault-key-save"),
  warnings: document.getElementById("vault-warnings"),
  masked: document.getElementById("vault-masked"),
  steps: document.getElementById("vault-steps"),
  spend: document.getElementById("vault-spend"),
  risk: document.getElementById("vault-risk"),
  sharedToggle: document.getElementById("chk-shared-key"),
  wipeBtn: document.getElementById("btn-wipe-ram"),
  revokeLink: document.getElementById("link-revoke"),
  syncOtariBtn: document.getElementById("btn-sync-otari"),
  syncOrBtn: document.getElementById("btn-sync-openrouter"),
  provButtons: [...document.querySelectorAll(".prov-btn")],
};

let selectedProviderId = "otari_us";

function formatMicroUsd(micro) {
  const val = Number.isSafeInteger(micro) ? micro : 0;
  return `$${(val / 1000000).toFixed(4)}`;
}

function renderStatus(status) {
  const snap = spendSync.getSnapshot();
  els.masked.textContent = status.armed ? `${status.maskedKey} (${status.providerId})` : "None (Zero-Key)";
  els.steps.textContent = `${status.activeSteps} / 12 steps`;
  els.spend.textContent = formatMicroUsd(Math.max(status.sessionMicroUsd, snap.sharedMicroUsd));
  els.risk.textContent = status.riskLevel || "LOW";

  if (status.revokeUrl && status.revokeUrl.startsWith("https://")) {
    els.revokeLink.href = status.revokeUrl;
  }

  els.pill.className = "pill";
  if (status.breachLocked) {
    els.pill.classList.add("pill-locked");
    els.pill.textContent = "KILL SWITCH LOCKED";
  } else if (status.armed) {
    els.pill.classList.add("pill-armed");
    els.pill.textContent = `ARMED IN VAULT RAM (${status.providerId})`;
  } else {
    els.pill.classList.add("pill-idle");
    els.pill.textContent = "RAM Standby (Zero-Key Ready)";
  }

  const lines = [];
  if (status.breachLocked && status.breachReason) {
    lines.push(`LOCKED: ${status.breachReason}`);
  }
  if (Array.isArray(status.warnings) && status.warnings.length > 0 && status.armed) {
    lines.push(...status.warnings);
  }
  if (lines.length > 0) {
    els.warnings.hidden = false;
    els.warnings.textContent = lines.join(" | ");
  } else {
    els.warnings.hidden = true;
    els.warnings.textContent = "";
  }
}

const portBinding = attachVaultPortHandshake({
  vaultCore,
  allowedParentOrigins: ALLOWED_PARENT_ORIGINS,
  onStatusChange: (st) => renderStatus(st),
});

function selectProvider(pid) {
  if (!ALLOWED_LLM_PROVIDERS[pid]) return;
  selectedProviderId = pid;
  for (const btn of els.provButtons) {
    btn.classList.toggle("is-active", btn.dataset.provider === pid);
  }
  const prov = ALLOWED_LLM_PROVIDERS[pid];
  if (prov.defaultModels[0]) {
    const matchOpt = [...els.modelSelect.options].find((o) => o.value === prov.defaultModels[0]);
    if (matchOpt) els.modelSelect.value = prov.defaultModels[0];
  }
  els.revokeLink.href = prov.revokeBaseUrl;
}

for (const btn of els.provButtons) {
  btn.addEventListener("click", () => selectProvider(btn.dataset.provider));
}

// UX-1 Sync-Open: open provider key page synchronously inside click handler before any await
els.syncOtariBtn.addEventListener("click", () => {
  selectProvider("otari_us");
  launchOAuthSyncOpen({ targetUrl: "https://otari.ai/dashboard#/keys" });
});

els.syncOrBtn.addEventListener("click", () => {
  selectProvider("openrouter");
  launchOAuthSyncOpen({ targetUrl: "https://openrouter.ai/keys" });
});

els.saveBtn.addEventListener("click", async () => {
  const raw = els.keyInput.value.trim();
  if (!raw) {
    els.warnings.hidden = false;
    els.warnings.textContent = "Enter a valid provider API key to arm Vault RAM (or keep using Zero-Key mode on DiodeLedger).";
    return;
  }
  const detected = detectProviderFromKey(raw, selectedProviderId);
  if (detected !== selectedProviderId) {
    selectProvider(detected);
  }
  const res = await vaultCore.armKey({
    apiKey: raw,
    providerId: detected,
    model: els.modelSelect.value,
    providerLimitMicroUsd: detected.startsWith("otari") ? 5000000 : null,
  });
  // Clear visible password field immediately after copying into private RAM closure!
  els.keyInput.value = "";
  if (!res.ok) {
    els.warnings.hidden = false;
    els.warnings.textContent = res.reason;
    return;
  }
  renderStatus(res.status);
  portBinding.broadcastStatus();
});

els.wipeBtn.addEventListener("click", () => {
  const res = vaultCore.wipeKey("Visitor clicked Emergency Wipe Vault RAM.");
  els.keyInput.value = "";
  renderStatus(res.status);
  portBinding.broadcastStatus();
});

els.sharedToggle.addEventListener("change", () => {
  spendSync.setSharedKeyOverride(els.sharedToggle.checked);
  renderStatus(vaultCore.getPublicStatus());
});

spendSync.subscribe(() => renderStatus(vaultCore.getPublicStatus()));
renderStatus(vaultCore.getPublicStatus());

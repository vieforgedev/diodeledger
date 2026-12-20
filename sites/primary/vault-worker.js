// KeyDiode Dedicated Web Worker Fallback Vault (used only if cross-origin iframe framing is unavailable)
// Keeps visitor API key isolated inside Worker closure RAM (0 localStorage, 0 cookies, 0 DOM access).
// MIT License

import { createIsolatedVaultCore, VAULT_PROTOCOL } from "./vendor/key-diode/index.js";

const isLocalDev = self.location.hostname === "127.0.0.1" || self.location.hostname === "localhost";
const vaultCore = createIsolatedVaultCore({ allowLocalDev: isLocalDev });

self.addEventListener("message", async (event) => {
  const req = event.data;
  if (!req || typeof req !== "object" || req.protocol !== VAULT_PROTOCOL) return;
  let response;
  if (req.action === "ARM_KEY") {
    response = await vaultCore.armKey(req.payload || {});
  } else {
    response = await vaultCore.handleRpcMessage(req);
  }
  self.postMessage({ protocol: VAULT_PROTOCOL, id: req.id, response });
});

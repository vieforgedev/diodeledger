// @diodeledger/key-diode — Cross-Origin Vault Transport (MessageChannel + Web Locks + Sync-Open)
// Keeps visitor API keys isolated strictly inside Vault RAM closure; zero key exposure to main origin.
// Zero-dependency Pure ESM · MIT License

import {
  ALLOWED_LLM_PROVIDERS,
  createTurnEnvelopeBreaker,
  detectCanaryExfil,
  evaluateShadowSpendDrift,
  inspectKeyPolicy,
  validateRouterUrl,
} from "./diode_guard.js";
import { sha256Hex } from "./receipt_signer.js";

export const VAULT_PROTOCOL = "keydiode-vault/v1";

export const DEFAULT_ALLOWED_MODELS = Object.freeze([
  "alibaba/qwen3.8-flash",
  "google/gemma-4-31b-it:free",
  "google/gemma-4-31b-it",
  "openai/gpt-4o-mini",
  "gpt-4o-mini",
  "gpt-4.1-mini",
  "gemini-2.5-flash-lite",
  "gemini-2.0-flash",
]);

export function maskSecretTail(rawKey) {
  const s = String(rawKey || "").trim();
  if (s.length <= 4) return "****";
  return `****${s.slice(-4)}`;
}

export function detectProviderFromKey(rawKey, preferredProviderId = "") {
  const key = String(rawKey || "").trim();
  if (key.startsWith("otk_v1_eu_")) return "otari_eu";
  if (key.startsWith("otk_")) return "otari_us";
  if (key.startsWith("sk-or-")) return "openrouter";
  if (key.startsWith("AIza") || key.startsWith("AQ.")) return "gemini";
  if (key.startsWith("sk-")) return "openai";
  if (preferredProviderId && ALLOWED_LLM_PROVIDERS[preferredProviderId]) {
    return preferredProviderId;
  }
  return "otari_us";
}

export function isAllowedOrigin(origin, allowedOrigins = []) {
  const candidate = String(origin || "").trim();
  if (!candidate || candidate === "null") return false;
  return allowedOrigins.some((allowed) => String(allowed || "").trim() === candidate);
}

/**
 * Synchronizes integer spend across browser tabs via Web Locks + BroadcastChannel.
 * Strictly blocks any API key or honeyword from ever crossing BroadcastChannel (M26 + UX-3).
 */
export function createMultiTabSpendSync({
  channelName = "keydiode-spend-sync-v1",
  BroadcastChannelCtor = globalThis.BroadcastChannel,
  locksApi = globalThis.navigator?.locks,
  honeywordSet = new Set(),
} = {}) {
  let sharedMicroUsd = 0;
  let sharedKeyOverride = false;
  let channel = null;
  const listeners = new Set();

  if (typeof BroadcastChannelCtor === "function") {
    try {
      channel = new BroadcastChannelCtor(channelName);
      channel.onmessage = (event) => {
        const msg = event?.data;
        if (!msg || typeof msg !== "object" || msg.protocol !== VAULT_PROTOCOL) return;
        if (msg.type === "SPEND_DELTA" && Number.isSafeInteger(msg.deltaMicroUsd) && msg.deltaMicroUsd > 0) {
          sharedMicroUsd += msg.deltaMicroUsd;
          for (const fn of listeners) fn({ sharedMicroUsd, sharedKeyOverride });
        } else if (msg.type === "SHARED_KEY_OVERRIDE" && typeof msg.enabled === "boolean") {
          sharedKeyOverride = msg.enabled;
          for (const fn of listeners) fn({ sharedMicroUsd, sharedKeyOverride });
        }
      };
    } catch {
      channel = null;
    }
  }

  async function withLock(fn) {
    if (locksApi && typeof locksApi.request === "function") {
      return locksApi.request(channelName, async () => fn());
    }
    return fn();
  }

  return Object.freeze({
    async recordSpend(deltaMicroUsd) {
      if (!Number.isSafeInteger(deltaMicroUsd) || deltaMicroUsd < 0) {
        return Object.freeze({ ok: false, code: "INVALID_SPEND_DELTA", sharedMicroUsd });
      }
      return withLock(() => {
        sharedMicroUsd += deltaMicroUsd;
        const payload = { protocol: VAULT_PROTOCOL, type: "SPEND_DELTA", deltaMicroUsd };
        const guard = detectCanaryExfil(payload, honeywordSet);
        if (guard.tripped) {
          return Object.freeze({ ok: false, code: guard.code, sharedMicroUsd });
        }
        if (channel && deltaMicroUsd > 0) {
          channel.postMessage(payload);
        }
        for (const fn of listeners) fn({ sharedMicroUsd, sharedKeyOverride });
        return Object.freeze({ ok: true, sharedMicroUsd });
      });
    },

    setSharedKeyOverride(enabled) {
      sharedKeyOverride = Boolean(enabled);
      if (channel) {
        channel.postMessage({ protocol: VAULT_PROTOCOL, type: "SHARED_KEY_OVERRIDE", enabled: sharedKeyOverride });
      }
      for (const fn of listeners) fn({ sharedMicroUsd, sharedKeyOverride });
      return sharedKeyOverride;
    },

    getSnapshot() {
      return Object.freeze({ sharedMicroUsd, sharedKeyOverride });
    },

    subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },

    close() {
      listeners.clear();
      if (channel && typeof channel.close === "function") {
        channel.close();
      }
    },
  });
}

/**
 * Safari/Brave Sync-Open helper (UX-1): opens OAuth PKCE authorization URL synchronously
 * inside a direct user click gesture before any async await.
 */
export function launchOAuthSyncOpen({ targetUrl, windowObj = globalThis.window } = {}) {
  const urlStr = String(targetUrl || "").trim();
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return Object.freeze({ ok: false, code: "INVALID_OAUTH_URL", popup: null });
  }
  const allowedHosts = new Set(["otari.ai", "openrouter.ai"]);
  if (parsed.protocol !== "https:" || !allowedHosts.has(parsed.hostname)) {
    return Object.freeze({ ok: false, code: "UNTRUSTED_OAUTH_HOST", popup: null });
  }
  if (!windowObj || typeof windowObj.open !== "function") {
    return Object.freeze({ ok: false, code: "NO_WINDOW_OPEN", popup: null });
  }
  const popup = windowObj.open(parsed.href, "keydiode_oauth_pkce", "width=540,height=720");
  if (!popup) {
    return Object.freeze({ ok: false, code: "POPUP_BLOCKED", popup: null });
  }
  return Object.freeze({ ok: true, code: "OPENED", popup });
}

async function parseOpenAiResponse(resp) {
  const contentType = String(resp.headers?.get?.("content-type") || "").toLowerCase();
  if (!contentType.includes("text/event-stream")) {
    const data = await resp.json();
    const choice = data?.choices?.[0] || {};
    const msg = choice.message || {};
    return {
      content: typeof msg.content === "string" ? msg.content : "",
      toolCalls: Array.isArray(msg.tool_calls) ? msg.tool_calls : [],
      finishReason: choice.finish_reason || "stop",
      usage: data?.usage || null,
      model: data?.model || "",
    };
  }
  // Parse OpenAI-compatible SSE stream inside Vault and return normalized completion object
  const rawText = await resp.text();
  let content = "";
  let finishReason = "stop";
  let model = "";
  let usage = null;
  const toolMap = new Map();
  let autoIdx = 0;

  for (const line of rawText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("data:")) continue;
    const payload = trimmed.slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    let parsed;
    try {
      parsed = JSON.parse(payload);
    } catch {
      continue;
    }
    if (parsed.model) model = parsed.model;
    if (parsed.usage) usage = parsed.usage;
    const choice = parsed.choices?.[0];
    if (!choice) continue;
    if (choice.finish_reason) finishReason = choice.finish_reason;
    const delta = choice.delta || {};
    if (typeof delta.content === "string") content += delta.content;
    if (Array.isArray(delta.tool_calls)) {
      for (const tc of delta.tool_calls) {
        let key;
        if (typeof tc.index === "number") {
          key = `idx_${tc.index}`;
        } else if (tc.id) {
          key = `id_${tc.id}`;
        } else if (tc.function?.name) {
          key = `auto_${autoIdx++}`;
        } else {
          key = toolMap.size > 0 ? [...toolMap.keys()][toolMap.size - 1] : `auto_${autoIdx++}`;
        }
        let entry = toolMap.get(key);
        if (!entry) {
          entry = {
            id: tc.id || `call_${toolMap.size + 1}`,
            type: "function",
            function: { name: "", arguments: "" },
          };
          toolMap.set(key, entry);
        } else if (tc.id && entry.id.startsWith("call_")) {
          entry.id = tc.id;
        }
        if (tc.function?.name) entry.function.name += tc.function.name;
        if (tc.function?.arguments) entry.function.arguments += tc.function.arguments;
        if (tc.extra_content) entry.extra_content = tc.extra_content;
      }
    }
  }

  const toolCalls = [...toolMap.values()]
    .filter((tc) => tc.function.name.trim().length > 0)
    .map((tc) => ({
      ...tc,
      function: {
        name: tc.function.name,
        arguments: tc.function.arguments || "{}",
      },
    }));
  return { content, toolCalls, finishReason, usage, model };
}

/**
 * Isolated Vault Core Engine — runs inside Cross-Origin Vault iframe OR Dedicated Web Worker.
 * The raw API key lives strictly in closure RAM and can NEVER be read back via RPC.
 */
export function createIsolatedVaultCore({
  allowedModels = DEFAULT_ALLOWED_MODELS,
  maxStepsPerGesture = 12,
  maxTurnMs = 90000,
  maxSessionMicroUsd = 500000,
  allowLocalDev = false,
  fetchImpl = globalThis.fetch,
  honeywordSet = new Set(),
  spendSync = null,
} = {}) {
  let rawApiKey = "";
  let keySha256Hex = "";
  let activeProviderId = "otari_us";
  let activeRouterUrl = ALLOWED_LLM_PROVIDERS.otari_us.origin + ALLOWED_LLM_PROVIDERS.otari_us.basePath;
  let activeModel = ALLOWED_LLM_PROVIDERS.otari_us.defaultModels[0];
  let baselineMicroUsd = 0;
  let keyPolicy = inspectKeyPolicy({ providerId: activeProviderId, providerLimitMicroUsd: null });
  let breaker = createTurnEnvelopeBreaker({
    allowedModels,
    maxStepsPerGesture,
    maxTurnMs,
    maxSessionMicroUsd,
  });

  function getPublicStatus() {
    const state = breaker.getState();
    return Object.freeze({
      protocol: VAULT_PROTOCOL,
      armed: Boolean(rawApiKey) && !state.breachLocked,
      breachLocked: state.breachLocked,
      breachReason: state.breachReason,
      providerId: activeProviderId,
      routerUrl: activeRouterUrl,
      model: activeModel,
      maskedKey: rawApiKey ? maskSecretTail(rawApiKey) : "",
      keySha256Prefix: keySha256Hex ? keySha256Hex.slice(0, 12) : "",
      revokeUrl: keyPolicy.revokeUrl,
      riskLevel: keyPolicy.riskLevel,
      warnings: keyPolicy.warnings,
      sessionMicroUsd: state.sessionMicroUsd,
      activeSteps: state.activeSteps,
    });
  }

  async function armKey({
    apiKey,
    providerId = "",
    routerUrl = "",
    model = "",
    providerLimitMicroUsd = null,
    initialBaselineMicroUsd = 0,
  } = {}) {
    const trimmed = String(apiKey || "").trim();
    if (!trimmed) {
      return Object.freeze({ ok: false, code: "EMPTY_API_KEY", reason: "API key cannot be empty." });
    }
    const resolvedProviderId = detectProviderFromKey(trimmed, providerId);
    const provider = ALLOWED_LLM_PROVIDERS[resolvedProviderId] || ALLOWED_LLM_PROVIDERS.otari_us;
    const candidateRouter = routerUrl ? String(routerUrl).trim() : `${provider.origin}${provider.basePath}`;
    const routeCheck = validateRouterUrl(candidateRouter, { allowLocalDev });
    if (!routeCheck.ok) {
      return Object.freeze({ ok: false, code: routeCheck.code, reason: routeCheck.reason });
    }
    const chosenModel = String(model || provider.defaultModels[0]).trim();
    const mergedModels = [...new Set([...allowedModels, chosenModel])];
    breaker = createTurnEnvelopeBreaker({
      allowedModels: mergedModels,
      maxStepsPerGesture,
      maxTurnMs,
      maxSessionMicroUsd,
    });
    rawApiKey = trimmed;
    keySha256Hex = await sha256Hex(trimmed);
    activeProviderId = routeCheck.providerId === "local_dev" ? resolvedProviderId : routeCheck.providerId;
    activeRouterUrl = routeCheck.normalizedUrl;
    activeModel = chosenModel;
    baselineMicroUsd = Number.isSafeInteger(initialBaselineMicroUsd) && initialBaselineMicroUsd >= 0 ? initialBaselineMicroUsd : 0;
    keyPolicy = inspectKeyPolicy({
      providerId: activeProviderId,
      keyDigestHex: keySha256Hex,
      providerLimitMicroUsd,
    });
    return Object.freeze({ ok: true, code: "VAULT_ARMED", status: getPublicStatus() });
  }

  function wipeKey(reason = "User wiped key from Vault RAM") {
    rawApiKey = "";
    keySha256Hex = "";
    breaker.tripKillSwitch(reason);
    return Object.freeze({
      ok: true,
      code: "VAULT_WIPED",
      revokeUrl: keyPolicy.revokeUrl,
      status: getPublicStatus(),
    });
  }

  function openGestureTurn(gestureToken, nowMs = Date.now()) {
    return breaker.openGestureTurn(gestureToken, nowMs);
  }

  async function executeChat({
    gestureToken,
    model = "",
    messages = [],
    tools = [],
    estimatedMicroUsd = 1000,
    stateHash = "",
    endpointPath = "/chat/completions",
    nowMs = Date.now(),
  } = {}) {
    if (!rawApiKey) {
      return Object.freeze({ ok: false, code: "VAULT_NOT_ARMED", reason: "No API key is loaded in Vault RAM." });
    }
    const targetModel = String(model || activeModel).trim();
    const authz = breaker.authorizeLlmCall({
      gestureToken,
      model: targetModel,
      endpointPath,
      estimatedMicroUsd,
      stateHash,
      nowMs,
    });
    if (!authz.allowed) {
      if (breaker.getState().breachLocked) {
        rawApiKey = "";
      }
      return Object.freeze({ ok: false, code: authz.code, reason: authz.reason, status: getPublicStatus() });
    }

    // Outbound canary & secret-leak scan before sending any payload off-device!
    const canary = detectCanaryExfil({ messages, tools }, honeywordSet);
    if (canary.tripped) {
      wipeKey(canary.reason);
      return Object.freeze({ ok: false, code: canary.code, reason: canary.reason, status: getPublicStatus() });
    }
    const serializedMessages = JSON.stringify(messages);
    if (rawApiKey.length >= 8 && serializedMessages.includes(rawApiKey)) {
      wipeKey("Real API key appeared inside outbound LLM prompt — emergency Vault wipe triggered.");
      return Object.freeze({ ok: false, code: "REAL_KEY_IN_PROMPT_BLOCKED", reason: "Real API key leaked into prompt body.", status: getPublicStatus() });
    }

    const routeCheck = validateRouterUrl(activeRouterUrl, { allowLocalDev });
    if (!routeCheck.ok) {
      wipeKey(routeCheck.reason);
      return Object.freeze({ ok: false, code: routeCheck.code, reason: routeCheck.reason, status: getPublicStatus() });
    }
    if (typeof fetchImpl !== "function") {
      return Object.freeze({ ok: false, code: "NO_FETCH", reason: "Fetch implementation unavailable." });
    }

    const body = {
      model: targetModel,
      messages,
      stream: true,
    };
    if (Array.isArray(tools) && tools.length > 0) {
      body.tools = tools;
      body.tool_choice = "auto";
    }

    const resp = await fetchImpl(`${routeCheck.normalizedUrl}/chat/completions`, {
      method: "POST",
      redirect: routeCheck.fetchOptions.redirect,
      credentials: routeCheck.fetchOptions.credentials,
      cache: routeCheck.fetchOptions.cache,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${rawApiKey}`,
      },
      body: JSON.stringify(body),
    });

    if (!resp.ok) {
      const errText = await resp.text().catch(() => "");
      const safeErr = errText.replaceAll(rawApiKey, "[REDACTED_KEY]").slice(0, 240);
      return Object.freeze({
        ok: false,
        code: "PROVIDER_HTTP_ERROR",
        httpStatus: resp.status,
        reason: `Provider returned HTTP ${resp.status}: ${safeErr || "Request failed."}`,
      });
    }

    const parsed = await parseOpenAiResponse(resp);
    if (spendSync) {
      await spendSync.recordSpend(estimatedMicroUsd);
    }
    return Object.freeze({
      ok: true,
      code: "OK",
      result: parsed,
      status: getPublicStatus(),
    });
  }

  async function evaluateReportedSpend(providerReportedMicroUsd) {
    const syncSnap = spendSync ? spendSync.getSnapshot() : { sharedMicroUsd: breaker.getState().sessionMicroUsd, sharedKeyOverride: false };
    const localRecorded = Math.max(breaker.getState().sessionMicroUsd, syncSnap.sharedMicroUsd);
    const verdict = evaluateShadowSpendDrift({
      baselineMicroUsd,
      localRecordedMicroUsd: localRecorded,
      providerReportedMicroUsd,
      sharedKeyOverride: syncSnap.sharedKeyOverride,
    });
    if (verdict.breached) {
      wipeKey(verdict.note);
    }
    return Object.freeze({ ...verdict, status: getPublicStatus() });
  }

  async function handleRpcMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.protocol !== VAULT_PROTOCOL) {
      return Object.freeze({ ok: false, code: "BAD_PROTOCOL", reason: "Invalid Vault RPC envelope." });
    }
    switch (msg.action) {
      case "PING":
        return Object.freeze({ ok: true, code: "PONG", status: getPublicStatus() });
      case "OPEN_GESTURE_TURN":
        return openGestureTurn(msg.gestureToken, msg.nowMs);
      case "LLM_CHAT":
        return executeChat(msg.payload || {});
      case "EVALUATE_SHADOW_SPEND":
        return evaluateReportedSpend(msg.providerReportedMicroUsd);
      case "REPORT_CANARY_BREACH":
        return wipeKey(msg.reason || "Honeyword canary tripped on main origin");
      case "WIPE_KEY":
        return wipeKey(msg.reason || "User requested emergency Vault RAM wipe");
      default:
        // Explicitly refuse any unknown or secret-extraction RPC action (never expose rawApiKey!)
        return Object.freeze({ ok: false, code: "UNSUPPORTED_RPC_ACTION", reason: `Action '${String(msg.action)}' denied by One-Way Vault.` });
    }
  }

  return Object.freeze({
    armKey,
    wipeKey,
    openGestureTurn,
    executeChat,
    evaluateReportedSpend,
    handleRpcMessage,
    getPublicStatus,
  });
}

/**
 * Attaches a MessageChannel handshake listener on the Vault side, enforcing strict event.origin checks.
 */
export function attachVaultPortHandshake({
  vaultCore,
  allowedParentOrigins,
  windowObj = globalThis.window,
  onStatusChange = null,
} = {}) {
  const activePorts = new Set();
  const listener = (event) => {
    if (!isAllowedOrigin(event.origin, allowedParentOrigins)) {
      return;
    }
    const data = event.data;
    if (!data || data.protocol !== VAULT_PROTOCOL || data.type !== "VAULT_HANDSHAKE") {
      return;
    }
    const port = event.ports?.[0];
    if (!port) return;
    activePorts.add(port);
    port.onmessage = async (portEvent) => {
      const req = portEvent.data;
      if (!req || typeof req !== "object" || !req.id) return;
      const response = await vaultCore.handleRpcMessage(req);
      port.postMessage({ protocol: VAULT_PROTOCOL, id: req.id, response });
      if (typeof onStatusChange === "function") {
        onStatusChange(vaultCore.getPublicStatus());
      }
    };
    if (typeof port.start === "function") port.start();
    port.postMessage({
      protocol: VAULT_PROTOCOL,
      type: "VAULT_READY",
      status: vaultCore.getPublicStatus(),
    });
  };
  if (windowObj && typeof windowObj.addEventListener === "function") {
    windowObj.addEventListener("message", listener);
  }
  return Object.freeze({
    broadcastStatus() {
      const status = vaultCore.getPublicStatus();
      for (const port of activePorts) {
        port.postMessage({ protocol: VAULT_PROTOCOL, type: "VAULT_STATUS", status });
      }
    },
    detach() {
      if (windowObj && typeof windowObj.removeEventListener === "function") {
        windowObj.removeEventListener("message", listener);
      }
      for (const port of activePorts) {
        if (typeof port.close === "function") port.close();
      }
      activePorts.clear();
    },
  });
}

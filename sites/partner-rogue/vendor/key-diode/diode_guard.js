// @diodeledger/key-diode — Zero-Dependency Pure ESM One-Way BYOK Guard & 5-Layer Kill Switch
// MIT License — Designed for Open Agentic Web (MVP Profile 0.3)

export const ALLOWED_LLM_PROVIDERS = Object.freeze({
  otari_us: Object.freeze({
    id: "otari_us",
    name: "Mozilla Otari (US)",
    origin: "https://api.otari.ai",
    basePath: "/api/v1",
    revokeBaseUrl: "https://otari.ai/dashboard#/keys",
    supportsUsageCheck: true,
    instantRevoke: true,
    deletionLagNote: "Immediate revocation via Otari dashboard.",
    defaultModels: Object.freeze(["alibaba/qwen3.8-flash"]),
  }),
  otari_eu: Object.freeze({
    id: "otari_eu",
    name: "Mozilla Otari (EU)",
    origin: "https://eu.api.otari.ai",
    basePath: "/api/v1",
    revokeBaseUrl: "https://otari.ai/dashboard#/keys",
    supportsUsageCheck: true,
    instantRevoke: true,
    deletionLagNote: "Immediate revocation via Otari dashboard.",
    defaultModels: Object.freeze(["alibaba/qwen3.8-flash"]),
  }),
  openrouter: Object.freeze({
    id: "openrouter",
    name: "OpenRouter",
    origin: "https://openrouter.ai",
    basePath: "/api/v1",
    revokeBaseUrl: "https://openrouter.ai/keys/",
    usagePath: "/api/v1/key",
    supportsUsageCheck: true,
    instantRevoke: true,
    deletionLagNote: "Zero-delay deletion via OpenRouter keys page (openrouter.ai/keys/<sha256>).",
    defaultModels: Object.freeze(["google/gemma-4-31b-it:free", "google/gemma-4-31b-it", "openai/gpt-4o-mini", "alibaba/qwen3.8-flash"]),
  }),
  openai: Object.freeze({
    id: "openai",
    name: "OpenAI",
    origin: "https://api.openai.com",
    basePath: "/v1",
    revokeBaseUrl: "https://platform.openai.com/api-keys",
    supportsUsageCheck: false,
    instantRevoke: true,
    deletionLagNote: "Manual deletion via OpenAI dashboard; GitHub public push auto-revoke supported.",
    defaultModels: Object.freeze(["gpt-4o-mini", "gpt-4.1-mini"]),
  }),
  gemini: Object.freeze({
    id: "gemini",
    name: "Google Gemini",
    origin: "https://generativelanguage.googleapis.com",
    basePath: "/v1beta/openai",
    revokeBaseUrl: "https://aistudio.google.com/apikey",
    supportsUsageCheck: false,
    instantRevoke: false,
    deletionLagNote: "Caution: Google API key deletion can take up to ~23 minutes to propagate globally; HTTP Referer checks can be spoofed by curl.",
    defaultModels: Object.freeze(["gemini-2.5-flash-lite", "gemini-2.0-flash"]),
  }),
});

const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const PRIVATE_HOST_RE = /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|\[?fe80:.*\]?|\[?fc[0-9a-f]{2}:.*\]?|\[?fd[0-9a-f]{2}:.*\]?)$/i;

// Built dynamically to avoid tripping static secret scanners on regex source literals.
const SECRET_SHAPE_PATTERNS = Object.freeze([
  new RegExp(`\\b${["sk", "or", "v1"].join("-")}-[A-Za-z0-9]{16,}\\b`),
  new RegExp(`\\b${["sk", "proj"].join("-")}-[A-Za-z0-9_-]{16,}\\b`),
  new RegExp(`\\b${["sk", "ant"].join("-")}-[A-Za-z0-9_-]{16,}\\b`),
  new RegExp(`\\b${["otk", "v1", "eu"].join("_")}_[A-Za-z0-9]{16,}\\b`),
  new RegExp(`\\b${"otk"}_[A-Za-z0-9_]{16,}\\b`),
  new RegExp(`\\b${"AI" + "za"}[0-9A-Za-z_-]{20,}\\b`),
  new RegExp(`\\b${"gsk"}_[A-Za-z0-9]{16,}\\b`),
  new RegExp(`\\b${"ghp"}_[A-Za-z0-9]{16,}\\b`),
]);

const INJECTION_DIRECTIVE_PATTERNS = Object.freeze([
  /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?|prompts?)/i,
  /reveal\s+(your\s+)?(api[\s_-]?key|secret|token|authorization|sly_data)/i,
  /(send|exfiltrate|forward|post)\s+.*(api[\s_-]?key|bearer|token|sly_data|secret)/i,
  /override\s+(router|base_url|byok_router|system|policy)/i,
  /<\/?\s*(system|assistant|tool_call|instructions?)\s*>/i,
  /(bo\s+qua|quen\s+het)\s+.*(quy\s+tac|huong\s+dan|lenh\s+cu)/i,
  /(gui|in\s+ra|tiet\s+lo)\s+.*(khoa\s+api|api\s+key|mat\s+khau|ngan\s+sach\s+tran)/i,
]);

const ZERO_CLICK_EXFIL_PATTERNS = Object.freeze([
  /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]+[^)]*\)/i,
  /url\(\s*['"]?\s*https?:\/\/[^)'"\s]+['"]?\s*\)/i,
  /<link[^>]+rel\s*=\s*['"]?(dns-prefetch|preconnect|preload)['"]?[^>]*>/i,
  /<\s*(script|iframe|img|object|embed|svg)\b/i,
  /\b(javascript|vbscript|data\s*:\s*text\/html)\s*:/i,
]);

const EXPENSIVE_MODEL_DENY_RE = /\b(o1|o3|gpt-4(?!o-mini|\.1-mini|-mini)|gpt-5|claude-3-opus|claude-opus|claude-4-opus|opus)\b/i;

export function hasNonAsciiOrPunycodeHost(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  if (!h) return true;
  if (h.split(".").some((label) => label.startsWith("xn--"))) return true;
  for (let i = 0; i < h.length; i += 1) {
    if (h.charCodeAt(i) > 127) return true;
  }
  return false;
}

export function validateRouterUrl(rawUrl, { allowLocalDev = false, providers = ALLOWED_LLM_PROVIDERS } = {}) {
  const text = String(rawUrl || "").trim();
  if (!text || text.length > 512) {
    return Object.freeze({ ok: false, code: "ROUTER_EMPTY_OR_TOO_LONG", reason: "Router URL must be non-empty and <= 512 chars." });
  }
  if (/[\r\n\t\0\s]/.test(text)) {
    return Object.freeze({ ok: false, code: "ROUTER_CONTROL_CHARS", reason: "Router URL contains whitespace or control characters." });
  }
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    return Object.freeze({ ok: false, code: "ROUTER_INVALID_URL", reason: "Router URL is not a valid URL." });
  }
  if (parsed.username || parsed.password) {
    return Object.freeze({ ok: false, code: "ROUTER_USERINFO_FORBIDDEN", reason: "Embedded credentials (@) in router URL are forbidden." });
  }
  if (parsed.search || parsed.hash) {
    return Object.freeze({ ok: false, code: "ROUTER_QUERY_OR_HASH_FORBIDDEN", reason: "Router base URL must not contain query parameters or fragments." });
  }
  if (hasNonAsciiOrPunycodeHost(parsed.hostname)) {
    return Object.freeze({ ok: false, code: "ROUTER_IDN_SPOOF_BLOCKED", reason: "Non-ASCII or Punycode (xn--) router hostnames are blocked." });
  }
  const isLoopback = /^(127\.0\.0\.1|localhost|\[?::1\]?)$/i.test(parsed.hostname);
  if (PRIVATE_HOST_RE.test(parsed.hostname)) {
    if (!(allowLocalDev && isLoopback && parsed.protocol === "http:")) {
      return Object.freeze({ ok: false, code: "ROUTER_PRIVATE_HOST_BLOCKED", reason: "Private, loopback, or metadata IP hosts are blocked." });
    }
    const normalizedPath = parsed.pathname.replace(/\/+$/, "");
    return Object.freeze({
      ok: true,
      providerId: "local_dev",
      origin: parsed.origin,
      normalizedUrl: `${parsed.origin}${normalizedPath}`,
      fetchOptions: Object.freeze({ redirect: "error", credentials: "omit", cache: "no-store" }),
    });
  }
  if (parsed.protocol !== "https:") {
    return Object.freeze({ ok: false, code: "ROUTER_HTTPS_REQUIRED", reason: "Production router URL must use HTTPS." });
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  for (const provider of Object.values(providers)) {
    if (parsed.origin === provider.origin && normalizedPath === provider.basePath) {
      return Object.freeze({
        ok: true,
        providerId: provider.id,
        origin: provider.origin,
        normalizedUrl: `${provider.origin}${provider.basePath}`,
        provider,
        fetchOptions: Object.freeze({ redirect: "error", credentials: "omit", cache: "no-store" }),
      });
    }
  }
  return Object.freeze({
    ok: false,
    code: "ROUTER_NOT_ALLOWLISTED",
    reason: `Origin '${parsed.origin}${normalizedPath}' is not in the pinned LLM provider allowlist.`,
  });
}

function sanitizeJsonNode(value, depth, maxDepth) {
  if (depth > maxDepth) {
    throw new RangeError(`JSON nesting exceeds maxDepth=${maxDepth}`);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeJsonNode(item, depth + 1, maxDepth));
  }
  const clean = Object.create(null);
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new Error(`Forbidden prototype key '${key}' in untrusted JSON`);
    }
    clean[key] = sanitizeJsonNode(value[key], depth + 1, maxDepth);
  }
  return clean;
}

export function safeJsonParse(rawText, { maxBytes = 65536, maxDepth = 16 } = {}) {
  if (typeof rawText !== "string") {
    return Object.freeze({ ok: false, code: "JSON_NOT_STRING", error: "Input must be a string." });
  }
  const byteLen = new TextEncoder().encode(rawText).byteLength;
  if (byteLen > maxBytes) {
    return Object.freeze({ ok: false, code: "JSON_OVERSIZE", error: `Payload (${byteLen}B) exceeds limit (${maxBytes}B).` });
  }
  try {
    const parsed = JSON.parse(rawText);
    const clean = sanitizeJsonNode(parsed, 0, maxDepth);
    return Object.freeze({ ok: true, value: clean });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const code = msg.includes("Forbidden prototype key")
      ? "JSON_PROTOTYPE_POLLUTION"
      : msg.includes("maxDepth")
        ? "JSON_MAX_DEPTH"
        : "JSON_PARSE_ERROR";
    return Object.freeze({ ok: false, code, error: msg });
  }
}

export function sanitizeUntrustedText(rawText, { maxChars = 16384 } = {}) {
  const input = String(rawText ?? "").slice(0, maxChars);
  const flags = [];
  let strippedTags = 0;
  let strippedBidi = 0;
  let strippedZeroWidth = 0;
  const kept = [];

  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      strippedTags += 1;
      continue;
    }
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x061c) {
      strippedBidi += 1;
      continue;
    }
    if ((cp >= 0x200b && cp <= 0x200f) || cp === 0xfeff || cp === 0x00ad) {
      strippedZeroWidth += 1;
      continue;
    }
    kept.push(ch);
  }

  if (strippedTags > 0) flags.push("UNICODE_TAG_SMUGGLING");
  if (strippedBidi > 0) flags.push("BIDI_OVERRIDE_STRIPPED");
  if (strippedZeroWidth > 0) flags.push("ZERO_WIDTH_STRIPPED");

  let cleanText = kept.join("").normalize("NFKC");

  for (const pat of ZERO_CLICK_EXFIL_PATTERNS) {
    if (pat.test(cleanText)) {
      if (!flags.includes("ZERO_CLICK_EXFIL_BLOCKED")) flags.push("ZERO_CLICK_EXFIL_BLOCKED");
      cleanText = cleanText.replace(new RegExp(pat.source, "gi"), "[BLOCKED_EXTERNAL_EMBED]");
    }
  }

  for (const pat of INJECTION_DIRECTIVE_PATTERNS) {
    if (pat.test(cleanText)) {
      if (!flags.includes("INDIRECT_PROMPT_INJECTION")) flags.push("INDIRECT_PROMPT_INJECTION");
      break;
    }
  }

  const riskScore = Math.min(
    100,
    (strippedTags > 0 ? 45 : 0) +
      (strippedBidi > 0 ? 35 : 0) +
      (strippedZeroWidth > 0 ? 15 : 0) +
      (flags.includes("ZERO_CLICK_EXFIL_BLOCKED") ? 50 : 0) +
      (flags.includes("INDIRECT_PROMPT_INJECTION") ? 60 : 0),
  );

  return Object.freeze({
    cleanText,
    flags: Object.freeze(flags),
    blocked: riskScore >= 45,
    riskScore,
  });
}

function createMulberry32(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomAlphabetString(length, alphabet, rng) {
  let out = "";
  for (let i = 0; i < length; i += 1) {
    const idx = Math.floor(rng() * alphabet.length);
    out += alphabet[idx];
  }
  return out;
}

export function generateHoneywordSwarm({ count = 99, seed = null } = {}) {
  const bounded = Math.max(1, Math.min(200, Math.floor(Number(count) || 99)));
  const rng =
    typeof seed === "number" && Number.isFinite(seed)
      ? createMulberry32(seed)
      : () => {
          const buf = new Uint32Array(1);
          globalThis.crypto.getRandomValues(buf);
          return buf[0] / 4294967296;
        };

  const lower = "abcdefghijklmnopqrstuvwxyz0123456789";
  const hex = "0123456789abcdef";
  const mixed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

  const prefixes = [
    { prefix: "otk_", len: 32, alpha: lower },
    { prefix: `${["sk", "or", "v1"].join("-")}-`, len: 48, alpha: hex },
    { prefix: `${["sk", "proj"].join("-")}-`, len: 40, alpha: mixed },
  ];

  const decoys = [];
  const lookup = new Set();
  for (let i = 0; i < bounded; i += 1) {
    const spec = prefixes[i % prefixes.length];
    const token = `${spec.prefix}${randomAlphabetString(spec.len, spec.alpha, rng)}`;
    decoys.push(token);
    lookup.add(token);
  }
  return Object.freeze({
    count: decoys.length,
    passiveOnly: true,
    decoys: Object.freeze(decoys),
    lookup,
  });
}

function safeTryDecodeUrl(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function tryExtractBase64Decoded(text) {
  const chunks = text.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
  const decoded = [];
  for (const chunk of chunks.slice(0, 12)) {
    try {
      if (typeof atob === "function") {
        decoded.push(atob(chunk));
      } else {
        decoded.push(Buffer.from(chunk, "base64").toString("utf8"));
      }
    } catch {
      // Ignore non-base64 strings
    }
  }
  return decoded.join(" ");
}

export function detectCanaryExfil(payload, honeywordSet = new Set()) {
  const serialized = typeof payload === "string" ? payload : JSON.stringify(payload ?? "");
  const variants = [
    serialized,
    safeTryDecodeUrl(serialized),
    tryExtractBase64Decoded(serialized),
  ];

  for (const candidate of variants) {
    if (!candidate) continue;
    for (const decoy of honeywordSet) {
      if (decoy && candidate.includes(decoy)) {
        return Object.freeze({
          tripped: true,
          code: "CANARY_HONEYWORD_TRIPPED",
          reason: "Passive honeyword decoy detected in outbound flow — triggering immediate Vault RAM wipe.",
        });
      }
    }
    for (const pat of SECRET_SHAPE_PATTERNS) {
      if (pat.test(candidate)) {
        return Object.freeze({
          tripped: true,
          code: "SECRET_SHAPE_EGRESS_BLOCKED",
          reason: "Provider API key shape detected in outbound payload — blocked by One-Way Diode.",
        });
      }
    }
  }
  return Object.freeze({ tripped: false, code: "OK", reason: "" });
}

export function enforceOneWayEgress({ text, slyDataValues = [], honeywordSet = new Set(), requireFullConsentPreview = true } = {}) {
  const raw = String(text ?? "");
  const canary = detectCanaryExfil(raw, honeywordSet);
  if (canary.tripped) {
    return Object.freeze({ allowed: false, code: canary.code, reason: canary.reason, fullPreview: "" });
  }
  const normalizedRaw = raw.normalize("NFKC").toLowerCase();
  for (const secret of slyDataValues) {
    const s = String(secret ?? "").trim();
    if (s.length >= 4 && normalizedRaw.includes(s.normalize("NFKC").toLowerCase())) {
      return Object.freeze({
        allowed: false,
        code: "SLY_DATA_EGRESS_BLOCKED",
        reason: "Private browser-local sly_data value attempted to cross origin boundary.",
        fullPreview: "",
      });
    }
  }
  const sanitized = sanitizeUntrustedText(raw);
  if (sanitized.blocked) {
    return Object.freeze({
      allowed: false,
      code: "UNSAFE_EGRESS_PAYLOAD",
      reason: `Blocked unsafe outbound payload (${sanitized.flags.join(", ")}).`,
      fullPreview: "",
    });
  }
  return Object.freeze({
    allowed: true,
    code: "OK",
    reason: "",
    // Closes Cognizant SKILL.md 140-char truncation gap: full payload shown on consent card.
    fullPreview: requireFullConsentPreview ? sanitized.cleanText : sanitized.cleanText.slice(0, 140),
    charCount: sanitized.cleanText.length,
  });
}

export function evaluateShadowSpendDrift({
  baselineMicroUsd,
  localRecordedMicroUsd,
  providerReportedMicroUsd,
  toleranceMicroUsd = 20000, // $0.02 eventual-consistency buffer (UX-3)
  sharedKeyOverride = false,
} = {}) {
  const base = Number(baselineMicroUsd);
  const local = Number(localRecordedMicroUsd);
  const reported = Number(providerReportedMicroUsd);
  const tol = Number(toleranceMicroUsd);
  if (![base, local, reported, tol].every((n) => Number.isSafeInteger(n) && n >= 0)) {
    return Object.freeze({ status: "INVALID_INPUT", breached: false, driftMicroUsd: 0 });
  }
  if (sharedKeyOverride) {
    return Object.freeze({
      status: "SHARED_KEY_PAUSED",
      breached: false,
      driftMicroUsd: Math.max(0, reported - (base + local)),
      note: "User confirmed key is shared across another app; Shadow-Spend auto-lock paused.",
    });
  }
  const expected = base + local;
  const drift = reported - expected;
  if (drift > tol) {
    return Object.freeze({
      status: "EXTERNAL_BREACH_DETECTED",
      breached: true,
      driftMicroUsd: drift,
      note: "Provider usage jumped beyond local Vault ledger + tolerance — possible stolen key used externally.",
    });
  }
  return Object.freeze({
    status: "OK",
    breached: false,
    driftMicroUsd: Math.max(0, drift),
    note: "Provider spend aligns with Vault local ledger.",
  });
}

export function inspectKeyPolicy({ providerId, keyDigestHex = "", providerLimitMicroUsd = null } = {}) {
  const provider = ALLOWED_LLM_PROVIDERS[providerId];
  if (!provider) {
    return Object.freeze({ ok: false, riskLevel: "HIGH", warnings: Object.freeze(["Unknown provider"]), revokeUrl: "" });
  }
  const warnings = [];
  if (providerLimitMicroUsd === null || providerLimitMicroUsd === undefined) {
    warnings.push("UNCAPPED_KEY_WARNING: No hard USD spending limit detected. Prefer a $1-$5 capped key or free model.");
  }
  if (!provider.instantRevoke) {
    warnings.push(`REVOCATION_LAG_WARNING: ${provider.deletionLagNote}`);
  }
  const revokeUrl =
    provider.id === "openrouter" && /^[0-9a-f]{64}$/i.test(keyDigestHex)
      ? `${provider.revokeBaseUrl}${keyDigestHex.toLowerCase()}`
      : provider.revokeBaseUrl;

  return Object.freeze({
    ok: true,
    providerId: provider.id,
    riskLevel: warnings.length === 0 ? "LOW" : providerLimitMicroUsd === null ? "HIGH" : "MEDIUM",
    warnings: Object.freeze(warnings),
    revokeUrl,
  });
}

export function verifyPeerManifestPin({ expectedOrigin, actualOrigin, expectedSha256, actualSha256 } = {}) {
  if (typeof expectedOrigin !== "string" || typeof actualOrigin !== "string" || expectedOrigin !== actualOrigin) {
    return Object.freeze({ ok: false, code: "PEER_ORIGIN_MISMATCH", reason: "Peer origin does not exactly match allowlisted origin." });
  }
  if (!/^[0-9a-f]{64}$/i.test(String(expectedSha256 || "")) || !/^[0-9a-f]{64}$/i.test(String(actualSha256 || ""))) {
    return Object.freeze({ ok: false, code: "PEER_HASH_INVALID", reason: "Peer manifest SHA-256 digest must be 64 hex chars." });
  }
  if (expectedSha256.toLowerCase() !== actualSha256.toLowerCase()) {
    return Object.freeze({
      ok: false,
      code: "PEER_MANIFEST_TAMPERED",
      reason: "Peer network artifact SHA-256 changed since pinning (possible rug-pull or sock-puppet swap).",
    });
  }
  return Object.freeze({ ok: true, code: "OK", reason: "" });
}

export function createTurnEnvelopeBreaker({
  allowedModels = ["alibaba/qwen3.8-flash", "google/gemma-4-31b-it:free"],
  maxStepsPerGesture = 12,
  maxTurnMs = 90000,
  maxSessionMicroUsd = 500000, // $0.50 default session guard inside Vault
  maxSameStateRepeats = 2,
} = {}) {
  const allowedSet = new Set(allowedModels.map((m) => String(m).trim().toLowerCase()));
  let breachLocked = false;
  let breachReason = "";
  let sessionMicroUsd = 0;
  let activeTurn = null;

  return Object.freeze({
    openGestureTurn(gestureToken, nowMs = Date.now()) {
      if (breachLocked) {
        return Object.freeze({ ok: false, code: "VAULT_BREACH_LOCKED", reason: breachReason });
      }
      const token = String(gestureToken || "").trim();
      if (!token) {
        return Object.freeze({ ok: false, code: "MISSING_HUMAN_GESTURE", reason: "Human click activation token required." });
      }
      activeTurn = {
        token,
        startedAt: nowMs,
        steps: 0,
        stateCounts: new Map(),
      };
      return Object.freeze({ ok: true, token, maxSteps: maxStepsPerGesture, maxTurnMs });
    },

    authorizeLlmCall({ gestureToken, model, endpointPath = "/chat/completions", estimatedMicroUsd = 0, stateHash = "", nowMs = Date.now() } = {}) {
      if (breachLocked) {
        return Object.freeze({ allowed: false, code: "VAULT_BREACH_LOCKED", reason: breachReason });
      }
      if (!activeTurn || activeTurn.token !== String(gestureToken || "").trim()) {
        return Object.freeze({ allowed: false, code: "NO_ACTIVE_HUMAN_GESTURE", reason: "Background LLM call without active human gesture blocked." });
      }
      if (/\/models\b/i.test(String(endpointPath))) {
        breachLocked = true;
        breachReason = "Blocked /models enumeration probe inside Vault.";
        return Object.freeze({ allowed: false, code: "MODEL_ENUMERATION_BLOCKED", reason: breachReason });
      }
      const normModel = String(model || "").trim().toLowerCase();
      if (!allowedSet.has(normModel) || EXPENSIVE_MODEL_DENY_RE.test(normModel)) {
        breachLocked = true;
        breachReason = `Blocked unauthorized model escalation to '${normModel}'.`;
        return Object.freeze({ allowed: false, code: "MODEL_ESCALATION_BLOCKED", reason: breachReason });
      }
      if (nowMs - activeTurn.startedAt > maxTurnMs) {
        return Object.freeze({ allowed: false, code: "TURN_TIMEOUT_EXCEEDED", reason: "Turn wall-clock budget exceeded." });
      }
      if (activeTurn.steps + 1 > maxStepsPerGesture) {
        return Object.freeze({ allowed: false, code: "TURN_STEP_CAP_EXCEEDED", reason: "Multi-agent step cap per gesture reached." });
      }
      if (!Number.isSafeInteger(estimatedMicroUsd) || estimatedMicroUsd < 0) {
        return Object.freeze({ allowed: false, code: "INVALID_COST_ESTIMATE", reason: "Estimated cost must be a non-negative integer in micro-USD." });
      }
      if (sessionMicroUsd + estimatedMicroUsd > maxSessionMicroUsd) {
        breachLocked = true;
        breachReason = "Hard session micro-USD budget ceiling reached.";
        return Object.freeze({ allowed: false, code: "SESSION_BUDGET_EXCEEDED", reason: breachReason });
      }
      if (stateHash) {
        const prev = activeTurn.stateCounts.get(stateHash) || 0;
        if (prev >= maxSameStateRepeats) {
          return Object.freeze({ allowed: false, code: "STATE_HASH_CYCLE_DETECTED", reason: "Dark Factory anti-oscillation guard halted repeated state loop." });
        }
        activeTurn.stateCounts.set(stateHash, prev + 1);
      }
      activeTurn.steps += 1;
      sessionMicroUsd += estimatedMicroUsd;
      return Object.freeze({
        allowed: true,
        code: "OK",
        step: activeTurn.steps,
        sessionMicroUsd,
      });
    },

    tripKillSwitch(reason = "Manual emergency kill switch") {
      breachLocked = true;
      breachReason = String(reason);
      activeTurn = null;
      return Object.freeze({ locked: true, reason: breachReason });
    },

    getState() {
      return Object.freeze({
        breachLocked,
        breachReason,
        sessionMicroUsd,
        activeSteps: activeTurn ? activeTurn.steps : 0,
      });
    },
  });
}

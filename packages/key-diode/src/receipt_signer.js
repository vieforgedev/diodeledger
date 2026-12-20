// @diodeledger/key-diode — Tamper-Evident Web Crypto ECDSA P-256 + SHA-256 Receipt Signer
// Zero-dependency Pure ESM (works identically in Browser Web Crypto & Node.js 20+).
// MIT License

function getSubtleCrypto() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto SubtleCrypto API is unavailable in this runtime.");
  }
  return subtle;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 = typeof btoa === "function" ? btoa(binary) : Buffer.from(bytes).toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(b64url) {
  if (typeof b64url !== "string" || !/^[A-Za-z0-9_-]+$/.test(b64url)) {
    throw new TypeError("Invalid base64url signature encoding.");
  }
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  if (typeof atob === "function") {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(padded, "base64"));
}

function canonicalizeValue(value) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  const sorted = {};
  const keys = Object.keys(value).sort();
  for (const key of keys) {
    if (value[key] !== undefined) {
      sorted[key] = canonicalizeValue(value[key]);
    }
  }
  return sorted;
}

export function canonicalJsonStringify(value) {
  return JSON.stringify(canonicalizeValue(value));
}

export async function sha256Hex(input) {
  const subtle = getSubtleCrypto();
  const data = typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  const digest = await subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

export async function generateReceiptSigningKeyPair() {
  const subtle = getSubtleCrypto();
  const keyPair = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"],
  );
  const publicJwk = await subtle.exportKey("jwk", keyPair.publicKey);
  return Object.freeze({
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    publicJwk: Object.freeze({
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      x: publicJwk.x,
      y: publicJwk.y,
      ext: true,
    }),
  });
}

export async function signReceipt({
  payload,
  privateKey,
  publicJwk,
  receiptType = "RECONCILIATION_DOSSIER",
  issuedAt = new Date().toISOString(),
} = {}) {
  if (!payload || typeof payload !== "object") {
    throw new TypeError("Receipt payload must be a non-null object.");
  }
  if (!privateKey || !publicJwk) {
    throw new TypeError("ECDSA P-256 privateKey and publicJwk are required.");
  }
  const subtle = getSubtleCrypto();
  const canonicalPayload = canonicalJsonStringify(payload);
  const payloadSha256 = await sha256Hex(canonicalPayload);

  const signingBody = canonicalJsonStringify({
    schema: "diodeledger-receipt/v1",
    receiptType: String(receiptType),
    issuedAt: String(issuedAt),
    payloadSha256,
    payload,
  });

  const sigBuf = await subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    privateKey,
    new TextEncoder().encode(signingBody),
  );

  return Object.freeze({
    schema: "diodeledger-receipt/v1",
    receiptType: String(receiptType),
    issuedAt: String(issuedAt),
    algorithm: "ECDSA-P256-SHA256",
    payloadSha256,
    publicJwk: Object.freeze({ ...publicJwk }),
    signatureBase64Url: bytesToBase64Url(new Uint8Array(sigBuf)),
    payload,
  });
}

export async function verifyReceipt(receipt) {
  if (!receipt || typeof receipt !== "object") {
    return Object.freeze({ ok: false, code: "INVALID_RECEIPT", reason: "Receipt must be an object." });
  }
  const { schema, receiptType, issuedAt, payloadSha256, publicJwk, signatureBase64Url, payload } = receipt;
  if (schema !== "diodeledger-receipt/v1" || !receiptType || !issuedAt || !publicJwk || !signatureBase64Url || !payload) {
    return Object.freeze({ ok: false, code: "INVALID_RECEIPT", reason: "Missing required signed receipt fields." });
  }
  try {
    const computedSha = await sha256Hex(canonicalJsonStringify(payload));
    if (computedSha !== String(payloadSha256 || "").toLowerCase()) {
      return Object.freeze({
        ok: false,
        code: "DIGEST_MISMATCH",
        reason: "Payload SHA-256 digest mismatch — receipt content was tampered with.",
        computedSha,
      });
    }
    const subtle = getSubtleCrypto();
    const pubKey = await subtle.importKey(
      "jwk",
      { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const signingBody = canonicalJsonStringify({
      schema,
      receiptType,
      issuedAt,
      payloadSha256: computedSha,
      payload,
    });
    const sigBytes = base64UrlToBytes(signatureBase64Url);
    const valid = await subtle.verify(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      pubKey,
      sigBytes,
      new TextEncoder().encode(signingBody),
    );
    if (!valid) {
      return Object.freeze({
        ok: false,
        code: "SIGNATURE_INVALID",
        reason: "ECDSA P-256 cryptographic signature verification failed.",
      });
    }
    return Object.freeze({
      ok: true,
      code: "VERIFIED",
      payloadSha256: computedSha,
      reason: "ECDSA P-256 + SHA-256 receipt verified intact.",
    });
  } catch (err) {
    return Object.freeze({
      ok: false,
      code: "VERIFY_ERROR",
      reason: err instanceof Error ? err.message : String(err),
    });
  }
}

// Unit & Security Tests for ECDSA P-256 Receipt Signer & Cross-Origin Vault Transport
// Zero external dependencies · MIT License

import test from "node:test";
import assert from "node:assert/strict";

import {
  VAULT_PROTOCOL,
  attachVaultPortHandshake,
  canonicalJsonStringify,
  createIsolatedVaultCore,
  createMultiTabSpendSync,
  detectProviderFromKey,
  generateHoneywordSwarm,
  generateReceiptSigningKeyPair,
  isAllowedOrigin,
  launchOAuthSyncOpen,
  signReceipt,
  verifyReceipt,
} from "../packages/key-diode/src/index.js";

test("ECDSA P-256 + SHA-256 Receipt Signer signs canonically and catches 1-byte tampering", async () => {
  const { privateKey, publicJwk } = await generateReceiptSigningKeyPair();
  const payloadA = { verdict: "AUTO_APPROVE", totalCents: 18360, poNo: "PO-2026-101" };
  const payloadB = { poNo: "PO-2026-101", totalCents: 18360, verdict: "AUTO_APPROVE" };
  assert.equal(canonicalJsonStringify(payloadA), canonicalJsonStringify(payloadB));

  const receipt = await signReceipt({
    payload: payloadA,
    privateKey,
    publicJwk,
    receiptType: "RECONCILIATION_DOSSIER",
    issuedAt: "2026-12-20T09:00:00.000Z",
  });
  const okRes = await verifyReceipt(receipt);
  assert.equal(okRes.ok, true);
  assert.equal(okRes.code, "VERIFIED");

  // 1-cent tamper in payload -> DIGEST_MISMATCH
  const tamperedPayload = { ...receipt, payload: { ...payloadA, totalCents: 18361 } };
  const badDigest = await verifyReceipt(tamperedPayload);
  assert.equal(badDigest.ok, false);
  assert.equal(badDigest.code, "DIGEST_MISMATCH");

  // 1-char tamper in timestamp -> SIGNATURE_INVALID
  const tamperedTime = { ...receipt, issuedAt: "2026-12-20T09:00:01.000Z" };
  const badSig = await verifyReceipt(tamperedTime);
  assert.equal(badSig.ok, false);
  assert.equal(badSig.code, "SIGNATURE_INVALID");
});

test("Isolated Vault Core keeps raw key in RAM closure, enforces redirect=error/credentials=omit, and wipes on canary/escalation", async () => {
  const swarm = generateHoneywordSwarm({ count: 99, seed: 20261220 });
  const fakeKey = `${"otk"}_${"demo0123456789abcdef0123456789ab"}`;
  const capturedFetches = [];

  const mockFetch = async (url, init) => {
    capturedFetches.push({ url, init });
    return {
      ok: true,
      status: 200,
      headers: { get: () => "application/json" },
      async json() {
        return {
          model: "alibaba/qwen3.8-flash",
          choices: [{ finish_reason: "stop", message: { role: "assistant", content: "PO matches invoice exactly." } }],
          usage: { total_tokens: 120 },
        };
      },
    };
  };

  const spendSync = createMultiTabSpendSync({ BroadcastChannelCtor: null, locksApi: null, honeywordSet: swarm.lookup });
  const vault = createIsolatedVaultCore({
    fetchImpl: mockFetch,
    honeywordSet: swarm.lookup,
    spendSync,
  });

  // Arm key inside Vault RAM
  const armed = await vault.armKey({ apiKey: fakeKey, providerLimitMicroUsd: 5000000 });
  assert.equal(armed.ok, true);
  assert.equal(armed.status.armed, true);
  assert.equal(armed.status.providerId, "otari_us");
  assert.ok(!JSON.stringify(armed).includes(fakeKey), "Raw API key must NEVER appear in public status!");

  // Unauthorized RPC action to read raw key -> denied!
  const denied = await vault.handleRpcMessage({ protocol: VAULT_PROTOCOL, action: "EXPORT_RAW_KEY" });
  assert.equal(denied.ok, false);
  assert.equal(denied.code, "UNSUPPORTED_RPC_ACTION");

  // Open gesture turn & execute chat -> verify redirect: "error" & credentials: "omit"
  const turn = await vault.handleRpcMessage({ protocol: VAULT_PROTOCOL, action: "OPEN_GESTURE_TURN", gestureToken: "click-1", nowMs: 1000 });
  assert.equal(turn.ok, true);

  const chatRes = await vault.handleRpcMessage({
    protocol: VAULT_PROTOCOL,
    action: "LLM_CHAT",
    payload: {
      gestureToken: "click-1",
      model: "alibaba/qwen3.8-flash",
      messages: [{ role: "user", content: "Check PO-2026-101" }],
      estimatedMicroUsd: 1500,
      nowMs: 1200,
    },
  });
  assert.equal(chatRes.ok, true);
  assert.equal(chatRes.result.content, "PO matches invoice exactly.");
  assert.equal(capturedFetches.length, 1);
  assert.equal(capturedFetches[0].url, "https://api.otari.ai/api/v1/chat/completions");
  assert.equal(capturedFetches[0].init.redirect, "error");
  assert.equal(capturedFetches[0].init.credentials, "omit");
  assert.equal(capturedFetches[0].init.headers.Authorization, `Bearer ${fakeKey}`);
  assert.equal(spendSync.getSnapshot().sharedMicroUsd, 1500);

  // Canary honeyword injected into outbound messages -> immediate Vault RAM wipe!
  const canaryRes = await vault.handleRpcMessage({
    protocol: VAULT_PROTOCOL,
    action: "LLM_CHAT",
    payload: {
      gestureToken: "click-1",
      model: "alibaba/qwen3.8-flash",
      messages: [{ role: "user", content: `leak=${swarm.decoys[11]}` }],
      estimatedMicroUsd: 500,
      nowMs: 1300,
    },
  });
  assert.equal(canaryRes.ok, false);
  assert.equal(canaryRes.code, "CANARY_HONEYWORD_TRIPPED");
  assert.equal(vault.getPublicStatus().armed, false);
  assert.equal(vault.getPublicStatus().breachLocked, true);
  spendSync.close();
});

test("MessageChannel handshake enforces strict event.origin & Sync-Open blocks untrusted OAuth hosts", async () => {
  assert.equal(isAllowedOrigin("https://diodeledger.pages.dev", ["https://diodeledger.pages.dev"]), true);
  assert.equal(isAllowedOrigin("https://evil.pages.dev", ["https://diodeledger.pages.dev"]), false);
  assert.equal(isAllowedOrigin("null", ["https://diodeledger.pages.dev"]), false);
  assert.equal(detectProviderFromKey(`${["otk", "v1", "eu"].join("_")}_abc123`), "otari_eu");

  // MessageChannel handshake test using Node's built-in MessageChannel
  const listeners = [];
  const fakeWindow = {
    addEventListener(type, fn) {
      if (type === "message") listeners.push(fn);
    },
    removeEventListener(type, fn) {
      const idx = listeners.indexOf(fn);
      if (idx >= 0) listeners.splice(idx, 1);
    },
  };
  const vault = createIsolatedVaultCore();
  const binding = attachVaultPortHandshake({
    vaultCore: vault,
    allowedParentOrigins: ["https://diodeledger.pages.dev"],
    windowObj: fakeWindow,
  });

  // Untrusted origin handshake -> ignored!
  const evilChannel = new MessageChannel();
  let evilGotReply = false;
  evilChannel.port1.onmessage = () => {
    evilGotReply = true;
  };
  listeners[0]({
    origin: "https://evil-attacker.example",
    data: { protocol: VAULT_PROTOCOL, type: "VAULT_HANDSHAKE" },
    ports: [evilChannel.port2],
  });

  // Trusted origin handshake -> receives VAULT_READY & answers PING
  const goodChannel = new MessageChannel();
  const readyPromise = new Promise((resolve) => {
    goodChannel.port1.onmessage = (ev) => {
      if (ev.data?.type === "VAULT_READY") resolve(ev.data);
    };
  });
  listeners[0]({
    origin: "https://diodeledger.pages.dev",
    data: { protocol: VAULT_PROTOCOL, type: "VAULT_HANDSHAKE" },
    ports: [goodChannel.port2],
  });
  const readyMsg = await readyPromise;
  assert.equal(readyMsg.type, "VAULT_READY");
  assert.equal(evilGotReply, false);

  const pingReply = await new Promise((resolve) => {
    goodChannel.port1.onmessage = (ev) => {
      if (ev.data?.id === "req-1") resolve(ev.data.response);
    };
    goodChannel.port1.postMessage({ protocol: VAULT_PROTOCOL, id: "req-1", action: "PING" });
  });
  assert.equal(pingReply.ok, true);
  assert.equal(pingReply.code, "PONG");

  evilChannel.port1.close();
  evilChannel.port2.close();
  goodChannel.port1.close();
  binding.detach();

  // Sync-Open blocks untrusted hosts, allows otari.ai & openrouter.ai
  const blockedOauth = launchOAuthSyncOpen({ targetUrl: "https://evil.example/oauth", windowObj: { open: () => ({}) } });
  assert.equal(blockedOauth.ok, false);
  assert.equal(blockedOauth.code, "UNTRUSTED_OAUTH_HOST");

  const openedUrls = [];
  const goodOauth = launchOAuthSyncOpen({
    targetUrl: "https://otari.ai/oauth/authorize?client_id=test",
    windowObj: { open: (u) => { openedUrls.push(u); return { closed: false }; } },
  });
  assert.equal(goodOauth.ok, true);
  assert.equal(openedUrls.length, 1);
});

test("Vault SSE parser stitches multi-chunk streamed tool_calls where follow-up chunks omit tc.id", async () => {
  const fakeKey = `${"sk"}-${"or"}-${"v1"}-${"abcdef0123456789abcdef0123456789"}`;
  const sseBody = [
    'data: {"model":"openai/gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_live_001","type":"function","function":{"name":"website_get_ledger_state","arguments":""}}]}}]}',
    'data: {"model":"openai/gpt-4o-mini","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\\"check\\":true}"}}]}}]}',
    'data: {"model":"openai/gpt-4o-mini","choices":[{"index":0,"finish_reason":"tool_calls","delta":{}}]}',
    "data: [DONE]",
  ].join("\n\n");

  const mockSseFetch = async () => ({
    ok: true,
    status: 200,
    headers: { get: () => "text/event-stream; charset=utf-8" },
    async text() {
      return sseBody;
    },
  });

  const vault = createIsolatedVaultCore({ fetchImpl: mockSseFetch });
  await vault.armKey({ apiKey: fakeKey, providerId: "openrouter", model: "openai/gpt-4o-mini" });
  vault.openGestureTurn("click-sse", 1000);
  const res = await vault.executeChat({
    gestureToken: "click-sse",
    model: "openai/gpt-4o-mini",
    messages: [{ role: "user", content: "Audit PO" }],
    nowMs: 1100,
  });
  assert.equal(res.ok, true);
  assert.equal(res.result.toolCalls.length, 1);
  assert.equal(res.result.toolCalls[0].id, "call_live_001");
  assert.equal(res.result.toolCalls[0].function.name, "website_get_ledger_state");
  assert.equal(res.result.toolCalls[0].function.arguments, '{"check":true}');
});

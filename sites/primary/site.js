// DiodeLedger Assistant Mount & KeyDiode Vault LLM Bridge (0 innerHTML · Pure ESM)
// Wires Cognizant official runtime unchanged while isolating real API keys strictly inside KeyDiode Vault RAM
// and fixing Cognizant runtime gaps G01 (key isolation), G03 (100% consent preview), and G07 (egress guard).
// MIT License

import { App } from "./js/app.js";
import { enforceOneWayEgress } from "./vendor/key-diode/index.js";

const VAULT_SENTINEL = "vault-isolated-session";

export class AssistantMount {
  static GREETING =
    "I am DiodeLedger. I can audit PO, Delivery, and Invoice records with exact integer math, verify Harbor Supply peer catalog quotes, inspect KeyDiode Vault telemetry, and seal verified dossiers with ECDSA P-256 receipts.";

  static DIALOGS = {
    seal_reconciliation_dossier: {
      title: "Seal and sign this reconciliation dossier?",
      sentence: "This permanently locks the invoice replay fingerprint and signs an ECDSA P-256 + SHA-256 receipt.",
      confirm: "Seal and Sign Dossier",
      decline: "Keep Unsealed",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;

      AssistantMount.attachVaultProxy(booted.engine);
      AssistantMount.hardenRuntimeUi(booted.engine);

      if (status) {
        status.textContent = "Assistant ready. Use Zero-Key workbench above immediately, or arm a capped key in KeyDiode Vault for live AI chat.";
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "The AI chat could not load. The Zero-Key Three-Way Match workbench above remains fully operational.";
      }
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  static attachVaultProxy(engine) {
    const wrapLlmClient = (llmClient) => {
      if (!llmClient || llmClient.__keyDiodeWrapped) return llmClient;
      const origChat = llmClient.chat.bind(llmClient);
      llmClient.chat = async function keyDiodeProxiedChat({ model, messages, tools, origin, parentSpan, onContentDelta, signal }) {
        const vs = App.page.store.vaultStatus;
        if (!vs.armed) {
          return origChat({ model, messages, tools, origin, parentSpan, onContentDelta, signal });
        }
        const span = llmClient.trace?.start("model_call", {
          parent: parentSpan,
          origin,
          model: vs.model || model,
          mock: false,
          routerHost: vs.routerUrl ? new URL(vs.routerUrl).host : "vault-isolated",
          endpoint: `${vs.routerUrl || "https://api.otari.ai/api/v1"}/chat/completions`,
          keySource: `KeyDiode Isolated Vault (${vs.mode})`,
          toolNames: (tools || []).map((t) => t.function?.name),
        });
        try {
          if (!App.page.currentGestureToken) {
            await App.page.openHumanGestureTurn();
          }
          const rpcRes = await App.page.vaultRpc("LLM_CHAT", {
            payload: {
              gestureToken: App.page.currentGestureToken,
              model: vs.model || model,
              messages,
              tools,
              estimatedMicroUsd: 1000,
              nowMs: Date.now(),
            },
          });
          if (!rpcRes || !rpcRes.ok) {
            const msg = rpcRes?.reason || "KeyDiode Vault blocked the model call.";
            llmClient.trace?.fail(span, new Error(msg));
            throw new Error(msg);
          }
          const result = rpcRes.result;
          if (result.content) {
            onContentDelta?.(result.content);
            llmClient.trace?.update(span, { streamChunk: result.content });
          }
          llmClient.trace?.end(span, {
            finishReason: result.finishReason || "stop",
            contentChars: (result.content || "").length,
            toolCalls: (result.toolCalls || []).map((t) => t.function?.name),
            usage: result.usage || null,
            mock: false,
            verifiedReal: true,
            respModel: result.model || vs.model || model,
            routeKind: "keydiode-vault",
          });
          return result;
        } catch (err) {
          llmClient.trace?.fail(span, err);
          throw err;
        }
      };
      llmClient.__keyDiodeWrapped = true;
      return llmClient;
    };

    if (engine.top?.llm) wrapLlmClient(engine.top.llm);
    const origCompile = engine._compile.bind(engine);
    engine._compile = async (...args) => {
      const compiled = await origCompile(...args);
      if (compiled?.llm) wrapLlmClient(compiled.llm);
      return compiled;
    };

    // Sync Vault armed state into runtime engine without ever storing a real key on main origin!
    App.page.onVaultStatus((vs) => {
      const badge = document.querySelector("#agent-app .ns-llmbadge");
      const keyHelp = document.querySelector("#agent-app .ns-key-help");
      const status = document.querySelector("#assistant-status");
      if (vs.armed) {
        engine.byokKey = VAULT_SENTINEL;
        engine.modelOverride = vs.model || "alibaba/qwen3.8-flash";
        engine.routerOverride = vs.routerUrl || "https://api.otari.ai/api/v1";
        if (engine.top?.llm) {
          engine.top.llm.baseUrl = engine.routerOverride;
          engine.top.llm.apiKey = VAULT_SENTINEL;
        }
        if (engine.userRouter) {
          engine.userRouter.baseUrl = engine.routerOverride;
        }
        if (badge) {
          badge.textContent = `Vault RAM Armed (${vs.providerId})`;
          badge.classList.remove("error");
        }
        if (keyHelp) keyHelp.hidden = true;
        if (status) {
          status.textContent = `KeyDiode Vault armed (${vs.maskedKey} in isolated RAM). Chat is live.`;
        }
        AssistantMount.greet();
      } else {
        engine.byokKey = "";
        if (engine.top?.llm) {
          engine.top.llm.apiKey = "";
        }
        if (badge) {
          badge.textContent = vs.breachLocked ? "Vault Kill Switch Locked" : "Arm Key in Vault Above";
        }
      }
    });
  }

  static hardenRuntimeUi() {
    const input = document.querySelector("#ns-input");
    const sendBtn = document.querySelector("#ns-send");
    // Mark chat controls for Cognizant Stage 1 conformance/check_site.mjs ("marks" layout)
    if (input) input.setAttribute("data-agent-check", "input");
    if (sendBtn) sendBtn.setAttribute("data-agent-check", "send");

    // Open a bounded Turn-Envelope gesture whenever human sends a chat message
    const triggerTurn = () => {
      void App.page.openHumanGestureTurn();
    };
    if (sendBtn) sendBtn.addEventListener("click", triggerTurn, { capture: true });
    if (input) {
      input.addEventListener(
        "keydown",
        (ev) => {
          if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) triggerTurn();
        },
        { capture: true },
      );
    }

    // Hide legacy plaintext localStorage key box inside #agent-app so visitors always use KeyDiode Vault
    const legacySettings = document.querySelector("#agent-app details.ns-settings");
    if (legacySettings) {
      legacySettings.hidden = true;
    }
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    let confirmed = false;
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(
            `Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" requires its own confirmation dialog.`,
          );
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const content = AssistantMount.dialogContent(items[0]);
      if (content.refusal) {
        throw new Error(content.refusal);
      }
      confirmed = await new Promise(AssistantMount.openDialog.bind(null, content));
    } else {
      confirmed = await AssistantMount.defaultReview(items);
    }
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  // Closes Cognizant Gap G03: enforces One-Way Egress & displays 100% of peer request text (no 140-char truncation!)
  static async consent(info) {
    const reqText = String(info?.request || "");
    const egress = enforceOneWayEgress({
      text: reqText,
      slyDataValues: Object.values(AssistantMount.engine?.slyData || {}).map(String),
      honeywordSet: App.page.store.honeywordSwarm.lookup,
      requireFullConsentPreview: true,
    });
    if (!egress.allowed) {
      App.page.store.recordDefenseEvent("ONE_WAY_EGRESS_BLOCK", "BLOCKED", `${egress.code}: ${egress.reason}`);
      if (egress.code === "CANARY_HONEYWORD_TRIPPED" || egress.code === "SECRET_SHAPE_EGRESS_BLOCKED") {
        await App.page.vaultRpc("REPORT_CANARY_BREACH", { reason: egress.reason }).catch(() => null);
      }
      App.page.renderSecurityTelemetry();
      return "decline";
    }

    const answer = AssistantMount.defaultConsent(info);
    // Upgrade the rendered consent card to show 100% of the full request text without 140-char truncation
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    if (card) {
      const preview = document.createElement("details");
      preview.open = true;
      preview.className = "keydiode-full-consent";
      const summary = document.createElement("summary");
      summary.textContent = `KeyDiode Full-Payload Audit (${egress.charCount} chars · 0% truncated · Verified origin: ${info?.peerOrigin || ""})`;
      const pre = document.createElement("pre");
      pre.textContent = egress.fullPreview;
      preview.append(summary, pre);
      card.append(preview);
      const title = card.querySelector(".ns-consent-title");
      if (title) {
        card.setAttribute("role", "group");
        card.setAttribute("aria-label", title.textContent);
        title.tabIndex = -1;
        title.focus();
      }
    }
    const decision = await answer;
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static dialogContent(item) {
    let details = {};
    try {
      details = AssistantMount.reviewDetails(item.action, item.arguments) || {};
    } catch (error) {
      console.error("Could not add details to confirmation dialog", error);
    }
    return {
      ...AssistantMount.DIALOGS[item.action],
      details,
      refusal: details.refusal,
      exact: `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(item.arguments, null, 2)}`,
    };
  }

  static reviewDetails(action, args) {
    if (action === "seal_reconciliation_dossier") {
      const check = App.page.checkSealDossier(args);
      if (!check.ok) {
        return { refusal: check.reason };
      }
      if (check.alreadySealed) {
        return {
          Status: "Idempotent Replay (Already Sealed)",
          "Receipt SHA-256": check.existingReceipt.payloadSha256,
        };
      }
      return {
        Invoice: check.audit.invoiceNo,
        "Purchase Order": check.audit.poNo,
        "Delivery Receipt": check.audit.receiptNo,
        "Verified Total": `${check.totalFormatted} (${check.audit.claimedTotalCents} integer cents)`,
        Approver: check.approverName,
        "Idempotency Key": check.idempotencyKey,
        Effect: "Locks replay fingerprint and signs ECDSA P-256 + SHA-256 receipt",
      };
    }
    return {};
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    dialog.setAttribute("aria-labelledby", "assistant-review-title");
    const heading = document.createElement("h2");
    heading.id = "assistant-review-title";
    heading.textContent = content.title;
    heading.tabIndex = -1;
    heading.autofocus = true;
    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;
    dialog.append(heading, sentence);

    const exact = document.createElement("details");
    const exactLabel = document.createElement("summary");
    exactLabel.textContent = "Technical details";
    const exactText = document.createElement("pre");
    exactText.textContent = content.exact;
    exact.append(exactLabel, exactText);

    const entries = Object.entries(content.details);
    if (entries.length) {
      const list = document.createElement("dl");
      for (const [label, value] of entries) {
        const term = document.createElement("dt");
        term.textContent = label;
        const desc = document.createElement("dd");
        desc.textContent = String(value);
        list.append(term, desc);
      }
      dialog.append(list);
    } else {
      exact.open = true;
    }

    const actionsRow = document.createElement("div");
    actionsRow.className = "dialog-actions";
    const confirmButton = document.createElement("button");
    confirmButton.textContent = content.confirm;
    confirmButton.addEventListener("click", dialog.close.bind(dialog, "confirm"));
    const declineButton = document.createElement("button");
    declineButton.className = "assistant-decline";
    declineButton.textContent = content.decline;
    declineButton.addEventListener("click", dialog.close.bind(dialog, "decline"));
    actionsRow.append(confirmButton, declineButton);

    dialog.addEventListener("close", AssistantMount.finishDialog.bind(null, dialog, resolve));
    dialog.append(exact, actionsRow);
    document.body.append(dialog);
    dialog.showModal();
  }

  static finishDialog(dialog, resolve) {
    dialog.remove();
    resolve(dialog.returnValue === "confirm");
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}

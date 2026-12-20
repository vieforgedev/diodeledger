// DiodeLedger Site Actions — wraps App.page (single source of truth shared with UI buttons)
import { App } from "./js/app.js";

class DiodeLedgerSiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_ledger_state",
      description: "Read the active Purchase Order, Delivery Receipt, Supplier Invoice, current integer audit verdict, version counter, settled receipts, and partner links. Call before answering about current state or before sealing.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    });

    actions.register({
      name: "load_scenario",
      description: "Switch the visible reconciliation dossier to one of the 3 synthetic scenarios (clean_match, price_spike_fraud, rogue_vendor_attack). Reversible; updates version counter.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["scenarioId"],
        properties: {
          scenarioId: {
            type: "string",
            enum: ["clean_match", "price_spike_fraud", "rogue_vendor_attack"],
            description: "Synthetic scenario identifier to load on the page.",
          },
        },
      },
      execute: (args) => App.page.loadScenario(args.scenarioId),
    });

    actions.register({
      name: "run_three_way_match",
      description: "Run the pure integer minor-unit Three-Way Match engine on the active PO, Delivery Receipt, and Invoice. Returns verdict, riskScore, exact cent variance, and findings.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.runThreeWayMatch(),
    });

    actions.register({
      name: "inspect_security_posture",
      description: "Read live KeyDiode One-Way Vault isolation status, 99:0 passive honeyword swarm status, pinned peer SHA-256 status, and recent blocked attacks.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.inspectSecurityPosture(),
    });

    actions.register({
      name: "seal_reconciliation_dossier",
      description: "Irreversibly approve and sign the active reconciliation dossier with Web Crypto ECDSA P-256 + SHA-256 and lock its invoice fingerprint against duplicate replay. First call website_get_ledger_state in this turn to get exact version and claimedTotalCents.",
      effect: "irreversible",
      slyData: {
        reads: [],
        writes: ["audit_seal_code"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["approverName", "expectedVersion", "expectedTotalCents", "idempotencyKey"],
        properties: {
          approverName: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Name of the human approver authorizing the signed receipt.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
            description: "Current ledger version from website_get_ledger_state in this turn.",
          },
          expectedTotalCents: {
            type: "integer",
            minimum: 0,
            description: "Exact invoice total in integer USD cents shown to the visitor.",
          },
          idempotencyKey: {
            type: "string",
            minLength: 4,
            maxLength: 64,
            description: "Unique idempotency key preventing duplicate sealing.",
          },
        },
      },
      execute: (args) => App.page.sealReconciliationDossier(args),
    });
  }
}

export const registerActions = DiodeLedgerSiteActions.registerActions;

// Shared read-only bridge action for DiodeLedger (never shares write or irreversible actions!)
import { DEMO_SCENARIOS, PINNED_PEERS } from "../js/ledger-store.js";

class DiodeLedgerBridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_ledger_state",
      description: "Read DiodeLedger's public reconciliation scenarios, integer-cent audit rules, and pinned partner registry. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: DiodeLedgerBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => ({
        siteName: "DiodeLedger + KeyDiode",
        siteUrl: "https://diodeledger.pages.dev",
        scenarios: Object.values(DEMO_SCENARIOS).map((s) => ({
          id: s.id,
          label: s.label,
          badge: s.badge,
          summary: s.summary,
        })),
        pinnedPeers: PINNED_PEERS,
        securityModel: "Cross-Origin KeyDiode Vault RAM Isolation + 99:0 Passive Honeywords + ECDSA P-256 Receipts",
      }),
    });
  }
}

export const registerActions = DiodeLedgerBridgeActions.registerActions;

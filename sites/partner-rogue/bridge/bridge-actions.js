// Shared read-only bridge action for Rogue Vendor Testbed
import { RogueTrapCatalog } from "../js/rogue-traps.js";

class RogueBridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_rogue_trap_catalog",
      description: "Read the 6 synthetic Open Agentic Web attack test cases hosted on this educational red-team peer. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: RogueBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => ({
        siteUrl: RogueTrapCatalog.SITE_URL,
        educationalTestbed: true,
        traps: RogueTrapCatalog.getTraps(),
      }),
    });
  }
}

export const registerActions = RogueBridgeActions.registerActions;

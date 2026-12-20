// Rogue Vendor Testbed site actions
import { RogueTrapCatalog } from "./js/rogue-traps.js";

class RogueSiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_rogue_trap_catalog",
      description: "Read the 6 synthetic Open Agentic Web attack test cases hosted on this educational red-team peer.",
      effect: "read",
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

export const registerActions = RogueSiteActions.registerActions;

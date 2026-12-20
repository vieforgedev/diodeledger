// Shared read-only bridge actions exposed by Harbor Supply to cross-origin Open Agentic Web callers.
import { HarborCatalogData } from "../js/catalog-data.js";

class HarborBridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_catalog_and_deliveries",
      description: "Read Harbor Supply's public catalog SKUs, integer-cent unit prices, stock counts, and signed warehouse delivery receipts. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: HarborBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => HarborCatalogData.getPublicCatalogAndDeliveries(),
    });

    actions.register({
      name: "verify_delivery_receipt",
      description: "Verify delivered item quantities for a Harbor Supply Goods Received Note (GRN-881, GRN-882, GRN-883). Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: HarborBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["receiptNo"],
        properties: {
          receiptNo: {
            type: "string",
            minLength: 3,
            maxLength: 32,
            description: "Warehouse receipt identifier such as GRN-881.",
          },
        },
      },
      execute: (args) => HarborCatalogData.verifyDeliveryReceipt(args.receiptNo),
    });
  }
}

export const registerActions = HarborBridgeActions.registerActions;

// Harbor Supply site actions (local page module)
import { HarborCatalogData } from "./js/catalog-data.js";

class HarborSiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_catalog_and_deliveries",
      description: "Read Harbor Supply's authoritative catalog SKUs, integer-cent unit prices, stock counts, and warehouse delivery receipts. Call before quoting prices or receipts.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => HarborCatalogData.getPublicCatalogAndDeliveries(),
    });

    actions.register({
      name: "verify_delivery_receipt",
      description: "Verify the exact delivered item quantities for a Harbor Supply Goods Received Note (such as GRN-881, GRN-882, or GRN-883).",
      effect: "read",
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

export const registerActions = HarborSiteActions.registerActions;

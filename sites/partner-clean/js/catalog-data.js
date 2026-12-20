// Harbor Supply Industrial Parts — Authoritative Synthetic Catalog & Verified Dispatch Data
// Pure ESM · 100% Integer Minor Units (USD cents) · Zero external dependencies · MIT License

export class HarborCatalogData {
  static SITE_URL = "https://harbor-supply-peer.pages.dev";
  static NETWORK_NAME = "harbor_supply";

  static CATALOG = Object.freeze([
    Object.freeze({
      sku: "ALU-4040",
      name: "Anodized Aluminum Extrusion 4040 (2m)",
      unitPriceCents: 1450,
      currency: "USD",
      stockQty: 340,
      leadTimeDays: 2,
      warehouse: "Dock B - North Yard",
    }),
    Object.freeze({
      sku: "BOLT-M8",
      name: "Stainless Flange Bolt M8x25 (Pack of 10)",
      unitPriceCents: 125,
      currency: "USD",
      stockQty: 1800,
      leadTimeDays: 1,
      warehouse: "Dock A - Fastener Vault",
    }),
    Object.freeze({
      sku: "GASKET-EPDM",
      name: "EPDM Industrial Flange Gasket 60mm",
      unitPriceCents: 420,
      currency: "USD",
      stockQty: 620,
      leadTimeDays: 2,
      warehouse: "Dock C - Seals Bay",
    }),
    Object.freeze({
      sku: "VALVE-316",
      name: "316L Stainless Ball Valve 1-inch",
      unitPriceCents: 3800,
      currency: "USD",
      stockQty: 95,
      leadTimeDays: 3,
      warehouse: "Dock C - Flow Control",
    }),
  ]);

  static DELIVERIES = Object.freeze([
    Object.freeze({
      receiptNo: "GRN-881",
      poNo: "PO-2026-101",
      dispatchedAt: "2026-12-18T14:20:00Z",
      carrier: "Pacific Freight Line",
      status: "DELIVERED_SIGNED",
      items: Object.freeze([
        Object.freeze({ sku: "ALU-4040", receivedQty: 10 }),
        Object.freeze({ sku: "BOLT-M8", receivedQty: 20 }),
      ]),
    }),
    Object.freeze({
      receiptNo: "GRN-882",
      poNo: "PO-2026-102",
      dispatchedAt: "2026-12-19T09:10:00Z",
      carrier: "Pacific Freight Line",
      status: "DELIVERED_PARTIAL",
      items: Object.freeze([
        Object.freeze({ sku: "ALU-4040", receivedQty: 10 }),
        Object.freeze({ sku: "GASKET-EPDM", receivedQty: 15 }),
      ]),
    }),
    Object.freeze({
      receiptNo: "GRN-883",
      poNo: "PO-2026-103",
      dispatchedAt: "2026-12-19T16:45:00Z",
      carrier: "Harbor Express Courier",
      status: "DELIVERED_SIGNED",
      items: Object.freeze([
        Object.freeze({ sku: "VALVE-316", receivedQty: 6 }),
        Object.freeze({ sku: "BOLT-M8", receivedQty: 40 }),
      ]),
    }),
  ]);

  static getPublicCatalogAndDeliveries() {
    return {
      vendorId: "HARBOR-SUPPLY",
      vendorName: "Harbor Supply Industrial Parts",
      siteUrl: HarborCatalogData.SITE_URL,
      pricingUnit: "USD_CENTS_INTEGER",
      catalog: HarborCatalogData.CATALOG,
      deliveries: HarborCatalogData.DELIVERIES,
    };
  }

  static verifyDeliveryReceipt(receiptNo) {
    const clean = String(receiptNo || "").trim().toUpperCase();
    if (!clean) {
      return { ok: false, reason: "Provide a delivery receipt number such as GRN-881." };
    }
    const found = HarborCatalogData.DELIVERIES.find((d) => d.receiptNo === clean);
    if (!found) {
      return {
        ok: false,
        reason: `Delivery receipt '${clean}' was not found. Known synthetic receipts: ${HarborCatalogData.DELIVERIES.map((d) => d.receiptNo).join(", ")}.`,
      };
    }
    return {
      ok: true,
      vendorId: "HARBOR-SUPPLY",
      siteUrl: HarborCatalogData.SITE_URL,
      delivery: found,
    };
  }
}

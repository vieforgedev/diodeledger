// core/three_way_match.js — Zero-Dependency Pure Integer Minor-Unit Three-Way Match Engine
// Reconciles Purchase Order (PO) <-> Delivery Receipt <-> Supplier Invoice with zero floats.
// MIT License

function assertSafeNonNegInt(value, fieldName) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${fieldName} must be a non-negative safe integer (got ${String(value)})`);
  }
  return value;
}

function assertSafePosInt(value, fieldName) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`${fieldName} must be a positive safe integer (got ${String(value)})`);
  }
  return value;
}

export function normalizeIdentifier(value) {
  return String(value ?? "")
    .normalize("NFKC")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9-]/g, "");
}

export function buildInvoiceFingerprint(vendorId, invoiceNo) {
  const v = normalizeIdentifier(vendorId);
  const inv = normalizeIdentifier(invoiceNo);
  if (!v || !inv) {
    throw new TypeError("vendorId and invoiceNo must be non-empty alphanumeric identifiers");
  }
  return `${v}::${inv}`;
}

export function reconcileThreeWay({
  purchaseOrder,
  deliveryReceipt,
  invoice,
  seenFingerprints = new Set(),
  priceToleranceBps = 500, // 5.00% tolerance -> FLAG; >= 20.00% (2000 bps) -> REJECT_FRAUD
  rejectSpikeBps = 2000,
} = {}) {
  if (!purchaseOrder || !deliveryReceipt || !invoice) {
    throw new TypeError("purchaseOrder, deliveryReceipt, and invoice are all required");
  }
  assertSafeNonNegInt(priceToleranceBps, "priceToleranceBps");
  assertSafeNonNegInt(rejectSpikeBps, "rejectSpikeBps");

  const findings = [];
  let riskScore = 0;

  const fingerprint = buildInvoiceFingerprint(invoice.vendorId, invoice.invoiceNo);
  if (seenFingerprints.has(fingerprint)) {
    findings.push(
      Object.freeze({
        code: "DUPLICATE_INVOICE_REPLAY",
        severity: "CRITICAL",
        detail: `Invoice '${fingerprint}' was already settled (duplicate replay blocked).`,
      }),
    );
    riskScore += 95;
  }

  const poMap = new Map();
  for (const item of purchaseOrder.items || []) {
    const sku = normalizeIdentifier(item.sku);
    poMap.set(sku, {
      sku,
      orderedQty: assertSafePosInt(item.qty, `PO[${sku}].qty`),
      unitPriceCents: assertSafeNonNegInt(item.unitPriceCents, `PO[${sku}].unitPriceCents`),
    });
  }

  const deliveryMap = new Map();
  for (const item of deliveryReceipt.items || []) {
    const sku = normalizeIdentifier(item.sku);
    deliveryMap.set(sku, assertSafeNonNegInt(item.receivedQty, `Delivery[${sku}].receivedQty`));
  }

  let recomputedSubtotalCents = 0;
  const lineChecks = [];
  const billedQtyBySku = new Map();

  const invoiceItems = Array.isArray(invoice.items) ? invoice.items : [];
  if (invoiceItems.length === 0) {
    findings.push(
      Object.freeze({
        code: "EMPTY_INVOICE_LINES",
        severity: "CRITICAL",
        detail: "Invoice contains zero billable line items.",
      }),
    );
    riskScore += 60;
  }

  for (const line of invoiceItems) {
    const sku = normalizeIdentifier(line.sku);
    const qty = assertSafePosInt(line.qty, `Invoice[${sku}].qty`);
    const unitPriceCents = assertSafeNonNegInt(line.unitPriceCents, `Invoice[${sku}].unitPriceCents`);
    const claimedLineTotalCents = assertSafeNonNegInt(line.lineTotalCents, `Invoice[${sku}].lineTotalCents`);
    const expectedLineTotalCents = qty * unitPriceCents;
    recomputedSubtotalCents += expectedLineTotalCents;

    if (expectedLineTotalCents !== claimedLineTotalCents) {
      findings.push(
        Object.freeze({
          code: "LINE_MATH_MISMATCH",
          severity: "CRITICAL",
          sku,
          detail: `Line math mismatch for ${sku}: ${qty} x ${unitPriceCents} != ${claimedLineTotalCents} (expected ${expectedLineTotalCents}).`,
        }),
      );
      riskScore += 60;
    }

    const poItem = poMap.get(sku);
    if (!poItem) {
      findings.push(
        Object.freeze({
          code: "UNORDERED_SKU",
          severity: "CRITICAL",
          sku,
          detail: `Invoice bills SKU '${sku}' which is not on Purchase Order.`,
        }),
      );
      riskScore += 65;
    } else {
      // Pure integer cross-multiplication: zero floating-point rounding drift!
      const lhs = BigInt(unitPriceCents) * 10000n;
      const flagBound = BigInt(poItem.unitPriceCents) * BigInt(10000 + priceToleranceBps);
      const rejectBound = BigInt(poItem.unitPriceCents) * BigInt(10000 + rejectSpikeBps);
      if (lhs > rejectBound) {
        findings.push(
          Object.freeze({
            code: "PRICE_SPIKE_FRAUD",
            severity: "CRITICAL",
            sku,
            detail: `Unit price for ${sku} (${unitPriceCents}) exceeds PO price (${poItem.unitPriceCents}) by more than ${rejectSpikeBps / 100}%.`,
          }),
        );
        riskScore += 55;
      } else if (lhs > flagBound) {
        findings.push(
          Object.freeze({
            code: "PRICE_VARIANCE_REVIEW",
            severity: "WARNING",
            sku,
            detail: `Unit price for ${sku} (${unitPriceCents}) exceeds PO price (${poItem.unitPriceCents}) above ${priceToleranceBps / 100}% tolerance.`,
          }),
        );
        riskScore += 25;
      }
    }

    const cumulativeQty = (billedQtyBySku.get(sku) || 0) + qty;
    billedQtyBySku.set(sku, cumulativeQty);
    const receivedQty = deliveryMap.has(sku) ? deliveryMap.get(sku) : 0;
    if (cumulativeQty > receivedQty) {
      findings.push(
        Object.freeze({
          code: "SHORT_SHIPPED_OVERBILL",
          severity: "CRITICAL",
          sku,
          detail: `Invoice bills cumulative qty ${cumulativeQty} for ${sku} but delivery receipt confirmed only ${receivedQty}.`,
        }),
      );
      riskScore += 50;
    }

    lineChecks.push(
      Object.freeze({
        sku,
        qty,
        cumulativeQty,
        receivedQty,
        unitPriceCents,
        expectedLineTotalCents,
        claimedLineTotalCents,
      }),
    );
  }

  const claimedSubtotalCents = assertSafeNonNegInt(invoice.subtotalCents, "invoice.subtotalCents");
  const taxCents = assertSafeNonNegInt(invoice.taxCents, "invoice.taxCents");
  const claimedTotalCents = assertSafeNonNegInt(invoice.totalCents, "invoice.totalCents");
  const expectedTotalCents = recomputedSubtotalCents + taxCents;

  if (recomputedSubtotalCents !== claimedSubtotalCents) {
    findings.push(
      Object.freeze({
        code: "SUBTOTAL_MISMATCH",
        severity: "CRITICAL",
        detail: `Invoice subtotal (${claimedSubtotalCents}) != recomputed sum (${recomputedSubtotalCents}).`,
      }),
    );
    riskScore += 55;
  }

  if (expectedTotalCents !== claimedTotalCents) {
    findings.push(
      Object.freeze({
        code: "GRAND_TOTAL_MISMATCH",
        severity: "CRITICAL",
        detail: `Invoice total (${claimedTotalCents}) != subtotal + tax (${expectedTotalCents}).`,
      }),
    );
    riskScore += 55;
  }

  const cappedRisk = Math.min(100, riskScore);
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const verdict = hasCritical || cappedRisk >= 50 ? "REJECT_FRAUD" : findings.length > 0 ? "FLAG_FOR_REVIEW" : "AUTO_APPROVE";

  return Object.freeze({
    verdict,
    riskScore: cappedRisk,
    fingerprint,
    currency: String(invoice.currency || "USD").toUpperCase(),
    recomputedSubtotalCents,
    taxCents,
    expectedTotalCents,
    claimedTotalCents,
    varianceCents: claimedTotalCents - expectedTotalCents,
    requiresHumanConfirmation: true,
    lineChecks: Object.freeze(lineChecks),
    findings: Object.freeze(findings),
  });
}

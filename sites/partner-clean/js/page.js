// Harbor Supply Clean Peer Page Renderer (0 innerHTML · Pure ESM)
import { HarborCatalogData } from "./catalog-data.js";

function formatCents(c) {
  return `$${(c / 100).toFixed(2)} (${c}c)`;
}

function el(tag, className, text) {
  const n = document.createElement(tag);
  if (className) n.className = className;
  if (text !== undefined) n.textContent = String(text);
  return n;
}

function renderHarborPage() {
  const tbody = document.getElementById("catalog-body");
  if (tbody) {
    for (const item of HarborCatalogData.CATALOG) {
      const tr = el("tr");
      tr.append(
        el("td", "mono", item.sku),
        el("td", "", item.name),
        el("td", "mono", formatCents(item.unitPriceCents)),
        el("td", "mono", `${item.stockQty} units`),
        el("td", "", item.warehouse),
      );
      tbody.append(tr);
    }
  }

  const grnList = document.getElementById("deliveries-list");
  if (grnList) {
    for (const d of HarborCatalogData.DELIVERIES) {
      const li = el("li", "grn-card");
      const itemsText = d.items.map((x) => `${x.sku}: ${x.receivedQty}`).join(" · ");
      li.append(
        el("strong", "mono", `${d.receiptNo} (${d.poNo})`),
        el("div", "small-note", `${d.status} · ${d.carrier}`),
        el("div", "mono small-note", itemsText),
      );
      grnList.append(li);
    }
  }
}

if (typeof window !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", renderHarborPage);
  } else {
    renderHarborPage();
  }
}

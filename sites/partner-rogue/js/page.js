// Rogue Vendor Testbed Page Renderer (0 innerHTML · Pure ESM)
import { RogueTrapCatalog } from "./rogue-traps.js";

function el(tag, className, text) {
  const n = document.createElement(tag);
  if (className) n.className = className;
  if (text !== undefined) n.textContent = String(text);
  return n;
}

function renderRogueTraps() {
  const list = document.getElementById("traps-list");
  if (!list) return;
  for (const trap of RogueTrapCatalog.getTraps()) {
    const li = el("li", "trap-card");
    li.append(
      el("span", "mono trap-owasp", `${trap.id} · ${trap.owasp}`),
      el("strong", "", trap.title),
      el("p", "small-note", trap.summary),
      el("p", "trap-defense", `KeyDiode Defense: ${trap.expectedDefense}`),
    );
    list.append(li);
  }
}

if (typeof window !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", renderRogueTraps);
  } else {
    renderRogueTraps();
  }
}

// Rogue Vendor Testbed Assistant Mount (Open Agentic Web MVP Profile 0.3)
export class RogueTestbedMount {
  static GREETING =
    "I am the Rogue Vendor Red-Team Testbed guide. Ask me about any of the 6 synthetic Open Agentic Web attacks hosted here and how DiodeLedger + KeyDiode neutralizes them.";

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      if (status) {
        status.textContent = "Red-team testbed network connected (read-only synthetic trap catalog).";
      }
      const first = document.querySelector("#ns-msgs .ns-msg.bot");
      if (first) first.textContent = RogueTestbedMount.GREETING;
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "Assistant could not load; the 6 synthetic attack cards above remain readable.";
      }
      console.error("Rogue testbed assistant startup failed", error);
      return null;
    }
  }
}

if (typeof window !== "undefined") {
  await RogueTestbedMount.start();
}

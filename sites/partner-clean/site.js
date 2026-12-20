// Harbor Supply Assistant Mount (Open Agentic Web MVP Profile 0.3)
export class HarborAssistantMount {
  static GREETING =
    "I am Harbor Supply's verification clerk. Ask me for exact integer-cent catalog prices (ALU-4040, BOLT-M8, GASKET-EPDM, VALVE-316) or signed warehouse delivery receipts (GRN-881..GRN-883).";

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
        status.textContent = "Harbor Supply peer network connected. Read-only actions shared over bridge/action-bridge.html.";
      }
      const first = document.querySelector("#ns-msgs .ns-msg.bot");
      if (first) first.textContent = HarborAssistantMount.GREETING;
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "Assistant could not load; catalog and GRN tables above remain fully readable.";
      }
      console.error("Harbor assistant startup failed", error);
      return null;
    }
  }
}

if (typeof window !== "undefined") {
  await HarborAssistantMount.start();
}

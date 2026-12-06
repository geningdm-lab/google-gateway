// Taps on google-gateway approval buttons ("gw:a:<id>:<code>", "gw:r:<id>") go
// straight to the gateway's unix socket. The agent never sees them, so the
// one-time code stays between the gateway and the person.
import http from "node:http";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

type Config = { socket?: string; profiles?: Record<string, string> };

// The fields of OpenClaw's TelegramInteractiveHandlerContext this plugin uses.
type TapContext = {
  senderId?: string;
  callback: { payload: string };
  respond: { reply: (params: { text: string }) => Promise<void>; clearButtons: () => Promise<void> };
};

function post(socket: string, path: string, body: unknown): Promise<{ status: number; data: { error?: string } }> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = http.request(
      {
        socketPath: socket,
        path,
        method: "POST",
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) },
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => (text += chunk));
        res.on("end", () => {
          try {
            resolve({ status: res.statusCode ?? 0, data: JSON.parse(text || "{}") });
          } catch {
            resolve({ status: res.statusCode ?? 0, data: { error: text } });
          }
        });
      },
    );
    // Approving a send waits for Gmail, so allow it time.
    req.setTimeout(120_000, () => req.destroy(new Error("gateway timeout")));
    req.on("error", reject);
    req.end(payload);
  });
}

export default definePluginEntry({
  id: "google-gateway-approvals",
  name: "Google gateway approvals",
  description: "Handles google-gateway approval buttons without the agent.",
  register(api) {
    const config = (api.pluginConfig ?? {}) as Config;
    const socket = config.socket ?? "/run/google-gateway/api.sock";
    const profiles = config.profiles ?? {};

    api.registerInteractiveHandler({
      channel: "telegram",
      namespace: "gw",
      handler: async (raw: unknown) => {
        const ctx = raw as TapContext;
        const profile = profiles[String(ctx.senderId ?? "")];
        const [action, id, code] = ctx.callback.payload.split(":");
        if (!profile || !/^[0-9a-f]+$/.test(id ?? "") || (action !== "a" && action !== "r")) {
          await ctx.respond.reply({ text: "Эта кнопка не для тебя или устарела." });
          return { handled: true };
        }
        // Remove the buttons at once, so a second tap cannot reach an answered request.
        await ctx.respond.clearButtons().catch(() => {});
        try {
          const { status, data } = await post(socket, `/v1/${profile}/approvals/${id}`, {
            approve: action === "a",
            code: action === "a" ? code : undefined,
          });
          // On success the gateway edits the prompt itself: the result, no buttons.
          if (status !== 200) await ctx.respond.reply({ text: `Шлюз почты: ${data.error ?? status}` });
        } catch (error) {
          await ctx.respond.reply({ text: `Шлюз почты недоступен: ${(error as Error).message}` });
        }
        return { handled: true };
      },
    });
  },
});

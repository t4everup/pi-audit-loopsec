/** OMP host adapter: native task agents and a deferred main-session round driver. */
import loopsecExtension from "./index.js";
import { OmpNativeBridge } from "./ompBridge.js";

type Host = { on: (name: string, handler: (...args: any[]) => unknown) => unknown;
  registerTool: (tool: any) => unknown; registerCommand: (name: string, command: any) => unknown;
  getActiveTools?: () => string[]; setActiveTools?: (tools: string[]) => void; [key: string]: any };

export default function ompLoopsec(pi: Host): void {
  process.env.GOALSEC_HOST = "omp";
  const bridge = new OmpNativeBridge();
  const mainOnly = new Proxy(pi, {
    get(target, property) {
      if (property === "on") return (name: string, handler: (...args: any[]) => unknown) => {
        if (name === "agent_settled") return target.on("agent_end", (_event: unknown, ctx: any) => {
          if (ctx.agent?.kind !== "main") return;
          const settle = async (): Promise<void> => {
            try {
              bridge.finishUnlaunched(ctx.cwd, ctx.sessionManager?.getSessionId?.() ?? "");
              await handler({ type: "agent_settled", aborted: false }, ctx);
            } catch (error) { ctx.ui?.notify?.(`goalsec OMP settlement failed: ${String(error)}`, "error"); }
          };
          if (typeof ctx.setTimeout === "function") ctx.setTimeout(() => { void settle(); }, 0);
          else setTimeout(() => { void settle(); }, 0);
        });
        return target.on(name, (event: unknown, ctx: any) => ctx.agent?.kind === "sub" ? undefined : handler(event, ctx));
      };
      if (property === "registerTool") return (tool: any) => target.registerTool({ ...tool,
        async execute(...args: any[]) {
          if (args[4]?.agent?.kind === "sub") return { content: [{ type: "text",
            text: "Main goalsec tools are unavailable in an OMP child; return a proposal to the parent." }], details: {} };
          return await tool.execute(...args);
        },
      });
      if (property === "registerCommand") return (name: string, command: any) =>
        target.registerCommand(name, { ...command,
          handler: (args: string, ctx: any) => ctx.agent?.kind === "sub" ? undefined : command.handler(args, ctx) });
      return Reflect.get(target, property);
    },
  });
  loopsecExtension(mainOnly as any, bridge as any);
  pi.on("tool_call", (event: any, ctx: any) => { bridge.onToolCall(event, ctx); });
  pi.on("tool_result", (event: any, ctx: any) => { bridge.onToolResult(event, ctx); });
  pi.on("session_start", (_event: unknown, ctx: any) => {
    if (ctx.agent?.kind !== "sub" || !pi.getActiveTools || !pi.setActiveTools) return;
    const active = pi.getActiveTools();
    pi.setActiveTools(active.filter((name) => !name.startsWith("sec_") && name !== "goalsec"));
  });
}

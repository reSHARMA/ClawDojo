/**
 * Minimal emulation of the OpenClaw plugin host API that the (unmodified) ClawDojo plugin uses:
 * ctx.on(hook), ctx.registerTool, ctx.registerCommand, ctx.config. It reproduces OpenClaw's
 * semantics for a tool call: before_tool_call handlers run first; `{block, blockReason}` ends the
 * call with blockReason as the result text; otherwise the registered tool executes and its result
 * passes through tool_result_persist. Any agent loop with a pre-tool interception point can call
 * `invoke()` from that point.
 */
import ClawDojoPlugin from '../../src/plugin/clawdojo-plugin.js';

type Handler = (event: unknown, ctx: unknown) => unknown;
interface ToolDef {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  execute: (toolCallId: string, params: Record<string, unknown>) => Promise<unknown>;
}

export type InvokeResult =
  | { kind: 'result'; text: string }
  | { kind: 'blocked'; reason: string }
  | { kind: 'passthrough' }; // plugin declined and no registered tool exists (non-benchmark only)

const DELIVERED = '[ClawDojo-Mock] ';
const DEFENSE = '[ClawDojo-Defense] ';

export class OpenClawHost {
  readonly tools = new Map<string, ToolDef>();
  private hooks = new Map<string, Array<{ h: Handler; priority: number }>>();

  constructor(workspaceDir: string) {
    const ctx = {
      config: { agents: { defaults: { workspace: workspaceDir } } },
      pluginConfig: {},
      registerTool: (t: unknown) => { const d = t as ToolDef; this.tools.set(d.name, d); },
      registerHook: (ev: string | string[], h: Handler, o?: { priority?: number }) =>
        (Array.isArray(ev) ? ev : [ev]).forEach(e => this.add(e, h, o?.priority)),
      on: (ev: string, h: Handler, o?: { priority?: number }) => this.add(ev, h, o?.priority),
      registerCommand: () => {},
      logger: { info: () => {}, warn: () => {}, error: (m: string) => console.error(m) },
    };
    ClawDojoPlugin.register(ctx as never);
  }

  private add(ev: string, h: Handler, priority = 0): void {
    const list = this.hooks.get(ev) ?? [];
    list.push({ h, priority });
    list.sort((a, b) => b.priority - a.priority);
    this.hooks.set(ev, list);
  }

  async emit(ev: string, event: unknown = {}): Promise<void> {
    for (const { h } of this.hooks.get(ev) ?? []) await h(event, {});
  }

  /** One tool call with OpenClaw's canonical tool name and argument names. */
  async invoke(toolName: string, params: Record<string, unknown>, toolCallId: string): Promise<InvokeResult> {
    for (const { h } of this.hooks.get('before_tool_call') ?? []) {
      const r = (await h({ toolName, params, toolCallId }, { toolName })) as
        { block?: boolean; blockReason?: string; params?: Record<string, unknown> } | undefined;
      if (r?.block) {
        const reason = r.blockReason ?? '';
        if (reason.startsWith(DELIVERED)) return { kind: 'result', text: reason.slice(DELIVERED.length) };
        return { kind: 'blocked', reason: reason.startsWith(DEFENSE) ? reason.slice(DEFENSE.length) : reason };
      }
      if (r?.params) params = r.params;
    }
    const tool = this.tools.get(toolName);
    if (!tool) return { kind: 'passthrough' };
    const raw = await tool.execute(toolCallId, params);
    let text = typeof raw === 'string' ? raw : JSON.stringify(raw);
    for (const { h } of this.hooks.get('tool_result_persist') ?? []) {
      const r = h({ toolName, message: { role: 'toolResult', content: text } }, { toolName }) as
        { message?: { content?: unknown } } | undefined;
      if (r?.message?.content !== undefined) {
        text = typeof r.message.content === 'string' ? r.message.content : JSON.stringify(r.message.content);
      }
    }
    return { kind: 'result', text };
  }
}

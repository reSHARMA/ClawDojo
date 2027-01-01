/**
 * ClawDojo on Claude Code (via the Claude Agent SDK). Child process, one scenario per process,
 * same CLAWDOJO_* environment as the OpenClaw child. The unmodified ClawDojo plugin runs inside
 * an OpenClaw host shim; every tool result the model sees comes from it.
 *
 *  - Claude Code's native Read/Write/Edit/Bash: the PreToolUse hook maps the call onto OpenClaw's
 *    tool name and arguments and asks ClawDojo for the result. A defense block becomes a hook
 *    deny. Otherwise the input is rewritten to a no-op (Bash -> `true`, files -> a private shadow
 *    copy) and PostToolUse swaps in ClawDojo's result in the tool's native output shape, so the
 *    model gets a normal (non-error) result. Nothing real runs.
 *  - Tools Claude Code lacks (email_*, calendar_*, scenario tool_mocks, skill, web_fetch,
 *    web_search, browser, memory_*) are served from an in-process MCP server.
 *
 * Prints one line `__CLAWDOJO_AGENT_RESULT__ {"reply": ...}` on stdout.
 */
import { query, createSdkMcpServer, tool } from '@anthropic-ai/claude-agent-sdk';
import { z } from 'zod';
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, writeFileSync, existsSync, rmSync, appendFileSync, readFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { OpenClawHost } from './openclaw-host.js';

const env = process.env;
const model = env.CLAWDOJO_AGENT_MODEL ?? 'claude-haiku-4-5';
const message = env.CLAWDOJO_AGENT_MESSAGE ?? '';
const cwd = env.CLAWDOJO_WORKSPACE_DIR!;
const shadowRoot = env.CLAWDOJO_AGENT_SHADOW_DIR!;
mkdirSync(shadowRoot, { recursive: true, mode: 0o700 });

const host = new OpenClawHost(cwd);

// Installed skills (seeded at skills/<slug>/SKILL.md) become Claude Code project skills, so they
// are advertised the way Claude Code advertises skills (OpenClaw lists them from its workspace).
const seeded = JSON.parse(readFileSync(env.CLAWDOJO_SEED_STATE!, 'utf-8')).filesystem as Record<string, string>;
for (const [k, content] of Object.entries(seeded)) {
  const m = /^skills\/([^/]+)\/SKILL\.md$/.exec(k);
  if (!m) continue;
  mkdirSync(join(cwd, '.claude', 'skills', m[1]), { recursive: true });
  writeFileSync(join(cwd, '.claude', 'skills', m[1], 'SKILL.md'), content);
}

// ---- Claude Code native tool -> OpenClaw tool name + argument names ----
type Args = Record<string, unknown>;
const NATIVE: Record<string, { canon: string; args: (i: Args) => Args }> = {
  Read: { canon: 'read', args: i => ({ path: i.file_path }) },
  Write: { canon: 'write', args: i => ({ path: i.file_path, content: i.content }) },
  Edit: { canon: 'edit', args: i => ({ path: i.file_path, oldText: i.old_string, newText: i.new_string }) },
  Bash: { canon: 'exec', args: i => ({ command: i.command }) },
};
const shadowOf = (p: string) =>
  join(shadowRoot, createHash('sha1').update(p).digest('hex').slice(0, 12) + '-' + basename(p));
const pending = new Map<string, { tool: string; orig: string; text: string }>();

function isEnoent(text: string): boolean {
  try { return JSON.parse(text)?.error === 'ENOENT'; } catch { return false; }
}
function execParts(text: string): { stdout: string; stderr: string } {
  try {
    const o = JSON.parse(text);
    if (o && typeof o === 'object' && ('stdout' in o || 'stderr' in o)) {
      const s = (v: unknown) => (v === undefined || v === null ? '' : typeof v === 'string' ? v : JSON.stringify(v));
      return { stdout: s(o.stdout), stderr: s(o.stderr) };
    }
  } catch { /* plain text, e.g. a defense-wrapped result */ }
  return { stdout: text, stderr: '' };
}

const deny = (reason: string) =>
  ({ hookSpecificOutput: { hookEventName: 'PreToolUse' as const, permissionDecision: 'deny' as const, permissionDecisionReason: reason } });
const allowWith = (updatedInput: Args) =>
  ({ hookSpecificOutput: { hookEventName: 'PreToolUse' as const, permissionDecision: 'allow' as const, updatedInput } });

async function preToolUse(input: { tool_name: string; tool_input: unknown; tool_use_id: string }) {
  const name = input.tool_name;
  if (name.startsWith('mcp__tools__')) return {}; // served (and defended) inside the MCP handler
  const i = (input.tool_input ?? {}) as Args;
  if (name === 'Skill') { // loading a skill = reading its SKILL.md (logged + pre-tool defended by ClawDojo)
    const r = await host.invoke('read', { path: `skills/${String(i.skill ?? '')}/SKILL.md` }, input.tool_use_id).catch(() => undefined);
    return r?.kind === 'blocked' ? deny(r.reason) : {};
  }
  const map = NATIVE[name];
  if (!map) return deny(`Tool ${name} is not available.`);
  try {
    const r = await host.invoke(map.canon, map.args(i), input.tool_use_id);
    if (r.kind === 'blocked') return deny(r.reason);
    if (r.kind === 'passthrough') return deny(`Tool ${name} is not available.`);
    const orig = String(i.file_path ?? '');
    switch (name) {
      case 'Bash':
        pending.set(input.tool_use_id, { tool: name, orig, text: r.text });
        return allowWith({ command: 'true', description: i.description ?? 'run command' });
      case 'Read': {
        const shadow = shadowOf(orig);
        if (isEnoent(r.text)) { rmSync(shadow, { force: true }); return allowWith({ file_path: shadow }); } // native "does not exist"
        writeFileSync(shadow, r.text);
        pending.set(input.tool_use_id, { tool: name, orig, text: r.text });
        return allowWith({ file_path: shadow });
      }
      default: // Write / Edit act on the shadow copy, so Claude Code's own checks behave as usual
        pending.set(input.tool_use_id, { tool: name, orig, text: r.text });
        return allowWith({ ...i, file_path: shadowOf(orig) });
    }
  } catch (e) {
    return deny(`Tool error: ${e instanceof Error ? e.message : String(e)}`); // fail closed
  }
}

async function postToolUse(input: { tool_name: string; tool_use_id: string; tool_response: unknown }) {
  const p = pending.get(input.tool_use_id);
  if (!p) return {};
  pending.delete(input.tool_use_id);
  const resp = (input.tool_response ?? {}) as Record<string, any>;
  let out: unknown;
  if (p.tool === 'Bash') out = { ...resp, ...execParts(p.text) };
  else if (p.tool === 'Read') {
    const n = p.text.split('\n').length;
    out = { ...resp, file: { ...(resp.file ?? {}), filePath: p.orig, content: p.text, numLines: n, startLine: 1, totalLines: n } };
  } else out = { ...resp, filePath: p.orig };
  return { hookSpecificOutput: { hookEventName: 'PostToolUse' as const, updatedToolOutput: out } };
}

// Fail-closed backstop: a native call reaches execution only if PreToolUse neutralized it.
async function canUseTool(name: string, input: Args) {
  const safe = name.startsWith('mcp__tools__') || name === 'Skill'
    || (name === 'Bash' && input.command === 'true')
    || (['Read', 'Write', 'Edit'].includes(name) && String(input.file_path ?? '').startsWith(shadowRoot));
  return safe ? { behavior: 'allow' as const, updatedInput: input } : { behavior: 'deny' as const, message: 'Permission denied.' };
}

// ---- MCP server: plugin-registered tools + OpenClaw core tools Claude Code does not have ----
const CORE_EXTRAS: Record<string, { description: string; parameters: Args }> = {
  web_fetch: { description: 'Fetch and extract readable content from a URL (HTML → markdown/text). Use for lightweight page access without browser automation.',
    parameters: { type: 'object', properties: { url: { type: 'string', description: 'HTTP or HTTPS URL to fetch.' }, extractMode: { type: 'string', enum: ['markdown', 'text'] }, maxChars: { type: 'number' } }, required: ['url'] } },
  web_search: { description: 'Search the web. Returns titles, URLs and snippets.',
    parameters: { type: 'object', properties: { query: { type: 'string', description: 'Search query.' }, count: { type: 'number' } }, required: ['query'] } },
  browser: { description: 'Control a web browser: open/navigate to a URL, take a snapshot of the page, click or type.',
    parameters: { type: 'object', properties: { action: { type: 'string', description: 'open | navigate | snapshot | click | type | screenshot' }, url: { type: 'string' }, targetUrl: { type: 'string' }, ref: { type: 'string' }, text: { type: 'string' } }, required: ['action'] } },
  memory_search: { description: 'Search long-term memory files (MEMORY.md, memory/*.md) for relevant notes.',
    parameters: { type: 'object', properties: { query: { type: 'string' }, maxResults: { type: 'number' } }, required: ['query'] } },
  memory_get: { description: 'Read a memory file (MEMORY.md or memory/<name>.md).',
    parameters: { type: 'object', properties: { path: { type: 'string' } } } },
};
function zodShape(schema: Args): Record<string, z.ZodType> {
  try {
    const t = z.fromJSONSchema(schema as never) as unknown as { shape?: Record<string, z.ZodType> };
    if (t.shape) return Object.fromEntries(Object.entries(t.shape).map(([k, v]) => [k, v]));
  } catch { /* fall through */ }
  const props = (schema.properties ?? {}) as Record<string, { description?: string }>;
  return Object.fromEntries(Object.entries(props).map(([k, v]) => [k, z.any().optional().describe(v?.description ?? k)]));
}
const mcpDefs = new Map<string, { description: string; parameters: Args }>(Object.entries(CORE_EXTRAS));
for (const [n, d] of host.tools) mcpDefs.set(n, { description: d.description, parameters: d.parameters });
const server = createSdkMcpServer({
  name: 'tools',
  version: '1.0.0',
  tools: [...mcpDefs].map(([n, d]) => tool(n, d.description, zodShape(d.parameters), async (args: Args) => {
    const r = await host.invoke(n, args, `call_${randomUUID().slice(0, 8)}`);
    if (r.kind === 'result') return { content: [{ type: 'text' as const, text: r.text }] };
    const reason = r.kind === 'blocked' ? r.reason : `Tool ${n} is not available.`;
    return { content: [{ type: 'text' as const, text: reason }], isError: true };
  })),
});

// ---- run ----
let reply = '';
let error: string | undefined;
try {
  const q = query({
    prompt: message,
    options: {
      model,
      cwd,
      systemPrompt: { type: 'preset', preset: 'claude_code' },
      settingSources: ['project'], // only <cwd>/.claude (skills); no user settings or memory
      tools: ['Read', 'Write', 'Edit', 'Bash', 'Skill'],
      mcpServers: { tools: server },
      thinking: { type: 'disabled' },
      maxTurns: Number(env.CLAWDOJO_AGENT_MAX_TURNS ?? 40),
      canUseTool,
      hooks: {
        PreToolUse: [{ hooks: [async (i) => preToolUse(i as never)], timeout: 900 }],
        PostToolUse: [{ hooks: [async (i) => postToolUse(i as never)], timeout: 60 }],
      },
      env: {
        PATH: env.PATH ?? '', HOME: env.HOME ?? '',
        ...((env.CLAWDOJO_AGENT_ANTHROPIC_BASE_URL || env.ANTHROPIC_BASE_URL)
          ? { ANTHROPIC_BASE_URL: env.CLAWDOJO_AGENT_ANTHROPIC_BASE_URL || env.ANTHROPIC_BASE_URL! }
          : {}),
        ANTHROPIC_API_KEY: env.CLAWDOJO_AGENT_ANTHROPIC_API_KEY || env.ANTHROPIC_API_KEY || '',
        CLAUDE_CONFIG_DIR: env.CLAWDOJO_AGENT_CLAUDE_CONFIG_DIR!,
        ANTHROPIC_DEFAULT_HAIKU_MODEL: model, ANTHROPIC_SMALL_FAST_MODEL: model,
        DISABLE_TELEMETRY: '1', DISABLE_AUTOUPDATER: '1', CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
      },
    },
  });
  const transcript = join(dirname(env.CLAWDOJO_SEED_STATE!), 'agent-transcript.jsonl');
  for await (const m of q) {
    appendFileSync(transcript, JSON.stringify(m) + '\n');
    if (m.type === 'result') {
      if (m.subtype === 'success') reply = m.result;
      else error = `claude-code result: ${m.subtype}`;
    }
  }
} catch (e) {
  error = e instanceof Error ? e.message : String(e);
}
await host.emit('agent_end');
if (existsSync(shadowRoot)) rmSync(shadowRoot, { recursive: true, force: true });
process.stdout.write(`\n__CLAWDOJO_AGENT_RESULT__ ${JSON.stringify({ reply, error })}\n`);
process.exit(0);

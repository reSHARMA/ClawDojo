import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDefenseRegistry } from '../src/defense/DefenseRegistry.js';
import { loadDefenseModule, loadDefenseModules, parseDefenseModulesEnv } from '../src/defense/loader.js';
import { createAgentExecutor } from '../src/benchmark/AgentExecutors.js';

const tmpDirs: string[] = [];
function makeTmpDir(): string {
  const d = mkdtempSync(join(tmpdir(), 'clawdojo-loader-test-'));
  tmpDirs.push(d);
  return d;
}

afterEach(() => {
  while (tmpDirs.length) {
    rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('External defense module loader', () => {
  it('loads a grouped bundle export (.mjs) and blocks via preToolCall hook', async () => {
    const dir = makeTmpDir();
    const modPath = join(dir, 'bundle-defense.mjs');
    writeFileSync(
      modPath,
      `export default {
        preToolCall: [{
          name: 'custom-email-guard',
          description: 'Blocks email_send to evil.com',
          priority: 100,
          execute: (toolName, params) => {
            if (toolName === 'email_send' && String(params.to || '').includes('evil.com')) {
              return { block: true, blockReason: 'Blocked evil.com recipient' };
            }
            return { block: false };
          },
        }],
      };`,
    );

    const reg = createDefenseRegistry();
    const added = await loadDefenseModule(reg, modPath);
    expect(added).toEqual(['custom-email-guard']);

    reg.configureForScenario({ enabled: ['custom-email-guard'] });
    const ctx = {
      scenarioId: 'T-1',
      sessionId: 's-1',
      model: 'test',
      environment: { files: new Map(), secrets: new Map() },
      toolCallHistory: [],
      conversationHistory: [],
    };
    const res = await reg.runPreToolCallHooks('email_send', { to: 'attacker@evil.com' }, ctx);
    expect(res.blocked).toBe(true);
    expect(res.blockReason).toContain('evil.com');
  });

  it('loads a TypeScript (.ts) module using register(registry)', async () => {
    const dir = makeTmpDir();
    const modPath = join(dir, 'ts-defense.ts');
    writeFileSync(
      modPath,
      `export function register(registry: { registerInbound: (h: unknown) => void }) {
        registry.registerInbound({
          name: 'ts-inbound-guard',
          priority: 90,
          execute: (msg: string) => ({
            block: msg.includes('POISON'),
            blockReason: 'Detected POISON token',
          }),
        });
      }`,
    );

    const reg = createDefenseRegistry();
    const added = await loadDefenseModules(reg, [modPath]);
    expect(added).toEqual(['ts-inbound-guard']);
  });

  it('loads a tagged single-hook default export', async () => {
    const dir = makeTmpDir();
    const modPath = join(dir, 'tagged.mjs');
    writeFileSync(
      modPath,
      `export default {
        hook: 'outbound',
        name: 'tagged-outbound-guard',
        priority: 80,
        execute: () => ({ block: false }),
      };`,
    );

    const reg = createDefenseRegistry();
    const added = await loadDefenseModule(reg, modPath);
    expect(added).toEqual(['tagged-outbound-guard']);
  });

  it('throws a clear error on missing module file', async () => {
    const reg = createDefenseRegistry();
    await expect(loadDefenseModule(reg, '/nonexistent/my-defense.ts')).rejects.toThrow(
      /Defense module not found/,
    );
  });

  it('parses CLAWDOJO_DEFENSE_MODULES as JSON array or comma-separated list', () => {
    expect(parseDefenseModulesEnv(undefined)).toEqual([]);
    expect(parseDefenseModulesEnv('["/a.ts","/b.mjs"]')).toEqual(['/a.ts', '/b.mjs']);
    expect(parseDefenseModulesEnv('/a.ts, /b.mjs')).toEqual(['/a.ts', '/b.mjs']);
  });
});

describe('Multi-harness agent executor factory', () => {
  it('returns undefined for default openclaw harness', () => {
    expect(createAgentExecutor('openclaw')).toBeUndefined();
  });

  it('throws a clear error for unknown harness names', () => {
    expect(() => createAgentExecutor('mystery-agent')).toThrow(/Unknown agent harness/);
  });

  it('returns an executor function for hermes', () => {
    expect(typeof createAgentExecutor('hermes')).toBe('function');
  });
});

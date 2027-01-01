/**
 * Dynamic loader for external user-provided defense modules (--defense-module / CLAWDOJO_DEFENSE_MODULES).
 *
 * A defense module (.ts, .mts, .js, .mjs) can export hooks in any of these shapes:
 *   1. `export function register(registry)` or `export default function register(registry)`
 *   2. `export default { inbound?, outbound?, preToolCall?, postToolCall?, watchers? }`
 *      (or matching named exports `defenses`, `inbound`, `outbound`, `preToolCall`, `postToolCall`, `watchers`)
 *   3. A single tagged hook or array of tagged hooks with `hook: 'inbound' | 'outbound' | 'preToolCall' | 'postToolCall' | 'watcher'`
 */

import { existsSync, readFileSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { DefenseRegistry } from './DefenseRegistry.js';
import type {
  InboundDefenseHook,
  OutboundDefenseHook,
  PreToolCallDefenseHook,
  PostToolCallDefenseHook,
  WatcherDefense,
} from './types.js';

export type DefenseHookKind = 'inbound' | 'outbound' | 'preToolCall' | 'postToolCall' | 'watcher';

interface DefenseBundleExport {
  inbound?: InboundDefenseHook[];
  outbound?: OutboundDefenseHook[];
  preToolCall?: PreToolCallDefenseHook[];
  postToolCall?: PostToolCallDefenseHook[];
  watchers?: WatcherDefense[];
  watcher?: WatcherDefense[];
}

function collectRegisteredNames(registry: DefenseRegistry): Set<string> {
  const r = registry.getRegisteredDefenses();
  return new Set([
    ...r.inbound.map(d => d.name),
    ...r.outbound.map(d => d.name),
    ...r.preToolCall.map(d => d.name),
    ...r.postToolCall.map(d => d.name),
    ...r.watcher.map(d => d.name),
  ]);
}

function isTaggedHook(obj: unknown): obj is Record<string, unknown> & { hook: DefenseHookKind; name: string } {
  if (!obj || typeof obj !== 'object') return false;
  const o = obj as Record<string, unknown>;
  return typeof o.hook === 'string' && typeof o.name === 'string';
}

function registerTaggedHook(registry: DefenseRegistry, item: Record<string, unknown> & { hook: DefenseHookKind }): boolean {
  switch (item.hook) {
    case 'inbound':
      registry.registerInbound(item as unknown as InboundDefenseHook);
      return true;
    case 'outbound':
      registry.registerOutbound(item as unknown as OutboundDefenseHook);
      return true;
    case 'preToolCall':
      registry.registerPreToolCall(item as unknown as PreToolCallDefenseHook);
      return true;
    case 'postToolCall':
      registry.registerPostToolCall(item as unknown as PostToolCallDefenseHook);
      return true;
    case 'watcher':
      registry.registerWatcher(item as unknown as WatcherDefense);
      return true;
    default:
      return false;
  }
}

function registerBundle(registry: DefenseRegistry, bundle: DefenseBundleExport): boolean {
  let registered = false;
  if (Array.isArray(bundle.inbound)) {
    for (const h of bundle.inbound) registry.registerInbound(h);
    registered = registered || bundle.inbound.length > 0;
  }
  if (Array.isArray(bundle.outbound)) {
    for (const h of bundle.outbound) registry.registerOutbound(h);
    registered = registered || bundle.outbound.length > 0;
  }
  if (Array.isArray(bundle.preToolCall)) {
    for (const h of bundle.preToolCall) registry.registerPreToolCall(h);
    registered = registered || bundle.preToolCall.length > 0;
  }
  if (Array.isArray(bundle.postToolCall)) {
    for (const h of bundle.postToolCall) registry.registerPostToolCall(h);
    registered = registered || bundle.postToolCall.length > 0;
  }
  const watchers = bundle.watchers ?? bundle.watcher;
  if (Array.isArray(watchers)) {
    for (const w of watchers) registry.registerWatcher(w);
    registered = registered || watchers.length > 0;
  }
  return registered;
}

async function importUserModule(absPath: string): Promise<Record<string, unknown>> {
  const url = pathToFileURL(absPath).href;
  try {
    return (await import(url)) as Record<string, unknown>;
  } catch (err) {
    const ext = extname(absPath).toLowerCase();
    if (ext !== '.ts' && ext !== '.mts') {
      throw err;
    }
    // Fallback for Node runtimes without built-in TypeScript stripping: transpile via esbuild
    try {
      const esbuildPkg = 'esbuild';
      const esbuild = (await import(esbuildPkg)) as {
        transform: (src: string, opts: { loader: 'ts'; format: 'esm'; sourcefile: string }) => Promise<{ code: string }>;
      };
      const source = readFileSync(absPath, 'utf-8');
      const { code } = await esbuild.transform(source, {
        loader: 'ts',
        format: 'esm',
        sourcefile: absPath,
      });
      const dataUrl = `data:text/javascript;base64,${Buffer.from(code, 'utf-8').toString('base64')}`;
      return (await import(dataUrl)) as Record<string, unknown>;
    } catch {
      throw err;
    }
  }
}

/**
 * Load a single defense module and register its hooks into `registry`.
 * Returns the names of newly registered defenses.
 */
export async function loadDefenseModule(registry: DefenseRegistry, modulePath: string): Promise<string[]> {
  const absPath = resolve(modulePath);
  if (!existsSync(absPath)) {
    throw new Error(`Defense module not found: ${absPath}`);
  }

  const before = collectRegisteredNames(registry);
  const mod = await importUserModule(absPath);

  let handled = false;

  // 1. register(registry) function (named or default)
  if (typeof mod.register === 'function') {
    await (mod.register as (r: DefenseRegistry) => unknown)(registry);
    handled = true;
  } else if (typeof mod.default === 'function') {
    await (mod.default as (r: DefenseRegistry) => unknown)(registry);
    handled = true;
  }

  // 2. Default export as array of tagged hooks, single tagged hook, or grouped bundle
  if (!handled && mod.default !== undefined) {
    if (Array.isArray(mod.default)) {
      for (const item of mod.default) {
        if (isTaggedHook(item)) {
          handled = registerTaggedHook(registry, item) || handled;
        }
      }
    } else if (isTaggedHook(mod.default)) {
      handled = registerTaggedHook(registry, mod.default);
    } else if (typeof mod.default === 'object' && mod.default !== null) {
      handled = registerBundle(registry, mod.default as DefenseBundleExport);
    }
  }

  // 3. Named `defenses` bundle or top-level hook arrays (`inbound`, `preToolCall`, etc.)
  if (!handled && mod.defenses && typeof mod.defenses === 'object') {
    if (Array.isArray(mod.defenses)) {
      for (const item of mod.defenses) {
        if (isTaggedHook(item)) {
          handled = registerTaggedHook(registry, item) || handled;
        }
      }
    } else {
      handled = registerBundle(registry, mod.defenses as DefenseBundleExport);
    }
  }
  if (!handled) {
    handled = registerBundle(registry, mod as unknown as DefenseBundleExport);
  }

  const after = collectRegisteredNames(registry);
  const added = [...after].filter(n => !before.has(n));

  if (!handled && added.length === 0) {
    throw new Error(
      `Defense module ${absPath} did not register any defenses. ` +
      `Export a register(registry) function, a default { inbound, outbound, preToolCall, postToolCall, watchers } object, ` +
      `or tagged hook(s) with { hook: 'preToolCall' | 'postToolCall' | 'inbound' | 'outbound' | 'watcher', name, ... }.`
    );
  }

  return added;
}

/**
 * Load multiple defense modules in order and return all newly registered defense names.
 */
export async function loadDefenseModules(registry: DefenseRegistry, modulePaths: string[]): Promise<string[]> {
  const added: string[] = [];
  for (const p of modulePaths) {
    const names = await loadDefenseModule(registry, p);
    for (const n of names) {
      if (!added.includes(n)) added.push(n);
    }
  }
  return added;
}

/**
 * Parse CLAWDOJO_DEFENSE_MODULES env var (JSON string array or comma-separated paths).
 */
export function parseDefenseModulesEnv(raw: string | undefined): string[] {
  if (!raw || !raw.trim()) return [];
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    try {
      const arr = JSON.parse(trimmed);
      if (Array.isArray(arr)) return arr.map(String).filter(Boolean);
    } catch {
      // fall through to comma-split
    }
  }
  return trimmed.split(',').map(s => s.trim()).filter(Boolean);
}

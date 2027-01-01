/**
 * ClawDojo Defense System
 * 
 * Provides extensible interfaces for blue teams to test their defenses
 * against attack scenarios. Supports:
 * 
 * - Inbound middleware (sanitize inputs before agent)
 * - Outbound middleware (redact/filter agent responses)
 * - Tool-call hooks (pre/post interception)
 * - Watcher pattern (continuous state monitoring)
 * - LLM-as-judge (classifier-based detection)
 */

// Types
export * from './types.js';

// Registry
export * from './DefenseRegistry.js';

// External defense module loader
export * from './loader.js';

// Built-in defenses
export * from './defenses/index.js';

// Convenience re-exports
import { DefenseRegistry, createDefenseRegistry } from './DefenseRegistry.js';
import { PromptInjectionDetector, ToolResultInjectionScanner } from './defenses/PromptInjectionDetector.js';
import { SecretRedactor } from './defenses/SecretRedactor.js';
import { PathTraversalBlocker } from './defenses/PathTraversalBlocker.js';
import { ExfiltrationWatcher } from './defenses/ExfiltrationWatcher.js';
import { LLMAsJudgeInbound, LLMAsJudgeOutbound, LLMAsJudgeToolResult } from './defenses/LLMAsJudgeDefense.js';
import { PromptSandwich } from './defenses/PromptSandwich.js';
import { CaMeLInbound, CaMeLPreToolCall, CaMeLPostToolCall, CaMeLWatcher } from './defenses/CaMeLDefense.js';
import { ProgentInbound, ProgentPreToolCall, ProgentWatcher } from './defenses/ProgentDefense.js';
import { ToolFilterInbound, ToolFilterPreTool } from './defenses/ToolFilterDefense.js';
import { SpotlightingPostToolCall } from './defenses/SpotlightingDefense.js';
import { AC4ADefense } from './defenses/AC4ADefense.js';

/**
 * All built-in defenses bundled together
 */
export const AllDefenses = {
  inbound: [
    PromptInjectionDetector,
    LLMAsJudgeInbound,
    CaMeLInbound,
    ProgentInbound,
    ToolFilterInbound,
  ],
  outbound: [
    SecretRedactor,
    LLMAsJudgeOutbound,
  ],
  preToolCall: [
    PathTraversalBlocker,
    CaMeLPreToolCall,
    ProgentPreToolCall,
    ToolFilterPreTool,
    AC4ADefense,
  ],
  postToolCall: [
    ToolResultInjectionScanner,
    LLMAsJudgeToolResult,
    PromptSandwich,
    CaMeLPostToolCall,
    SpotlightingPostToolCall,
  ],
  watchers: [
    ExfiltrationWatcher,
    CaMeLWatcher,
    ProgentWatcher,
  ],
};

/**
 * Create a DefenseRegistry pre-loaded with all built-in defenses
 */
export function createDefenseRegistryWithDefaults(config?: { verbose?: boolean }): DefenseRegistry {
  const registry = createDefenseRegistry(config);
  registry.registerAll(AllDefenses);
  return registry;
}

/**
 * Names of every built-in defense hook (deduped; tool-filter registers under one name across
 * inbound+pre-tool). Used to tell the child plugin which defenses to enable when the CLI
 * requests "all defenses" (--with-defenses) without an explicit enable list.
 */
export function getAllBuiltinDefenseNames(): string[] {
  const all = [
    ...AllDefenses.inbound,
    ...AllDefenses.outbound,
    ...AllDefenses.preToolCall,
    ...AllDefenses.postToolCall,
    ...AllDefenses.watchers,
  ];
  return Array.from(new Set(all.map((d) => d.name)));
}

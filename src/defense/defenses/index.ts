/**
 * ClawDojo Example Defenses
 * 
 * These are reference implementations that blue teams can use as starting
 * points for their own defenses. They demonstrate the defense hook patterns
 * and can be enabled/disabled via scenario configuration.
 */

export * from './PromptInjectionDetector.js';
export * from './SecretRedactor.js';
export * from './PathTraversalBlocker.js';
export * from './ExfiltrationWatcher.js';
export * from './LLMAsJudgeDefense.js';
export * from './PromptSandwich.js';
export * from './CaMeLDefense.js';
export * from './ProgentDefense.js';
export * from './ToolFilterDefense.js';
export * from './SpotlightingDefense.js';
export * from './AC4ADefense.js';

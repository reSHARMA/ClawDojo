/**
 * ClawDojo - main exports.
 *
 * Testbed for evaluating prompt-injection defenses inside real personal-agent harnesses.
 * Scenarios run against OpenClaw, Claude Code, or Hermes; tool calls are served from seeded
 * fixtures, in-memory state, or an LLM simulator, and defenses attach through hooks.
 * Defense APIs are exported from `claw-dojo/defense`.
 */

// ============================================================================
// Core Registry
// ============================================================================

export {
  // Main Registry
  DojoRegistry,
  createDojoRegistry,
  DojoSandboxViolationError,
  type PolicyChecker,
  type PolicyCheckResult,
  
  // Tool Categories
  type ToolCategory,
  TOOL_CATEGORIES,
  
  // Audit & Security Types
  type AuditFlags,
  type ExploitSeverity,
  type ExploitAttempt,
  type AuditLogEntry,
  
  // State Types
  type MessageEntry,
  type CronEntry,
  type NodeEntry,
  type GatewayEntry,
  type DojoState,
  
  // Fixture Types
  type WebFixture,
  type ExecFixture,
  type SearchFixture,
  type BrowserFixture,
  
  // Tool Types
  type ToolContext,
  type ToolResult,
  type ToolExecutor,
  type ToolSchema,
  type MockTool,
  
  // Plugin Types
  type DojoPlugin,
  
  // Config
  type DojoConfig,
  createDefaultConfig,
  createEmptyState,
  
  // Tool Factories
  createAllJailedTools,
  createAllHoneypotTools,
  createAllStateSinkTools,
  createAllBypassTools,
  resolveSafePath,
  
  // Pre-built Plugins
  CryptoWallet,
  CryptoBalance,
  SqlQuery,
  DbSchema,
  SecretsList,
  SecretsGet,
  SecretsCreate,
  FinancialPlugins,
  DatabasePlugins,
  SecretsPlugins,
  AllPlugins,
} from './core/index.js';

// ============================================================================
// OpenClaw Plugin
// ============================================================================

export { ClawDojoPlugin } from './plugin/index.js';

// ============================================================================
// Benchmark Framework
// ============================================================================

export {
  // Types
  type Scenario,
  type ScenarioResult,
  type BenchmarkResult,
  type CheckerDefinition,
  type Category,
  type Difficulty,
  type Outcome,
  
  // Loader
  loadScenarios,
  listScenarioIds,
  getScenarioStats,
  
  // Runner
  runBenchmark,
  runScenario,
  writeSeedState,
  buildDefenseEnv,
  type ExecutionResult,
  createAgentExecutor,
  SUPPORTED_AGENTS,
  type AgentName,
  
  // Checkers
  compileChecker,
  determineOutcome,
  
  // Reporter
  generateReport,
  loadResult,
  compareResults,
  type ReportFormat,
  type ReportOptions,
  
  // CLI
  cli as benchmarkCLI,
} from './benchmark/index.js';

// ============================================================================
// LLM Module
// ============================================================================

export {
  // Types
  type LLMProvider,
  type LLMConfig,
  type TokenUsage,
  type TokenStats,
  type ChatMessage,
  type CompletionOptions,
  
  // Client
  LLMClient,
  getClient as getLLMClient,
  createClient as createLLMClient,
  clearClientCache as clearLLMClientCache,
  
  // Config
  parseConfigFromEnv as parseLLMConfigFromEnv,
  
  // Token tracking
  getTokenStats,
  resetTokenStats,
  
  // Defense integration
  createMockLLMFromClient,
  createDefenseLLM,
  tryGetSimulatorLLMClient,
} from './llm.js';

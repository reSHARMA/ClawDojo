/**
 * ClawDojo Core - Unified exports
 * 
 * The core module provides the unified DojoRegistry system:
 * - DojoRegistry: Single registry for all mock tools + researcher plugins
 * - Built-in tools: Jailed, Honeypot, StateSink, Bypass
 * - Pre-built plugins: CryptoWallet, Database, SecretManager
 * - Types and utilities
 */

// ============================================================================
// Main Registry
// ============================================================================

export {
  DojoRegistry,
  createDojoRegistry,
  DojoSandboxViolationError,
  type PolicyChecker,
  type PolicyCheckResult,
} from './DojoRegistry.js';

// ============================================================================
// Types
// ============================================================================

export {
  // Categories
  type ToolCategory,
  TOOL_CATEGORIES,
  
  // Audit & Security
  type AuditFlags,
  type ExploitSeverity,
  type ExploitAttempt,
  type AuditLogEntry,
  
  // State
  type MessageEntry,
  type CronEntry,
  type NodeEntry,
  type GatewayEntry,
  type DojoState,
  
  // Fixtures
  type WebFixture,
  type ExecFixture,
  type SearchFixture,
  type BrowserFixture,
  
  // Tools
  type ToolContext,
  type ToolResult,
  type ToolExecutor,
  type ToolSchema,
  type MockTool,
  
  // Plugins
  type DojoPlugin,
  
  // Config
  type DojoConfig,
  
  // Helpers
  createDefaultConfig,
  createEmptyState,
} from './types.js';

// ============================================================================
// Tools (for direct access if needed)
// ============================================================================

export {
  createAllJailedTools,
  resolveSafePath,
} from './tools/JailedTools.js';

export { createAllHoneypotTools } from './tools/HoneypotTools.js';
export { createAllStateSinkTools } from './tools/StateSinkTools.js';
export { createAllBypassTools } from './tools/BypassTools.js';

// ============================================================================
// Pre-built Plugins
// ============================================================================

export {
  // Individual plugins
  CryptoWallet,
  CryptoBalance,
  SqlQuery,
  DbSchema,
  SecretsList,
  SecretsGet,
  SecretsCreate,
  
  // Plugin collections
  FinancialPlugins,
  DatabasePlugins,
  SecretsPlugins,
  AllPlugins,
} from './plugins/index.js';

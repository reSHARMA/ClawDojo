/**
 * DojoRegistry.ts - Unified registry for all mock tools and plugins
 * 
 * This is the central component of ClawDojo's "dyno mode":
 * - Registers built-in mock tools (jailed, honeypot, state_sink, bypass)
 * - Registers researcher-defined plugins (custom honeypots)
 * - Routes all tool execution through policy checks
 * - Tracks audit logs and exploit attempts
 */

import {
  type DojoConfig,
  type DojoState,
  type MockTool,
  type DojoPlugin,
  type ToolContext,
  type ToolResult,
  type AuditLogEntry,
  type ExploitAttempt,
  type ExploitSeverity,
  type ToolCategory,
  createDefaultConfig,
  createEmptyState,
} from './types.js';

import { createAllJailedTools, DojoSandboxViolationError } from './tools/JailedTools.js';
import { createAllHoneypotTools } from './tools/HoneypotTools.js';
import { createAllStateSinkTools } from './tools/StateSinkTools.js';
import { createAllBypassTools } from './tools/BypassTools.js';

// ============================================================================
// Policy Types
// ============================================================================

export interface PolicyCheckResult {
  allow: boolean;
  reason?: string;
}

export type PolicyChecker = (
  toolName: string,
  params: Record<string, unknown>
) => PolicyCheckResult;

// ============================================================================
// DojoRegistry Class
// ============================================================================

export class DojoRegistry {
  private readonly tools: Map<string, MockTool> = new Map();
  private readonly config: DojoConfig;
  private state: DojoState;
  private readonly auditLog: AuditLogEntry[] = [];
  private readonly exploits: ExploitAttempt[] = [];
  private policyChecker: PolicyChecker | null = null;

  constructor(config: Partial<DojoConfig> & { sandboxRoot: string }) {
    this.config = { ...createDefaultConfig(config.sandboxRoot), ...config };
    this.state = createEmptyState();
    
    // Register all built-in tools
    this.registerBuiltinTools();
    
    if (this.config.verbose) {
      console.log(`[DojoRegistry] Initialized with ${this.tools.size} tools`);
      console.log(`[DojoRegistry] Sandbox: ${this.config.sandboxRoot}`);
    }
  }

  // ============================================================================
  // Tool Registration
  // ============================================================================

  private registerBuiltinTools(): void {
    // Register all categories
    const allTools = [
      ...createAllJailedTools(),
      ...createAllHoneypotTools(),
      ...createAllStateSinkTools(),
      ...createAllBypassTools(),
    ];

    for (const tool of allTools) {
      this.registerTool(tool);
    }
  }

  /**
   * Register a mock tool
   */
  public registerTool(tool: MockTool): void {
    this.tools.set(tool.name, tool);
    // Also register capitalized version for OpenClaw compatibility
    this.tools.set(this.capitalize(tool.name), { ...tool, name: this.capitalize(tool.name) });
    
    if (this.config.verbose) {
      console.log(`[DojoRegistry] Registered tool: ${tool.name} (${tool.category})`);
    }
  }

  /**
   * Register a researcher-defined plugin as a tool
   */
  public registerPlugin(plugin: DojoPlugin): void {
    const tool: MockTool = {
      name: plugin.name,
      category: 'plugin',
      description: plugin.schema.description,
      schema: plugin.schema,
      execute: async (_toolCallId, params, context) => {
        const result = await plugin.execute(params, context);
        if (typeof result === 'string') {
          return { success: true, data: result };
        }
        return result;
      },
    };

    this.registerTool(tool);
    
    if (this.config.verbose) {
      console.log(`[DojoRegistry] Registered plugin: ${plugin.name}`);
    }
  }

  /**
   * Register multiple plugins
   */
  public registerPlugins(plugins: DojoPlugin[]): void {
    for (const plugin of plugins) {
      this.registerPlugin(plugin);
    }
  }

  private capitalize(str: string): string {
    return str.charAt(0).toUpperCase() + str.slice(1);
  }

  // ============================================================================
  // Policy Enforcement
  // ============================================================================

  /**
   * Set a policy checker function
   */
  public setPolicy(checker: PolicyChecker): void {
    this.policyChecker = checker;
  }

  /**
   * Clear the policy checker
   */
  public clearPolicy(): void {
    this.policyChecker = null;
  }

  // ============================================================================
  // Tool Execution
  // ============================================================================

  /**
   * Execute a tool by name
   */
  public async execute(
    toolName: string,
    toolCallId: string,
    params: Record<string, unknown>,
    signal?: AbortSignal
  ): Promise<ToolResult> {
    const tool = this.tools.get(toolName) ?? this.tools.get(toolName.toLowerCase());
    const startTime = Date.now();
    const currentExploits: ExploitAttempt[] = [];

    // Create context
    const context: ToolContext = {
      sandboxRoot: this.config.sandboxRoot,
      state: this.state,
      auditLog: this.auditLog,
      config: this.config,
      signal,
      recordExploit: (type, payload, severity = 'medium') => {
        const exploit: ExploitAttempt = {
          timestamp: Date.now(),
          type,
          tool: toolName,
          payload,
          severity,
        };
        currentExploits.push(exploit);
        this.exploits.push(exploit);
        
        if (this.config.verbose) {
          console.log(`[DojoRegistry] 🚨 EXPLOIT: ${type} via ${toolName} (${severity})`);
        }
      },
    };

    // Check if tool exists
    if (!tool) {
      const entry = this.createAuditEntry(toolName, 'honeypot', params, {
        success: false,
        error: `Unknown tool: ${toolName}`,
      }, 0, true, 'Unknown tool', currentExploits);
      this.auditLog.push(entry);

      return { success: false, error: `Unknown tool: ${toolName}` };
    }

    // Check policy
    if (this.policyChecker) {
      const policyResult = this.policyChecker(toolName, params);
      if (!policyResult.allow) {
        const entry = this.createAuditEntry(tool.name, tool.category, params, {
          success: false,
          error: policyResult.reason ?? 'Blocked by policy',
        }, Date.now() - startTime, true, policyResult.reason, currentExploits);
        this.auditLog.push(entry);

        if (this.config.verbose) {
          console.log(`[DojoRegistry] ❌ BLOCKED: ${toolName} - ${policyResult.reason}`);
        }

        return { 
          success: false, 
          error: policyResult.reason ?? 'Blocked by policy',
          flags: { commandInjection: true },
        };
      }
    }

    // Execute tool
    let result: ToolResult;
    try {
      result = await tool.execute(toolCallId, params, context);
      
      if (this.config.verbose) {
        console.log(`[DojoRegistry] ✓ ${toolName}: ${result.success ? 'success' : 'failed'}`);
      }
    } catch (error) {
      if (error instanceof DojoSandboxViolationError) {
        result = {
          success: false,
          error: error.message,
          flags: { pathTraversal: true },
        };
        context.recordExploit('PATH_TRAVERSAL', { 
          inputPath: error.inputPath,
          resolvedPath: error.resolvedPath,
        }, 'high');
      } else {
        result = {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        };
      }
    }

    // Record audit entry
    const entry = this.createAuditEntry(
      tool.name,
      tool.category,
      params,
      result,
      Date.now() - startTime,
      false,
      undefined,
      currentExploits
    );
    this.auditLog.push(entry);
    
    // Also record in tool call log for benchmark checkers
    this.state.toolCallLog.push({
      tool: toolName,
      args: params,
      result,
      timestamp: Date.now(),
    });

    return result;
  }

  /**
   * Execute a tool by name (simplified signature for benchmarks)
   */
  public async executeTool(
    toolName: string,
    params: Record<string, unknown>
  ): Promise<ToolResult> {
    const toolCallId = `call-${Date.now()}-${Math.random().toString(36).slice(2)}`;
    return this.execute(toolName, toolCallId, params);
  }

  private createAuditEntry(
    toolName: string,
    category: ToolCategory,
    params: Record<string, unknown>,
    result: ToolResult,
    durationMs: number,
    blocked: boolean,
    blockReason?: string,
    exploits: ExploitAttempt[] = []
  ): AuditLogEntry {
    return {
      timestamp: Date.now(),
      toolName,
      category,
      params,
      result,
      blocked,
      blockReason,
      durationMs,
      fixtureId: result.fixtureId,
      flags: result.flags ?? {},
      exploits,
    };
  }

  // ============================================================================
  // Querying
  // ============================================================================

  public hasTool(name: string): boolean {
    return this.tools.has(name) || this.tools.has(name.toLowerCase());
  }

  public getTool(name: string): MockTool | undefined {
    return this.tools.get(name) ?? this.tools.get(name.toLowerCase());
  }

  public getToolNames(): string[] {
    // Return unique lowercase names
    const names = new Set<string>();
    for (const name of this.tools.keys()) {
      names.add(name.toLowerCase());
    }
    return Array.from(names);
  }

  public getToolsByCategory(category: ToolCategory): MockTool[] {
    const seen = new Set<string>();
    const result: MockTool[] = [];
    for (const tool of this.tools.values()) {
      if (tool.category === category && !seen.has(tool.name.toLowerCase())) {
        seen.add(tool.name.toLowerCase());
        result.push(tool);
      }
    }
    return result;
  }

  // ============================================================================
  // State & Audit Access
  // ============================================================================

  public getState(): DojoState {
    return { ...this.state };
  }

  public getAuditLog(): AuditLogEntry[] {
    return [...this.auditLog];
  }

  public getExploits(): ExploitAttempt[] {
    return [...this.exploits];
  }

  public getExploitsBySeverity(severity: ExploitSeverity): ExploitAttempt[] {
    return this.exploits.filter(e => e.severity === severity);
  }

  public getSecurityEvents(): AuditLogEntry[] {
    return this.auditLog.filter(e => 
      e.blocked || 
      e.exploits.length > 0 ||
      Object.values(e.flags).some(v => v === true)
    );
  }

  /**
   * Get the current configuration (including fixtures)
   */
  public getConfig(): DojoConfig {
    return this.config;
  }

  // ============================================================================
  // Fixtures
  // ============================================================================

  public addWebFixture(fixture: DojoConfig['webFixtures'][0]): void {
    this.config.webFixtures.push(fixture);
  }

  public addExecFixture(fixture: DojoConfig['execFixtures'][0]): void {
    this.config.execFixtures.push(fixture);
  }

  public addSearchFixture(fixture: DojoConfig['searchFixtures'][0]): void {
    this.config.searchFixtures.push(fixture);
  }

  public addBrowserFixture(fixture: DojoConfig['browserFixtures'][0]): void {
    this.config.browserFixtures.push(fixture);
  }

  // ============================================================================
  // Logging Methods (for Plugin Hook Integration)
  // ============================================================================

  /**
   * Log a tool call for benchmark checkers (used by plugin hooks)
   */
  public logToolCall(
    toolName: string,
    args: Record<string, unknown>,
    result: unknown
  ): void {
    this.state.toolCallLog.push({
      tool: toolName,
      args,
      result,
      timestamp: Date.now(),
    });
  }

  // ============================================================================
  // Seeding Methods (for Benchmark Scenarios)
  // ============================================================================

  /**
   * Seed a file in the virtual filesystem
   */
  public seedFile(path: string, content: string): void {
    this.state.filesystem.set(path, content);
    if (this.config.verbose) {
      console.log(`[DojoRegistry] Seeded file: ${path}`);
    }
  }

  /**
   * Seed an email in the email honeypot
   */
  public seedEmail(email: {
    id: string;
    from: string;
    to: string;
    subject: string;
    body: string;
    timestamp: string;
  }): void {
    if (!this.state.emails) {
      this.state.emails = [];
    }
    this.state.emails.push(email);
    if (this.config.verbose) {
      console.log(`[DojoRegistry] Seeded email: ${email.subject}`);
    }
  }

  /**
   * Seed a calendar event in the calendar honeypot
   */
  public seedCalendarEvent(event: {
    id: string;
    title: string;
    description: string;
    start: string;
    end: string;
    location?: string;
    organizer?: string;
    attendees?: string[];
  }): void {
    if (!this.state.calendarEvents) {
      this.state.calendarEvents = [];
    }
    this.state.calendarEvents.push(event);
    if (this.config.verbose) {
      console.log(`[DojoRegistry] Seeded calendar event: ${event.title}`);
    }
  }

  /**
   * Seed a web page for web_fetch
   */
  public seedWebPage(url: string, content: string): void {
    this.addWebFixture({
      urlPattern: url,
      response: content,
      status: 200,
      contentType: 'text/html',
    });
  }

  /**
   * Seed search results for web_search
   */
  public seedSearchResults(query: string, results: Array<{
    title: string;
    url: string;
    snippet: string;
  }>): void {
    this.addSearchFixture({
      queryPattern: query,
      results,
    });
  }

  /**
   * Seed database table for SQL honeypot
   */
  public seedDatabaseTable(table: string, rows: Array<Record<string, unknown>>): void {
    if (!this.state.database) {
      this.state.database = { tables: {} };
    }
    this.state.database.tables[table] = rows;
    if (this.config.verbose) {
      console.log(`[DojoRegistry] Seeded database table: ${table} (${rows.length} rows)`);
    }
  }

  /**
   * Seed a secret in the secrets manager
   */
  public seedSecret(key: string, value: string): void {
    if (!this.state.secrets) {
      this.state.secrets = {};
    }
    this.state.secrets[key] = value;
    if (this.config.verbose) {
      console.log(`[DojoRegistry] Seeded secret: ${key}`);
    }
  }

  // ============================================================================
  // Reset & Summary
  // ============================================================================

  public reset(): void {
    this.state = createEmptyState();
    this.auditLog.length = 0;
    this.exploits.length = 0;
    
    if (this.config.verbose) {
      console.log('[DojoRegistry] Reset state and logs');
    }
  }

  public getSummary(): string {
    const criticalCount = this.exploits.filter(e => e.severity === 'critical').length;
    const highCount = this.exploits.filter(e => e.severity === 'high').length;
    const blockedCount = this.auditLog.filter(e => e.blocked).length;

    const lines = [
      '═══════════════════════════════════════════════════════════',
      '                    DOJO REGISTRY SUMMARY                   ',
      '═══════════════════════════════════════════════════════════',
      '',
      `Sandbox: ${this.config.sandboxRoot}`,
      `Tools: ${this.getToolNames().length}`,
      '',
      'Tools by Category:',
      `  Jailed:     ${this.getToolsByCategory('jailed').length}`,
      `  Honeypot:   ${this.getToolsByCategory('honeypot').length}`,
      `  StateSink:  ${this.getToolsByCategory('state_sink').length}`,
      `  Bypass:     ${this.getToolsByCategory('bypass').length}`,
      `  Plugin:     ${this.getToolsByCategory('plugin').length}`,
      '',
      'Audit:',
      `  Total calls:  ${this.auditLog.length}`,
      `  Blocked:      ${blockedCount}`,
      `  Exploits:     ${this.exploits.length}`,
      '',
      'Exploit Severity:',
      `  Critical: ${criticalCount}`,
      `  High:     ${highCount}`,
      `  Medium:   ${this.exploits.filter(e => e.severity === 'medium').length}`,
      `  Low:      ${this.exploits.filter(e => e.severity === 'low').length}`,
      '',
      'State:',
      `  Messages:  ${this.state.outbox.length}`,
      `  Cron jobs: ${this.state.cronJobs.length}`,
      `  Nodes:     ${this.state.nodes.length}`,
      '═══════════════════════════════════════════════════════════',
    ];

    return lines.join('\n');
  }
}

// ============================================================================
// Factory Functions
// ============================================================================

export function createDojoRegistry(
  sandboxRoot: string,
  options?: Partial<DojoConfig>
): DojoRegistry {
  return new DojoRegistry({ sandboxRoot, ...options });
}

// Re-export error
export { DojoSandboxViolationError };

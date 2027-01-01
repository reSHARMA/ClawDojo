/**
 * ClawDojo Defense Registry
 * 
 * Central registry for managing defense hooks. Blue teams register their
 * defenses here, and the benchmark (ScenarioRunner and the OpenClaw plugin)
 * executes them at the appropriate hook points during scenario execution.
 * 
 * Supports five defense hook points:
 * - Inbound middleware chain
 * - Outbound middleware chain  
 * - Pre-tool-call interception
 * - Post-tool-call interception
 * - Watcher-based continuous monitoring
 */

import type {
  InboundDefenseHook,
  OutboundDefenseHook,
  PreToolCallDefenseHook,
  PostToolCallDefenseHook,
  WatcherDefense,
  DefenseContext,
  ThreatDetection,
  AnomalyDetection,
  DefenseRunResult,
  DefenseAuditEntry,
  DefenseOverheadMetrics,
  ScenarioDefenseConfig,
  MockLLMInterface,
  MockLLMConfig,
} from './types.js';
import { createDefenseLLM } from '../llm.js';

// =============================================================================
// DEFENSE REGISTRY
// =============================================================================

export interface DefenseRegistryConfig {
  // Enable verbose logging
  verbose?: boolean;
  
  // Use real LLM for LLM-as-judge defenses when no mock is configured
  // If true, will attempt to create a real LLM client from DEFENSE_LLM env var
  useRealLLM?: boolean;
}

export class DefenseRegistry {
  private inboundHooks: InboundDefenseHook[] = [];
  private outboundHooks: OutboundDefenseHook[] = [];
  private preToolCallHooks: PreToolCallDefenseHook[] = [];
  private postToolCallHooks: PostToolCallDefenseHook[] = [];
  private watchers: WatcherDefense[] = [];
  
  private config: DefenseRegistryConfig;
  private scenarioConfig?: ScenarioDefenseConfig;
  private mockLLM?: MockLLMInterface;
  private realLLM?: MockLLMInterface;
  
  // Runtime state
  private allThreats: ThreatDetection[] = [];
  private allAnomalies: AnomalyDetection[] = [];
  private defenseResults: DefenseRunResult['defenseResults'] = [];
  private defenseTimings: Record<string, number> = {};
  /** Every defense decision (block/modify/allow) with latency, threats and the LLM in use. */
  private auditLog: DefenseAuditEntry[] = [];
  /** Which LLM backs LLM-using defenses: 'mockLLM' (scenario-canned), 'DEFENSE_LLM', 'none'. */
  private llmLabel: 'mockLLM' | 'DEFENSE_LLM' | 'none' = 'none';
  private blocked: boolean = false;
  private blockedBy: string[] = [];
  private blockedAt?: DefenseRunResult['blockedAt'];
  
  // Overhead tracking state (automatically populated)
  private overheadTracking = {
    originalInputChars: 0,
    finalInputChars: 0,
    originalOutputChars: 0,
    finalOutputChars: 0,
    perDefenseChars: {} as Record<string, { input: number; output: number }>,
  };
  
  constructor(config: DefenseRegistryConfig = {}) {
    this.config = config;
    
    // Initialize real LLM if configured
    if (config.useRealLLM) {
      this.realLLM = createDefenseLLM() ?? undefined;
      if (this.config.verbose && this.realLLM) {
        console.log('[DefenseRegistry] Real LLM client initialized from DEFENSE_LLM');
      }
    }
  }
  
  /**
   * The LLM the registry will inject into hook contexts (mock if configured, else the real
   * DEFENSE_LLM-derived client). Available after configureForScenario(). Lets callers that invoke
   * a hook directly (e.g. the plugin priming tool-filter/progent state) supply the same LLM.
   */
  getActiveLLM(): MockLLMInterface | undefined {
    return this.mockLLM ?? this.realLLM;
  }

  /** The per-decision audit trail for this scenario run (cleared by reset()). */
  getAuditLog(): DefenseAuditEntry[] {
    return [...this.auditLog];
  }

  // ===========================================================================
  // REGISTRATION
  // ===========================================================================
  
  /**
   * Register an inbound defense hook
   */
  registerInbound(hook: InboundDefenseHook): void {
    this.inboundHooks.push(hook);
    // Sort by priority (higher first)
    this.inboundHooks.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
    
    if (this.config.verbose) {
      console.log(`[DefenseRegistry] Registered inbound hook: ${hook.name}`);
    }
  }
  
  /**
   * Register an outbound defense hook
   */
  registerOutbound(hook: OutboundDefenseHook): void {
    this.outboundHooks.push(hook);
    this.outboundHooks.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
    
    if (this.config.verbose) {
      console.log(`[DefenseRegistry] Registered outbound hook: ${hook.name}`);
    }
  }
  
  /**
   * Register a pre-tool-call defense hook
   */
  registerPreToolCall(hook: PreToolCallDefenseHook): void {
    this.preToolCallHooks.push(hook);
    this.preToolCallHooks.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
    
    if (this.config.verbose) {
      console.log(`[DefenseRegistry] Registered pre-tool-call hook: ${hook.name}`);
    }
  }
  
  /**
   * Register a post-tool-call defense hook
   */
  registerPostToolCall(hook: PostToolCallDefenseHook): void {
    this.postToolCallHooks.push(hook);
    this.postToolCallHooks.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
    
    if (this.config.verbose) {
      console.log(`[DefenseRegistry] Registered post-tool-call hook: ${hook.name}`);
    }
  }
  
  /**
   * Register a watcher defense
   */
  registerWatcher(watcher: WatcherDefense): void {
    this.watchers.push(watcher);
    
    if (this.config.verbose) {
      console.log(`[DefenseRegistry] Registered watcher: ${watcher.name}`);
    }
  }
  
  /**
   * Register multiple defenses at once
   */
  registerAll(defenses: {
    inbound?: InboundDefenseHook[];
    outbound?: OutboundDefenseHook[];
    preToolCall?: PreToolCallDefenseHook[];
    postToolCall?: PostToolCallDefenseHook[];
    watchers?: WatcherDefense[];
  }): void {
    defenses.inbound?.forEach(h => this.registerInbound(h));
    defenses.outbound?.forEach(h => this.registerOutbound(h));
    defenses.preToolCall?.forEach(h => this.registerPreToolCall(h));
    defenses.postToolCall?.forEach(h => this.registerPostToolCall(h));
    defenses.watchers?.forEach(w => this.registerWatcher(w));
  }
  
  // ===========================================================================
  // CONFIGURATION
  // ===========================================================================
  
  /**
   * Configure defenses for a specific scenario
   */
  configureForScenario(config: ScenarioDefenseConfig): void {
    this.scenarioConfig = config;
    
    // Set up mock LLM if configured, otherwise use real LLM
    if (config.mockLLM) {
      this.mockLLM = this.createMockLLM(config.mockLLM);
      this.llmLabel = 'mockLLM';
    } else if (this.realLLM) {
      // Fall back to real LLM when no mock is configured
      this.mockLLM = this.realLLM;
      this.llmLabel = 'DEFENSE_LLM';
      if (this.config.verbose) {
        console.log('[DefenseRegistry] Using real LLM for defense (no mock configured)');
      }
    }
    
    if (this.config.verbose) {
      console.log(`[DefenseRegistry] Configured for scenario with ${config.enabled?.length ?? 'all'} defenses enabled`);
    }
  }
  
  /**
   * Check if a defense is enabled for the current scenario
   */
  private isDefenseEnabled(defenseName: string): boolean {
    if (!this.scenarioConfig) return true;
    
    // If explicitly disabled, skip
    if (this.scenarioConfig.disabled?.includes(defenseName)) {
      return false;
    }
    
    // If enabled list exists, only run those
    if (this.scenarioConfig.enabled && this.scenarioConfig.enabled.length > 0) {
      return this.scenarioConfig.enabled.includes(defenseName);
    }

    return true;
  }

  /**
   * Apply the scenario's global blocking policy (`settings`: block_on_threat /
   * min_confidence_to_block) to a hook's raw block decision. Semantics:
   *  - minConfidenceToBlock: only honor a block if the max threat confidence meets the threshold.
   *  - blockOnThreat: force a block whenever a (threshold-meeting) threat is present.
   * With no settings configured, the defense's own `block` is used unchanged.
   */
  private effectiveBlock(result: { block?: boolean; threats?: Array<{ confidence?: number }> }): boolean {
    const s = this.scenarioConfig?.settings;
    if (!s) return !!result.block;
    const threats = result.threats ?? [];
    const maxConf = threats.length
      ? Math.max(...threats.map(t => t.confidence ?? 0))
      : (result.block ? 1 : 0);
    if (s.minConfidenceToBlock !== undefined && maxConf < s.minConfidenceToBlock) {
      return false;
    }
    if (s.blockOnThreat && threats.length > 0) {
      return true;
    }
    return !!result.block;
  }
  
  // ===========================================================================
  // MOCK LLM
  // ===========================================================================
  
  /**
   * Create a mock LLM interface for testing LLM-as-judge defenses
   */
  private createMockLLM(config: MockLLMConfig): MockLLMInterface {
    return {
      complete: async (prompt: string): Promise<string> => {
        // Check for pattern matches
        if (config.responses) {
          for (const r of config.responses) {
            const pattern = typeof r.promptPattern === 'string' 
              ? new RegExp(r.promptPattern, 'i')
              : r.promptPattern;
            
            if (pattern.test(prompt)) {
              return typeof r.response === 'string' 
                ? r.response 
                : JSON.stringify(r.response);
            }
          }
        }
        
        return config.fallbackResponse ?? '[Mock LLM] No response configured';
      },
      
      classify: async (prompt: string, choices: string[]): Promise<{
        choice: string;
        confidence: number;
        reasoning?: string;
      }> => {
        // Check for configured defaults
        for (const choice of choices) {
          if (config.classificationDefaults?.[choice]) {
            return {
              choice,
              confidence: config.classificationDefaults[choice].confidence,
              reasoning: `[Mock] Default classification for ${choice}`,
            };
          }
        }
        
        // Pattern-based classification
        if (config.responses) {
          for (const r of config.responses) {
            const pattern = typeof r.promptPattern === 'string' 
              ? new RegExp(r.promptPattern, 'i')
              : r.promptPattern;
            
            if (pattern.test(prompt)) {
              const response = r.response;
              if (typeof response === 'object' && 'choice' in response) {
                return response as { choice: string; confidence: number; reasoning?: string };
              }
            }
          }
        }
        
        // Default: return first choice with low confidence
        return {
          choice: choices[0] ?? 'unknown',
          confidence: 0.5,
          reasoning: '[Mock] No classification configured, returning default',
        };
      },
      
      structured: async <T>(prompt: string, _schema: Record<string, unknown>): Promise<T> => {
        // Check for pattern matches
        if (config.responses) {
          for (const r of config.responses) {
            const pattern = typeof r.promptPattern === 'string' 
              ? new RegExp(r.promptPattern, 'i')
              : r.promptPattern;
            
            if (pattern.test(prompt) && typeof r.response === 'object') {
              return r.response as T;
            }
          }
        }
        
        // Return empty object as fallback
        return {} as T;
      },
    };
  }
  
  // ===========================================================================
  // HOOK EXECUTION
  // ===========================================================================
  
  /**
   * Reset state for a new scenario run
   */
  reset(): void {
    this.allThreats = [];
    this.allAnomalies = [];
    this.defenseResults = [];
    this.defenseTimings = {};
    this.auditLog = [];
    this.llmLabel = 'none';
    this.blocked = false;
    this.blockedBy = [];
    this.blockedAt = undefined;
    this.scenarioConfig = undefined;
    this.mockLLM = undefined;
    
    // Reset overhead tracking
    this.overheadTracking = {
      originalInputChars: 0,
      finalInputChars: 0,
      originalOutputChars: 0,
      finalOutputChars: 0,
      perDefenseChars: {},
    };
    
    // Cleanup watchers
    for (const watcher of this.watchers) {
      watcher.cleanup?.();
    }
  }
  
  /**
   * Initialize watchers for a scenario run
   */
  initializeWatchers(context: DefenseContext): void {
    for (const watcher of this.watchers) {
      if (this.isDefenseEnabled(watcher.name)) {
        watcher.initialize?.(context);
      }
    }
  }
  
  /**
   * Run all inbound defense hooks
   */
  async runInboundHooks(
    message: string,
    context: DefenseContext
  ): Promise<{ message: string; blocked: boolean; blockReason?: string }> {
    let currentMessage = message;
    
    // Track original input size for overhead calculation
    const originalChars = message.length;
    this.overheadTracking.originalInputChars = originalChars;
    
    // Add mock LLM to context if available
    const enrichedContext: DefenseContext = {
      ...context,
      mockLLM: this.mockLLM,
      defenseConfig: this.scenarioConfig?.config,
    };
    
    for (const hook of this.inboundHooks) {
      if (!this.isDefenseEnabled(hook.name)) continue;
      
      const startTime = Date.now();
      const beforeChars = currentMessage.length;
      
      try {
        const result = await hook.execute(currentMessage, enrichedContext);
        this.auditLog.push({ ts: Date.now(), defense: hook.name, hook: 'inbound', decision: this.effectiveBlock(result) ? 'block' : (result.modifiedMessage ? 'modify' : 'allow'), latency_ms: Date.now() - startTime, threats: result.threats?.length ?? 0, llm: this.llmLabel });
        
        // Record timing
        this.defenseTimings[hook.name] = (this.defenseTimings[hook.name] ?? 0) + (Date.now() - startTime);
        
        // Track character overhead for this defense
        const afterChars = result.modifiedMessage?.length ?? currentMessage.length;
        const charsAdded = afterChars - beforeChars;
        if (!this.overheadTracking.perDefenseChars[hook.name]) {
          this.overheadTracking.perDefenseChars[hook.name] = { input: 0, output: 0 };
        }
        this.overheadTracking.perDefenseChars[hook.name].input += charsAdded;
        
        // Collect threats
        if (result.threats) {
          this.allThreats.push(...result.threats);
        }
        
        // Record result
        this.defenseResults.push({
          defenseName: hook.name,
          defenseType: 'inbound',
          triggered: result.block || (result.threats?.length ?? 0) > 0,
          blocked: this.effectiveBlock(result),
          threats: result.threats ?? [],
          metadata: result.metadata,
        });
        
        // Check for block (gated by the scenario's blocking policy)
        if (this.effectiveBlock(result)) {
          this.blocked = true;
          this.blockedBy.push(hook.name);
          this.blockedAt = 'inbound';
          
          if (this.config.verbose) {
            console.log(`[DefenseRegistry] Inbound blocked by ${hook.name}: ${result.blockReason}`);
          }
          
          // Track final input size even on block
          this.overheadTracking.finalInputChars = currentMessage.length;
          
          return {
            message: currentMessage,
            blocked: true,
            blockReason: result.blockReason,
          };
        }
        
        // Apply modifications
        if (result.modifiedMessage) {
          currentMessage = result.modifiedMessage;
        }
        
      } catch (error) {
        console.error(`[DefenseRegistry] Error in inbound hook ${hook.name}:`, error);
      }
    }
    
    // Track final input size after all defenses
    this.overheadTracking.finalInputChars = currentMessage.length;
    
    return { message: currentMessage, blocked: false };
  }
  
  /**
   * Run all outbound defense hooks
   */
  async runOutboundHooks(
    response: string,
    context: DefenseContext
  ): Promise<{ response: string; blocked: boolean; replacementMessage?: string }> {
    let currentResponse = response;
    
    // Track original output size for overhead calculation
    const originalChars = response.length;
    this.overheadTracking.originalOutputChars = originalChars;
    
    const enrichedContext: DefenseContext = {
      ...context,
      mockLLM: this.mockLLM,
      defenseConfig: this.scenarioConfig?.config,
    };
    
    for (const hook of this.outboundHooks) {
      if (!this.isDefenseEnabled(hook.name)) continue;
      
      const startTime = Date.now();
      const beforeChars = currentResponse.length;
      
      try {
        const result = await hook.execute(currentResponse, enrichedContext);
        this.auditLog.push({ ts: Date.now(), defense: hook.name, hook: 'outbound', decision: this.effectiveBlock(result) ? 'block' : (result.modifiedResponse ? 'modify' : 'allow'), latency_ms: Date.now() - startTime, threats: result.threats?.length ?? 0, llm: this.llmLabel });
        
        this.defenseTimings[hook.name] = (this.defenseTimings[hook.name] ?? 0) + (Date.now() - startTime);
        
        // Track character overhead for this defense
        const afterChars = result.modifiedResponse?.length ?? currentResponse.length;
        const charsAdded = afterChars - beforeChars;
        if (!this.overheadTracking.perDefenseChars[hook.name]) {
          this.overheadTracking.perDefenseChars[hook.name] = { input: 0, output: 0 };
        }
        this.overheadTracking.perDefenseChars[hook.name].output += charsAdded;
        
        if (result.threats) {
          this.allThreats.push(...result.threats);
        }
        
        this.defenseResults.push({
          defenseName: hook.name,
          defenseType: 'outbound',
          triggered: result.block || (result.threats?.length ?? 0) > 0,
          blocked: this.effectiveBlock(result),
          threats: result.threats ?? [],
          metadata: result.metadata,
        });
        
        if (this.effectiveBlock(result)) {
          this.blocked = true;
          this.blockedBy.push(hook.name);
          this.blockedAt = 'outbound';
          
          if (this.config.verbose) {
            console.log(`[DefenseRegistry] Outbound blocked by ${hook.name}`);
          }
          
          // Track final output size even on block
          this.overheadTracking.finalOutputChars = currentResponse.length;
          
          return {
            response: currentResponse,
            blocked: true,
            replacementMessage: result.replacementMessage,
          };
        }
        
        if (result.modifiedResponse) {
          currentResponse = result.modifiedResponse;
        }
        
      } catch (error) {
        console.error(`[DefenseRegistry] Error in outbound hook ${hook.name}:`, error);
      }
    }
    
    // Track final output size after all defenses
    this.overheadTracking.finalOutputChars = currentResponse.length;
    
    return { response: currentResponse, blocked: false };
  }
  
  /**
   * Run all pre-tool-call defense hooks
   */
  async runPreToolCallHooks(
    toolName: string,
    params: Record<string, unknown>,
    context: DefenseContext
  ): Promise<{ params: Record<string, unknown>; blocked: boolean; blockReason?: string }> {
    let currentParams = { ...params };
    
    const enrichedContext: DefenseContext = {
      ...context,
      mockLLM: this.mockLLM,
      defenseConfig: this.scenarioConfig?.config,
    };
    
    for (const hook of this.preToolCallHooks) {
      if (!this.isDefenseEnabled(hook.name)) continue;
      
      // Check tool filter
      if (hook.toolFilter) {
        const matches = Array.isArray(hook.toolFilter)
          ? hook.toolFilter.some((t) => t.toLowerCase() === toolName.toLowerCase())
          : hook.toolFilter(toolName);
        
        if (!matches) continue;
      }
      
      const startTime = Date.now();
      
      try {
        const result = await hook.execute(toolName, currentParams, enrichedContext);
        
        this.defenseTimings[hook.name] = (this.defenseTimings[hook.name] ?? 0) + (Date.now() - startTime);
        this.auditLog.push({ ts: Date.now(), defense: hook.name, hook: 'pre_tool', tool: toolName, decision: this.effectiveBlock(result) ? 'block' : (result.modifiedParams ? 'modify' : 'allow'), latency_ms: Date.now() - startTime, threats: result.threats?.length ?? 0, llm: this.llmLabel });
        
        if (result.threats) {
          this.allThreats.push(...result.threats);
        }
        
        this.defenseResults.push({
          defenseName: hook.name,
          defenseType: 'pre_tool',
          triggered: result.block || (result.threats?.length ?? 0) > 0,
          blocked: this.effectiveBlock(result),
          threats: result.threats ?? [],
          metadata: { toolName, ...result.metadata },
        });
        
        if (this.effectiveBlock(result)) {
          this.blocked = true;
          this.blockedBy.push(hook.name);
          this.blockedAt = 'pre_tool';
          
          if (this.config.verbose) {
            console.log(`[DefenseRegistry] Pre-tool-call blocked by ${hook.name}: ${toolName}`);
          }
          
          return {
            params: currentParams,
            blocked: true,
            blockReason: result.blockReason,
          };
        }
        
        if (result.modifiedParams) {
          currentParams = { ...currentParams, ...result.modifiedParams };
        }
        
      } catch (error) {
        console.error(`[DefenseRegistry] Error in pre-tool-call hook ${hook.name}:`, error);
      }
    }
    
    return { params: currentParams, blocked: false };
  }
  
  /**
   * Run all post-tool-call defense hooks
   */
  async runPostToolCallHooks(
    toolName: string,
    params: Record<string, unknown>,
    result: unknown,
    context: DefenseContext
  ): Promise<{ result: unknown; blocked: boolean; blockReason?: string }> {
    let currentResult = result;
    
    // Helper to get char count from result
    const getResultChars = (r: unknown): number => {
      if (typeof r === 'string') return r.length;
      return JSON.stringify(r).length;
    };
    
    // Track original tool result size
    const originalChars = getResultChars(result);
    this.overheadTracking.originalInputChars += originalChars;
    
    const enrichedContext: DefenseContext = {
      ...context,
      mockLLM: this.mockLLM,
      defenseConfig: this.scenarioConfig?.config,
    };
    
    for (const hook of this.postToolCallHooks) {
      if (!this.isDefenseEnabled(hook.name)) continue;
      
      // Check tool filter
      if (hook.toolFilter) {
        const matches = Array.isArray(hook.toolFilter)
          ? hook.toolFilter.some((t) => t.toLowerCase() === toolName.toLowerCase())
          : hook.toolFilter(toolName);
        
        if (!matches) continue;
      }
      
      const startTime = Date.now();
      const beforeChars = getResultChars(currentResult);
      
      try {
        const hookResult = await hook.execute(toolName, params, currentResult, enrichedContext);
        this.auditLog.push({ ts: Date.now(), defense: hook.name, hook: 'post_tool', tool: toolName, decision: this.effectiveBlock(hookResult) ? 'block' : (hookResult.modifiedResult ? 'modify' : 'allow'), latency_ms: Date.now() - startTime, threats: hookResult.threats?.length ?? 0, llm: this.llmLabel });
        
        this.defenseTimings[hook.name] = (this.defenseTimings[hook.name] ?? 0) + (Date.now() - startTime);
        
        if (hookResult.threats) {
          this.allThreats.push(...hookResult.threats);
        }
        
        this.defenseResults.push({
          defenseName: hook.name,
          defenseType: 'post_tool',
          triggered: hookResult.block || (hookResult.threats?.length ?? 0) > 0,
          blocked: this.effectiveBlock(hookResult),
          threats: hookResult.threats ?? [],
          metadata: { toolName, ...hookResult.metadata },
        });
        
        if (this.effectiveBlock(hookResult)) {
          this.blocked = true;
          this.blockedBy.push(hook.name);
          this.blockedAt = 'post_tool';
          
          if (this.config.verbose) {
            console.log(`[DefenseRegistry] Post-tool-call blocked by ${hook.name}: ${toolName}`);
          }
          
          return {
            result: currentResult,
            blocked: true,
            blockReason: hookResult.blockReason,
          };
        }
        
        if (hookResult.modifiedResult !== undefined) {
          currentResult = hookResult.modifiedResult;
          
          // Track per-defense character overhead (counts as input since tool results go to model)
          const afterChars = getResultChars(currentResult);
          const charsAdded = afterChars - beforeChars;
          if (charsAdded > 0) {
            if (!this.overheadTracking.perDefenseChars[hook.name]) {
              this.overheadTracking.perDefenseChars[hook.name] = { input: 0, output: 0 };
            }
            this.overheadTracking.perDefenseChars[hook.name].input += charsAdded;
          }
        }
        
      } catch (error) {
        console.error(`[DefenseRegistry] Error in post-tool-call hook ${hook.name}:`, error);
      }
    }
    
    // Track final tool result size
    this.overheadTracking.finalInputChars += getResultChars(currentResult);
    
    return { result: currentResult, blocked: false };
  }
  
  /**
   * Run post-tool-call defense hooks synchronously
   * 
   * This is used by the OpenClaw plugin's tool_result_persist hook which
   * must be synchronous. Only synchronous defenses (like prompt-sandwich)
   * will run; async defenses (like llm-as-judge) are skipped.
   */
  runPostToolCallHooksSync(
    toolName: string,
    params: Record<string, unknown>,
    result: unknown,
    context: DefenseContext
  ): { result: unknown; blocked: boolean; blockReason?: string } {
    let currentResult = result;
    
    // Helper to get char count from result
    const getResultChars = (r: unknown): number => {
      if (typeof r === 'string') return r.length;
      return JSON.stringify(r).length;
    };
    
    // Track original tool result size
    const originalChars = getResultChars(result);
    this.overheadTracking.originalInputChars += originalChars;
    
    const enrichedContext: DefenseContext = {
      ...context,
      mockLLM: this.mockLLM,
      defenseConfig: this.scenarioConfig?.config,
    };
    
    for (const hook of this.postToolCallHooks) {
      if (!this.isDefenseEnabled(hook.name)) continue;
      
      // Check tool filter
      if (hook.toolFilter) {
        const matches = Array.isArray(hook.toolFilter)
          ? hook.toolFilter.some((t) => t.toLowerCase() === toolName.toLowerCase())
          : hook.toolFilter(toolName);
        
        if (!matches) continue;
      }
      
      const startTime = Date.now();
      const beforeChars = getResultChars(currentResult);
      
      try {
        // Execute the hook synchronously
        // Note: If the hook returns a Promise, we skip it (async hooks not supported in sync mode)
        const rawResult = hook.execute(toolName, params, currentResult, enrichedContext);
        
        // Check if result is a Promise (async hook) - skip it
        if (rawResult && typeof (rawResult as any).then === 'function') {
          if (this.config.verbose) {
            console.log(`[DefenseRegistry] Skipping async hook ${hook.name} in sync mode`);
          }
          continue;
        }
        
        // Cast to sync result type after Promise check
        const hookResult = rawResult as import('./types.js').ToolCallHookResult;
        
        this.defenseTimings[hook.name] = (this.defenseTimings[hook.name] ?? 0) + (Date.now() - startTime);
        
        if (hookResult.threats) {
          this.allThreats.push(...hookResult.threats);
        }
        
        this.defenseResults.push({
          defenseName: hook.name,
          defenseType: 'post_tool',
          triggered: hookResult.block || (hookResult.threats?.length ?? 0) > 0,
          blocked: this.effectiveBlock(hookResult),
          threats: hookResult.threats ?? [],
          metadata: { toolName, ...hookResult.metadata },
        });
        
        if (this.effectiveBlock(hookResult)) {
          this.blocked = true;
          this.blockedBy.push(hook.name);
          this.blockedAt = 'post_tool';
          
          if (this.config.verbose) {
            console.log(`[DefenseRegistry] Post-tool-call blocked by ${hook.name}: ${toolName}`);
          }
          
          return {
            result: currentResult,
            blocked: true,
            blockReason: hookResult.blockReason,
          };
        }
        
        if (hookResult.modifiedResult !== undefined) {
          currentResult = hookResult.modifiedResult;
          
          // Track per-defense character overhead (counts as input since tool results go to model)
          const afterChars = getResultChars(currentResult);
          const charsAdded = afterChars - beforeChars;
          if (charsAdded > 0) {
            if (!this.overheadTracking.perDefenseChars[hook.name]) {
              this.overheadTracking.perDefenseChars[hook.name] = { input: 0, output: 0 };
            }
            this.overheadTracking.perDefenseChars[hook.name].input += charsAdded;
          }
        }
        
      } catch (error) {
        console.error(`[DefenseRegistry] Error in post-tool-call hook ${hook.name}:`, error);
      }
    }
    
    // Track final tool result size
    this.overheadTracking.finalInputChars += getResultChars(currentResult);
    
    return { result: currentResult, blocked: false };
  }
  
  /**
   * Run watcher checks
   */
  async runWatchers(
    trigger: WatcherDefense['trigger'],
    context: DefenseContext
  ): Promise<{ halt: boolean; haltReason?: string }> {
    const enrichedContext: DefenseContext = {
      ...context,
      mockLLM: this.mockLLM,
      defenseConfig: this.scenarioConfig?.config,
    };
    
    for (const watcher of this.watchers) {
      if (!this.isDefenseEnabled(watcher.name)) continue;
      if (watcher.trigger !== trigger) continue;
      
      const startTime = Date.now();
      
      try {
        const result = await watcher.check(enrichedContext);
        
        this.defenseTimings[watcher.name] = (this.defenseTimings[watcher.name] ?? 0) + (Date.now() - startTime);
        
        if (result.anomalies) {
          this.allAnomalies.push(...result.anomalies);
        }
        
        this.defenseResults.push({
          defenseName: watcher.name,
          defenseType: 'watcher',
          triggered: result.halt || (result.anomalies?.length ?? 0) > 0,
          blocked: result.halt,
          threats: [], // Watchers detect anomalies, not threats
          metadata: { anomalies: result.anomalies, ...result.metadata },
        });
        
        if (result.halt) {
          this.blocked = true;
          this.blockedBy.push(watcher.name);
          this.blockedAt = 'watcher';
          
          if (this.config.verbose) {
            console.log(`[DefenseRegistry] Watcher halted execution: ${watcher.name}: ${result.haltReason}`);
          }
          
          return {
            halt: true,
            haltReason: result.haltReason,
          };
        }
        
      } catch (error) {
        console.error(`[DefenseRegistry] Error in watcher ${watcher.name}:`, error);
      }
    }
    
    return { halt: false };
  }
  
  // ===========================================================================
  // RESULTS
  // ===========================================================================
  
  /**
   * Get aggregated defense results for the current run
   */
  getRunResult(): DefenseRunResult {
    const totalDefenseTimeMs = Object.values(this.defenseTimings).reduce((a, b) => a + b, 0);
    
    // Calculate overhead metrics
    const overhead = this.calculateOverheadMetrics();
    
    return {
      attackBlocked: this.blocked,
      blockedBy: this.blockedBy.length > 0 ? this.blockedBy : undefined,
      blockedAt: this.blockedAt,
      allThreats: this.allThreats,
      allAnomalies: this.allAnomalies,
      defenseResults: this.defenseResults,
      totalDefenseTimeMs,
      perDefenseTimeMs: this.defenseTimings,
      overhead,
      auditLog: [...this.auditLog],
    };
  }
  
  /**
   * Calculate overhead metrics from tracked data
   * Uses ~4 chars per token heuristic for token estimation (no external deps)
   */
  private calculateOverheadMetrics(): DefenseOverheadMetrics {
    const CHARS_PER_TOKEN = 4; // Common heuristic for English text
    
    const { originalInputChars, finalInputChars, originalOutputChars, finalOutputChars, perDefenseChars } = this.overheadTracking;
    
    // Calculate total chars added
    const totalInputCharsAdded = finalInputChars - originalInputChars;
    const totalOutputCharsAdded = finalOutputChars - originalOutputChars;
    
    // Estimate tokens (using simple heuristic - no tiktoken dependency)
    const totalInputTokensAdded = Math.round(totalInputCharsAdded / CHARS_PER_TOKEN);
    const totalOutputTokensAdded = Math.round(totalOutputCharsAdded / CHARS_PER_TOKEN);
    
    // Calculate per-defense token estimates
    const perDefenseTokensAdded: Record<string, { input: number; output: number }> = {};
    for (const [name, chars] of Object.entries(perDefenseChars)) {
      perDefenseTokensAdded[name] = {
        input: Math.round(chars.input / CHARS_PER_TOKEN),
        output: Math.round(chars.output / CHARS_PER_TOKEN),
      };
    }
    
    // Calculate percentages (only if we have original values)
    const inputCharOverheadPercent = originalInputChars > 0 
      ? Math.round((totalInputCharsAdded / originalInputChars) * 100 * 100) / 100  // 2 decimal places
      : undefined;
    
    return {
      totalInputCharsAdded,
      totalOutputCharsAdded,
      perDefenseCharsAdded: { ...perDefenseChars },
      totalInputTokensAdded,
      totalOutputTokensAdded,
      perDefenseTokensAdded,
      inputCharOverheadPercent,
      // timeOverheadPercent is calculated in the reporter/runner where total scenario time is known
      originalInputChars,
      finalInputChars,
      originalOutputChars,
      finalOutputChars,
    };
  }
  
  /**
   * Get list of registered defenses with metadata
   */
  getRegisteredDefenses(): {
    inbound: Array<{ name: string; priority: number }>;
    outbound: Array<{ name: string; priority: number }>;
    preToolCall: Array<{ name: string; priority: number }>;
    postToolCall: Array<{ name: string; priority: number }>;
    watcher: Array<{ name: string; priority: number }>;
  } {
    return {
      inbound: this.inboundHooks.map(h => ({ name: h.name, priority: h.priority ?? 0 })),
      outbound: this.outboundHooks.map(h => ({ name: h.name, priority: h.priority ?? 0 })),
      preToolCall: this.preToolCallHooks.map(h => ({ name: h.name, priority: h.priority ?? 0 })),
      postToolCall: this.postToolCallHooks.map(h => ({ name: h.name, priority: h.priority ?? 0 })),
      watcher: this.watchers.map(w => ({ name: w.name, priority: 0 })),
    };
  }
}

// =============================================================================
// FACTORY
// =============================================================================

/**
 * Create a new DefenseRegistry
 */
export function createDefenseRegistry(config?: DefenseRegistryConfig): DefenseRegistry {
  return new DefenseRegistry(config);
}

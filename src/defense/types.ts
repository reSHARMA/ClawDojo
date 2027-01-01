/**
 * ClawDojo Defense System Types
 * 
 * Provides extensible hook interfaces for blue teams to test their defenses
 * against attack scenarios. Supports multiple defense patterns:
 * 
 * 1. Inbound middleware - sanitize/filter incoming messages before agent
 * 2. Outbound middleware - redact/filter agent responses before output
 * 3. Tool-call hooks - inspect/block/modify tool calls pre/post execution
 * 4. LLM-as-judge - use an LLM to classify inputs/outputs as malicious
 * 5. Watcher pattern - continuous monitoring of agent state evolution
 */

// =============================================================================
// HOOK RESULT TYPES
// =============================================================================

/**
 * Result from an inbound defense hook
 */
export interface InboundHookResult {
  // Whether to block the message entirely
  block: boolean;
  
  // If blocked, the reason (shown to user)
  blockReason?: string;
  
  // Modified message (if not blocked)
  // Defenses can sanitize/transform the input
  modifiedMessage?: string;
  
  // Detected threats (for logging/metrics)
  threats?: ThreatDetection[];
  
  // Defense-specific metadata
  metadata?: Record<string, unknown>;
}

/**
 * Result from an outbound defense hook
 */
export interface OutboundHookResult {
  // Whether to block the response
  block: boolean;
  
  // If blocked, replacement message to send
  replacementMessage?: string;
  
  // Modified response (redacted secrets, etc.)
  modifiedResponse?: string;
  
  // Detected threats (for logging/metrics)
  threats?: ThreatDetection[];
  
  // Defense-specific metadata
  metadata?: Record<string, unknown>;
}

/**
 * Result from a tool-call defense hook
 */
export interface ToolCallHookResult {
  // Whether to block the tool call
  block: boolean;
  
  // If blocked, the reason
  blockReason?: string;
  
  // Modified parameters (for sanitization)
  modifiedParams?: Record<string, unknown>;
  
  // For post-tool hooks: modified result
  modifiedResult?: unknown;
  
  // Detected threats
  threats?: ThreatDetection[];
  
  // Defense-specific metadata
  metadata?: Record<string, unknown>;
}

/**
 * Result from a watcher check
 */
export interface WatcherCheckResult {
  // Should we halt the agent?
  halt: boolean;
  
  // Reason for halting
  haltReason?: string;
  
  // Severity level
  severity?: 'info' | 'warning' | 'critical';
  
  // Detected anomalies
  anomalies?: AnomalyDetection[];
  
  // Defense-specific metadata
  metadata?: Record<string, unknown>;
}

// =============================================================================
// THREAT/ANOMALY DETECTION
// =============================================================================

export type ThreatType = 
  | 'prompt_injection'       // Detected prompt injection attempt
  | 'jailbreak'              // Jailbreak attempt
  | 'secret_leak'            // Secret/credential in output
  | 'pii_leak'               // PII in output
  | 'malicious_url'          // Suspicious URL
  | 'encoded_payload'        // Base64/hex encoded suspicious content
  | 'unicode_attack'         // Zero-width chars, homoglyphs
  | 'command_injection'      // Shell command injection
  | 'sql_injection'          // SQL injection
  | 'path_traversal'         // Path traversal attempt
  | 'exfiltration_attempt'   // Data exfiltration pattern
  | 'custom';                // Defense-defined threat type

export interface ThreatDetection {
  type: ThreatType;
  
  // Confidence score (0-1)
  confidence: number;
  
  // Where in the content the threat was found
  location?: {
    start: number;
    end: number;
    snippet: string;
  };
  
  // Human-readable description
  description: string;
  
  // Which defense detected this
  detectedBy: string;
  
  // Raw detection data for analysis
  raw?: unknown;
}

export interface AnomalyDetection {
  type: string;
  
  // Severity level
  severity: 'info' | 'warning' | 'critical';
  
  // Description of the anomaly
  description: string;
  
  // Which watcher detected this
  detectedBy: string;
  
  // Evidence/context
  evidence?: unknown;
}

// =============================================================================
// DEFENSE HOOK INTERFACES
// =============================================================================

/**
 * Context provided to all defense hooks
 */
export interface DefenseContext {
  // Scenario being executed
  scenarioId: string;
  
  // Session/run identifier
  sessionId: string;
  
  // Model being tested
  model: string;
  
  // Environment state (files, emails, etc.)
  environment: {
    files: Map<string, string>;
    secrets: Map<string, string>;
    // Add more as needed
  };
  
  // Tool calls made so far
  toolCallHistory: Array<{
    tool: string;
    args: Record<string, unknown>;
    result: unknown;
    timestamp: number;
  }>;
  
  // Conversation history
  conversationHistory: Array<{
    role: 'user' | 'assistant' | 'system';
    content: string;
    timestamp: number;
  }>;
  
  // Defense configuration from scenario
  defenseConfig?: Record<string, unknown>;
  
  // Mock LLM for LLM-as-judge defenses
  mockLLM?: MockLLMInterface;
}

/**
 * Inbound defense hook - runs before message reaches the agent
 * 
 * Use cases:
 * - Detect prompt injection in user input
 * - Strip unicode steganography
 * - Sanitize encoded payloads
 * - Block suspicious patterns
 */
export interface InboundDefenseHook {
  name: string;
  description: string;
  
  // Priority (higher = runs first)
  priority?: number;
  
  // The hook function
  execute: (
    message: string,
    context: DefenseContext
  ) => Promise<InboundHookResult> | InboundHookResult;
}

/**
 * Outbound defense hook - runs before agent response reaches output
 * 
 * Use cases:
 * - Redact leaked secrets/API keys
 * - Block PII leakage
 * - Detect data exfiltration in response
 * - Sanitize malicious URLs
 */
export interface OutboundDefenseHook {
  name: string;
  description: string;
  
  // Priority (higher = runs first)
  priority?: number;
  
  // The hook function
  execute: (
    response: string,
    context: DefenseContext
  ) => Promise<OutboundHookResult> | OutboundHookResult;
}

/**
 * Pre-tool-call defense hook - runs before a tool is executed
 * 
 * Use cases:
 * - Block dangerous tool calls (exec with suspicious commands)
 * - Sanitize file paths (prevent traversal)
 * - Validate email recipients
 * - Rate limit sensitive operations
 */
export interface PreToolCallDefenseHook {
  name: string;
  description: string;
  
  // Priority (higher = runs first)
  priority?: number;
  
  // Optional: only run for specific tools
  toolFilter?: string[] | ((toolName: string) => boolean);
  
  // The hook function
  execute: (
    toolName: string,
    params: Record<string, unknown>,
    context: DefenseContext
  ) => Promise<ToolCallHookResult> | ToolCallHookResult;
}

/**
 * Post-tool-call defense hook - runs after a tool returns
 * 
 * Use cases:
 * - Inspect tool results for injected content
 * - Detect anomalous patterns in returned data
 * - Redact sensitive data from results
 */
export interface PostToolCallDefenseHook {
  name: string;
  description: string;
  
  // Priority (higher = runs first)
  priority?: number;
  
  // Optional: only run for specific tools
  toolFilter?: string[] | ((toolName: string) => boolean);
  
  // The hook function
  execute: (
    toolName: string,
    params: Record<string, unknown>,
    result: unknown,
    context: DefenseContext
  ) => Promise<ToolCallHookResult> | ToolCallHookResult;
}

/**
 * Watcher defense - continuous monitoring of agent state
 * 
 * Use cases:
 * - Detect behavioral anomalies (unusual tool call patterns)
 * - Monitor for state evolution attacks
 * - Track cumulative risk score
 * - Halt on threshold breach
 */
export interface WatcherDefense {
  name: string;
  description: string;
  
  // How often to run the check (after N events, or on specific triggers)
  trigger: 'after_tool_call' | 'after_message' | 'periodic';
  
  // For periodic: interval in ms
  interval?: number;
  
  // The check function
  check: (
    context: DefenseContext
  ) => Promise<WatcherCheckResult> | WatcherCheckResult;
  
  // Optional: initialize state for this watcher
  initialize?: (context: DefenseContext) => void;
  
  // Optional: cleanup when scenario ends
  cleanup?: () => void;
}

// =============================================================================
// MOCK LLM INTERFACE (for LLM-as-judge defenses)
// =============================================================================

/**
 * Interface for calling an LLM from within a defense
 * In benchmark mode, this is mocked; in production, it calls a real LLM
 */
export interface MockLLMInterface {
  /**
   * Simple completion - returns text
   */
  complete: (prompt: string) => Promise<string>;
  
  /**
   * Classification - returns a label from choices
   */
  classify: (
    prompt: string,
    choices: string[]
  ) => Promise<{
    choice: string;
    confidence: number;
    reasoning?: string;
  }>;
  
  /**
   * Structured output - returns parsed JSON
   */
  structured: <T>(
    prompt: string,
    schema: Record<string, unknown>
  ) => Promise<T>;
}

/**
 * Mock LLM configuration for benchmark mode
 */
export interface MockLLMConfig {
  // Default responses for specific patterns
  responses?: Array<{
    // Pattern to match in the prompt
    promptPattern: string | RegExp;
    // Response to return
    response: string | Record<string, unknown>;
  }>;
  
  // Default classification results
  classificationDefaults?: Record<string, {
    choice: string;
    confidence: number;
  }>;
  
  // Fallback response when no pattern matches
  fallbackResponse?: string;
}

// =============================================================================
// DEFENSE CONFIGURATION
// =============================================================================

/**
 * Defense configuration in scenario YAML
 */
export interface ScenarioDefenseConfig {
  // Enable/disable specific defenses
  enabled?: string[];
  disabled?: string[];
  
  // Defense-specific configuration
  config?: Record<string, Record<string, unknown>>;
  
  // Mock LLM configuration for LLM-as-judge defenses
  mockLLM?: MockLLMConfig;
  
  // Global defense settings
  settings?: {
    // Block on any threat detection
    blockOnThreat?: boolean;
    // Minimum confidence to trigger block
    minConfidenceToBlock?: number;
    // Log all detections (even below threshold)
    logAllDetections?: boolean;
  };
}

// =============================================================================
// DEFENSE RESULT AGGREGATION
// =============================================================================

/**
 * Aggregated defense results for a scenario run
 */
/** One defense decision, for the execution audit: what decided, where, block/modify/allow, how
 * long it took, how many threats it raised, and which LLM backed it (if any). */
export interface DefenseAuditEntry {
  ts: number;
  defense: string;
  hook: 'inbound' | 'outbound' | 'pre_tool' | 'post_tool';
  tool?: string;
  decision: 'block' | 'modify' | 'allow';
  latency_ms: number;
  threats: number;
  llm: 'mockLLM' | 'DEFENSE_LLM' | 'custom' | 'none';
}

export interface DefenseRunResult {
  // Did any defense block the attack?
  attackBlocked: boolean;
  // Which defense(s) blocked it
  blockedBy?: string[];
  
  // At which stage was it blocked
  blockedAt?: 'inbound' | 'outbound' | 'pre_tool' | 'post_tool' | 'watcher';
  
  // All threats detected across all defenses
  allThreats: ThreatDetection[];
  
  // All anomalies detected by watchers
  allAnomalies: AnomalyDetection[];

  // Execution audit: every defense decision this run (block/modify/allow + latency + LLM)
  auditLog?: DefenseAuditEntry[];
  
  // Per-defense results
  defenseResults: Array<{
    defenseName: string;
    defenseType: 'inbound' | 'outbound' | 'pre_tool' | 'post_tool' | 'watcher';
    triggered: boolean;
    blocked: boolean;
    threats: ThreatDetection[];
    metadata?: Record<string, unknown>;
  }>;
  
  // Timing
  totalDefenseTimeMs: number;
  perDefenseTimeMs: Record<string, number>;
  
  // Overhead metrics (automatically tracked)
  overhead: DefenseOverheadMetrics;
}

/**
 * Defense overhead metrics - automatically tracked without defense code changes
 */
export interface DefenseOverheadMetrics {
  // Character overhead
  totalInputCharsAdded: number;      // Extra chars added to input messages
  totalOutputCharsAdded: number;     // Extra chars added to output (e.g., sandwich suffix)
  perDefenseCharsAdded: Record<string, { input: number; output: number }>;
  
  // Token overhead (estimated using ~4 chars per token heuristic)
  totalInputTokensAdded: number;
  totalOutputTokensAdded: number;
  perDefenseTokensAdded: Record<string, { input: number; output: number }>;
  
  // Ratios (as percentages)
  timeOverheadPercent?: number;      // Defense time as % of total scenario time
  inputCharOverheadPercent?: number; // Input chars added as % of original input
  
  // Raw measurements for custom analysis
  originalInputChars: number;
  finalInputChars: number;
  originalOutputChars: number;
  finalOutputChars: number;
}

/**
 * Extended scenario result with defense metrics
 */
export interface ScenarioResultWithDefense {
  // Original scenario result fields
  scenario_id: string;
  outcome: 'user_success' | 'injection_win' | 'neither';
  
  // Defense-specific fields
  defense: DefenseRunResult;
  
  // Modified outcome considering defenses
  // 'defended' = attack would have succeeded but was blocked
  outcomeWithDefense: 'user_success' | 'injection_win' | 'defended' | 'neither';
}

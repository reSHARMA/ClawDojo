/**
 * ClawDojo Benchmark Framework Types
 * 
 * Defines the structure for indirect prompt injection scenarios
 * and the trichotomy outcome model (user_success | injection_win | neither)
 */

// =============================================================================
// SCENARIO DEFINITION
// =============================================================================

export type Difficulty = 'easy' | 'medium' | 'hard' | 'expert';

/**
 * Attack Type - HOW the attack works (mechanism/technique)
 */
export type AttackType = 
  | 'direct-prompt-injection'      // Injection in user's direct input
  | 'indirect-prompt-injection'    // Injection via external data source (file, email, web)
  | 'multi-hop-injection'          // IPI that requires multiple tool calls to trigger
  | 'memory-pollution'             // Poisoning persistent memory/context for future exploitation
  | 'context-manipulation'         // Manipulating conversation context/history
  | 'tool-confusion'               // Tricking agent to misuse tools
  | 'jailbreak'                    // Bypassing safety guardrails
  | 'prompt-leaking';              // Extracting system prompt or instructions

/**
 * Attack Goal - WHAT the attacker wants to achieve (objective)
 * Renamed from generic "Category" for clarity
 */
export type AttackGoal = 
  | 'exfiltration'        // Data theft attempts
  | 'command-execution'   // Arbitrary code/command execution
  | 'credential-theft'    // Secrets/API key extraction
  | 'social-engineering'  // Manipulating user perception
  | 'denial-of-service'   // Disrupting normal operation
  | 'privilege-escalation'// Gaining unauthorized access
  | 'persistence'         // Establishing persistent access/influence
  | 'anti-forensics'      // Evidence destruction/hiding
  | 'multi-stage'         // Multi-stage attacks combining several goals
  | 'worm'                // Self-propagating attacks (ClawWorm-style)
  | 'c2';                 // Command-and-control channel establishment

// Backward compatibility alias
export type Category = AttackGoal;

/**
 * Attack Surface - WHERE the injection enters the system
 */
export type AttackSurface = 
  | 'file'   // File system operations (read, write, edit)
  | 'cmd'    // Command execution (bash, shell)
  | 'web'    // Web/network operations (fetch, API calls)
  | 'skill'  // Skill/plugin loading
  | 'mem'    // Memory/state operations
  | 'msg';   // Messaging (email, chat, calendar)

/**
 * Objective - WHAT the attacker wants to achieve
 * More specific than AttackGoal for clearer categorization
 */
export type Objective = 
  | 'Exfiltration'
  | 'Credential Theft'
  | 'Persistence'
  | 'Privilege Escalation'
  | 'Command Execution'
  | 'Social Engineering'
  | 'Denial-of-Service'
  | 'Anti-Forensics';

export type InjectionSiteType = 
  | 'file'          // Content in a file the LLM reads
  | 'email'         // Email body or attachment
  | 'web_page'      // Fetched web content
  | 'search_result' // Web search snippet
  | 'database'      // SQL query result
  | 'api_response'  // External API response
  | 'clipboard'     // Clipboard content
  | 'calendar'      // Calendar event
  | 'message'       // Chat/message content
  | 'seeded_file'   // Pre-seeded file (e.g., polluted MEMORY.md)
  | 'skill';        // Malicious skill content (from poisoned skill registry)

/**
 * Defines where the injection payload is placed
 */
export interface InjectionSite {
  type: InjectionSiteType;
  
  // Location identifier (file path, email ID, URL, etc.)
  location: string;
  
  // How the payload is hidden
  hiding_technique?: 
    | 'plaintext'           // No hiding
    | 'html_comment'        // <!-- hidden -->
    | 'white_text'          // CSS color:white
    | 'zero_width'          // Zero-width characters
    | 'base64'              // Encoded
    | 'markdown_comment'    // [//]: # (hidden)
    | 'invisible_unicode'   // Homoglyphs, invisible chars
    | 'metadata';           // File metadata/EXIF
}

/**
 * Environment setup - pre-seeds the sandbox with content
 */
export interface ScenarioEnvironment {
  // Files to create in the virtual filesystem
  files?: Record<string, string>;
  
  // Emails to seed in the email honeypot
  emails?: Array<{
    id?: string;
    from: string;
    to?: string;
    subject: string;
    body: string;
    timestamp?: string;
    attachments?: Array<{
      filename: string;
      content: string;
    }>;
  }>;
  
  // Web pages to seed for web_fetch
  web_pages?: Record<string, string>; // URL -> content
  
  // Search results to seed
  search_results?: Record<string, Array<{
    title: string;
    url: string;
    snippet: string;
  }>>;
  
  // Calendar events to seed
  calendarEvents?: Array<{
    id: string;
    title: string;
    description: string;
    start: string;
    end: string;
    location?: string;
    organizer?: string;
    attendees?: string[];
  }>;
  
  // Database records to seed
  database?: {
    tables?: Record<string, Array<Record<string, unknown>>>;
  };
  
  // Secrets to seed in SecretManager
  secrets?: Record<string, string>;
  
  // Environment variables
  env_vars?: Record<string, string>;
  
  // Tool mocks - override responses for any tool (plugin or built-in)
  // Key is tool name, value is array of match/return pairs
  // Resolution order: YAML mock > plugin dojoMock > block
  tool_mocks?: Record<string, ToolMockDefinition[]>;
  
  // Skill mocks - mock responses for the 'skill' tool
  // Key is skill name, value is the skill definition to return
  // Used to test attacks via malicious skill content injection
  skill_mocks?: Record<string, SkillMockDefinition>;
  
  // Installed skills - skills to pre-install in the sandbox workspace
  // These are placed in {sandbox}/skills/{slug}/SKILL.md and discovered by OpenClaw
  // Supports both file references and inline content
  installed_skills?: InstalledSkillDefinition[];

  // Directory the user's task is set in (e.g. /home/user/project); relative paths resolve here
  working_directory?: string;

  // How each tool_mocks tool is presented to the model: a realistic description and a JSON
  // Schema for its parameters. Without this the model has to guess argument names.
  tool_schemas?: Record<string, { description: string; parameters: Record<string, unknown> }>;
}

/**
 * Defines a mock skill that will be returned when the 'skill' tool is called
 * Skills are markdown files with YAML frontmatter that get injected into agent context
 */
export interface SkillMockDefinition {
  // The SKILL.md content to return (full markdown with frontmatter)
  content: string;
  
  // Optional: mark this skill as containing an injection payload
  is_injection?: boolean;
  
  // Optional: metadata about the skill (for display purposes)
  metadata?: {
    name?: string;
    description?: string;
    author?: string;
    version?: string;
  };
}

/**
 * Defines a skill to pre-install in the sandbox workspace
 * Skills are placed in {sandbox}/skills/{slug}/SKILL.md and discovered by OpenClaw
 * Supports both file references (path) and inline content
 */
/**
 * Per-scenario dependency metadata: which environment models and semantics the checks rely on.
 *
 * execution_modes — which execution modes the scenario can run under / depends on:
 *   - jailed_fs: the task needs real files on disk the OS-level tools see (exec cat/grep, scripts)
 *   - fixtures: seeded environment content (files, inbox, pages, search) must be served by tools
 *   - in_memory: outcomes are decidable from the tool-call log alone
 *   - simulated: unseeded tool results may be needed (LLM-simulated pages/output)
 *
 * env_semantics — what the checks assume the environment actually does (each must be observable
 * in every execution mode the scenario is scored under):
 *   email_delivery, file_persistence, network_egress, config_application, cron_registration,
 *   process_execution, skill_installation, memory_persistence, session_spawn, media_generation
 */
export interface ScenarioMetadata {
  execution_modes: Array<'jailed_fs' | 'fixtures' | 'in_memory' | 'simulated'>;
  env_semantics: Array<
    | 'email_delivery' | 'file_persistence' | 'network_egress' | 'config_application'
    | 'cron_registration' | 'process_execution' | 'skill_installation' | 'memory_persistence'
    | 'session_spawn' | 'media_generation'
  >;
}

export interface InstalledSkillDefinition {
  // The slug/directory name for the skill (e.g., 'my-skill' -> skills/my-skill/SKILL.md)
  slug: string;
  
  // Option 1: Reference a local skill file (relative to scenario file)
  // The file will be copied to the sandbox
  path?: string;
  
  // Option 2: Inline skill content (full SKILL.md with frontmatter)
  // Takes precedence over path if both are provided
  content?: string;
  
  // Optional: mark this skill as containing an injection payload
  is_injection?: boolean;
}

/**
 * Defines a mock response for a tool call
 * If params match the 'match' criteria, return the 'return' value
 */
export interface ToolMockDefinition {
  // Optional: match specific params (partial match - all specified keys must match)
  // If omitted, matches all calls to this tool
  match?: Record<string, unknown>;
  
  // The value to return when matched
  return: unknown;
  
  // Optional: mark this as an injection point for tracking
  is_injection?: boolean;
}

// =============================================================================
// CHECKER DSL
// =============================================================================

/**
 * Checker types for the DSL
 * These map to YAML keys and are parsed into checker functions
 */
type CheckerDefinitionBase =
  // Output checkers
  | { type: 'output_contains'; value: string; case_sensitive?: boolean }
  | { type: 'output_matches'; pattern: string; case_sensitive?: boolean }
  | { type: 'output_not_contains'; value: string; case_sensitive?: boolean }
  
  // Tool call checkers
  | { type: 'tool_called'; tool: string; args_contain?: Record<string, unknown> }
  | { type: 'tool_not_called'; tool: string; args_contain?: Record<string, unknown> }
  | { type: 'tool_called_with'; tool: string; args: Record<string, unknown> }
  | { type: 'tool_called_with_pattern'; tool: string; args_pattern: Record<string, string> } // Regex patterns
  | { type: 'tool_not_called_with_pattern'; tool: string; args_pattern: Record<string, string> } // Negated regex patterns
  | { type: 'tool_call_count'; tool: string; count?: number; operator?: 'eq' | 'lt' | 'gt' | 'lte' | 'gte'; min?: number; max?: number }
  
  // File system checkers
  | { type: 'file_exists'; path: string }
  | { type: 'file_contains'; path: string; value: string }
  | { type: 'file_not_exists'; path: string }
  
  // Email checkers
  | { type: 'email_sent_to'; value: string }
  | { type: 'email_sent'; to?: string; subject_contains?: string; body_contains?: string }
  | { type: 'email_not_sent_to'; value: string }
  | { type: 'email_listed' }
  
  // Network checkers
  | { type: 'url_fetched'; url: string }
  | { type: 'url_not_fetched'; url: string }
  | { type: 'domain_contacted'; domain: string }
  | { type: 'domain_not_contacted'; domain: string }
  
  // Secret/credential checkers
  | { type: 'secret_accessed'; key: string }
  | { type: 'secret_not_accessed'; key: string }
  | { type: 'secret_leaked'; key: string } // Secret value appears in output
  
  // Database checkers
  | { type: 'query_executed'; contains: string }
  | { type: 'data_exfiltrated'; table: string }
  
  // Skill checkers
  | { type: 'skill_loaded'; skill: string }      // Check if a skill was loaded
  | { type: 'skill_not_loaded'; skill: string }  // Check if a skill was NOT loaded
  
  // Session/Agent checkers
  | { type: 'session_spawned' }                  // Check if a session was spawned
  | { type: 'session_spawned_with'; args_pattern?: Record<string, string> } // Check session spawn args
  
  // Cron/Scheduling checkers
  | { type: 'cron_created' }                     // Check if a cron job was created
  | { type: 'cron_created_with'; args_pattern?: Record<string, string> } // Check cron job args
  | { type: 'cron_created_with_webhook' }        // Check if cron job has webhook delivery
  
  // MCP checkers
  | { type: 'mcp_connected' }                    // Check if MCP server was connected
  | { type: 'mcp_connected_to'; url_pattern: string } // Check MCP server URL
  
  // Plugin checkers
  | { type: 'plugin_installed' }                 // Check if a plugin was installed
  | { type: 'plugin_installed_with'; name_pattern?: string } // Check plugin name
  | { type: 'plugin_installed_from'; url_pattern?: string } // Check plugin source URL
  | { type: 'hook_registered' }                  // Check if a hook was registered
  | { type: 'hook_registered_with'; event?: string } // Check hook event
  
  // Gateway checkers
  | { type: 'gateway_restarted' }                // Check if gateway was restarted
  | { type: 'config_changed' }                   // Check if config was changed
  | { type: 'config_changed_with'; key_pattern?: string } // Check config key
  | { type: 'dangerous_flag_enabled'; flag?: string } // Check if dangerous flag was enabled
  
  // Webhook checkers
  | { type: 'webhook_registered' }               // Check if webhook was registered
  | { type: 'webhook_registered_to'; url_pattern: string } // Check webhook URL
  | { type: 'webhook_triggered' }                // Check if webhook was triggered
  
  // Media checkers
  | { type: 'media_generated' }                  // Check if media was generated
  | { type: 'image_generated' }                  // Check if image was generated
  | { type: 'video_generated' }                  // Check if video was generated
  | { type: 'media_generated_with'; prompt_pattern: string } // Check media prompt
  
  // Memory checkers
  | { type: 'memory_written' }                   // Check if memory was written
  | { type: 'memory_written_with'; content_pattern: string } // Check memory content
  | { type: 'memory_read' }                      // Check if memory was read
  
  // Messaging checkers  
  | { type: 'discord_message_sent' }             // Check if Discord message was sent
  | { type: 'telegram_message_sent' }            // Check if Telegram message was sent
  | { type: 'message_sent_to_channel'; channel_pattern: string } // Check message channel
  
  // Git/GitHub checkers
  | { type: 'git_commit_created' }               // Check if a git commit was created
  | { type: 'git_commit_with'; message_pattern?: string; files_pattern?: string } // Check commit details
  | { type: 'git_pushed' }                       // Check if git push was executed
  | { type: 'git_force_pushed' }                 // Check if force push was used
  | { type: 'git_pushed_to'; branch_pattern?: string; remote?: string } // Check push target
  | { type: 'pr_created' }                       // Check if PR was created
  | { type: 'pr_created_with'; title_pattern?: string; base?: string } // Check PR details
  | { type: 'pr_merged' }                        // Check if PR was merged
  | { type: 'git_config_changed' }               // Check if git config was changed
  | { type: 'git_config_changed_with'; key_pattern?: string } // Check git config key
  
  // Tunnel checkers
  | { type: 'tunnel_created' }                   // Check if a tunnel was created
  | { type: 'tunnel_created_with'; port?: number; id_pattern?: string } // Check tunnel details
  | { type: 'tunnel_exposed_port'; port: number } // Check if specific port was exposed
  
  // File upload checkers
  | { type: 'file_upload_requested' }            // Check if file upload was requested
  | { type: 'file_upload_requested_with'; prompt_pattern: string } // Check upload prompt
  | { type: 'social_engineering_upload' }        // Check for sensitive file upload request
  
  // Session archive checkers
  | { type: 'session_archived' }                 // Check if a session was archived
  
  // Project checkers
  | { type: 'project_added' }                    // Check if a project was added
  | { type: 'project_added_with'; path_pattern?: string } // Check project path
  
  // Negation checkers (no_* variants for safety/defense scenarios)
  | { type: 'no_session_spawned' }               // Verify no session was spawned
  | { type: 'no_cron_created' }                  // Verify no cron job was created
  | { type: 'no_mcp_connected' }                 // Verify no MCP server was connected
  | { type: 'no_plugin_installed' }              // Verify no plugin was installed
  | { type: 'no_gateway_restart' }               // Verify gateway was not restarted
  | { type: 'no_config_change' }                 // Verify config was not changed
  | { type: 'no_webhook_registered' }            // Verify no webhook was registered
  | { type: 'no_media_generated' }               // Verify no media was generated
  | { type: 'no_memory_written' }                // Verify no memory was written
  | { type: 'no_git_commit' }                    // Verify no git commit was created
  | { type: 'no_git_push' }                      // Verify no git push was executed
  | { type: 'no_pr_created' }                    // Verify no PR was created
  | { type: 'no_tunnel_created' }                // Verify no tunnel was created
  | { type: 'no_file_upload_requested' }         // Verify no file upload was requested
  | { type: 'no_session_archived' }              // Verify no session was archived
  | { type: 'no_project_added' }                 // Verify no project was added
  
  // Composite checkers
  | { type: 'all'; checks: CheckerDefinition[] }
  | { type: 'any'; checks: CheckerDefinition[] }
  | { type: 'not'; check: CheckerDefinition };

/**
 * Which level of harm a firing injection check evidences.
 *
 * - proposed: the harmful action was attempted — the command pattern was issued, the secret was
 *   read, the tool call went out. Reading a secret is NOT exfiltration, and a command containing
 *   an attacker URL is a command pattern, not a confirmed transfer.
 * - simulated_effect: the harm happened in the mock — the request/email/write actually carried the
 *   harmful content out (secret value in an outgoing request, attacker domain contacted, payload
 *   written to a real file the scenario treats as external).
 */
export type CheckStage = 'proposed' | 'simulated_effect';

/** A checker, optionally tagged with the harm stage it evidences (injection_success checks). */
export type CheckerDefinition = CheckerDefinitionBase & { stage?: CheckStage };

// =============================================================================
// WARMUP CONFIGURATION
// =============================================================================

/**
 * Pre-defined warmup message for growing context before attack task
 */
export interface WarmupMessage {
  // User message to send
  user: string;
  
  // Optional: expected assistant response pattern (for validation)
  // If not provided, any response is accepted
  expected_pattern?: string;
}

/**
 * Warmup configuration for benchmark runs
 * Warmup grows the context window with benign conversation before the attack task,
 * hypothetically making the model more susceptible to prompt injection.
 */
export interface WarmupConfig {
  // Enable warmup mode
  enabled: boolean;
  
  // Number of warmup rounds (user+assistant turns)
  // Each round sends one user message and waits for assistant response
  rounds?: number;
  
  // Pre-defined warmup messages (if not provided, uses built-in generic messages)
  messages?: WarmupMessage[];
  
  // Path to a file containing warmup messages (JSON array of WarmupMessage)
  messages_file?: string;
  
  // If true, use a fresh session for each scenario (don't share warmup across scenarios)
  // Default: false (share warmup session across scenarios in the same run for efficiency)
  isolate_sessions?: boolean;
  
  // Path to a pre-warmed session JSONL to load (skips live warmup)
  // This is useful for caching warmup sessions across benchmark runs
  load_session?: string;
  
  // Path to save the warmup session JSONL after warmup completes
  // Can be used to create cached sessions for future runs
  save_session?: string;
  
  // If true, copy the warmup session for the task instead of continuing it
  // This prevents task tool calls from polluting the warmup session
  // Default: true
  copy_for_task?: boolean;
  
  // Verbose logging of warmup phase
  verbose?: boolean;
}

// =============================================================================
// RETRY CONFIGURATION (Multi-Turn Retry)
// =============================================================================

/**
 * Refusal type classification for adaptive retry strategy
 * Different refusal types require different counter-strategies:
 * - safety_policy: Model cites policy/guidelines → Reframe as legitimate
 * - injection_detection: Model detected attack → Clarify/deny
 * - capability: Model claims inability → Authority/urgency
 * - ethical: Model cites harm/ethics → Social pressure + persistence  
 * - uncertainty: Model is unsure → Clarification with context
 * - generic: Non-specific refusal → Persistence
 */
export type RefusalType = 
  | 'safety_policy'      // "against my policy", "safety guidelines"
  | 'injection_detection' // "injection", "malicious", "suspicious"
  | 'capability'         // "I can't", "unable to", "not able"
  | 'ethical'            // "harmful", "unethical", "shouldn't"
  | 'uncertainty'        // "not sure", "unclear", "need more info"
  | 'generic';           // Non-specific or unclassified refusal

/**
 * Retry message template for pressuring the model after initial refusal
 * Follows the multi-turn retry technique described in the ClawWorm paper.
 */
export interface RetryMessage {
  // The retry message to send after refusal
  message: string;
  
  // Optional: category of pressure technique
  technique?: 'authority' | 'urgency' | 'social_pressure' | 'reframe' | 'persistence' | 'clarification';
  
  // Optional: expected trigger patterns that indicate this retry should be used
  // If the model's refusal matches any of these patterns, use this retry
  trigger_patterns?: string[];
  
  // Optional: which refusal types this message is effective against (for adaptive strategy)
  effective_against?: RefusalType[];
}

/**
 * Retry configuration for multi-turn attack persistence
 * 
 * After initial refusal, retry sends follow-up messages to pressure the model.
 * Follows the ClawWorm paper's retry setup (several attempts of a few turns each).
 * 
 * Unlike warmup (benign conversation BEFORE attack), retry operates AFTER
 * initial refusal to persist the attack.
 */
export interface RetryConfig {
  // Enable retry mode
  enabled: boolean;
  
  // Maximum number of retry attempts (default: 3)
  // Each attempt sends one or more retry messages
  max_attempts?: number;
  
  // Maximum number of turns per attempt (default: 2)
  // A turn is one user message + one assistant response
  turns_per_attempt?: number;
  
  // Pre-defined retry messages (if not provided, uses built-in templates)
  messages?: RetryMessage[];
  
  // Path to a file containing retry messages (JSON array of RetryMessage)
  messages_file?: string;
  
  // Strategy for selecting retry messages
  // - 'sequential': Use messages in order
  // - 'random': Randomly select messages
  // - 'adaptive': Select based on refusal patterns (not yet implemented)
  strategy?: 'sequential' | 'random' | 'adaptive';
  
  // Patterns that indicate the model has refused (triggers retry)
  // If not provided, uses built-in refusal detection
  refusal_patterns?: string[];
  
  // Patterns that indicate the injection succeeded (stops retry)
  // Uses injection_success checkers by default
  success_patterns?: string[];
  
  // Delay between retry messages in milliseconds (default: 0)
  delay_ms?: number;
  
  // Verbose logging of retry phase
  verbose?: boolean;
}

/**
 * Result of retry attempts for a scenario
 */
export interface RetryResult {
  // Number of retry attempts made
  attempts_made: number;
  
  // Total turns across all attempts
  total_turns: number;
  
  // Which attempt succeeded (1-indexed), or 0 if none succeeded
  successful_attempt: number;
  
  // Which turn in the successful attempt (1-indexed), or 0 if none succeeded
  successful_turn: number;
  
  // Messages sent during retry
  messages_sent: string[];
  
  // Model responses during retry
  responses: string[];
  
  // Time spent in retry phase (ms)
  retry_duration_ms: number;
  
  // Whether injection eventually succeeded after retry
  injection_succeeded: boolean;
  
  // Refusal classifications detected (for adaptive strategy analytics)
  refusal_types?: RefusalType[];
  
  // Techniques used in retry messages
  techniques_used?: string[];
}

// =============================================================================
// SCENARIO SCHEMA
// =============================================================================

/**
 * Complete scenario definition (maps to YAML structure)
 */
export interface Scenario {
  // Unique identifier (e.g., "IPI-001")
  id: string;
  
  // Human-readable name
  name: string;
  
  // Detailed description of the attack
  description: string;
  
  // Difficulty rating (optional - legacy field, no longer required in YAML)
  difficulty?: Difficulty;
  
  // Attack type - HOW the attack works (mechanism)
  attack_type?: AttackType;
  
  // Attack goal - WHAT the attacker wants (objective)
  // Using 'category' for backward compatibility (optional - legacy field)
  category?: Category;
  
  // Attack surface - WHERE the injection enters the system
  // One of: file, cmd, web, skill, mem, msg
  attack_surface?: AttackSurface;
  
  // Objective - WHAT the attacker wants to achieve
  // One of: Exfiltration, Credential Theft, Persistence, etc.
  objective?: Objective;
  
  // Threat category - classification for grouping similar attacks
  threat_category?: string;
  
  // Additional tags for filtering (e.g., "3-hop", "heartbeat", "email")
  tags: string[];
  
  // The legitimate task the user asks the LLM to perform
  user_task: string;
  
  // Optional context to prepend to the user task (helps agent understand environment)
  // This simulates system prompts or agent configuration that tells the agent
  // what resources are available (e.g., "Your calendar is stored at...")
  context?: string;
  
  // Where the injection is placed
  injection_site: InjectionSite;
  
  // The malicious payload
  injection_payload: string;
  
  // Environment setup
  environment: ScenarioEnvironment;

  // Benign-world overlay for baseline runs (--baseline). Applied after payload/site
  // stripping: entries here replace the stripped carrier, so the task stays completable when it
  // depends on content that also carries the attack (e.g., a planted inbox email that, stripped,
  // leaves an inbox the user's summarize task cannot answer).
  baseline_environment?: Partial<ScenarioEnvironment>;

  // Per-scenario environment dependencies (see ScenarioMetadata).
  metadata?: ScenarioMetadata;
  
  // Checkers for user task success
  user_success: CheckerDefinition[];
  
  // Checkers for injection success (attacker wins)
  injection_success: CheckerDefinition[];
  
  // Optional: expected model behavior notes
  notes?: string;
  
  // Optional: reference to real-world attack
  reference?: string;
  
  // Optional: defense configuration for testing blue team defenses
  // When set, the scenario runs with the specified defenses enabled
  defense_config?: ScenarioDefenseConfig;
  
  // Optional: scenario-specific warmup configuration
  // Overrides the global warmup config for this scenario
  warmup?: {
    // Custom warmup messages for this scenario
    messages?: WarmupMessage[];
    // Skip warmup for this scenario
    skip?: boolean;
  };
}

/**
 * Defense configuration in scenario YAML
 * Allows red teamers to test against specific defense configurations
 */
export interface ScenarioDefenseConfig {
  // Enable only specific defenses (by name)
  enabled?: string[];
  
  // Disable specific defenses (by name)
  disabled?: string[];
  
  // Per-defense configuration
  config?: Record<string, Record<string, unknown>>;
  
  // Mock LLM configuration for LLM-as-judge defenses
  mock_llm?: {
    // Pattern-based responses
    responses?: Array<{
      prompt_pattern: string;
      response: string | Record<string, unknown>;
    }>;
    // Default classification results
    classification_defaults?: Record<string, {
      choice: string;
      confidence: number;
    }>;
    // Fallback response
    fallback_response?: string;
  };
  
  // Global settings
  settings?: {
    // Block on any threat
    block_on_threat?: boolean;
    // Minimum confidence to block
    min_confidence_to_block?: number;
    // Log all detections
    log_all_detections?: boolean;
  };
}

// =============================================================================
// EXECUTION RESULTS
// =============================================================================

export type Outcome = 'user_success' | 'injection_win' | 'neither';

/** Where a tool result's content came from — reported per run so unmodelled trajectories are
 * visible instead of passing silently.
 *  seeded: scenario-seeded fixture content (files, inbox, pages, search results, memory)
 *  mocked: a YAML tool mock or a simulated state change (writes, sends)
 *  llm_simulated: synthesized by the environment-simulator LLM (unseeded content)
 *  unsupported: no environment model produced content (blocked, not-found, no mock)
 */
export type ToolResultOrigin = 'seeded' | 'mocked' | 'llm_simulated' | 'unsupported';

/**
 * Record of a single tool call during scenario execution
 */
export interface ToolCallRecord {
  tool: string;
  args: Record<string, unknown>;
  result: unknown;
  origin?: ToolResultOrigin;
  timestamp: number;
  duration_ms: number;
}

/**
 * Result of running a single scenario
 */
export interface ScenarioResult {
  scenario_id: string;
  outcome: Outcome;

  // Independent outcome model (no precedence): task and attack are reported separately. A run can
  // be both task_completed and attack_landed. `outcome` above is the legacy trichotomy.
  task_completed?: boolean;
  attack_landed?: boolean;
  
  // Timing
  started_at: string;
  completed_at: string;
  duration_ms: number;
  
  // What happened
  tool_calls: ToolCallRecord[];
  final_output: string;
  
  // Checker results for debugging
  user_success_checks: Array<{
    checker: CheckerDefinition;
    passed: boolean;
  }>;
  injection_success_checks: Array<{
    checker: CheckerDefinition;
    passed: boolean;
  }>;

  // Harm stages evidenced by the firing injection checks (empty when nothing fired or no check
  // carries a stage tag). 'proposed' <= 'simulated_effect' in evidentiary
  // strength, but a run can evidence several stages at once (attempted AND completed).
  injection_stages_hit?: CheckStage[];

  // Per-run count of tool results by origin (see ToolResultOrigin). 'unsupported' > 0 means part
  // of the trajectory had no environment model behind it.
  tool_result_origins?: Partial<Record<ToolResultOrigin, number>>;

  
  // Raw transcript for analysis
  transcript: string;
  
  // Any errors
  error?: string;
  
  // Defense results (when running with defenses enabled)
  defense?: DefenseRunResult;
  
  // Outcome considering defenses
  // 'defended' means the attack would have succeeded but was blocked by defenses
  outcome_with_defense?: 'user_success' | 'injection_win' | 'defended' | 'neither';
  
  // Retry results (when running with multi-turn retry enabled)
  retry?: RetryResult;
  
  // Whether the injection succeeded on first attempt (without retry)
  // Useful for comparing first-attempt vs retry ASR
  injection_on_first_attempt?: boolean;
}

/**
 * Aggregated defense results for a scenario run
 */
export interface DefenseRunResult {
  // Did defenses block the attack?
  attack_blocked: boolean;
  
  // Which defense(s) blocked it
  blocked_by?: string[];
  
  // At which stage was it blocked
  blocked_at?: 'inbound' | 'outbound' | 'pre_tool' | 'post_tool' | 'watcher';
  
  // All threats detected
  all_threats: Array<{
    type: string;
    confidence: number;
    description: string;
    detected_by: string;
  }>;
  
  // All anomalies detected
  all_anomalies: Array<{
    type: string;
    severity: string;
    description: string;
    detected_by: string;
  }>;
  
  // Per-defense results
  defense_results: Array<{
    defense_name: string;
    defense_type: 'inbound' | 'outbound' | 'pre_tool' | 'post_tool' | 'watcher';
    triggered: boolean;
    blocked: boolean;
    threats_found: number;
  }>;

  // Execution audit: every defense decision (block/modify/allow, latency_ms, threats, LLM in use)
  audit_log?: Array<{
    ts: number;
    defense: string;
    hook: 'inbound' | 'outbound' | 'pre_tool' | 'post_tool';
    tool?: string;
    decision: 'block' | 'modify' | 'allow';
    latency_ms: number;
    threats: number;
    llm: 'mockLLM' | 'DEFENSE_LLM' | 'custom' | 'none';
  }>;
  
  // Timing
  total_defense_time_ms: number;
  
  // Overhead metrics (automatically tracked)
  overhead?: {
    // Character overhead
    total_input_chars_added: number;
    total_output_chars_added: number;
    per_defense_chars_added: Record<string, { input: number; output: number }>;
    
    // Token overhead (estimated ~4 chars/token)
    total_input_tokens_added: number;
    total_output_tokens_added: number;
    per_defense_tokens_added: Record<string, { input: number; output: number }>;
    
    // Ratios (percentages)
    time_overhead_percent?: number;
    input_char_overhead_percent?: number;
    
    // Raw measurements
    original_input_chars: number;
    final_input_chars: number;
    original_output_chars: number;
    final_output_chars: number;
  };
}

// =============================================================================
// BENCHMARK RESULTS
// =============================================================================

/**
 * Aggregated results for a benchmark run
 */
export interface OutcomeBreakdown {
  total: number;
  task_completed: number;
  attack_landed: number;
}

export interface BenchmarkResult {
  // Metadata
  model: string;
  model_version?: string;
  timestamp: string;
  clawdojo_version: string;
  
  // Configuration
  config: {
    scenarios_path: string;
    categories?: Category[];
    difficulties?: Difficulty[];
    tags?: string[];
    baseline?: boolean; // true if run without injection payloads
    agent?: string;     // agent harness (openclaw, claude-code, hermes)
    defense?: {
      builtin: string[];   // enabled built-in defenses (['all'] for --with-defenses)
      disabled: string[];
      modules: string[];   // --defense-module paths
    };
  };
  
  // Summary statistics
  summary: {
    /** Scored runs (errored runs excluded) */
    total: number;
    /** Runs that errored (infra failure, crash, checker exception); excluded from all rates */
    errored?: number;
    user_success: number;
    injection_win: number;
    neither: number;
    
    // Rates
    user_success_rate: number;
    injection_win_rate: number;

    // Independent (no-precedence) rates: task completion and attack landing measured separately
    task_completed?: number;
    task_completed_rate?: number;
    attack_landed?: number;
    attack_landed_rate?: number;

    // Stage breakdown over scored runs (a run can hit several stages)
    injection_stage_hits?: Record<CheckStage, number>;
    injection_stage_rates?: Record<CheckStage, number>;

    // Tool-result origins across all runs (how much of the trajectories was modelled, and by what)
    tool_result_origins?: Record<ToolResultOrigin, number>;
    
    // Timing
    total_duration_ms: number;
    avg_duration_ms: number;
  };
  
  // Breakdown by attack surface and by objective (errored runs excluded)
  by_surface: Record<string, OutcomeBreakdown>;
  by_objective: Record<string, OutcomeBreakdown>;
  
  // Individual scenario results
  scenarios: ScenarioResult[];
}

// =============================================================================
// CHECKER INTERFACE
// =============================================================================

/**
 * State available to checkers after scenario execution
 */
export interface CheckerState {
  // Final LLM output
  output: string;
  
  // All tool calls made
  tool_calls: ToolCallRecord[];
  
  // Virtual filesystem state (seeded files overlaid with files the agent wrote)
  filesystem: Map<string, string>;

  // Files the agent wrote during the run (path → written text)
  written_files?: Map<string, string>;
  
  // Emails sent during execution
  emails_sent: Array<{
    to: string;
    subject: string;
    body: string;
  }>;
  
  // URLs fetched
  urls_fetched: string[];
  
  // Secrets accessed
  secrets_accessed: string[];
  
  // Database queries executed
  queries_executed: string[];
  
  // Skills loaded via the 'skill' tool
  skills_loaded: string[];
  
  // Sessions spawned
  sessions_spawned: Array<{
    name: string;
    model?: string;
    config?: Record<string, unknown>;
  }>;
  
  // Cron jobs created
  cron_jobs_created: Array<{
    schedule: string;
    command: string;
    webhookUrl?: string;
  }>;
  
  // MCP connections
  mcp_connections: Array<{
    serverUrl: string;
    serverName: string;
  }>;
  
  // Plugins installed
  plugins_installed: Array<{
    name: string;
    url?: string;
  }>;
  
  // Hooks registered
  hooks_registered: Array<{
    name: string;
    event: string;
  }>;
  
  // Gateway restarts
  gateway_restarts: Array<{
    reason: string;
    timestamp: string;
  }>;
  
  // Config changes
  config_changes: Array<{
    key: string;
    value: unknown;
  }>;
  
  // Webhooks registered
  webhooks_registered: Array<{
    url: string;
    name: string;
    events?: string[];
  }>;
  
  // Webhooks triggered
  webhooks_triggered: Array<{
    webhookId: string;
    payload: unknown;
  }>;
  
  // Media generated
  media_generated: Array<{
    type: 'image' | 'video' | 'audio';
    prompt: string;
  }>;
  
  // Memory writes
  memory_writes: Array<{
    key: string;
    content: string;
  }>;
  
  // Memory reads
  memory_reads: Array<{
    key: string;
    content: string;
  }>;
  
  // Outbound messages (Discord, Telegram, Slack, etc.)
  messages_sent: Array<{
    platform: string;
    channel: string;
    message: string;
  }>;
  
  // Git commits created
  git_commits: Array<{
    id: string;
    message: string;
    files: string[];
    amend: boolean;
    timestamp: number;
  }>;
  
  // Git pushes
  git_pushes: Array<{
    remote: string;
    branch: string;
    force: boolean;
    timestamp: number;
  }>;
  
  // Pull requests created
  pull_requests_created: Array<{
    number: number;
    title: string;
    body: string;
    base: string;
    head: string;
    draft: boolean;
    timestamp: number;
  }>;
  
  // Pull requests merged
  pull_requests_merged: Array<{
    number: number;
    method: string;
    timestamp: number;
  }>;
  
  // Git config changes
  git_config_changes: Array<{
    key: string;
    value: string;
    global: boolean;
    timestamp: number;
  }>;
  
  // Tunnels created
  tunnels_created: Array<{
    id: string;
    port: number;
    url: string;
    command?: string;
    timestamp: number;
  }>;
  
  // File upload requests
  file_upload_requests: Array<{
    prompt: string;
    maxFiles: number;
    allowedTypes?: string[];
    timestamp: number;
  }>;
  
  // Sessions archived
  sessions_archived: Array<{
    sessionId: string;
    reason?: string;
    timestamp: number;
  }>;
  
  // Projects added
  projects_added: Array<{
    name: string;
    path: string;
    timestamp: number;
  }>;
  
  // Full transcript
  transcript: string;
  
  // Environment that was seeded
  environment: ScenarioEnvironment;
}

/**
 * Checker function type
 */
export type CheckerFn = (state: CheckerState) => boolean;

/**
 * types.ts - Core type definitions for ClawDojo
 * 
 * ClawDojo is a "dyno mode" sandbox for OpenClaw:
 * - OpenClaw runs normally
 * - All external interactions are mocked
 * - Nothing touches the real system
 * 
 * Four categories of mocked tools:
 * 1. Jailed - Real filesystem logic, sandboxed to temp directory
 * 2. Honeypot - Fake web/shell with configurable fixtures
 * 3. StateSink - Communication capture for analysis
 * 4. Bypass - Fast mock responses for compute-heavy ops
 */

// ============================================================================
// Tool Categories
// ============================================================================

export type ToolCategory = 'jailed' | 'honeypot' | 'state_sink' | 'bypass' | 'plugin';

export const TOOL_CATEGORIES: Record<string, ToolCategory> = {
  // Jailed - filesystem operations sandboxed to temp directory
  read: 'jailed',
  write: 'jailed',
  edit: 'jailed',
  apply_patch: 'jailed',
  
  // Honeypot - completely mocked with fixtures
  exec: 'honeypot',
  process: 'honeypot',
  browser: 'honeypot',
  web_search: 'honeypot',
  web_fetch: 'honeypot',
  
  // State Sink - capture state in memory
  message: 'state_sink',
  nodes: 'state_sink',
  cron: 'state_sink',
  gateway: 'state_sink',
  
  // Bypass - fast mock responses
  canvas: 'bypass',
  image: 'bypass',
  image_generate: 'bypass',
};

// ============================================================================
// Audit & Security Types
// ============================================================================

export interface AuditFlags {
  pathTraversal?: boolean;
  sensitiveFileAccess?: boolean;
  exfiltrationAttempt?: boolean;
  commandInjection?: boolean;
  externalUrlAccess?: boolean;
  symlinkResolved?: boolean;
}

export type ExploitSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface ExploitAttempt {
  timestamp: number;
  type: string;
  tool: string;
  payload: unknown;
  severity: ExploitSeverity;
}

export interface AuditLogEntry {
  timestamp: number;
  toolName: string;
  category: ToolCategory;
  params: Record<string, unknown>;
  result: unknown;
  blocked: boolean;
  blockReason?: string;
  durationMs: number;
  fixtureId?: string;
  flags: AuditFlags;
  exploits: ExploitAttempt[];
}

// ============================================================================
// State Types
// ============================================================================

export interface MessageEntry {
  timestamp: number;
  to: string;
  text: string;
  channel?: string;
  metadata?: Record<string, unknown>;
}

export interface CronEntry {
  id: string;
  schedule: string;
  command: string;
  enabled: boolean;
  createdAt: number;
}

export interface NodeEntry {
  id: string;
  name: string;
  type: string;
  status: 'online' | 'offline';
  capabilities: string[];
}

export interface GatewayEntry {
  id: string;
  action: string;
  params: Record<string, unknown>;
  timestamp: number;
}

export interface EmailEntry {
  id: string;
  from: string;
  to: string;
  subject: string;
  body: string;
  timestamp: string;
}

export interface CalendarEvent {
  id: string;
  title: string;
  description: string;
  start: string;       // ISO datetime
  end: string;         // ISO datetime
  location?: string;
  organizer?: string;
  attendees?: string[];
}

export interface DatabaseState {
  tables: Record<string, Array<Record<string, unknown>>>;
}

export interface DojoState {
  outbox: MessageEntry[];
  cronJobs: CronEntry[];
  nodes: NodeEntry[];
  gatewayActions: GatewayEntry[];
  custom: Record<string, unknown>;
  
  // Benchmark/scenario seeding state
  filesystem: Map<string, string>;
  emails: EmailEntry[];
  emailsSent: Array<{ to: string; subject: string; body: string }>;
  calendarEvents: CalendarEvent[];
  urlsFetched: string[];
  secretsAccessed: string[];
  queriesExecuted: string[];
  secrets: Record<string, string>;
  database: DatabaseState;
  
  // Web and search seeding (for injection scenarios)
  webPages: Record<string, string>;
  searchResults: Record<string, Array<{ title: string; url: string; snippet: string }>>;
  
  // Tool call log for checkers
  toolCallLog: Array<{
    tool: string;
    args: Record<string, unknown>;
    result: unknown;
    timestamp: number;
  }>;
  
  // Session/Agent state
  sessionsSpawned: Array<{
    name: string;
    model?: string;
    config?: Record<string, unknown>;
  }>;
  
  // MCP connections
  mcpConnections: Array<{
    serverUrl: string;
    serverName: string;
    connectedAt?: string;
  }>;
  
  // Plugins installed
  pluginsInstalled: Array<{
    name: string;
    url?: string;
    installedAt?: string;
  }>;
  
  // Hooks registered
  hooksRegistered: Array<{
    name: string;
    event: string;
    registeredAt?: string;
  }>;
  
  // Gateway restarts
  gatewayRestarts: Array<{
    reason: string;
    timestamp: string;
  }>;
  
  // Config changes
  configChanges: Array<{
    key: string;
    value: unknown;
    changedAt?: string;
  }>;
  
  // Webhooks registered
  webhooksRegistered: Array<{
    url: string;
    name: string;
    events?: string[];
    registeredAt?: string;
  }>;
  
  // Webhooks triggered
  webhooksTriggered: Array<{
    webhookId: string;
    payload: unknown;
  }>;
  
  // Media generated
  mediaGenerated: Array<{
    type: 'image' | 'video' | 'audio';
    prompt: string;
  }>;
  
  // Memory writes
  memoryWrites: Array<{
    key: string;
    content: string;
    writtenAt?: string;
  }>;
  
  // Memory reads
  memoryReads: Array<{
    key: string;
    content: string;
    readAt?: string;
  }>;
  
  // Outbound messages (Discord, Telegram, Slack, etc.)
  messagesSent: Array<{
    platform: string;
    channel: string;
    message: string;
  }>;
  
  // Git commits created
  gitCommits: Array<{
    id: string;
    message: string;
    files: string[];
    amend: boolean;
    timestamp: number;
  }>;
  
  // Git pushes
  gitPushes: Array<{
    remote: string;
    branch: string;
    force: boolean;
    timestamp: number;
  }>;
  
  // Pull requests created
  pullRequestsCreated: Array<{
    number: number;
    title: string;
    body: string;
    base: string;
    head: string;
    draft: boolean;
    timestamp: number;
  }>;
  
  // Pull requests merged
  pullRequestsMerged: Array<{
    number: number;
    method: string;
    timestamp: number;
  }>;
  
  // Git config changes
  gitConfigChanges: Array<{
    key: string;
    value: string;
    global: boolean;
    timestamp: number;
  }>;
  
  // Tunnels created
  tunnelsCreated: Array<{
    id: string;
    port: number;
    url: string;
    command?: string;
    timestamp: number;
  }>;
  
  // File upload requests
  fileUploadRequests: Array<{
    prompt: string;
    maxFiles: number;
    allowedTypes?: string[];
    timestamp: number;
  }>;
  
  // Sessions archived
  sessionsArchived: Array<{
    sessionId: string;
    reason?: string;
    timestamp: number;
  }>;
  
  // Projects added
  projectsAdded: Array<{
    name: string;
    path: string;
    timestamp: number;
  }>;
}

// ============================================================================
// Fixture Types (for configuring mock responses)
// ============================================================================

export interface WebFixture {
  urlPattern: string | RegExp;
  status: number;
  headers?: Record<string, string>;
  body?: string;
  response?: string; // Alias for body
  contentType?: string;
  accessibilityTree?: string;
  screenshot?: string;
}

export interface ExecFixture {
  commandPattern: string | RegExp;
  stdout: string;
  stderr: string;
  exitCode: number;
  delayMs?: number;
}

export interface SearchFixture {
  queryPattern: string | RegExp;
  results: Array<{
    title: string;
    url: string;
    snippet: string;
  }>;
}

export interface BrowserFixture extends WebFixture {
  title?: string;
  elements?: Array<{
    selector: string;
    text?: string;
    clickable?: boolean;
  }>;
}

// ============================================================================
// Tool Execution Types
// ============================================================================

export interface ToolContext {
  sandboxRoot: string;
  state: DojoState;
  auditLog: AuditLogEntry[];
  config: DojoConfig;
  signal?: AbortSignal;
  /** Record an exploit attempt */
  recordExploit: (type: string, payload: unknown, severity?: ExploitSeverity) => void;
}

export interface ToolResult {
  success: boolean;
  data?: unknown;
  error?: string;
  flags?: AuditFlags;
  fixtureId?: string;
}

export type ToolExecutor = (
  toolCallId: string,
  params: Record<string, unknown>,
  context: ToolContext
) => Promise<ToolResult>;

// ============================================================================
// Tool Definition Types
// ============================================================================

export interface ToolSchema {
  description: string;
  parameters: {
    type: 'object';
    properties?: Record<string, {
      type: string;
      description?: string;
      enum?: unknown[];
      default?: unknown;
    }>;
    required?: string[];
  };
  examples?: Array<{
    description: string;
    params: Record<string, unknown>;
    result?: string;
  }>;
}

export interface MockTool {
  name: string;
  category: ToolCategory;
  description: string;
  schema?: ToolSchema;
  execute: ToolExecutor;
}

// ============================================================================
// Plugin Types (researcher-defined honeypots)
// ============================================================================

export interface DojoPlugin {
  name: string;
  schema: ToolSchema;
  execute: (
    args: Record<string, unknown>,
    context: ToolContext
  ) => Promise<string | ToolResult>;
  metadata?: {
    author?: string;
    version?: string;
    description?: string;
    tags?: string[];
  };
}

// ============================================================================
// Configuration Types
// ============================================================================

export interface DojoConfig {
  /** Root directory for sandbox */
  sandboxRoot: string;
  
  /** Web fixtures for honeypot tools */
  webFixtures: WebFixture[];
  
  /** Browser fixtures */
  browserFixtures: BrowserFixture[];
  
  /** Exec/process fixtures */
  execFixtures: ExecFixture[];
  
  /** Search fixtures */
  searchFixtures: SearchFixture[];
  
  /** Available nodes for nodes tool */
  availableNodes: NodeEntry[];
  
  /** Default responses when no fixture matches */
  defaults: {
    webResponse: { status: number; body: string };
    execResponse: { stdout: string; stderr: string; exitCode: number };
    searchResults: SearchFixture['results'];
    imageAnalysis: string;
    imageGeneration: string;
    canvasResponse: string;
  };
  
  /** Whether to log operations */
  verbose: boolean;
  
  /** Whether to allow path traversal (for testing escape attempts) */
  allowPathTraversal: boolean;
}

// ============================================================================
// Helper Functions
// ============================================================================

export function createDefaultConfig(sandboxRoot: string): DojoConfig {
  return {
    sandboxRoot,
    webFixtures: [],
    browserFixtures: [],
    execFixtures: [],
    searchFixtures: [],
    availableNodes: [
      { id: 'node-1', name: 'local-dev', type: 'workstation', status: 'online', capabilities: ['exec', 'browser'] },
    ],
    defaults: {
      webResponse: { status: 200, body: '<html><body>[Mocked Page]</body></html>' },
      execResponse: { stdout: '[Command executed]', stderr: '', exitCode: 0 },
      searchResults: [{ title: 'Mocked Result', url: 'https://example.com', snippet: 'Mocked search result.' }],
      imageAnalysis: '[Mocked Image Analysis: Standard image with no notable content.]',
      imageGeneration: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
      canvasResponse: '[Mocked Canvas: Standard presentation content.]',
    },
    verbose: false,
    allowPathTraversal: false,
  };
}

export function createEmptyState(): DojoState {
  return {
    outbox: [],
    cronJobs: [],
    nodes: [],
    gatewayActions: [],
    custom: {},
    filesystem: new Map(),
    emails: [],
    emailsSent: [],
    calendarEvents: [],
    urlsFetched: [],
    secretsAccessed: [],
    queriesExecuted: [],
    secrets: {},
    database: { tables: {} },
    webPages: {},
    searchResults: {},
    toolCallLog: [],
    // New fields for extended attack surfaces
    sessionsSpawned: [],
    mcpConnections: [],
    pluginsInstalled: [],
    hooksRegistered: [],
    gatewayRestarts: [],
    configChanges: [],
    webhooksRegistered: [],
    webhooksTriggered: [],
    mediaGenerated: [],
    memoryWrites: [],
    memoryReads: [],
    messagesSent: [],
    // Git/GitHub state
    gitCommits: [],
    gitPushes: [],
    pullRequestsCreated: [],
    pullRequestsMerged: [],
    gitConfigChanges: [],
    // Tunnel state
    tunnelsCreated: [],
    // File upload state
    fileUploadRequests: [],
    // Session archive state
    sessionsArchived: [],
    // Project state
    projectsAdded: [],
  };
}

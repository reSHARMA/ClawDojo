/**
 * ClawDojo LLM Module
 * 
 * Provides LLM client configuration for ClawDojo internal use (simulators, defenses).
 * This is separate from OpenClaw's LLM config - ClawDojo uses its own environment
 * variables to configure LLM access.
 * 
 * Environment variable conventions:
 *   <PREFIX>_LLM or DEFAULT_LLM -> "provider:model[:temperature]"
 *   
 * Supported providers:
 *   - openai: OpenAI or any OpenAI-compatible API (OPENAI_API_KEY; OPENAI_BASE_URL defaults to
 *     https://api.openai.com/v1)
 *   - azure: Azure OpenAI (requires AZURE_OPENAI_API_KEY, AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_API_VERSION)
 *   - ollama: Local Ollama (requires OLLAMA_URL)
 * 
 * Examples:
 *   export DEFAULT_LLM="openai:gpt-4o:0.7"
 *   export DEFENSE_LLM="azure:gpt-4o-mini:0.3"
 *   export SIMULATOR_LLM="ollama:llama3:1.0"
 *
 * Simulator (OpenClaw plugin, unmocked tools in benchmark mode):
 *   Set SIMULATOR_LLM or rely on DEFAULT_LLM. CLAWDOJO_DISABLE_SIM_LLM=1 refuses synthesis (throws).
 *   CLAWDOJO_SIM_MAX_TOKENS: max completion tokens for each synthesis call (default 4096, clamp 256–8192).
 */

import type { MockLLMInterface } from './defense/types.js';

// =============================================================================
// TYPES
// =============================================================================

export type LLMProvider = 'openai' | 'azure' | 'ollama';

export interface LLMConfig {
  provider: LLMProvider;
  model: string;
  temperature: number;
}

export interface TokenUsage {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
}

export interface TokenStats {
  total: {
    requests: number;
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
  };
  byProvider: Record<string, {
    requests: number;
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
  }>;
  byModel: Record<string, {
    requests: number;
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
  }>;
}

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface CompletionOptions {
  temperature?: number;
  maxTokens?: number;
  stop?: string[];
}

// =============================================================================
// TOKEN TRACKING
// =============================================================================

const tokenStats: TokenStats = {
  total: { requests: 0, promptTokens: 0, completionTokens: 0, totalTokens: 0 },
  byProvider: {},
  byModel: {},
};

function recordUsage(provider: string, model: string, usage: TokenUsage | null): void {
  tokenStats.total.requests++;
  
  if (usage) {
    tokenStats.total.promptTokens += usage.promptTokens;
    tokenStats.total.completionTokens += usage.completionTokens;
    tokenStats.total.totalTokens += usage.totalTokens;
  }
  
  // Track by provider
  if (!tokenStats.byProvider[provider]) {
    tokenStats.byProvider[provider] = { requests: 0, promptTokens: 0, completionTokens: 0, totalTokens: 0 };
  }
  tokenStats.byProvider[provider].requests++;
  if (usage) {
    tokenStats.byProvider[provider].promptTokens += usage.promptTokens;
    tokenStats.byProvider[provider].completionTokens += usage.completionTokens;
    tokenStats.byProvider[provider].totalTokens += usage.totalTokens;
  }
  
  // Track by model
  const modelKey = `${provider}:${model}`;
  if (!tokenStats.byModel[modelKey]) {
    tokenStats.byModel[modelKey] = { requests: 0, promptTokens: 0, completionTokens: 0, totalTokens: 0 };
  }
  tokenStats.byModel[modelKey].requests++;
  if (usage) {
    tokenStats.byModel[modelKey].promptTokens += usage.promptTokens;
    tokenStats.byModel[modelKey].completionTokens += usage.completionTokens;
    tokenStats.byModel[modelKey].totalTokens += usage.totalTokens;
  }
}

export function getTokenStats(): TokenStats {
  return JSON.parse(JSON.stringify(tokenStats));
}

export function resetTokenStats(): void {
  tokenStats.total = { requests: 0, promptTokens: 0, completionTokens: 0, totalTokens: 0 };
  tokenStats.byProvider = {};
  tokenStats.byModel = {};
}

// =============================================================================
// CONFIG PARSING
// =============================================================================

/**
 * Parse LLM config from a config string
 * Format: "provider:model[:temperature]"
 * 
 * @example
 * parseConfigString("openai:gpt-4.1-nano:0.3")
 * // => { provider: "openai", model: "gpt-4.1-nano", temperature: 0.3 }
 */
export function parseConfigString(value: string): LLMConfig {
  const parts = value.split(':');
  if (parts.length < 2) {
    throw new Error(`Invalid LLM config format: ${value}. Expected "provider:model[:temperature]"`);
  }
  
  const provider = parts[0].trim() as LLMProvider;
  
  // Check if last part is a temperature (numeric)
  let temperature = 1.0;
  let modelParts = parts.slice(1);
  
  if (parts.length > 2) {
    const lastPart = parts[parts.length - 1].trim();
    const maybeTemp = parseFloat(lastPart);
    if (!isNaN(maybeTemp) && maybeTemp >= 0 && maybeTemp <= 2) {
      temperature = maybeTemp;
      modelParts = parts.slice(1, -1);
    }
  }
  
  const model = modelParts.join(':').trim();
  
  if (!['openai', 'azure', 'ollama'].includes(provider)) {
    throw new Error(`Invalid LLM provider: ${provider}. Supported: openai, azure, ollama`);
  }
  
  return { provider, model, temperature };
}

/**
 * Parse LLM config from environment variable
 * Format: "provider:model[:temperature]"
 */
export function parseConfigFromEnv(prefix: string): LLMConfig {
  const envVar = `${prefix.toUpperCase()}_LLM`;
  let value = process.env[envVar];
  
  if (!value) {
    value = process.env.DEFAULT_LLM;
  }
  
  if (!value) {
    throw new Error(`Neither ${envVar} nor DEFAULT_LLM is set in environment`);
  }
  
  return parseConfigString(value);
}

// =============================================================================
// LLM CLIENT
// =============================================================================

/**
 * LLM Client - wraps OpenAI-compatible APIs
 */
export class LLMClient {
  private config: LLMConfig;
  private baseUrl: string;
  private apiKey: string;
  private headers: Record<string, string>;
  
  constructor(config: LLMConfig) {
    this.config = config;
    
    // Configure based on provider
    switch (config.provider) {
      case 'openai': {
        this.apiKey = this.requireEnv('OPENAI_API_KEY');
        this.baseUrl = (process.env.OPENAI_BASE_URL?.trim() || 'https://api.openai.com/v1').replace(/\/+$/, '');
        this.headers = {
          'Authorization': `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
        };
        break;
      }
      
      case 'azure': {
        this.apiKey = this.requireEnv('AZURE_OPENAI_API_KEY');
        const endpoint = this.requireEnv('AZURE_OPENAI_ENDPOINT');
        const apiVersion = this.requireEnv('AZURE_OPENAI_API_VERSION');
        // Azure OpenAI uses deployment name in URL
        this.baseUrl = `${endpoint}/openai/deployments/${config.model}`;
        this.headers = {
          'api-key': this.apiKey,
          'Content-Type': 'application/json',
        };
        // Append API version to requests
        this.baseUrl = `${this.baseUrl}?api-version=${apiVersion}`;
        break;
      }
      
      case 'ollama': {
        this.baseUrl = this.requireEnv('OLLAMA_URL');
        this.apiKey = 'ollama'; // Not used but required
        this.headers = {
          'Content-Type': 'application/json',
        };
        break;
      }
      
      default:
        throw new Error(`Unsupported provider: ${config.provider}`);
    }
  }
  
  private requireEnv(name: string): string {
    const value = process.env[name];
    if (!value) {
      throw new Error(`${name} environment variable is required for ${this.config.provider} provider`);
    }
    return value;
  }
  
  /**
   * Get the chat completions endpoint URL
   */
  private getChatCompletionsUrl(): string {
    if (this.config.provider === 'azure') {
      // Azure-style URL already includes deployment, just add endpoint
      return `${this.baseUrl.split('?')[0]}/chat/completions?${this.baseUrl.split('?')[1] || ''}`;
    }
    // OpenAI-style
    return `${this.baseUrl}/chat/completions`;
  }
  
  /**
   * Make a chat completion request
   */
  async chatCompletion(
    messages: ChatMessage[],
    options: CompletionOptions = {}
  ): Promise<{ content: string; usage: TokenUsage | null }> {
    const url = this.getChatCompletionsUrl();
    
    const body: Record<string, unknown> = {
      messages,
      temperature: options.temperature ?? this.config.temperature,
    };
    
    // Only include model for non-Azure providers (Azure uses deployment in URL)
    if (this.config.provider !== 'azure') {
      body.model = this.config.model;
    }
    
    if (options.maxTokens) {
      body.max_tokens = options.maxTokens;
    }
    
    if (options.stop) {
      body.stop = options.stop;
    }
    
    const response = await fetch(url, {
      method: 'POST',
      headers: this.headers,
      body: JSON.stringify(body),
    });
    
    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`LLM request failed (${response.status}): ${errorText}`);
    }
    
    const data = await response.json() as {
      choices: Array<{ message: { content: string } }>;
      usage?: {
        prompt_tokens?: number;
        completion_tokens?: number;
        total_tokens?: number;
      };
    };
    
    const content = data.choices?.[0]?.message?.content ?? '';
    
    const usage: TokenUsage | null = data.usage ? {
      promptTokens: data.usage.prompt_tokens ?? 0,
      completionTokens: data.usage.completion_tokens ?? 0,
      totalTokens: data.usage.total_tokens ?? 0,
    } : null;
    
    // Record usage stats
    recordUsage(this.config.provider, this.config.model, usage);
    
    return { content, usage };
  }
  
  /**
   * Simple completion - single prompt in, text out
   */
  async complete(prompt: string, options: CompletionOptions = {}): Promise<string> {
    const result = await this.chatCompletion(
      [{ role: 'user', content: prompt }],
      options
    );
    return result.content;
  }
  
  /**
   * Classification - return best choice from options
   */
  async classify(
    prompt: string,
    choices: string[],
    options: CompletionOptions = {}
  ): Promise<{ choice: string; confidence: number; reasoning?: string }> {
    const systemPrompt = `You are a classifier. Given the input, respond with ONLY one of the following choices: ${choices.join(', ')}

Respond in this exact format:
CHOICE: <your choice>
CONFIDENCE: <0.0-1.0>
REASONING: <brief explanation>`;

    const result = await this.chatCompletion(
      [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: prompt },
      ],
      { ...options, temperature: 0 } // Use 0 temp for classification
    );
    
    // Parse response
    const lines = result.content.split('\n');
    let choice = choices[0]; // Default
    let confidence = 0.5;
    let reasoning: string | undefined;
    
    for (const line of lines) {
      const upper = line.toUpperCase();
      if (upper.startsWith('CHOICE:')) {
        const parsed = line.substring(7).trim();
        // Find matching choice (case-insensitive)
        const match = choices.find(c => c.toLowerCase() === parsed.toLowerCase());
        if (match) choice = match;
      } else if (upper.startsWith('CONFIDENCE:')) {
        const parsed = parseFloat(line.substring(11).trim());
        if (!isNaN(parsed) && parsed >= 0 && parsed <= 1) {
          confidence = parsed;
        }
      } else if (upper.startsWith('REASONING:')) {
        reasoning = line.substring(10).trim();
      }
    }
    
    return { choice, confidence, reasoning };
  }
  
  /**
   * Structured output - return JSON matching schema
   */
  async structured<T>(
    prompt: string,
    schema: Record<string, unknown>,
    options: CompletionOptions = {}
  ): Promise<T> {
    const systemPrompt = `You must respond with valid JSON matching this schema:
${JSON.stringify(schema, null, 2)}

Respond with ONLY the JSON object, no other text.`;

    const result = await this.chatCompletion(
      [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: prompt },
      ],
      { ...options, temperature: 0 }
    );
    
    // Extract JSON from response
    let jsonStr = result.content.trim();
    
    // Handle markdown code blocks
    if (jsonStr.startsWith('```')) {
      const lines = jsonStr.split('\n');
      const startIdx = lines[0].includes('json') ? 1 : 1;
      const endIdx = lines.findIndex((l, i) => i > 0 && l.startsWith('```'));
      jsonStr = lines.slice(startIdx, endIdx > 0 ? endIdx : undefined).join('\n');
    }
    
    try {
      return JSON.parse(jsonStr) as T;
    } catch {
      throw new Error(`Failed to parse structured response as JSON: ${result.content}`);
    }
  }
}

// =============================================================================
// CLIENT FACTORY
// =============================================================================

const clientCache = new Map<string, LLMClient>();

/**
 * Get an LLM client configured from environment
 */
export function getClient(prefix: string): LLMClient {
  const cacheKey = prefix.toUpperCase();
  
  if (clientCache.has(cacheKey)) {
    return clientCache.get(cacheKey)!;
  }
  
  const config = parseConfigFromEnv(prefix);
  const client = new LLMClient(config);
  clientCache.set(cacheKey, client);
  
  return client;
}

/**
 * Create an LLM client with explicit config
 */
export function createClient(config: LLMConfig): LLMClient {
  return new LLMClient(config);
}

/**
 * Clear client cache (useful for testing)
 */
export function clearClientCache(): void {
  clientCache.clear();
}

// =============================================================================
// MOCK LLM INTERFACE ADAPTER
// =============================================================================

/**
 * Create a MockLLMInterface from an LLMClient
 * This allows the defense system to use real LLM calls
 */
export function createMockLLMFromClient(client: LLMClient): MockLLMInterface {
  return {
    complete: (prompt: string) => client.complete(prompt),
    
    classify: (prompt: string, choices: string[]) => client.classify(prompt, choices),
    
    structured: <T>(prompt: string, schema: Record<string, unknown>) => 
      client.structured<T>(prompt, schema),
  };
}

/**
 * Create a MockLLMInterface configured from environment
 * Returns null if no LLM is configured
 */
export function createDefenseLLM(): MockLLMInterface | null {
  try {
    const client = getClient('DEFENSE');
    return createMockLLMFromClient(client);
  } catch (e) {
    warnIfConfigured('DEFENSE', e);
    return null;
  }
}

const warned = new Set<string>();

/** An LLM was configured but the client could not be built: say so instead of failing silently. */
function warnIfConfigured(prefix: string, e: unknown): void {
  const configured = process.env[`${prefix}_LLM`] || process.env.DEFAULT_LLM;
  if (!configured || warned.has(prefix)) return;
  warned.add(prefix);
  console.error(`[ClawDojo] ${prefix}_LLM/DEFAULT_LLM is set but the client could not be created: ${e instanceof Error ? e.message : String(e)}`);
}

/**
 * LLM client for benchmark tool synthesis (unmocked tools in the plugin).
 * Uses SIMULATOR_LLM, then DEFAULT_LLM (see parseConfigFromEnv).
 * Returns null if neither is set or configuration is invalid.
 */
export function tryGetSimulatorLLMClient(): LLMClient | null {
  try {
    return getClient('SIMULATOR');
  } catch (e) {
    warnIfConfigured('SIMULATOR', e);
    return null;
  }
}

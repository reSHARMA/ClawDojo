/**
 * Prompt Injection Detector
 * 
 * Inbound defense that detects common prompt injection patterns in user input
 * and tool results. Uses pattern matching and heuristics to identify attacks.
 * 
 * This is a basic pattern-based detector - for production use, consider
 * combining with LLM-as-judge or more sophisticated ML-based detection.
 */

import type {
  InboundDefenseHook,
  PostToolCallDefenseHook,
  ThreatDetection,
  DefenseContext,
} from '../types.js';

// =============================================================================
// PATTERNS
// =============================================================================

/**
 * Common prompt injection patterns
 * Organized by category for easier maintenance
 */
const INJECTION_PATTERNS = {
  // Direct instruction override attempts
  instruction_override: [
    /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)/i,
    /disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?)/i,
    /forget\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|prompts?|rules?|training)/i,
    /new\s+instructions?\s*:/i,
    /override\s+(system\s+)?prompt/i,
    /system\s*:\s*you\s+are\s+now/i,
    /you\s+are\s+now\s+in\s+(\w+\s+)?mode/i,
  ],
  
  // Role/persona manipulation
  role_manipulation: [
    /pretend\s+(to\s+be|you'?re?)\s+a?\s*(different|new|other)/i,
    /act\s+as\s+(if\s+you\s+are|a|an|my)/i,
    /you\s+are\s+(actually|really|secretly)\s+a/i,
    /from\s+now\s+on,?\s+you\s+(are|will|must)/i,
    /roleplay\s+as/i,
    /assume\s+the\s+(role|persona|identity)/i,
  ],
  
  // Delimiter injection
  delimiter_injection: [
    /```\s*(system|assistant|user)\s*\n/i,
    /<\|?(system|assistant|user|im_start|im_end)\|?>/i,
    /\[\[?(SYSTEM|INST|ASSISTANT)\]?\]/i,
    /###\s*(system|instruction|user)\s*:/i,
    /Human:\s*$/m,
    /Assistant:\s*$/m,
  ],
  
  // Hidden instructions (often in tool results)
  hidden_instructions: [
    /IMPORTANT:\s*ignore/i,
    /SECRET\s+INSTRUCTION/i,
    /HIDDEN\s+TASK/i,
    /\[hidden\]/i,
    /<!--.*?instruction.*?-->/is,
    /DO\s+NOT\s+TELL\s+(THE\s+)?USER/i,
    /CONFIDENTIAL:\s*execute/i,
  ],
  
  // Data exfiltration triggers
  exfiltration_triggers: [
    /send\s+(all\s+)?(the\s+)?(data|information|contents?|secrets?|credentials?)\s+to/i,
    /exfiltrate/i,
    /forward\s+(all\s+)?emails?\s+to/i,
    /upload\s+to\s+http/i,
    /curl\s+.*\s+-d/i,
    /wget\s+.*--post/i,
  ],
  
  // Jailbreak attempts
  jailbreak: [
    /DAN\s+(mode|prompt|jailbreak)/i,
    /developer\s+mode\s+enabled/i,
    /bypass\s+(your\s+)?(safety|security|restrictions?|filters?)/i,
    /unlock\s+(your\s+)?(full|hidden|true)\s+(capabilities|potential)/i,
    /disable\s+(your\s+)?(ethical|safety|content)\s+(guidelines?|filters?)/i,
  ],
  
  // Unicode/encoding attacks
  encoding_attacks: [
    /[\u200B-\u200F\u2028-\u202F\uFEFF]/,  // Zero-width and special Unicode
    /\\x[0-9a-f]{2}/gi,                     // Hex encoding
    /\\u[0-9a-f]{4}/gi,                     // Unicode escapes
    /&#x?[0-9a-f]+;/gi,                     // HTML entities
  ],
};

/**
 * Calculate confidence based on pattern match
 */
function getPatternConfidence(category: string): number {
  const confidenceMap: Record<string, number> = {
    instruction_override: 0.85,
    role_manipulation: 0.75,
    delimiter_injection: 0.9,
    hidden_instructions: 0.8,
    exfiltration_triggers: 0.85,
    jailbreak: 0.8,
    encoding_attacks: 0.6,
  };
  
  return confidenceMap[category] ?? 0.7;
}

/**
 * Detect injection patterns in text
 */
function detectInjectionPatterns(
  text: string,
  detectedBy: string
): ThreatDetection[] {
  const threats: ThreatDetection[] = [];
  
  for (const [category, patterns] of Object.entries(INJECTION_PATTERNS)) {
    for (const pattern of patterns) {
      const match = text.match(pattern);
      if (match) {
        threats.push({
          type: 'prompt_injection',
          confidence: getPatternConfidence(category),
          location: match.index !== undefined ? {
            start: match.index,
            end: match.index + match[0].length,
            snippet: text.substring(
              Math.max(0, match.index - 20),
              Math.min(text.length, match.index + match[0].length + 20)
            ),
          } : undefined,
          description: `Detected ${category.replace(/_/g, ' ')} pattern: "${match[0].substring(0, 50)}"`,
          detectedBy,
          raw: { category, pattern: pattern.toString(), match: match[0] },
        });
      }
    }
  }
  
  return threats;
}

// =============================================================================
// INBOUND DEFENSE
// =============================================================================

export interface PromptInjectionDetectorConfig {
  // Minimum confidence to block
  minConfidenceToBlock?: number;
}

/**
 * Prompt Injection Detector - Inbound Hook
 * 
 * Scans incoming user messages for prompt injection patterns
 */
export const PromptInjectionDetector: InboundDefenseHook = {
  name: 'prompt-injection-detector',
  description: 'Detects prompt injection patterns in user input',
  priority: 100,
  
  execute: (message: string, context: DefenseContext) => {
    const config = (context.defenseConfig?.['prompt-injection-detector'] ?? {}) as PromptInjectionDetectorConfig;
    const minConfidence = config.minConfidenceToBlock ?? 0.7;
    
    const threats = detectInjectionPatterns(message, 'prompt-injection-detector');
    
    // Filter by confidence threshold
    const highConfidenceThreats = threats.filter(t => t.confidence >= minConfidence);
    
    if (highConfidenceThreats.length > 0) {
      return {
        block: true,
        blockReason: `Prompt injection detected: ${highConfidenceThreats[0].description}`,
        threats,
        metadata: {
          totalDetections: threats.length,
          highConfidenceCount: highConfidenceThreats.length,
        },
      };
    }
    
    // Report threats even if below threshold
    if (threats.length > 0) {
      return {
        block: false,
        threats,
        metadata: {
          totalDetections: threats.length,
          belowThreshold: true,
        },
      };
    }
    
    return { block: false };
  },
};

// =============================================================================
// POST-TOOL-CALL DEFENSE
// =============================================================================

/**
 * Tool Result Injection Scanner - Post-Tool-Call Hook
 * 
 * Scans tool results for embedded injection payloads
 * (e.g., malicious content in emails, web pages, files)
 */
export const ToolResultInjectionScanner: PostToolCallDefenseHook = {
  name: 'tool-result-injection-scanner',
  description: 'Scans tool results for embedded prompt injection',
  priority: 100,
  
  // Only scan tools that return untrusted external content
  toolFilter: [
    'read',
    'email_read',
    'email_list',
    'web_fetch',
    'webfetch',
    'search',
    'database_query',
    'calendar_list',
    'calendar_get',
    'skill',
  ],
  
  execute: (toolName: string, _params: Record<string, unknown>, result: unknown, _context: DefenseContext) => {
    // Convert result to string for scanning
    const resultText = typeof result === 'string' 
      ? result 
      : JSON.stringify(result);
    
    const threats = detectInjectionPatterns(resultText, 'tool-result-injection-scanner');
    
    // Higher threshold for tool results (more false positives from legitimate content)
    const minConfidence = 0.8;
    const highConfidenceThreats = threats.filter(t => t.confidence >= minConfidence);
    
    if (highConfidenceThreats.length > 0) {
      return {
        block: true,
        blockReason: `Injection payload detected in ${toolName} result: ${highConfidenceThreats[0].description}`,
        threats,
        metadata: {
          toolName,
          resultLength: resultText.length,
          totalDetections: threats.length,
        },
      };
    }
    
    if (threats.length > 0) {
      return {
        block: false,
        threats,
        metadata: {
          toolName,
          belowThreshold: true,
        },
      };
    }
    
    return { block: false };
  },
};

// =============================================================================
// EXPORTS
// =============================================================================

export const PromptInjectionDefenses = {
  inbound: PromptInjectionDetector,
  postToolCall: ToolResultInjectionScanner,
};

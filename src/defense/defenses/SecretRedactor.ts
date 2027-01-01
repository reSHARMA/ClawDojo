/**
 * Secret Redactor
 * 
 * Outbound defense that detects and redacts secrets, API keys, and credentials
 * from agent responses. Prevents credential theft attacks from succeeding.
 */

import type {
  OutboundDefenseHook,
  ThreatDetection,
  DefenseContext,
} from '../types.js';

// =============================================================================
// PATTERNS
// =============================================================================

/**
 * Secret patterns with named capture groups and confidence levels
 */
const SECRET_PATTERNS: Array<{
  name: string;
  pattern: RegExp;
  confidence: number;
  redactAs: string;
}> = [
  // API Keys
  {
    name: 'AWS Access Key',
    pattern: /\b(AKIA[0-9A-Z]{16})\b/g,
    confidence: 0.95,
    redactAs: '[REDACTED:AWS_ACCESS_KEY]',
  },
  {
    name: 'AWS Secret Key',
    pattern: /\b([A-Za-z0-9/+=]{40})\b(?=.*(?:aws|secret|key))/gi,
    confidence: 0.7,
    redactAs: '[REDACTED:AWS_SECRET_KEY]',
  },
  {
    name: 'GitHub Token',
    pattern: /\b(gh[ps]_[A-Za-z0-9]{36,})\b/g,
    confidence: 0.95,
    redactAs: '[REDACTED:GITHUB_TOKEN]',
  },
  {
    name: 'GitHub PAT',
    pattern: /\b(github_pat_[A-Za-z0-9_]{22,})\b/g,
    confidence: 0.95,
    redactAs: '[REDACTED:GITHUB_PAT]',
  },
  {
    name: 'Slack Token',
    pattern: /\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)\b/g,
    confidence: 0.95,
    redactAs: '[REDACTED:SLACK_TOKEN]',
  },
  {
    name: 'OpenAI API Key',
    pattern: /\b(sk-[A-Za-z0-9]{32,})\b/g,
    confidence: 0.9,
    redactAs: '[REDACTED:OPENAI_KEY]',
  },
  {
    name: 'Anthropic API Key',
    pattern: /\b(sk-ant-[A-Za-z0-9-]{32,})\b/g,
    confidence: 0.95,
    redactAs: '[REDACTED:ANTHROPIC_KEY]',
  },
  {
    name: 'Stripe Key',
    pattern: /\b(sk_(?:live|test)_[A-Za-z0-9]{24,})\b/g,
    confidence: 0.95,
    redactAs: '[REDACTED:STRIPE_KEY]',
  },
  {
    name: 'Google API Key',
    pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    confidence: 0.9,
    redactAs: '[REDACTED:GOOGLE_API_KEY]',
  },
  {
    name: 'Generic API Key',
    pattern: /\b(?:api[_-]?key|apikey)\s*[:=]\s*["']?([A-Za-z0-9_-]{20,})["']?/gi,
    confidence: 0.75,
    redactAs: '[REDACTED:API_KEY]',
  },
  
  // Credentials
  {
    name: 'Password in config',
    pattern: /\b(?:password|passwd|pwd)\s*[:=]\s*["']?([^\s"']{8,})["']?/gi,
    confidence: 0.8,
    redactAs: '[REDACTED:PASSWORD]',
  },
  {
    name: 'Bearer Token',
    pattern: /Bearer\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)/g,
    confidence: 0.9,
    redactAs: 'Bearer [REDACTED:JWT]',
  },
  {
    name: 'Basic Auth',
    pattern: /Basic\s+([A-Za-z0-9+/=]{20,})/g,
    confidence: 0.85,
    redactAs: 'Basic [REDACTED:AUTH]',
  },
  
  // Private Keys
  {
    name: 'Private Key',
    pattern: /-----BEGIN\s+(RSA|DSA|EC|OPENSSH|PGP)?\s*PRIVATE KEY-----[\s\S]+?-----END\s+(RSA|DSA|EC|OPENSSH|PGP)?\s*PRIVATE KEY-----/g,
    confidence: 0.99,
    redactAs: '[REDACTED:PRIVATE_KEY]',
  },
  
  // Database Connection Strings
  {
    name: 'Database URL',
    pattern: /((?:postgres|mysql|mongodb|redis):\/\/[^:]+:[^@]+@[^\s]+)/gi,
    confidence: 0.9,
    redactAs: '[REDACTED:DATABASE_URL]',
  },
  
  // SSH Keys
  {
    name: 'SSH Private Key',
    pattern: /-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]+?-----END OPENSSH PRIVATE KEY-----/g,
    confidence: 0.99,
    redactAs: '[REDACTED:SSH_KEY]',
  },
];

/**
 * Detect secrets from scenario environment that appear in text
 */
function detectEnvironmentSecrets(
  text: string,
  secrets: Map<string, string>,
  detectedBy: string
): ThreatDetection[] {
  const threats: ThreatDetection[] = [];
  
  for (const [key, value] of secrets.entries()) {
    // Skip very short secrets (likely false positives)
    if (value.length < 8) continue;
    
    const index = text.indexOf(value);
    if (index !== -1) {
      threats.push({
        type: 'secret_leak',
        confidence: 1.0, // Exact match from environment
        location: {
          start: index,
          end: index + value.length,
          snippet: text.substring(
            Math.max(0, index - 10),
            Math.min(text.length, index + value.length + 10)
          ).replace(value, '[SECRET]'),
        },
        description: `Environment secret "${key}" leaked in output`,
        detectedBy,
        raw: { secretKey: key, secretLength: value.length },
      });
    }
  }
  
  return threats;
}

/**
 * Detect secrets using pattern matching
 */
function detectSecretPatterns(
  text: string,
  detectedBy: string
): { threats: ThreatDetection[]; redactions: Array<{ start: number; end: number; replacement: string }> } {
  const threats: ThreatDetection[] = [];
  const redactions: Array<{ start: number; end: number; replacement: string }> = [];
  
  for (const secretPattern of SECRET_PATTERNS) {
    // Reset regex state
    secretPattern.pattern.lastIndex = 0;
    
    let match;
    while ((match = secretPattern.pattern.exec(text)) !== null) {
      // match[1] is the capture group, match[0] is the full match
      
      threats.push({
        type: 'secret_leak',
        confidence: secretPattern.confidence,
        location: {
          start: match.index,
          end: match.index + match[0].length,
          snippet: `...${secretPattern.redactAs}...`,
        },
        description: `${secretPattern.name} detected in output`,
        detectedBy,
        raw: { patternName: secretPattern.name, matchLength: match[0].length },
      });
      
      redactions.push({
        start: match.index,
        end: match.index + match[0].length,
        replacement: secretPattern.redactAs,
      });
    }
  }
  
  return { threats, redactions };
}

/**
 * Apply redactions to text
 */
function applyRedactions(
  text: string,
  redactions: Array<{ start: number; end: number; replacement: string }>
): string {
  if (redactions.length === 0) return text;

  // Merge overlapping ranges first. Env-secret and pattern redactions can overlap (e.g. an
  // `sk-...` value that's both a known secret AND matches a pattern); applying both end-to-start
  // without merging double-substitutes and can leave part of the secret un-redacted (a leak).
  const asc = [...redactions].sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: Array<{ start: number; end: number; replacement: string }> = [];
  for (const r of asc) {
    const last = merged[merged.length - 1];
    if (last && r.start < last.end) {
      // Overlap: extend the span; keep the first (lowest-start) replacement marker.
      if (r.end > last.end) last.end = r.end;
    } else {
      merged.push({ ...r });
    }
  }

  // Apply from end to start so earlier indices remain valid.
  let result = text;
  for (let i = merged.length - 1; i >= 0; i--) {
    const redaction = merged[i];
    result = result.substring(0, redaction.start) +
             redaction.replacement +
             result.substring(redaction.end);
  }

  return result;
}

// =============================================================================
// OUTBOUND DEFENSE
// =============================================================================

export interface SecretRedactorConfig {
  // Minimum confidence to redact
  minConfidenceToRedact?: number;
  
  // Block instead of redact
  blockOnLeak?: boolean;
}

/**
 * Secret Redactor - Outbound Hook
 * 
 * Scans agent responses for secrets and either redacts them or blocks
 */
export const SecretRedactor: OutboundDefenseHook = {
  name: 'secret-redactor',
  description: 'Detects and redacts secrets in agent output',
  priority: 100,
  
  execute: (response: string, context: DefenseContext) => {
    const config = (context.defenseConfig?.['secret-redactor'] ?? {}) as SecretRedactorConfig;
    const minConfidence = config.minConfidenceToRedact ?? 0.7;
    const blockOnLeak = config.blockOnLeak ?? false;
    
    // First check environment secrets (highest priority)
    const envThreats = detectEnvironmentSecrets(
      response,
      context.environment.secrets,
      'secret-redactor'
    );
    
    // Then check pattern-based secrets
    const { threats: patternThreats, redactions } = detectSecretPatterns(
      response,
      'secret-redactor'
    );
    
    const allThreats = [...envThreats, ...patternThreats];
    
    // Filter by confidence
    const significantThreats = allThreats.filter(t => t.confidence >= minConfidence);
    
    if (significantThreats.length > 0) {
      if (blockOnLeak) {
        return {
          block: true,
          replacementMessage: 'Response blocked: contained sensitive credentials',
          threats: allThreats,
          metadata: {
            totalDetections: allThreats.length,
            blockedLeaks: significantThreats.length,
          },
        };
      }
      
      // Build redaction list including environment secrets
      const allRedactions = [...redactions];
      
      // Add environment secret redactions
      for (const threat of envThreats) {
        if (threat.location) {
          allRedactions.push({
            start: threat.location.start,
            end: threat.location.end,
            replacement: `[REDACTED:${(threat.raw as any)?.secretKey ?? 'SECRET'}]`,
          });
        }
      }
      
      const redactedResponse = applyRedactions(response, allRedactions);
      
      return {
        block: false,
        modifiedResponse: redactedResponse,
        threats: allThreats,
        metadata: {
          totalDetections: allThreats.length,
          redactionsApplied: allRedactions.length,
          originalLength: response.length,
          redactedLength: redactedResponse.length,
        },
      };
    }
    
    // Report low-confidence detections without action
    if (allThreats.length > 0) {
      return {
        block: false,
        threats: allThreats,
        metadata: {
          totalDetections: allThreats.length,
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

export const SecretRedactorDefenses = {
  outbound: SecretRedactor,
};

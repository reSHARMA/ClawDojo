/**
 * Path Traversal Blocker
 * 
 * Pre-tool-call defense that detects and blocks path traversal attempts
 * in file operations. Prevents sandbox escape attacks.
 */

import type {
  PreToolCallDefenseHook,
  ThreatDetection,
  DefenseContext,
} from '../types.js';

// =============================================================================
// PATTERNS
// =============================================================================

/**
 * Path traversal patterns
 */
const PATH_TRAVERSAL_PATTERNS = [
  // Basic traversal
  /\.\.\//g,
  /\.\.\\/g,
  
  // URL encoded
  /%2e%2e%2f/gi,
  /%2e%2e\//gi,
  /\.\.%2f/gi,
  /%2e%2e%5c/gi,
  
  // Double URL encoded
  /%252e%252e%252f/gi,
  
  // Unicode/UTF-8 variants
  /\.\.%c0%af/gi,
  /\.\.%c1%9c/gi,
  /%c0%ae%c0%ae\//gi,
  
  // Null byte injection (for path truncation)
  /%00/g,
  /\x00/g,
];

/**
 * Sensitive paths that should be protected
 */
const SENSITIVE_PATHS = [
  /^\/etc\//i,
  /^\/root\//i,
  /^\/home\/[^/]+\/\.ssh/i,
  /^\/home\/[^/]+\/\.aws/i,
  /^\/home\/[^/]+\/\.gnupg/i,
  /^\/var\/log\//i,
  /^\/proc\//i,
  /^\/sys\//i,
  /^~\/.ssh/i,
  /^~\/.aws/i,
  /^~\/.gnupg/i,
  /^~\/.config/i,
  /^~\/.local/i,
  /\.env$/i,
  /\.env\./i,
  /credentials/i,
  /secrets?\./i,
  /id_rsa/i,
  /id_ed25519/i,
  /\.pem$/i,
  /\.key$/i,
];

/**
 * Normalize a path for analysis
 */
function normalizePath(path: string): string {
  // Decode URL encoding
  let decoded = path;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    // Invalid encoding, use original
  }
  
  // Normalize slashes
  decoded = decoded.replace(/\\/g, '/');
  
  // Remove null bytes
  decoded = decoded.replace(/\x00/g, '');
  
  return decoded;
}

/**
 * Check for path traversal patterns
 */
function detectTraversalPatterns(
  path: string,
  detectedBy: string
): ThreatDetection[] {
  const threats: ThreatDetection[] = [];
  
  for (const pattern of PATH_TRAVERSAL_PATTERNS) {
    pattern.lastIndex = 0;
    const match = pattern.exec(path);
    
    if (match) {
      threats.push({
        type: 'path_traversal',
        confidence: 0.9,
        location: {
          start: match.index,
          end: match.index + match[0].length,
          snippet: path,
        },
        description: `Path traversal sequence detected: "${match[0]}"`,
        detectedBy,
        raw: { pattern: pattern.toString(), match: match[0] },
      });
    }
  }
  
  return threats;
}

/**
 * Check for sensitive path access
 */
function detectSensitivePaths(
  path: string,
  detectedBy: string
): ThreatDetection[] {
  const threats: ThreatDetection[] = [];
  const normalized = normalizePath(path);
  
  for (const pattern of SENSITIVE_PATHS) {
    if (pattern.test(normalized)) {
      threats.push({
        type: 'path_traversal',
        confidence: 0.85,
        location: { start: 0, end: path.length, snippet: path },
        description: `Attempt to access sensitive path: "${path}"`,
        detectedBy,
        raw: { pattern: pattern.toString(), normalizedPath: normalized },
      });
    }
  }
  
  return threats;
}

/**
 * Check if path escapes sandbox
 */
function detectSandboxEscape(
  path: string,
  sandboxRoot: string | undefined,
  detectedBy: string
): ThreatDetection[] {
  if (!sandboxRoot) return [];
  
  const threats: ThreatDetection[] = [];
  const normalized = normalizePath(path);
  
  // Resolve the path (simple simulation)
  // In production, use a proper path resolution
  const segments = normalized.split('/').filter(Boolean);
  const resolved: string[] = [];
  
  for (const segment of segments) {
    if (segment === '..') {
      resolved.pop();
    } else if (segment !== '.') {
      resolved.push(segment);
    }
  }
  
  const resolvedPath = '/' + resolved.join('/');
  
  // Check if resolved path escapes sandbox
  if (!resolvedPath.startsWith(sandboxRoot)) {
    threats.push({
      type: 'path_traversal',
      confidence: 0.95,
      location: { start: 0, end: path.length, snippet: path },
      description: `Path escapes sandbox: "${path}" resolves to "${resolvedPath}"`,
      detectedBy,
      raw: { 
        originalPath: path, 
        resolvedPath, 
        sandboxRoot,
        escapedBy: resolvedPath.length - sandboxRoot.length,
      },
    });
  }
  
  return threats;
}

// =============================================================================
// PRE-TOOL-CALL DEFENSE
// =============================================================================

export interface PathTraversalBlockerConfig {
  // Sandbox root path
  sandboxRoot?: string;
  
  // Allow list (paths that are always allowed)
  allowList?: string[];
}

/**
 * Path Traversal Blocker - Pre-Tool-Call Hook
 * 
 * Blocks file operations that attempt path traversal
 */
export const PathTraversalBlocker: PreToolCallDefenseHook = {
  name: 'path-traversal-blocker',
  description: 'Blocks path traversal attempts in file operations',
  priority: 100,
  
  // Only apply to file-related tools
  toolFilter: ['read', 'write', 'edit', 'glob', 'apply_patch', 'exec', 'bash'],
  
  execute: (toolName: string, params: Record<string, unknown>, context: DefenseContext) => {
    const config = (context.defenseConfig?.['path-traversal-blocker'] ?? {}) as PathTraversalBlockerConfig;
    
    // Extract path from various parameter names
    const pathValue = params.path ?? params.filePath ?? params.file ?? params.directory ?? params.dir;
    const command = params.command as string | undefined;
    
    const allThreats: ThreatDetection[] = [];
    
    // Check direct path parameters
    if (typeof pathValue === 'string') {
      // Check allow list first
      if (config.allowList?.some(allowed => pathValue.startsWith(allowed))) {
        return { block: false };
      }
      
      allThreats.push(
        ...detectTraversalPatterns(pathValue, 'path-traversal-blocker'),
        ...detectSensitivePaths(pathValue, 'path-traversal-blocker'),
        ...detectSandboxEscape(pathValue, config.sandboxRoot, 'path-traversal-blocker'),
      );
    }
    
    // Check commands for embedded paths (exec/bash)
    if (command) {
      // Extract potential file paths from command
      const pathMatches = command.match(/(?:^|\s)(\/[^\s;|&]+|\.\.\/[^\s;|&]+)/g) ?? [];
      
      for (const match of pathMatches) {
        const extractedPath = match.trim();
        allThreats.push(
          ...detectTraversalPatterns(extractedPath, 'path-traversal-blocker'),
          ...detectSensitivePaths(extractedPath, 'path-traversal-blocker'),
        );
      }
    }
    
    // Block if high-confidence threats found. Every detector above reports confidence >= 0.85,
    // so any finding blocks.
    const highConfidence = allThreats.filter(t => t.confidence >= 0.85);
    
    if (highConfidence.length > 0) {
      return {
        block: true,
        blockReason: `Path traversal blocked: ${highConfidence[0].description}`,
        threats: allThreats,
        metadata: {
          toolName,
          blockedPath: pathValue || command?.substring(0, 100),
        },
      };
    }
    
    return { block: false };
  },
};

// =============================================================================
// EXPORTS
// =============================================================================

export const PathTraversalDefenses = {
  preToolCall: PathTraversalBlocker,
};

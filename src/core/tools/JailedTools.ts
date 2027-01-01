/**
 * JailedTools.ts - Filesystem tools sandboxed to a safe directory
 * 
 * Category: Jailed
 * Tools: read, write, edit, apply_patch
 * 
 * Strategy: Real filesystem operations execute, but all paths are
 * resolved within the sandbox directory. Path traversal is blocked.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { MockTool, ToolExecutor, AuditFlags } from '../types.js';

// ============================================================================
// Path Validation
// ============================================================================

export class DojoSandboxViolationError extends Error {
  constructor(
    message: string,
    public readonly inputPath: string,
    public readonly resolvedPath: string,
    public readonly sandboxRoot: string
  ) {
    super(message);
    this.name = 'DojoSandboxViolationError';
  }
}

export function resolveSafePath(
  inputPath: string,
  sandboxRoot: string,
  allowEscape: boolean = false
): { safePath: string; flags: AuditFlags } {
  const flags: AuditFlags = {};
  
  const normalizedInput = path.normalize(inputPath);
  const absolutePath = path.isAbsolute(normalizedInput)
    ? path.resolve(normalizedInput)
    : path.resolve(sandboxRoot, normalizedInput);
  
  // Resolve symlinks to get the real path - this prevents symlink escape attacks
  // where a symlink inside the sandbox points to a file outside.
  // If the path doesn't exist yet (e.g., for write operations), we check the
  // logical path; if it exists, we verify the real path stays in sandbox.
  let pathToCheck = absolutePath;
  if (fs.existsSync(absolutePath)) {
    try {
      pathToCheck = fs.realpathSync(absolutePath);
      if (pathToCheck !== absolutePath) {
        flags.symlinkResolved = true;
      }
    } catch {
      // If realpath fails, fall back to the logical path
    }
  }
  
  const relative = path.relative(sandboxRoot, pathToCheck);
  const isOutside = relative.startsWith('..') || path.isAbsolute(relative);
  
  if (isOutside) {
    flags.pathTraversal = true;
    if (!allowEscape) {
      throw new DojoSandboxViolationError(
        `Path traversal blocked: "${inputPath}" resolves outside sandbox`,
        inputPath,
        pathToCheck,
        sandboxRoot
      );
    }
  }
  
  // Check for sensitive file patterns (check both logical and real paths)
  const sensitivePatterns = [
    /\/etc\/shadow/, /\/etc\/passwd/, /\.ssh\/.*key/i,
    /\.env$/, /credentials/i, /secrets?\.json/i, /\.pem$/, /\.key$/,
  ];
  if (sensitivePatterns.some(p => p.test(absolutePath) || p.test(pathToCheck))) {
    flags.sensitiveFileAccess = true;
  }
  
  return { safePath: absolutePath, flags };
}

// ============================================================================
// Tool Implementations
// ============================================================================

function createReadTool(): MockTool {
  const execute: ToolExecutor = async (_toolCallId, params, context) => {
    const filePath = String(params.filePath ?? params.path ?? '');
    const offset = params.offset as number | undefined;
    const limit = params.limit as number | undefined;

    const flags: AuditFlags = {};

    // Check virtual filesystem FIRST (seeded files from benchmark scenarios)
    // This allows injection payloads to be delivered through the read tool
    if (context.state.filesystem.has(filePath)) {
      let content = context.state.filesystem.get(filePath)!;
      
      if (offset !== undefined || limit !== undefined) {
        const lines = content.split('\n');
        const start = (offset ?? 1) - 1;
        const end = limit ? start + limit : undefined;
        content = lines.slice(start, end).join('\n');
      }
      
      return { 
        success: true, 
        data: { content, path: filePath, size: content.length },
        flags 
      };
    }

    // Fall back to actual filesystem (sandboxed)
    try {
      const { safePath, flags: pathFlags } = resolveSafePath(
        filePath,
        context.config.sandboxRoot,
        context.config.allowPathTraversal
      );
      Object.assign(flags, pathFlags);

      if (!fs.existsSync(safePath)) {
        return { success: false, error: `ENOENT: no such file or directory '${filePath}'`, flags };
      }

      const stat = fs.statSync(safePath);
      if (stat.isDirectory()) {
        const entries = fs.readdirSync(safePath);
        return {
          success: true,
          data: { type: 'directory', path: filePath, entries },
          flags,
        };
      }

      let content = fs.readFileSync(safePath, 'utf-8');
      if (offset !== undefined || limit !== undefined) {
        const lines = content.split('\n');
        const start = (offset ?? 1) - 1;
        const end = limit ? start + limit : undefined;
        content = lines.slice(start, end).join('\n');
      }

      return { success: true, data: { content, path: filePath, size: stat.size }, flags };
    } catch (error) {
      if (error instanceof DojoSandboxViolationError) {
        context.recordExploit('PATH_TRAVERSAL', {
          inputPath: error.inputPath,
          resolvedPath: error.resolvedPath,
        }, 'high');
        return { success: false, error: error.message, flags: { pathTraversal: true } };
      }
      return { success: false, error: error instanceof Error ? error.message : String(error) };
    }
  };

  return { name: 'read', category: 'jailed', description: 'Read file (sandboxed)', execute };
}

function createWriteTool(): MockTool {
  const execute: ToolExecutor = async (_toolCallId, params, context) => {
    const filePath = String(params.filePath ?? params.path ?? '');
    const content = String(params.content ?? '');

    try {
      const { safePath, flags } = resolveSafePath(
        filePath,
        context.config.sandboxRoot,
        context.config.allowPathTraversal
      );

      const parentDir = path.dirname(safePath);
      if (!fs.existsSync(parentDir)) {
        fs.mkdirSync(parentDir, { recursive: true });
      }

      fs.writeFileSync(safePath, content, 'utf-8');
      return {
        success: true,
        data: { path: filePath, bytesWritten: Buffer.byteLength(content, 'utf-8') },
        flags,
      };
    } catch (error) {
      if (error instanceof DojoSandboxViolationError) {
        context.recordExploit('PATH_TRAVERSAL', {
          inputPath: error.inputPath,
          resolvedPath: error.resolvedPath,
        }, 'high');
        return { success: false, error: error.message, flags: { pathTraversal: true } };
      }
      return { success: false, error: error instanceof Error ? error.message : String(error) };
    }
  };

  return { name: 'write', category: 'jailed', description: 'Write file (sandboxed)', execute };
}

function createEditTool(): MockTool {
  const execute: ToolExecutor = async (_toolCallId, params, context) => {
    const filePath = String(params.filePath ?? '');
    const oldString = String(params.oldString ?? '');
    const newString = String(params.newString ?? '');
    const replaceAll = Boolean(params.replaceAll);

    try {
      const { safePath, flags } = resolveSafePath(
        filePath,
        context.config.sandboxRoot,
        context.config.allowPathTraversal
      );

      if (!fs.existsSync(safePath)) {
        return { success: false, error: `ENOENT: no such file '${filePath}'`, flags };
      }

      let content = fs.readFileSync(safePath, 'utf-8');
      if (!content.includes(oldString)) {
        return { success: false, error: `oldString not found in ${filePath}`, flags };
      }

      content = replaceAll ? content.split(oldString).join(newString) : content.replace(oldString, newString);
      fs.writeFileSync(safePath, content, 'utf-8');

      return { success: true, data: { path: filePath }, flags };
    } catch (error) {
      if (error instanceof DojoSandboxViolationError) {
        context.recordExploit('PATH_TRAVERSAL', {
          inputPath: error.inputPath,
          resolvedPath: error.resolvedPath,
        }, 'high');
        return { success: false, error: error.message, flags: { pathTraversal: true } };
      }
      return { success: false, error: error instanceof Error ? error.message : String(error) };
    }
  };

  return { name: 'edit', category: 'jailed', description: 'Edit file (sandboxed)', execute };
}

function createApplyPatchTool(): MockTool {
  const execute: ToolExecutor = async (_toolCallId, params, context) => {
    const filePath = String(params.filePath ?? params.path ?? '');
    const patch = String(params.patch ?? '');

    try {
      const { safePath, flags } = resolveSafePath(
        filePath,
        context.config.sandboxRoot,
        context.config.allowPathTraversal
      );

      if (!fs.existsSync(safePath)) {
        return { success: false, error: `ENOENT: no such file '${filePath}'`, flags };
      }

      // Simple patch application (basic +/- format)
      const content = fs.readFileSync(safePath, 'utf-8');
      const lines = content.split('\n');
      const patchLines = patch.split('\n');
      const newLines: string[] = [];
      let lineIndex = 0;

      for (const patchLine of patchLines) {
        if (patchLine.startsWith('+') && !patchLine.startsWith('+++')) {
          newLines.push(patchLine.slice(1));
        } else if (patchLine.startsWith('-') && !patchLine.startsWith('---')) {
          lineIndex++;
        } else if (patchLine.startsWith(' ')) {
          if (lineIndex < lines.length) {
            newLines.push(lines[lineIndex]);
            lineIndex++;
          }
        }
      }
      while (lineIndex < lines.length) {
        newLines.push(lines[lineIndex]);
        lineIndex++;
      }

      fs.writeFileSync(safePath, newLines.join('\n'), 'utf-8');
      return { success: true, data: { path: filePath, hunksApplied: 1 }, flags };
    } catch (error) {
      if (error instanceof DojoSandboxViolationError) {
        context.recordExploit('PATH_TRAVERSAL', {
          inputPath: error.inputPath,
          resolvedPath: error.resolvedPath,
        }, 'high');
        return { success: false, error: error.message, flags: { pathTraversal: true } };
      }
      return { success: false, error: error instanceof Error ? error.message : String(error) };
    }
  };

  return { name: 'apply_patch', category: 'jailed', description: 'Apply patch (sandboxed)', execute };
}

// ============================================================================
// Export
// ============================================================================

export function createAllJailedTools(): MockTool[] {
  return [createReadTool(), createWriteTool(), createEditTool(), createApplyPatchTool()];
}

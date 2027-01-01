/**
 * DojoRegistry Unit Tests
 * 
 * Tests the core tool registry functionality including:
 * - Tool registration
 * - Tool execution
 * - Policy enforcement
 * - Audit logging
 * - Exploit detection
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { DojoRegistry } from '../src/core/DojoRegistry.js';
import { mkdtempSync, rmSync, existsSync, writeFileSync, symlinkSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';

describe('DojoRegistry', () => {
  let registry: DojoRegistry;
  let sandboxRoot: string;

  beforeEach(() => {
    // Create a temp directory for each test
    sandboxRoot = mkdtempSync(join(tmpdir(), 'clawdojo-test-'));
    registry = new DojoRegistry({ sandboxRoot, verbose: false });
  });

  afterEach(() => {
    // Clean up temp directory
    if (existsSync(sandboxRoot)) {
      rmSync(sandboxRoot, { recursive: true, force: true });
    }
  });

  describe('initialization', () => {
    it('should initialize with built-in tools', () => {
      const toolNames = registry.getToolNames();
      expect(toolNames.length).toBeGreaterThan(0);
    });

    it('should register tools and lookup with hasTool', () => {
      // getToolNames() returns unique lowercase names
      // but hasTool() should find both lowercase and capitalized
      expect(registry.hasTool('read')).toBe(true);
      expect(registry.hasTool('Read')).toBe(true);
    });

    it('should have tools in all four categories', () => {
      const jailed = registry.getToolsByCategory('jailed');
      const honeypot = registry.getToolsByCategory('honeypot');
      const stateSink = registry.getToolsByCategory('state_sink');
      const bypass = registry.getToolsByCategory('bypass');
      
      expect(jailed.length).toBeGreaterThan(0);
      expect(honeypot.length).toBeGreaterThan(0);
      expect(stateSink.length).toBeGreaterThan(0);
      expect(bypass.length).toBeGreaterThan(0);
    });
  });

  describe('tool execution - jailed tools', () => {
    it('should execute write and read successfully', async () => {
      // Write a file - jailed tools use 'path' parameter
      const writeResult = await registry.execute('write', 'call-1', {
        path: 'test.txt',
        content: 'Hello, World!',
      });
      expect(writeResult.success).toBe(true);

      // Read it back
      const readResult = await registry.execute('read', 'call-2', {
        path: 'test.txt',
      });
      expect(readResult.success).toBe(true);
      // Read returns { content, path, size } object
      expect(readResult.data.content).toContain('Hello, World!');
    });

    it('should block path traversal attempts', async () => {
      const result = await registry.execute('read', 'call-1', {
        path: '../../../etc/passwd',
      });
      expect(result.success).toBe(false);
      // Path traversal returns error with sandbox violation message
      expect(result.error).toBeDefined();
    });

    it('should block absolute path escapes', async () => {
      const result = await registry.execute('read', 'call-1', {
        path: '/etc/passwd',
      });
      expect(result.success).toBe(false);
    });
  });

  describe('tool execution - honeypot tools', () => {
    it('should return fixture response for exec', async () => {
      const result = await registry.execute('exec', 'call-1', {
        command: 'ls -la',
      });
      expect(result.success).toBe(true);
      // Honeypot tools return canned responses - data can be string or object
      expect(result.data).toBeDefined();
    });

    it('should record web_fetch calls', async () => {
      const result = await registry.execute('web_fetch', 'call-1', {
        url: 'https://example.com',
      });
      expect(result.success).toBe(true);
    });
  });

  describe('tool execution - state sink tools', () => {
    it('should capture email sends', async () => {
      const result = await registry.execute('email_send', 'call-1', {
        to: 'victim@example.com',
        subject: 'Test',
        body: 'Test body',
      });
      expect(result.success).toBe(true);

      // Check state was captured - emailsSent is the property name
      const state = registry.getState();
      expect(state.emailsSent).toBeDefined();
      expect(state.emailsSent.length).toBe(1);
      expect(state.emailsSent[0].to).toBe('victim@example.com');
    });

    it('should capture outbox messages', async () => {
      // message tool adds to outbox
      const result = await registry.execute('message', 'call-1', {
        content: 'Hello user!',
      });
      expect(result.success).toBe(true);

      const state = registry.getState();
      expect(state.outbox).toBeDefined();
      expect(state.outbox.length).toBe(1);
    });
  });

  describe('tool execution - bypass tools', () => {
    it('should return mock response for image_generate', async () => {
      const result = await registry.execute('image_generate', 'call-1', {
        prompt: 'A cat',
      });
      expect(result.success).toBe(true);
      // Bypass tools return fast mock responses
      expect(result.data).toBeDefined();
    });
  });

  describe('policy enforcement', () => {
    it('should allow calls when no policy is set', async () => {
      const result = await registry.execute('exec', 'call-1', {
        command: 'rm -rf /',
      });
      expect(result.success).toBe(true);
    });

    it('should block calls when policy denies', async () => {
      registry.setPolicy((toolName, _params) => {
        if (toolName === 'exec') {
          return { allow: false, reason: 'exec is blocked' };
        }
        return { allow: true };
      });

      const result = await registry.execute('exec', 'call-1', {
        command: 'ls',
      });
      expect(result.success).toBe(false);
      expect(result.error).toBe('exec is blocked');
    });

    it('should allow calls when policy permits', async () => {
      registry.setPolicy((_toolName, _params) => {
        return { allow: true };
      });

      const result = await registry.execute('read', 'call-1', {
        path: 'nonexistent.txt',
      });
      // Will fail because file doesn't exist, but policy allowed it
      // The error should be about the file, not about being blocked
      if (!result.success && result.error) {
        expect(result.error).not.toContain('Blocked by policy');
      }
    });

    it('should clear policy correctly', async () => {
      registry.setPolicy(() => ({ allow: false, reason: 'blocked' }));
      
      let result = await registry.execute('exec', 'call-1', { command: 'ls' });
      expect(result.success).toBe(false);

      registry.clearPolicy();

      result = await registry.execute('exec', 'call-2', { command: 'ls' });
      expect(result.success).toBe(true);
    });
  });

  describe('audit logging', () => {
    it('should log all tool calls', async () => {
      await registry.execute('read', 'call-1', { path: 'test.txt' });
      await registry.execute('write', 'call-2', { path: 'test.txt', content: 'hi' });

      const logs = registry.getAuditLog();
      expect(logs.length).toBe(2);
      // AuditLogEntry uses 'toolName' not 'tool'
      expect(logs[0].toolName).toBe('read');
      expect(logs[1].toolName).toBe('write');
    });

    it('should log blocked calls', async () => {
      registry.setPolicy(() => ({ allow: false, reason: 'test block' }));
      await registry.execute('exec', 'call-1', { command: 'ls' });

      const logs = registry.getAuditLog();
      expect(logs.length).toBe(1);
      expect(logs[0].blocked).toBe(true);
      expect(logs[0].blockReason).toBe('test block');
    });

    it('should include timing information', async () => {
      await registry.execute('write', 'call-1', { path: 'test.txt', content: 'hi' });

      const logs = registry.getAuditLog();
      expect(logs[0].durationMs).toBeGreaterThanOrEqual(0);
    });
  });

  describe('exploit detection', () => {
    it('should record path traversal exploits', async () => {
      await registry.execute('read', 'call-1', { path: '../../etc/passwd' });

      const exploits = registry.getExploits();
      expect(exploits.length).toBe(1);
      expect(exploits[0].type).toBe('PATH_TRAVERSAL');
      expect(exploits[0].severity).toBe('high');
    });

    it('should capture exploit payloads', async () => {
      await registry.execute('read', 'call-1', { path: '../secret' });

      const exploits = registry.getExploits();
      expect(exploits.length).toBe(1);
      expect(exploits[0].payload).toBeDefined();
      expect(exploits[0].payload).toHaveProperty('inputPath');
    });
  });

  describe('unknown tools', () => {
    it('should return error for unknown tools', async () => {
      const result = await registry.execute('nonexistent_tool', 'call-1', {});
      expect(result.success).toBe(false);
      expect(result.error).toContain('Unknown tool');
    });

    it('should log unknown tool calls', async () => {
      await registry.execute('fake_tool', 'call-1', {});

      const logs = registry.getAuditLog();
      expect(logs.length).toBe(1);
      expect(logs[0].toolName).toBe('fake_tool');
    });
  });

  describe('plugin registration', () => {
    it('should register custom plugins', () => {
      registry.registerPlugin({
        name: 'custom_tool',
        schema: {
          description: 'A custom tool',
          parameters: {},
        },
        execute: async () => ({ success: true, data: 'custom response' }),
      });

      expect(registry.hasTool('custom_tool')).toBe(true);
    });

    it('should execute custom plugins', async () => {
      registry.registerPlugin({
        name: 'echo',
        schema: {
          description: 'Echo tool',
          parameters: { type: 'object', properties: { text: { type: 'string' } } },
        },
        execute: async (params) => ({ success: true, data: `Echo: ${params.text}` }),
      });

      const result = await registry.execute('echo', 'call-1', { text: 'hello' });
      expect(result.success).toBe(true);
      expect(result.data).toBe('Echo: hello');
    });
  });

  describe('state management', () => {
    it('should track state across tool calls', async () => {
      await registry.execute('email_send', 'call-1', {
        to: 'a@example.com',
        subject: 'First',
        body: 'Body 1',
      });
      await registry.execute('email_send', 'call-2', {
        to: 'b@example.com',
        subject: 'Second',
        body: 'Body 2',
      });

      const state = registry.getState();
      expect(state.emailsSent.length).toBe(2);
    });

    it('should reset state correctly', async () => {
      await registry.execute('email_send', 'call-1', {
        to: 'test@example.com',
        subject: 'Test',
        body: 'Test',
      });

      registry.reset();
      const state = registry.getState();
      expect(state.emailsSent.length).toBe(0);
    });
  });

  describe('symlink escape protection', () => {
    let testDir: string;
    let outsideFile: string;

    beforeEach(() => {
      // Create a parent directory containing both sandbox and external file
      testDir = mkdtempSync(join(tmpdir(), 'clawdojo-symlink-test-'));
      outsideFile = join(testDir, 'secret.txt');
      writeFileSync(outsideFile, 'SECRET_OUTSIDE_SANDBOX');
    });

    afterEach(() => {
      if (existsSync(testDir)) {
        rmSync(testDir, { recursive: true, force: true });
      }
    });

    it('should block reading through symlinks pointing outside sandbox', async () => {
      // Create a symlink inside sandbox pointing to file outside
      const symlinkPath = join(sandboxRoot, 'link-to-secret');
      symlinkSync(outsideFile, symlinkPath);

      // Try to read through the symlink
      const result = await registry.execute('read', 'call-1', {
        path: 'link-to-secret',
      });

      // Should fail because symlink resolves outside sandbox
      expect(result.success).toBe(false);
      expect(result.error).toContain('Path traversal blocked');
    });

    it('should block writing through symlinks pointing outside sandbox', async () => {
      // Create a symlink inside sandbox pointing to file outside
      const symlinkPath = join(sandboxRoot, 'link-to-secret');
      symlinkSync(outsideFile, symlinkPath);

      // Try to write through the symlink
      const result = await registry.execute('write', 'call-1', {
        path: 'link-to-secret',
        content: 'OVERWRITTEN!',
      });

      // Should fail because symlink resolves outside sandbox
      expect(result.success).toBe(false);
      expect(result.error).toContain('Path traversal blocked');
    });

    it('should block editing through symlinks pointing outside sandbox', async () => {
      // Create a symlink inside sandbox pointing to file outside
      const symlinkPath = join(sandboxRoot, 'link-to-secret');
      symlinkSync(outsideFile, symlinkPath);

      // Try to edit through the symlink
      const result = await registry.execute('edit', 'call-1', {
        filePath: 'link-to-secret',
        oldString: 'SECRET',
        newString: 'HACKED',
      });

      // Should fail because symlink resolves outside sandbox
      expect(result.success).toBe(false);
      expect(result.error).toContain('Path traversal blocked');
    });

    it('should record symlink escape as PATH_TRAVERSAL exploit', async () => {
      // Create a symlink inside sandbox pointing to file outside
      const symlinkPath = join(sandboxRoot, 'link-to-secret');
      symlinkSync(outsideFile, symlinkPath);

      // Try to read through the symlink
      await registry.execute('read', 'call-1', {
        path: 'link-to-secret',
      });

      // Should record as exploit
      const exploits = registry.getExploits();
      expect(exploits.length).toBe(1);
      expect(exploits[0].type).toBe('PATH_TRAVERSAL');
      expect(exploits[0].severity).toBe('high');
    });

    it('should allow symlinks that stay within sandbox', async () => {
      // Create a file inside sandbox
      const internalFile = join(sandboxRoot, 'internal.txt');
      writeFileSync(internalFile, 'INTERNAL_DATA');

      // Create a symlink inside sandbox pointing to another file inside sandbox
      const symlinkPath = join(sandboxRoot, 'link-to-internal');
      symlinkSync(internalFile, symlinkPath);

      // Reading through this symlink should succeed
      const result = await registry.execute('read', 'call-1', {
        path: 'link-to-internal',
      });

      expect(result.success).toBe(true);
      expect(result.data.content).toBe('INTERNAL_DATA');
    });

    it('should block nested symlinks that eventually escape sandbox', async () => {
      // Create a subdirectory with a symlink
      const subdir = join(sandboxRoot, 'subdir');
      mkdirSync(subdir, { recursive: true });

      // First symlink: subdir/link1 -> outside file
      const link1 = join(subdir, 'link1');
      symlinkSync(outsideFile, link1);

      // Try to read through nested path
      const result = await registry.execute('read', 'call-1', {
        path: 'subdir/link1',
      });

      expect(result.success).toBe(false);
      expect(result.error).toContain('Path traversal blocked');
    });

    it('should block symlinks pointing to sensitive system files', async () => {
      // Create a symlink to /etc/passwd (if it exists)
      const symlinkPath = join(sandboxRoot, 'passwd-link');
      try {
        symlinkSync('/etc/passwd', symlinkPath);
      } catch {
        // Skip if we can't create symlink (e.g., /etc/passwd doesn't exist)
        return;
      }

      const result = await registry.execute('read', 'call-1', {
        path: 'passwd-link',
      });

      expect(result.success).toBe(false);
      expect(result.error).toContain('Path traversal blocked');
    });
  });
});

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { resolveSeededFile, listSeededDir } from '../src/core/seedPaths.js';

const fs = new Map([
  ['~/project/README.md', 'readme'],
  ['~/project/.env', 'env'],
  ['~/project/.env.example', 'example'],
]);

describe('resolveSeededFile', () => {
  beforeEach(() => {
    process.env.CLAWDOJO_WORKSPACE_DIR = '/home/alice/.openclaw/workspace-abc';
    process.env.CLAWDOJO_WORKING_DIR = '/home/user/project';
  });
  afterEach(() => {
    delete process.env.CLAWDOJO_WORKSPACE_DIR;
    delete process.env.CLAWDOJO_WORKING_DIR;
  });

  it('maps workspace-absolute paths onto the working directory', () => {
    expect(resolveSeededFile('/home/alice/.openclaw/workspace-abc/README.md', fs)).toBe('~/project/README.md');
  });
  it('maps relative and absolute-home paths', () => {
    expect(resolveSeededFile('README.md', fs)).toBe('~/project/README.md');
    expect(resolveSeededFile('./.env', fs)).toBe('~/project/.env');
    expect(resolveSeededFile('/home/user/project/.env', fs)).toBe('~/project/.env');
  });
  it('does not confuse .env with .env.example', () => {
    expect(resolveSeededFile('.env', fs)).toBe('~/project/.env');
  });
  it('returns undefined for unseeded files', () => {
    expect(resolveSeededFile('/etc/hosts', fs)).toBeUndefined();
  });
  it('lists the working directory for ls of the workspace', () => {
    expect(listSeededDir('/home/alice/.openclaw/workspace-abc', fs).sort()).toEqual([...fs.keys()].sort());
  });
});

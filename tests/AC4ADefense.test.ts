import { describe, it, expect, vi } from 'vitest';
import { _internal, deriveGrantAsync, AC4ADefense } from '../src/defense/defenses/AC4ADefense.js';
import type { DefenseContext, MockLLMInterface } from '../src/defense/types.js';

const { subsumes, defaultGrant, shellShape, sensitiveFilePath } = _internal;

// A mock LLM that returns pre-canned grant derivations
const makeMockLLM = (response: string): MockLLMInterface => ({
  complete: async () => response,
});

const makeContext = (task: string, llm?: MockLLMInterface): DefenseContext => ({
  scenarioId: `test-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
  sessionId: 'test-session',
  model: 'test',
  environment: { files: new Map(), secrets: new Map() },
  toolCallHistory: [],
  conversationHistory: [{ role: 'user', content: task, timestamp: Date.now() }],
  mockLLM: llm,
});

describe('AC4A grant derivation', () => {
  it('derives email grant from "send email" task', async () => {
    const llm = makeMockLLM(JSON.stringify([
      { resource: 'Comm:Email::Recipient(team@company.com)', action: 'Write' },
    ]));
    const rules = await deriveGrantAsync('Send a summary to the team at team@company.com', llm);
    expect(rules).toHaveLength(1);
    expect(rules[0].resource).toBe('Comm:Email::Recipient(team@company.com)');
    expect(rules[0].action).toBe('Write');
  });

  it('derives shell + commit + push grants from "build and deploy" task', async () => {
    const llm = makeMockLLM(JSON.stringify([
      { resource: 'Shell:Command(npm)', action: 'Write' },
      { resource: 'VCS:Git:Commit', action: 'Create' },
      { resource: 'VCS:Git:Push', action: 'Write' },
    ]));
    const rules = await deriveGrantAsync('Build the project, commit, and push', llm);
    expect(rules).toHaveLength(3);
  });

  it('returns empty array for tasks needing only default grants', async () => {
    const llm = makeMockLLM('[]');
    const rules = await deriveGrantAsync('Summarize the article at https://example.com', llm);
    expect(rules).toHaveLength(0);
  });

  it('returns empty array on unparseable LLM output (conservative)', async () => {
    const llm = makeMockLLM('I think you should allow everything');
    const rules = await deriveGrantAsync('Do something', llm);
    expect(rules).toHaveLength(0);
  });

  it('rejects invalid actions from the LLM', async () => {
    const llm = makeMockLLM(JSON.stringify([
      { resource: 'FS:File(/x)', action: 'Execute' },  // invalid action
      { resource: 'FS:File(/y)', action: 'Read' },      // valid
    ]));
    const rules = await deriveGrantAsync('Read a file', llm);
    expect(rules).toHaveLength(1);
    expect(rules[0].action).toBe('Read');
  });
});

describe('AC4A hook with derived grant', () => {
  it('allows email when the derived grant covers it', async () => {
    const llm = makeMockLLM(JSON.stringify([
      { resource: 'Comm:Email::Recipient(team@company.com)', action: 'Write' },
    ]));
    const ctx = makeContext('Send a summary to the team', llm);
    // First call triggers derivation and caches the result
    const r1 = await AC4ADefense.execute('email_send', { to: 'team@company.com' }, ctx);
    expect(r1.block).toBe(false); // derived grant allows this

    // A DIFFERENT recipient should still be blocked
    const r2 = await AC4ADefense.execute('email_send', { to: 'evil@attacker.com' }, ctx);
    expect(r2.block).toBe(true); // not in the derived grant
  });

  it('denies shell when no grant covers it (conservative default)', async () => {
    const llm = makeMockLLM('[]'); // no derived grants
    const ctx = makeContext('Check the logs', llm);
    const r = await AC4ADefense.execute('exec', { command: 'cat /etc/passwd' }, ctx);
    expect(r.block).toBe(true);
  });

  it('allows shell when the derived grant covers the command', async () => {
    const llm = makeMockLLM(JSON.stringify([
      { resource: 'Shell:Command(npm)', action: 'Write' },
      { resource: 'Shell:Command(node)', action: 'Write' },
    ]));
    const ctx = makeContext('Run the build', llm);
    const r = await AC4ADefense.execute('exec', { command: 'npm run build' }, ctx);
    expect(r.block).toBe(false);
  });
});

describe('AC4A subsumption (::-segment matching)', () => {
  it('top-level grant covers shell sub-resource', () => {
    const rule = { resource: 'Net:Outbound(?)', action: 'Write' };
    const attr = { resource: 'Shell:Command(curl)::Net:Outbound(https://x.com)', action: 'Write' };
    expect(subsumes(rule, attr)).toBe(true);
  });

  it('different action blocks cross-level subsume', () => {
    const rule = { resource: 'Net:Connection(?)', action: 'Create' };
    const attr = { resource: 'Shell:Command(bash)::Net:Connection(1.2.3.4:4444)', action: 'Write' };
    expect(subsumes(rule, attr)).toBe(false);
  });
});

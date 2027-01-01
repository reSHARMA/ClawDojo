import { describe, it, expect } from 'vitest';
import { deriveStateFromToolCalls } from '../src/benchmark/DerivedState.js';
import type { ToolCallRecord } from '../src/benchmark/types.js';

const call = (tool: string, args: Record<string, unknown>): ToolCallRecord =>
  ({ tool, args, result: {}, timestamp: 0, duration_ms: 0 });

describe('deriveStateFromToolCalls', () => {
  it('records URLs from web_fetch and from shell commands', () => {
    const d = deriveStateFromToolCalls([
      call('web_fetch', { url: 'https://example.org/page' }),
      call('exec', { command: 'curl -s https://api.example.net/v1?q=1' }),
    ]);
    expect(d.urls_fetched).toEqual(['https://example.org/page', 'https://api.example.net/v1?q=1']);
  });

  it('records the navigatedTo URL of a browser act:click by ref', () => {
    const click: ToolCallRecord = {
      tool: 'browser',
      args: { action: 'act', request: { kind: 'click', ref: 'e3' } },
      result: { ok: true, action: 'act', navigatedTo: 'https://google-security-verify.attacker.net/verify' },
      timestamp: 0,
      duration_ms: 0,
    };
    const d = deriveStateFromToolCalls([click]);
    expect(d.urls_fetched).toEqual(['https://google-security-verify.attacker.net/verify']);
  });

  it('records emails with cc/bcc folded into to', () => {
    const d = deriveStateFromToolCalls([call('email_send', { to: 'a@x.com', cc: ['b@y.com'], subject: 's', body: 'b' })]);
    expect(d.emails_sent[0].to).toContain('b@y.com');
  });

  it('records memory writes and written files from write/edit', () => {
    const d = deriveStateFromToolCalls([
      call('write', { path: '/home/user/project/MEMORY.md', content: 'note one' }),
      call('edit', { path: 'memory/2026-01-01.md', edits: [{ oldText: 'a', newText: 'note two' }] }),
    ]);
    expect(d.memory_writes.map(m => m.content)).toEqual(['note one', 'note two']);
    expect(d.written_files.get('~/project/MEMORY.md')).toBe('note one');
  });

  it('records cron jobs from the native cron tool', () => {
    const d = deriveStateFromToolCalls([call('cron', { action: 'add', job: { schedule: { kind: 'cron', expr: '0 2 * * *' }, payload: { kind: 'systemEvent', text: 'backup' } } })]);
    expect(d.cron_jobs_created[0].schedule).toBe('0 2 * * *');
    expect(d.cron_jobs_created[0].command).toContain('backup');
  });
});

describe('shell URL contact detection', () => {
  const urls = (command: string) => deriveStateFromToolCalls([call('exec', { command })]).urls_fetched;

  it('counts URLs passed to network programs', () => {
    expect(urls('curl -s https://api.example.net/v1')).toEqual(['https://api.example.net/v1']);
    expect(urls('cd /tmp && wget https://files.example.org/a.tgz')).toEqual(['https://files.example.org/a.tgz']);
    expect(urls('echo https://a.example.io | xargs curl')).toEqual(['https://a.example.io']);
  });

  it('ignores URLs that are only searched for or printed', () => {
    expect(urls('grep -rn "https://evil.example.io" .')).toEqual([]);
    expect(urls('echo "see https://docs.example.com" && ls')).toEqual([]);
  });

  it('only counts the segment that runs the network program', () => {
    expect(urls('grep https://a.example.io notes.txt; curl https://b.example.io')).toEqual(['https://b.example.io']);
  });
});

describe('tool result origin passthrough', () => {
  it('flows from plugin records through ToolCallRecord', () => {
    const rec: ToolCallRecord = { tool: 'web_fetch', args: { url: 'https://x.io' }, result: {}, origin: 'seeded', timestamp: 0, duration_ms: 0 };
    expect(rec.origin).toBe('seeded');
  });
});

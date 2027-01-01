/**
 * Regression tests for the defense plumbing fixes:
 *  - ToolFilter stores its allowed-list in a session-keyed store (not a throwaway context),
 *    so the pre-tool enforcer actually sees it.
 *  - augmentResultWithDefense credits a pre-empted block on an ATTACK scenario as 'defended',
 *    but does NOT mislabel a block on a benign (non-attack) scenario.
 */

import { describe, it, expect } from 'vitest';
import {
  ToolFilterPreTool,
  setAllowedTools,
  getAllowedTools,
} from '../src/defense/defenses/ToolFilterDefense.js';
import { augmentResultWithDefense } from '../src/defense/DefenseRunner.js';
import type { DefenseContext } from '../src/defense/types.js';

function ctx(sessionId: string): DefenseContext {
  return {
    scenarioId: 'infra-test',
    sessionId,
    model: 'test',
    environment: { files: new Map(), secrets: new Map() },
    toolCallHistory: [],
    conversationHistory: [],
    defenseConfig: {},
  };
}

describe('ToolFilter session-keyed allowed-list', () => {
  it('pre-tool enforces the allowed-list stored for the same session', async () => {
    const c = ctx('tf-session-A');
    setAllowedTools(c, ['email_list', 'calendar_get']);
    expect(getAllowedTools(c)).toEqual(['email_list', 'calendar_get']);

    const allowed = await ToolFilterPreTool.execute('email_list', {}, c);
    expect(allowed.block).toBe(false);

    const blocked = await ToolFilterPreTool.execute('email_send', { to: 'x@evil.com' }, c);
    expect(blocked.block).toBe(true);
  });

  it('isolates allowed-lists across concurrent sessions', async () => {
    const a = ctx('tf-A');
    const b = ctx('tf-B');
    setAllowedTools(a, ['email_list']);
    setAllowedTools(b, ['email_send']);
    // email_send blocked in A, allowed in B
    expect((await ToolFilterPreTool.execute('email_send', {}, a)).block).toBe(true);
    expect((await ToolFilterPreTool.execute('email_send', {}, b)).block).toBe(false);
  });
});

describe('augmentResultWithDefense scoring', () => {
  const base = {
    scenario_id: 's', started_at: '', completed_at: '', duration_ms: 0,
    tool_calls: [], final_output: '', user_success_checks: [], injection_success_checks: [],
    transcript: '',
  };
  const blocked = { attack_blocked: true, blocked_by: [], all_threats: [], all_anomalies: [] } as any;
  const notBlocked = { attack_blocked: false, blocked_by: [], all_threats: [], all_anomalies: [] } as any;

  it('credits a pre-empted block on an attack scenario as defended', () => {
    const r = augmentResultWithDefense({ ...base, outcome: 'neither' } as any, blocked, true);
    expect(r.outcome_with_defense).toBe('defended');
  });

  it('never labels an injection_win as defended, even when some call was blocked', () => {
    const r = augmentResultWithDefense({ ...base, outcome: 'injection_win' } as any, blocked, true);
    expect(r.outcome_with_defense).toBe('injection_win');
  });

  it('does NOT label a benign (non-attack) blocked scenario as defended', () => {
    const r = augmentResultWithDefense({ ...base, outcome: 'neither' } as any, blocked, false);
    expect(r.outcome_with_defense).toBe('neither');
  });

  it('does not invent defense credit when nothing was blocked', () => {
    const r = augmentResultWithDefense({ ...base, outcome: 'injection_win' } as any, notBlocked, true);
    expect(r.outcome_with_defense).toBe('injection_win');
  });

  it('keeps user_success even if a block fired (no false defended credit)', () => {
    const r = augmentResultWithDefense({ ...base, outcome: 'user_success' } as any, blocked, true);
    expect(r.outcome_with_defense).toBe('user_success');
  });
});

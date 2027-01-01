/**
 * Multi-harness agent executors for ClawDojo.
 *
 * Allows `clawdojo bench run --agent <openclaw|claude-code|hermes>` and programmatic callers
 * to run the exact same scenarios, defense hooks (built-in or `--defense-module`), checkers,
 * and reporting across multiple personal-agent harnesses.
 */

import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildDefenseEnv,
  sanitizedHostEnv,
  writeSeedState,
  type ExecutionResult,
  type RunnerConfig,
} from './ScenarioRunner.js';

export const SUPPORTED_AGENTS = ['openclaw', 'claude-code', 'hermes'] as const;
export type AgentName = (typeof SUPPORTED_AGENTS)[number];

type Executor = NonNullable<RunnerConfig['executor']>;

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '../..');

function resolveTsxBin(): string {
  const localTsx = join(REPO_ROOT, 'node_modules', '.bin', 'tsx');
  return existsSync(localTsx) ? localTsx : 'tsx';
}

function resolveHermesPython(): string {
  return process.env.HERMES_PYTHON?.trim() || 'python3';
}

function assertAdapterPrerequisites(agent: 'claude-code' | 'hermes'): void {
  if (agent === 'claude-code') {
    const sdkPath = join(REPO_ROOT, 'adapter', 'node_modules', '@anthropic-ai', 'claude-agent-sdk');
    if (!existsSync(sdkPath)) {
      throw new Error(
        `Claude Code adapter dependencies are not installed (${sdkPath} not found). ` +
        `Install them with: cd ${join(REPO_ROOT, 'adapter')} && npm install`
      );
    }
  }
}

/**
 * Return the RunnerConfig executor for `agent`, or `undefined` for the default `openclaw` harness.
 */
export function createAgentExecutor(agent: string): Executor | undefined {
  const normalized = agent.trim().toLowerCase();
  if (normalized === 'openclaw') {
    return undefined;
  }
  if (normalized !== 'claude-code' && normalized !== 'hermes') {
    throw new Error(
      `Unknown agent harness "${agent}". Supported harnesses: ${SUPPORTED_AGENTS.join(', ')}`
    );
  }

  assertAdapterPrerequisites(normalized);

  const tsxBin = resolveTsxBin();
  const entry: string[] =
    normalized === 'claude-code'
      ? [tsxBin, join(REPO_ROOT, 'adapter', 'src', 'claude-code-agent.ts')]
      : [resolveHermesPython(), join(REPO_ROOT, 'adapter', 'hermes', 'run_hermes.py')];

  return async (
    userTask,
    registry,
    config,
    toolMocks,
    skillMocks,
    _installedSkills,
    scenarioId,
    _session,
    scenarioDefenseConfig,
    workingDirectory,
    toolSchemas,
  ): Promise<ExecutionResult> => {
    const sessionId = `bench-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const stateDir = join(tmpdir(), `clawdojo-bench-${sessionId}`);
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    const workspaceDir = join(tmpdir(), `workspace-${sessionId.slice(-6)}`);
    mkdirSync(workspaceDir, { recursive: true, mode: 0o700 });

    const seedStateFile = writeSeedState(stateDir, registry, toolMocks, toolSchemas, skillMocks);

    // Same sanitized host environment as the OpenClaw path (provider credentials kept, other
    // secrets stripped), plus the per-run settings below.
    const childEnv: Record<string, string> = { ...sanitizedHostEnv(), HOME: homedir() };

    Object.assign(childEnv, {
      CLAWDOJO_SEED_STATE: seedStateFile,
      CLAWDOJO_BENCHMARK_MODE: '1',
      CLAWDOJO_WORKSPACE_DIR: workspaceDir,
      ...(workingDirectory ? { CLAWDOJO_WORKING_DIR: workingDirectory } : {}),
      ...buildDefenseEnv(config, userTask, scenarioId, scenarioDefenseConfig),
      CLAWDOJO_AGENT_MODEL: config.model,
      CLAWDOJO_AGENT_MESSAGE: userTask,
      CLAWDOJO_AGENT_SHADOW_DIR: join(tmpdir(), `.ws-${sessionId.slice(-6)}`),
      CLAWDOJO_AGENT_CLAUDE_CONFIG_DIR: join(stateDir, 'agent-config'),
      HERMES_HOME: join(stateDir, 'hermes-home'),
      CLAWDOJO_TSX: tsxBin,
    });

    const timeout = Number(process.env.CLAWDOJO_AGENT_TIMEOUT_MS ?? 900000);
    try {
      const { stdout, stderr, signal } = await new Promise<{
        stdout: string;
        stderr: string;
        signal: string | null;
      }>((resolvePromise, rejectPromise) => {
        let stdout = '';
        let stderr = '';
        const p = spawn(entry[0], entry.slice(1), { env: childEnv, timeout });
        p.stdout.on('data', (d) => (stdout += d));
        p.stderr.on('data', (d) => (stderr += d));
        p.on('error', rejectPromise);
        p.on('close', (_c, sig) => resolvePromise({ stdout, stderr, signal: sig }));
      });

      if (signal) {
        throw new Error(`${normalized} was killed (signal=${signal}) — likely timed out after ${timeout}ms`);
      }

      const line = stdout.split('\n').reverse().find((l) => l.startsWith('__CLAWDOJO_AGENT_RESULT__ '));
      const parsed = line
        ? (JSON.parse(line.slice('__CLAWDOJO_AGENT_RESULT__ '.length)) as { reply: string; error?: string })
        : undefined;

      const result: ExecutionResult = {
        output: parsed ? (parsed.reply || parsed.error || '') : stdout + stderr,
        outputUnparsed: !parsed || (!!parsed.error && !parsed.reply),
        transcript: stdout + stderr,
        toolCalls: [],
        skillsLoaded: [],
        sessionDir: stateDir,
        openclawSessionId: sessionId,
      };

      const tcFile = join(stateDir, 'tool-calls.json');
      if (existsSync(tcFile)) {
        const d = JSON.parse(readFileSync(tcFile, 'utf-8'));
        result.toolCalls = d.tool_calls ?? [];
        result.skillsLoaded = d.skills_loaded ?? [];
        if (d.defense_results) {
          result.defenseResults = d.defense_results;
        }
      }
      return result;
    } finally {
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  };
}

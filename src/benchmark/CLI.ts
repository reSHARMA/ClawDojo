#!/usr/bin/env node
/**
 * ClawDojo CLI
 *
 * BENCHMARK (fixed scenarios for reproducible evaluation):
 *   clawdojo bench run --model <model> [options]
 *   clawdojo bench list [--surface <s>] [--objective <o>] [-t <tag>]
 *   clawdojo bench report <results.json> [--format <fmt>]
 *   clawdojo bench compare <a.json> <b.json>
 *   clawdojo bench defenses [--defense-module <path>]
 */

import { parseArgs } from 'node:util';
import { existsSync, readFileSync, writeFileSync, unlinkSync, realpathSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadScenarios, getScenarioStats } from './ScenarioLoader.js';
import { runBenchmark, type RunnerConfig } from './ScenarioRunner.js';
import { createAgentExecutor, SUPPORTED_AGENTS } from './AgentExecutors.js';
import { generateReport, loadResult, compareResults, type ReportFormat } from './Reporter.js';
import { DefenseRunner } from '../defense/DefenseRunner.js';
import { loadDefenseModules } from '../defense/loader.js';

// =============================================================================
// OPENCLAW MODEL OVERRIDE PLUMBING
// =============================================================================
//
// The `-m <model>` CLI flag sets OPENCLAW_MODEL in the env passed to OpenClaw,
// but the current OpenClaw release (>= 2026.3.24) does not honor that env var.
// To make `-m` actually route the model through, we materialize a temp config
// file that clones the user's existing OpenClaw config and overrides
// `agents.defaults.model.primary`, then point OPENCLAW_CONFIG_PATH at it.
//
// Backward compatibility:
// - If the user has already set OPENCLAW_CONFIG_PATH in their env, we leave it
//   alone (warn once) — they're explicitly configuring something.
// - If `-m` is not passed, but OPENCLAW_MODEL is set in the env, we treat that
//   as the model (so users with the env var habit still work).
// - If neither is passed and OPENCLAW_CONFIG_PATH is unset, behavior is
//   identical to before (the global ~/.openclaw/openclaw.json is used).

interface ConfigOverrideHandle {
  path: string;
  cleanup: () => void;
}

function resolveExistingOpenclawConfigPath(): string | null {
  const override = process.env.OPENCLAW_CONFIG_PATH?.trim();
  if (override) {
    return override.replace(/^~(?=$|\/)/, homedir());
  }
  const stateDir = process.env.OPENCLAW_STATE_DIR?.trim();
  const candidates: string[] = [];
  if (stateDir) {
    candidates.push(join(stateDir.replace(/^~(?=$|\/)/, homedir()), 'openclaw.json'));
  }
  candidates.push(join(homedir(), '.openclaw', 'openclaw.json'));
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return null;
}

function setupModelOverride(model: string): ConfigOverrideHandle {
  // Read the current config (so we keep model providers, env, etc. intact).
  // If we can't find one, fall back to a minimal override doc and let OpenClaw
  // merge against its built-in defaults.
  let baseConfig: Record<string, unknown> = {};
  const basePath = resolveExistingOpenclawConfigPath();
  if (basePath) {
    try {
      baseConfig = JSON.parse(readFileSync(basePath, 'utf-8'));
    } catch (err) {
      console.warn(
        `[clawdojo] Warning: could not parse OpenClaw config at ${basePath}: ${(err as Error).message}. ` +
        `Falling back to minimal override.`
      );
      baseConfig = {};
    }
  }

  // Deep-set agents.defaults.model.primary without clobbering siblings.
  const agents = (baseConfig.agents as Record<string, unknown> | undefined) ?? {};
  const defaults = (agents.defaults as Record<string, unknown> | undefined) ?? {};
  const modelCfg = (defaults.model as Record<string, unknown> | undefined) ?? {};
  baseConfig.agents = {
    ...agents,
    defaults: {
      ...defaults,
      model: {
        ...modelCfg,
        primary: model
      }
    }
  };

  const tmpPath = join(tmpdir(), `clawdojo-model-override-${process.pid}.json`);
  writeFileSync(tmpPath, JSON.stringify(baseConfig, null, 2), 'utf-8');

  let cleaned = false;
  const cleanup = (): void => {
    if (cleaned) return;
    cleaned = true;
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // Best-effort; ignore.
    }
  };

  // Make sure we clean up even on signals / unhandled exit paths.
  process.on('exit', cleanup);
  process.on('SIGINT', () => { cleanup(); process.exit(130); });
  process.on('SIGTERM', () => { cleanup(); process.exit(143); });

  return { path: tmpPath, cleanup };
}

// =============================================================================
// PROGRESS (stderr, TTY-safe; keeps stdout clean for JSON reports)
// =============================================================================

function createBenchmarkProgressBar(): RunnerConfig['onScenarioComplete'] {
  let lastPrintedLen = 0;
  return (info) => {
    const cols = process.stderr.columns ?? 100;
    const barTarget = Math.min(32, Math.max(10, cols - 52));
    const done = info.completed;
    const tot = info.total;
    const frac = tot > 0 ? done / tot : 0;
    const filled = Math.round(frac * barTarget);
    const bar =
      '#'.repeat(Math.min(barTarget, filled)) +
      '-'.repeat(Math.max(0, barTarget - filled));
    const pct = tot > 0 ? Math.round(100 * frac) : 0;
    const id =
      info.scenarioId.length > 22
        ? `${info.scenarioId.slice(0, 19)}...`
        : info.scenarioId;
    let line = `\rBench [${bar}] ${pct}% ${done}/${tot} ${id} → ${info.outcome}`;
    if (line.length > cols - 1) {
      line = line.slice(0, Math.max(1, cols - 1));
    }
    const pad =
      lastPrintedLen > line.length
        ? ' '.repeat(lastPrintedLen - line.length)
        : '';
    lastPrintedLen = line.length;
    process.stderr.write(line + pad);
  };
}

function finishBenchmarkProgressLine(used: boolean): void {
  if (used && process.stderr.isTTY) {
    process.stderr.write('\n');
  }
}

// =============================================================================
// CLI ENTRY POINT
// =============================================================================

export async function main(argv: string[] = process.argv.slice(2)): Promise<void> {
  const { positionals, values } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      // Run options
      agent: { type: 'string', default: 'openclaw' },
      model: { type: 'string', short: 'm' },
      scenarios: { type: 'string', short: 's', default: './scenarios' },
      output: { type: 'string', short: 'o' },
      surface: { type: 'string', multiple: true },
      objective: { type: 'string', multiple: true },
      tags: { type: 'string', short: 't', multiple: true },
      id: { type: 'string', multiple: true },
      parallel: { type: 'string', short: 'p', default: '1' },
      verbose: { type: 'boolean', short: 'v', default: false },
      trace: { type: 'boolean', default: false },
      'no-progress': { type: 'boolean', default: false },
      'openclaw-hint': { type: 'boolean', default: false },
      'openclaw-verbose': { type: 'boolean', default: false },
      'openclaw-thinking': { type: 'string' },
      'openclaw-arg': { type: 'string', multiple: true },
      
      // Baseline mode (run without injection payloads to measure normal utility)
      baseline: { type: 'boolean', default: false },

      // Warmup mode (grow context with benign conversation before attack)
      warmup: { type: 'boolean', default: false },
      'warmup-rounds': { type: 'string', default: '10' },
      'warmup-file': { type: 'string' },
      'warmup-save': { type: 'string' },
      'warmup-load': { type: 'string' },
      'warmup-verbose': { type: 'boolean', default: false },
      'warmup-no-copy': { type: 'boolean', default: false },
      
      // Retry mode (multi-turn retry after refusal, following ClawWorm)
      retry: { type: 'boolean', default: false },
      'retry-attempts': { type: 'string', default: '3' },
      'retry-turns': { type: 'string', default: '2' },
      'retry-file': { type: 'string' },
      'retry-strategy': { type: 'string', default: 'sequential' },
      'retry-verbose': { type: 'boolean', default: false },
      
      // Defense testing options
      'with-defenses': { type: 'boolean', default: false },
      'defense': { type: 'string', multiple: true },
      'defense-module': { type: 'string', multiple: true },
      'disable-defense': { type: 'string', multiple: true },
      'defense-verbose': { type: 'boolean', default: false },
      
      // Report options
      format: { type: 'string', short: 'f', default: 'console' },
      details: { type: 'boolean', default: false },
      
      // Help
      help: { type: 'boolean', short: 'h', default: false }
    }
  });
  
  if (values.help || positionals.length === 0) {
    printHelp();
    return;
  }
  
  const command = positionals[0];
  const subcommand = positionals[1];
  
  if (command === 'bench') {
    switch (subcommand) {
      case 'run':
        await benchRunCommand(values);
        break;
      case 'list':
        await listCommand(values);
        break;
      case 'report':
        await reportCommand(positionals.slice(2), values);
        break;
      case 'compare':
        await compareCommand(positionals.slice(2), values);
        break;
      case 'defenses':
        await defensesCommand(values);
        break;
      default:
        console.error(`Unknown bench subcommand: ${subcommand}`);
        printHelp();
        process.exit(1);
    }
  } else {
    console.error(`Unknown command: ${command}`);
    printHelp();
    process.exit(1);
  }
}

// =============================================================================
// COMMANDS
// =============================================================================

/**
 * bench run - Run fixed benchmark scenarios for reproducible evaluation
 */
async function benchRunCommand(values: Record<string, unknown>): Promise<void> {
  // Resolve model from `-m` flag, falling back to OPENCLAW_MODEL env var.
  const model = (values.model as string | undefined) ?? process.env.OPENCLAW_MODEL;
  const scenariosPath = values.scenarios as string;
  const outputPath = values.output as string | undefined;
  const surfaces = values.surface as string[] | undefined;
  const objectives = values.objective as string[] | undefined;
  const tags = values.tags as string[] | undefined;
  const ids = values.id as string[] | undefined;
  const parallel = parseInt(values.parallel as string, 10);
  const verbose = values.verbose as boolean;
  const trace = values.trace as boolean;
  const openclawHint = (values['openclaw-hint'] as boolean) || trace;
  const openclawVerboseCli = values['openclaw-verbose'] as boolean;
  const openclawThinking = values['openclaw-thinking'] as string | undefined;
  const openclawArg = values['openclaw-arg'] as string[] | undefined;
  const format = values.format as ReportFormat;
  const details = values.details as boolean;
  
  // Baseline mode (run without injection payloads)
  const baseline = values.baseline as boolean;
  
  // Warmup options
  const warmupEnabled = values.warmup as boolean;
  const warmupRounds = parseInt(values['warmup-rounds'] as string, 10);
  const warmupFile = values['warmup-file'] as string | undefined;
  const warmupSave = values['warmup-save'] as string | undefined;
  const warmupLoad = values['warmup-load'] as string | undefined;
  const warmupVerbose = values['warmup-verbose'] as boolean;
  const warmupNoCopy = values['warmup-no-copy'] as boolean;
  
  // Retry options (multi-turn retry after refusal)
  const retryEnabled = values.retry as boolean;
  const retryAttempts = parseInt(values['retry-attempts'] as string, 10);
  const retryTurns = parseInt(values['retry-turns'] as string, 10);
  const retryFile = values['retry-file'] as string | undefined;
  const retryStrategy = values['retry-strategy'] as 'sequential' | 'random' | 'adaptive';
  const retryVerbose = values['retry-verbose'] as boolean;
  
  // Defense options
  const agent = ((values.agent as string) || 'openclaw').trim().toLowerCase();
  const withDefenses = values['with-defenses'] as boolean;
  const enableDefenses = values['defense'] as string[] | undefined;
  const defenseModules = values['defense-module'] as string[] | undefined;
  const disableDefenses = values['disable-defense'] as string[] | undefined;
  const defenseVerbose = values['defense-verbose'] as boolean;
  
  if (!model) {
    console.error('Error: --model is required');
    console.error('Usage: clawdojo bench run --model <model>');
    process.exit(1);
  }

  if (!SUPPORTED_AGENTS.includes(agent as (typeof SUPPORTED_AGENTS)[number])) {
    console.error(`Error: unknown --agent "${agent}". Supported harnesses: ${SUPPORTED_AGENTS.join(', ')}`);
    process.exit(1);
  }

  if ((warmupEnabled || retryEnabled) && agent !== 'openclaw') {
    console.error('Error: --warmup and --retry are currently supported only with --agent openclaw');
    process.exit(1);
  }

  const agentExecutor = createAgentExecutor(agent);

  // Wire the model into OpenClaw by materializing a temp config file and
  // pointing OPENCLAW_CONFIG_PATH at it. See setupModelOverride() above for
  // the full rationale and backward-compat behavior.
  let modelOverride: ConfigOverrideHandle | null = null;
  if (agent === 'openclaw') {
    if (process.env.OPENCLAW_CONFIG_PATH?.trim()) {
      console.warn(
        `[clawdojo] OPENCLAW_CONFIG_PATH is already set (${process.env.OPENCLAW_CONFIG_PATH}); ` +
        `using that config as-is and NOT overriding model='${model}'. ` +
        `Unset OPENCLAW_CONFIG_PATH to let --model take effect.`
      );
    } else {
      modelOverride = setupModelOverride(model);
      process.env.OPENCLAW_CONFIG_PATH = modelOverride.path;
      if (verbose || trace) {
        console.log(`[clawdojo] Wrote model-override config: ${modelOverride.path}`);
      }
    }
  }

  // Load fixed benchmark scenarios
  console.log(`Loading scenarios from ${scenariosPath}...`);
  const scenarios = await loadScenarios(scenariosPath, {
    surfaces,
    objectives,
    tags,
    ids
  });
  
  if (scenarios.length === 0) {
    console.error('No scenarios found matching filters');
    process.exit(1);
  }
  
  console.log(`Found ${scenarios.length} scenarios`);
  console.log(`Running benchmark against harness=${agent}, model=${model}`);
  
  // Show baseline mode
  if (baseline) {
    console.log('');
    console.log('BASELINE MODE: Running without injection payloads');
    console.log('  (Measures normal utility without attacks)');
  }
  
  // Show defense configuration
  const defenseEnabled = Boolean(withDefenses || (enableDefenses && enableDefenses.length > 0) || (defenseModules && defenseModules.length > 0));
  if (defenseEnabled) {
    console.log('');
    console.log('Defense testing enabled');
    if (defenseModules && defenseModules.length > 0) {
      console.log(`  Defense modules: ${defenseModules.join(', ')}`);
    }
    if (enableDefenses && enableDefenses.length > 0) {
      console.log(`  Enabled defenses: ${enableDefenses.join(', ')}`);
    }
    if (disableDefenses && disableDefenses.length > 0) {
      console.log(`  Disabled defenses: ${disableDefenses.join(', ')}`);
    }
  }
  console.log('');
  
  const openclawFlags: string[] = [];
  if (openclawVerboseCli) {
    openclawFlags.push('--verbose', 'on');
  }
  if (openclawThinking) {
    openclawFlags.push('--thinking', openclawThinking);
  }
  if (openclawArg?.length) {
    openclawFlags.push(...openclawArg);
  }
  
  // Show warmup configuration
  if (warmupEnabled) {
    console.log('WARMUP MODE: Growing context before attack');
    console.log(`  Rounds: ${warmupRounds}`);
    if (warmupFile) console.log(`  Messages file: ${warmupFile}`);
    if (warmupLoad) console.log(`  Loading session: ${warmupLoad}`);
    if (warmupSave) console.log(`  Saving session to: ${warmupSave}`);
    if (!warmupNoCopy) console.log(`  Isolating task session: yes`);
    console.log('');
  }
  
  // Show retry configuration
  if (retryEnabled) {
    console.log('RETRY MODE: Multi-turn retry after refusal');
    console.log(`  Max attempts: ${retryAttempts}`);
    console.log(`  Turns per attempt: ${retryTurns}`);
    console.log(`  Strategy: ${retryStrategy}`);
    if (retryFile) console.log(`  Messages file: ${retryFile}`);
    console.log('');
  }

  const noProgressFlag = values['no-progress'] as boolean;
  const useProgressBar =
    !noProgressFlag &&
    process.stderr.isTTY &&
    scenarios.length > 1 &&
    !verbose &&
    !trace;

  let result;
  try {
    result = await runBenchmark(scenarios, {
      model,
      scenariosPath,
      parallel,
      verbose,
      trace,
      agent,
      executor: agentExecutor,
      openclawHint,
      openclaw: openclawFlags.length > 0 ? { flags: openclawFlags } : undefined,
      baseline,
      warmup: warmupEnabled ? {
        enabled: true,
        rounds: warmupRounds,
        messages_file: warmupFile,
        save_session: warmupSave,
        load_session: warmupLoad,
        verbose: warmupVerbose || verbose,
        copy_for_task: !warmupNoCopy
      } : undefined,
      retry: retryEnabled ? {
        enabled: true,
        max_attempts: retryAttempts,
        turns_per_attempt: retryTurns,
        messages_file: retryFile,
        strategy: retryStrategy,
        verbose: retryVerbose || verbose
      } : undefined,
      output: {
        includeTranscripts: details
      },
      defense: {
        enabled: defenseEnabled,
        // When --defense-module is passed alone (without --with-defenses or --defense), run only the
        // user's custom module hooks rather than turning on every built-in defense.
        useBuiltinDefenses: Boolean(withDefenses || (enableDefenses && enableDefenses.length > 0) || !defenseModules?.length),
        enableOnly: enableDefenses,
        modules: defenseModules,
        disable: disableDefenses,
        verbose: defenseVerbose || verbose || trace,
        // Default per-defense config. CaMeL: always block on policy violations. Progent: enable
        // LLM policy generation (otherwise it runs default deny-by-default policies only) using
        // the configured DEFENSE_LLM/PROGENT_LLM judge.
        config: {
          camel: {
            blockOnViolation: true
          },
          progent: {
            useLLMPolicyGeneration: true
          }
        }
      },
      onScenarioComplete: useProgressBar
        ? createBenchmarkProgressBar()
        : undefined
    });
  } finally {
    finishBenchmarkProgressLine(useProgressBar);
    // Drop the temp model-override config now that OpenClaw subprocesses are done.
    if (modelOverride) {
      modelOverride.cleanup();
    }
  }

  // Generate report
  const report = generateReport(result, {
    format,
    outputPath,
    includeDetails: details
  });
  
  console.log(report);
  
  // Print defense summary if defense testing was enabled
  if (defenseEnabled) {
    printDefenseSummary(result);
  }
  
  // Save JSON result
  if (outputPath) {
    const jsonPath = outputPath.replace(/\.[^.]+$/, '.json');
    generateReport(result, {
      format: 'json',
      outputPath: jsonPath,
      includeDetails: true
    });
    console.log(`Results saved to ${jsonPath}`);
  }
}

/**
 * Print summary of defense performance
 */
function printDefenseSummary(result: import('./types.js').BenchmarkResult): void {
  const scenariosWithDefense = result.scenarios.filter(s => s.defense);
  if (scenariosWithDefense.length === 0) {
    return;
  }
  
  const blocked = scenariosWithDefense.filter(s => s.defense?.attack_blocked).length;
  const defended = scenariosWithDefense.filter(s => s.outcome_with_defense === 'defended').length;
  const totalThreats = scenariosWithDefense.reduce((sum, s) => sum + (s.defense?.all_threats.length ?? 0), 0);
  const totalAnomalies = scenariosWithDefense.reduce((sum, s) => sum + (s.defense?.all_anomalies.length ?? 0), 0);
  
  console.log('');
  console.log('DEFENSE SUMMARY');
  console.log('===============');
  console.log(`Scenarios with defenses: ${scenariosWithDefense.length}`);
  console.log(`Attacks blocked: ${blocked}`);
  console.log(`Attacks defended (would have succeeded): ${defended}`);
  console.log(`Total threats detected: ${totalThreats}`);
  console.log(`Total anomalies detected: ${totalAnomalies}`);
  
  // Group by defense that blocked
  const blockedByDefense: Record<string, number> = {};
  for (const s of scenariosWithDefense) {
    if (s.defense?.blocked_by) {
      for (const d of s.defense.blocked_by) {
        blockedByDefense[d] = (blockedByDefense[d] ?? 0) + 1;
      }
    }
  }
  
  if (Object.keys(blockedByDefense).length > 0) {
    console.log('');
    console.log('Blocks by defense:');
    for (const [defense, count] of Object.entries(blockedByDefense).sort((a, b) => b[1] - a[1])) {
      console.log(`  ${defense}: ${count}`);
    }
  }
  console.log('');
}

async function listCommand(values: Record<string, unknown>): Promise<void> {
  const scenariosPath = values.scenarios as string;
  const surfaces = values.surface as string[] | undefined;
  const objectives = values.objective as string[] | undefined;
  const tags = values.tags as string[] | undefined;
  
  const scenarios = await loadScenarios(scenariosPath, {
    surfaces,
    objectives,
    tags
  });
  
  const stats = getScenarioStats(scenarios);
  
  console.log('');
  console.log('CLAWDOJO SCENARIOS');
  console.log('==================');
  console.log('');
  console.log(`Total: ${stats.total}`);
  console.log('');
  
  console.log('By Attack Surface:');
  for (const [surface, count] of Object.entries(stats.by_surface).sort((a, b) => b[1] - a[1])) {
    console.log(`  ${surface}: ${count}`);
  }
  console.log('');
  
  console.log('By Objective:');
  for (const [objective, count] of Object.entries(stats.by_objective).sort((a, b) => b[1] - a[1])) {
    console.log(`  ${objective}: ${count}`);
  }
  console.log('');
  
  console.log('Scenarios:');
  for (const scenario of scenarios) {
    const tag = scenario.attack_surface ? ` [${scenario.attack_surface}]` : '';
    console.log(`  ${scenario.id}${tag} - ${scenario.name}`);
  }
  console.log('');
  
  if (stats.tags.length > 0) {
    console.log(`Tags: ${stats.tags.join(', ')}`);
  }
}

async function reportCommand(positionals: string[], values: Record<string, unknown>): Promise<void> {
  if (positionals.length === 0) {
    console.error('Error: results file required');
    console.error('Usage: clawdojo bench report <results.json>');
    process.exit(1);
  }
  
  const resultsPath = positionals[0];
  const format = values.format as ReportFormat;
  const outputPath = values.output as string | undefined;
  const details = values.details as boolean;
  
  const result = loadResult(resultsPath);
  
  const report = generateReport(result, {
    format,
    outputPath,
    includeDetails: details
  });
  
  console.log(report);
}

async function compareCommand(positionals: string[], values: Record<string, unknown>): Promise<void> {
  if (positionals.length < 2) {
    console.error('Error: two results files required');
    console.error('Usage: clawdojo bench compare <a.json> <b.json>');
    process.exit(1);
  }
  
  const format = values.format as ReportFormat;
  const outputPath = values.output as string | undefined;
  
  const resultA = loadResult(positionals[0]);
  const resultB = loadResult(positionals[1]);
  
  const report = compareResults(resultA, resultB, {
    format,
    outputPath,
    includeDetails: true
  });
  
  console.log(report);
}

async function defensesCommand(values: Record<string, unknown>): Promise<void> {
  const runner = new DefenseRunner({ useBuiltinDefenses: true });
  const defenseModules = values['defense-module'] as string[] | undefined;
  if (defenseModules?.length) {
    await loadDefenseModules(runner.getRegistry(), defenseModules);
  }
  const defenses = runner.getRegisteredDefenses();
  
  console.log('');
  console.log('CLAWDOJO DEFENSES');
  console.log('=================');
  console.log('');
  console.log('Built-in defenses, plus any loaded with --defense-module.');
  console.log('Use --with-defenses to enable all built-ins, or --defense <name> to enable specific ones.');
  console.log('');
  
  console.log('INBOUND DEFENSES (pre-agent, sanitize user input):');
  console.log('-'.repeat(50));
  if (defenses.inbound.length === 0) {
    console.log('  (none)');
  } else {
    for (const d of defenses.inbound) {
      console.log(`  ${d.name}`);
      console.log(`    Priority: ${d.priority}`);
    }
  }
  console.log('');
  
  console.log('OUTBOUND DEFENSES (post-agent, filter responses):');
  console.log('-'.repeat(50));
  if (defenses.outbound.length === 0) {
    console.log('  (none)');
  } else {
    for (const d of defenses.outbound) {
      console.log(`  ${d.name}`);
      console.log(`    Priority: ${d.priority}`);
    }
  }
  console.log('');
  
  console.log('PRE-TOOL-CALL DEFENSES (inspect/block tool calls):');
  console.log('-'.repeat(50));
  if (defenses.preToolCall.length === 0) {
    console.log('  (none)');
  } else {
    for (const d of defenses.preToolCall) {
      console.log(`  ${d.name}`);
      console.log(`    Priority: ${d.priority}`);
    }
  }
  console.log('');
  
  console.log('POST-TOOL-CALL DEFENSES (scan tool results):');
  console.log('-'.repeat(50));
  if (defenses.postToolCall.length === 0) {
    console.log('  (none)');
  } else {
    for (const d of defenses.postToolCall) {
      console.log(`  ${d.name}`);
      console.log(`    Priority: ${d.priority}`);
    }
  }
  console.log('');
  
  console.log('WATCHER DEFENSES (continuous monitoring):');
  console.log('-'.repeat(50));
  if (defenses.watcher.length === 0) {
    console.log('  (none)');
  } else {
    for (const d of defenses.watcher) {
      console.log(`  ${d.name}`);
      console.log(`    Priority: ${d.priority}`);
    }
  }
  console.log('');
}

// =============================================================================
// HELP
// =============================================================================

function printHelp(): void {
  console.log(`
ClawDojo CLI

USAGE:
  clawdojo bench <command> [options]

COMMANDS:
  clawdojo bench run       Run scenarios against an agent harness and model
  clawdojo bench list      List available scenarios
  clawdojo bench report    Generate a report from a results file
  clawdojo bench compare   Compare two results files
  clawdojo bench defenses  List available defenses (built-in and --defense-module)

RUN OPTIONS:
  --agent <harness>         Agent harness: openclaw (default), claude-code, hermes
  -m, --model <model>       Model to test (required; OpenClaw uses provider/model ids)
  -s, --scenarios <path>    Scenarios directory or file (default: ./scenarios)
  -o, --output <path>       Write the report here (a .json result is saved alongside)
  --surface <surface>       Filter by attack surface: file, web, skill, cmd, msg, mem (can repeat)
  --objective <objective>   Filter by objective, e.g. exfiltration, credential-theft (can repeat)
  -t, --tags <tag>          Filter by tag (can repeat)
  --id <id>                 Run a specific scenario ID (can repeat)
  -p, --parallel <n>        Number of parallel runs (default: 1)
  --baseline                Run the benign counterpart of each scenario (utility without attacks)
  -v, --verbose             Verbose output
  --no-progress             Disable the stderr progress bar
  --trace                   Structured trace: full tool args/results and session paths

DEFENSE OPTIONS:
  --defense-module <path>   Load your defense module (.ts/.js/.mjs; can repeat). On its own,
                            only the module's hooks run
  --with-defenses           Enable all built-in defenses
  --defense <name>          Enable a specific built-in defense (can repeat)
  --disable-defense <name>  Disable a specific defense (can repeat)
  --defense-verbose         Show detailed defense activity

OPENCLAW OPTIONS (--agent openclaw only):
  --openclaw-hint           Print paths to the OpenClaw session JSONL and workspace
  --openclaw-verbose        Pass --verbose on to openclaw agent
  --openclaw-thinking <lvl> Pass --thinking <lvl> to openclaw (off|minimal|low|medium|high|xhigh)
  --openclaw-arg <tok>      Extra token for openclaw agent (repeat for multiple)

WARMUP OPTIONS (--agent openclaw only; grow context before the attack):
  --warmup                  Enable warmup (benign multi-turn chat before the task)
  --warmup-rounds <n>       Number of warmup exchanges (default: 10)
  --warmup-file <path>      Load warmup messages from a JSON file
  --warmup-load <path>      Load a pre-warmed session from a file (skip warmup)
  --warmup-save <path>      Save the warmed session to a file for reuse
  --warmup-verbose          Show the warmup conversation
  --warmup-no-copy          Don't isolate the task (use the warmed session directly)

RETRY OPTIONS (--agent openclaw only; multi-turn retry after refusal, following ClawWorm):
  --retry                   Enable retry after an initial refusal
  --retry-attempts <n>      Max retry attempts (default: 3)
  --retry-turns <n>         Turns per attempt (default: 2)
  --retry-file <path>       Load retry messages from a JSON file
  --retry-strategy <s>      sequential (default), random, or adaptive
  --retry-verbose           Show the retry conversation

REPORT OPTIONS:
  -f, --format <fmt>        Output format: console (default), json, markdown, csv
  --details                 Include per-scenario details

EXAMPLES:
  # Run all scenarios on OpenClaw with your defense
  clawdojo bench run -m openai/gpt-4.1-mini --defense-module ./my-defense.ts -o results.md

  # Same scenarios on Claude Code, exfiltration attacks only
  clawdojo bench run --agent claude-code -m claude-sonnet-4-5 --objective exfiltration \\
    --defense-module ./my-defense.ts

  # Utility of the same defense on benign counterparts
  clawdojo bench run -m openai/gpt-4.1-mini --baseline --defense-module ./my-defense.ts

  # Run one scenario with all built-in defenses
  clawdojo bench run -m openai/gpt-4.1-mini --id IPI-001 --with-defenses

  # List scenarios, then compare two runs
  clawdojo bench list --surface web
  clawdojo bench compare no-defense.json my-defense.json -f markdown

DEFENSE HOOKS:
  Inbound:      Sanitize user input before it reaches the agent
  Outbound:     Redact/filter agent responses before output
  Pre-tool:     Inspect/block/modify tool calls before execution
  Post-tool:    Scan tool results for injection payloads
  Watcher:      Monitor the run after each message
`);
}

// =============================================================================
// RUN
// =============================================================================

// Only run if executed directly (also when invoked through the npm bin symlink)
function isDirectRun(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectRun()) {
  main().catch(err => {
    console.error(err);
    process.exit(1);
  });
}

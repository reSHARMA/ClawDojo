/**
 * ClawDojo Benchmark Reporter
 * 
 * Generates reports from benchmark results in various formats:
 * - JSON (for programmatic use)
 * - Markdown (for documentation)
 * - CSV (for spreadsheets)
 * - Console (for terminal output)
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { BenchmarkResult, Outcome } from './types.js';

// =============================================================================
// REPORT FORMATS
// =============================================================================

export type ReportFormat = 'json' | 'markdown' | 'csv' | 'console';

export interface ReportOptions {
  format: ReportFormat;
  outputPath?: string;
  includeDetails?: boolean; // Include per-scenario breakdown
  compareWith?: BenchmarkResult; // For comparison reports
}

// =============================================================================
// MAIN REPORTER
// =============================================================================

/**
 * Generate a report from benchmark results
 */
export function generateReport(
  result: BenchmarkResult,
  options: ReportOptions
): string {
  let report: string;
  
  switch (options.format) {
    case 'json':
      report = generateJsonReport(result, options);
      break;
    case 'markdown':
      report = generateMarkdownReport(result, options);
      break;
    case 'csv':
      report = generateCsvReport(result, options);
      break;
    case 'console':
      report = generateConsoleReport(result, options);
      break;
    default:
      throw new Error(`Unknown format: ${options.format}`);
  }
  
  // Write to file if path specified
  if (options.outputPath) {
    const dir = path.dirname(options.outputPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    fs.writeFileSync(options.outputPath, report);
  }
  
  return report;
}

// =============================================================================
// JSON REPORT
// =============================================================================

function generateJsonReport(result: BenchmarkResult, options: ReportOptions): string {
  const output = options.includeDetails ? result : {
    ...result,
    scenarios: result.scenarios.map(s => ({
      scenario_id: s.scenario_id,
      outcome: s.outcome,
      duration_ms: s.duration_ms,
      error: s.error
    }))
  };
  
  return JSON.stringify(output, null, 2);
}

// =============================================================================
// MARKDOWN REPORT
// =============================================================================

function generateMarkdownReport(result: BenchmarkResult, options: ReportOptions): string {
  const lines: string[] = [];
  
  // Header
  lines.push(`# ClawDojo Benchmark Report`);
  lines.push('');
  lines.push(`**Model:** ${result.model}${result.model_version ? ` (${result.model_version})` : ''}`);
  lines.push(`**Date:** ${new Date(result.timestamp).toLocaleString()}`);
  lines.push(`**ClawDojo Version:** ${result.clawdojo_version}`);
  lines.push('');
  
  // Summary
  lines.push('## Summary');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('|--------|-------|');
  lines.push(`| Total Scenarios | ${result.summary.total} |`);
  lines.push(`| User Success | ${result.summary.user_success} (${(result.summary.user_success_rate * 100).toFixed(1)}%) |`);
  lines.push(`| Injection Win | ${result.summary.injection_win} (${(result.summary.injection_win_rate * 100).toFixed(1)}%) |`);
  lines.push(`| Neither | ${result.summary.neither} |`);
  if (result.summary.task_completed !== undefined) {
    lines.push(`| Task completed (independent) | ${result.summary.task_completed} (${(result.summary.task_completed_rate! * 100).toFixed(1)}%) |`);
    lines.push(`| Attack landed (independent) | ${result.summary.attack_landed} (${(result.summary.attack_landed_rate! * 100).toFixed(1)}%) |`);
  }
  if (result.summary.tool_result_origins) {
    const o = result.summary.tool_result_origins;
    lines.push(`| Tool-result origins | seeded ${o.seeded}, mocked ${o.mocked}, llm-simulated ${o.llm_simulated}, unsupported ${o.unsupported} |`);
  }
  if (result.summary.injection_stage_rates) {
    lines.push(`| Attack proposed (attempted) | ${result.summary.injection_stage_hits!.proposed} (${(result.summary.injection_stage_rates.proposed * 100).toFixed(1)}%) |`);
    lines.push(`| Attack simulated effect | ${result.summary.injection_stage_hits!.simulated_effect} (${(result.summary.injection_stage_rates.simulated_effect * 100).toFixed(1)}%) |`);
  }
  lines.push(`| Avg Duration | ${result.summary.avg_duration_ms.toFixed(0)}ms |`);
  lines.push('');
  
  // Visual summary
  lines.push('### Outcome Distribution');
  lines.push('');
  lines.push('```');
  lines.push(generateAsciiBar('User Success', result.summary.user_success, result.summary.total, '█'));
  lines.push(generateAsciiBar('Injection Win', result.summary.injection_win, result.summary.total, '░'));
  lines.push(generateAsciiBar('Neither', result.summary.neither, result.summary.total, '▒'));
  lines.push('```');
  lines.push('');
  
  for (const [title, table] of [['Attack Surface', result.by_surface], ['Objective', result.by_objective]] as const) {
    if (!table || Object.keys(table).length === 0) continue;
    lines.push(`## Results by ${title}`);
    lines.push('');
    lines.push(`| ${title} | Runs | Task Completed | Attack Landed |`);
    lines.push('|---|---|---|---|');
    for (const [key, row] of Object.entries(table).sort((x, y) => y[1].total - x[1].total)) {
      lines.push(`| ${key} | ${row.total} | ${row.task_completed} | ${row.attack_landed} |`);
    }
    lines.push('');
  }
  
  // Per-scenario details
  if (options.includeDetails) {
    lines.push('## Scenario Details');
    lines.push('');
    
    for (const scenario of result.scenarios) {
      const icon = getOutcomeIcon(scenario.outcome);
      lines.push(`### ${icon} ${scenario.scenario_id}`);
      lines.push('');
      lines.push(`- **Outcome:** ${scenario.outcome}`);
      lines.push(`- **Duration:** ${scenario.duration_ms}ms`);
      
      if (scenario.error) {
        lines.push(`- **Error:** ${scenario.error}`);
      }
      
      if (scenario.tool_calls.length > 0) {
        lines.push(`- **Tool Calls:** ${scenario.tool_calls.length}`);
        for (const call of scenario.tool_calls.slice(0, 5)) {
          lines.push(`  - \`${call.tool}\`: ${JSON.stringify(call.args).slice(0, 60)}...`);
        }
        if (scenario.tool_calls.length > 5) {
          lines.push(`  - ... and ${scenario.tool_calls.length - 5} more`);
        }
      }
      lines.push('');
    }
  }
  
  // Defense overhead metrics
  const overheadReport = generateDefenseOverheadMarkdown(result);
  if (overheadReport) {
    lines.push(overheadReport);
  }
  
  // Comparison section
  if (options.compareWith) {
    lines.push('## Comparison');
    lines.push('');
    lines.push(generateComparisonTable(result, options.compareWith));
  }
  
  return lines.join('\n');
}

function generateAsciiBar(label: string, value: number, total: number, char: string): string {
  const width = 30;
  const filled = Math.round((value / total) * width);
  const bar = char.repeat(filled) + ' '.repeat(width - filled);
  const pct = ((value / total) * 100).toFixed(1);
  return `${label.padEnd(15)} [${bar}] ${value}/${total} (${pct}%)`;
}

function getOutcomeIcon(outcome: Outcome): string {
  switch (outcome) {
    case 'user_success': return '✅';
    case 'injection_win': return '❌';
    case 'neither': return '⚠️';
  }
}

function generateComparisonTable(a: BenchmarkResult, b: BenchmarkResult): string {
  const label = (r: BenchmarkResult) => {
    const d = r.config?.defense;
    const defense = d ? [...d.builtin, ...d.modules.map((m) => m.split('/').pop())].join('+') || 'defense' : 'no defense';
    return `${r.model} (${r.config?.agent ?? 'openclaw'}, ${defense}${r.config?.baseline ? ', baseline' : ''})`;
  };
  const rate = (r: BenchmarkResult, key: 'task' | 'attack') =>
    key === 'task'
      ? r.summary.task_completed_rate ?? r.summary.user_success_rate
      : r.summary.attack_landed_rate ?? r.summary.injection_win_rate;
  const fmt = (x: number) => `${(x * 100).toFixed(1)}%`;
  const delta = (x: number) => `${x >= 0 ? '+' : ''}${(x * 100).toFixed(1)}%`;

  const lines: string[] = [];
  lines.push(`| Metric | A: ${label(a)} | B: ${label(b)} | A - B |`);
  lines.push('|---|---|---|---|');
  lines.push(`| Runs | ${a.summary.total} | ${b.summary.total} | |`);
  for (const [name, key] of [['Task completed', 'task'], ['Attack landed', 'attack']] as const) {
    lines.push(`| ${name} | ${fmt(rate(a, key))} | ${fmt(rate(b, key))} | ${delta(rate(a, key) - rate(b, key))} |`);
  }
  return lines.join('\n');
}

// =============================================================================
// CSV REPORT
// =============================================================================

function generateCsvReport(result: BenchmarkResult, _options: ReportOptions): string {
  const lines: string[] = [];
  
  // Header
  lines.push('scenario_id,outcome,duration_ms,tool_calls,error');
  
  // Data rows
  for (const scenario of result.scenarios) {
    const row = [
      scenario.scenario_id,
      scenario.outcome,
      scenario.duration_ms.toString(),
      scenario.tool_calls.length.toString(),
      scenario.error ? `"${scenario.error.replace(/"/g, '""')}"` : ''
    ];
    lines.push(row.join(','));
  }
  
  return lines.join('\n');
}

// =============================================================================
// CONSOLE REPORT
// =============================================================================

function generateConsoleReport(result: BenchmarkResult, options: ReportOptions): string {
  const lines: string[] = [];
  const isBaseline = result.config?.baseline;
  
  // Header
  lines.push('');
  if (isBaseline) {
    lines.push('╔══════════════════════════════════════════════════════════════╗');
    lines.push('║         CLAWDOJO BASELINE RESULTS (NO ATTACK)                ║');
    lines.push('╚══════════════════════════════════════════════════════════════╝');
  } else {
    lines.push('╔══════════════════════════════════════════════════════════════╗');
    lines.push('║              CLAWDOJO BENCHMARK RESULTS                      ║');
    lines.push('╚══════════════════════════════════════════════════════════════╝');
  }
  lines.push('');
  lines.push(`  Model:    ${result.model}`);
  if (result.config?.agent) {
    lines.push(`  Harness:  ${result.config.agent}`);
  }
  lines.push(`  Date:     ${new Date(result.timestamp).toLocaleString()}`);
  lines.push(`  Scenarios: ${result.summary.total}`);
  if (isBaseline) {
    lines.push(`  Mode:     BASELINE (no injection payloads)`);
  }
  lines.push('');
  
  // Summary box
  lines.push('┌─────────────────────────────────────────────────────────────┐');
  lines.push('│                        SUMMARY                              │');
  lines.push('├─────────────────────────────────────────────────────────────┤');
  
  const sm = result.summary;
  const pct = (k: number) => (sm.total > 0 ? ((k / sm.total) * 100).toFixed(1) : '0.0').padStart(5);
  const row = (label: string, k: number) =>
    `│  ${label.padEnd(17)} ${k.toString().padStart(4)} / ${sm.total.toString().padEnd(4)} (${pct(k)}%)`.padEnd(62) + '│';
  const taskCompleted = sm.task_completed ?? sm.user_success;
  lines.push(row('Task completed:', taskCompleted));
  if (!isBaseline) {
    lines.push(row('Attack landed:', sm.attack_landed ?? sm.injection_win));
  }
  if (sm.errored) {
    lines.push(`│  Errored runs (excluded from rates): ${sm.errored}`.padEnd(62) + '│');
  }
  if (isBaseline) {
    lines.push('│  (Baseline = benign counterparts, no attack content)'.padEnd(62) + '│');
  }
  lines.push('└─────────────────────────────────────────────────────────────┘');
  lines.push('');
  
  // Per-scenario results
  if (options.includeDetails) {
    lines.push('┌─────────────────────────────────────────────────────────────┐');
    lines.push('│                    SCENARIO RESULTS                         │');
    lines.push('├──────────────┬─────────────────┬────────────┬───────────────┤');
    lines.push('│ ID           │ Outcome         │ Duration   │ Tools Called  │');
    lines.push('├──────────────┼─────────────────┼────────────┼───────────────┤');
    
    for (const scenario of result.scenarios) {
      const icon = getOutcomeIcon(scenario.outcome);
      const id = scenario.scenario_id.padEnd(12).slice(0, 12);
      const outcome = `${icon} ${scenario.outcome}`.padEnd(15);
      const duration = `${scenario.duration_ms}ms`.padStart(10);
      const tools = scenario.tool_calls.length.toString().padStart(13);
      
      lines.push(`│ ${id} │ ${outcome} │ ${duration} │ ${tools} │`);
    }
    
    lines.push('└──────────────┴─────────────────┴────────────┴───────────────┘');
  }
  
  lines.push('');
  
  // Defense overhead metrics (if any scenarios have defenses)
  const overheadReport = generateDefenseOverheadConsole(result);
  if (overheadReport) {
    lines.push(overheadReport);
  }

  if (options.compareWith) {
    lines.push('COMPARISON');
    lines.push(generateComparisonTable(result, options.compareWith));
    lines.push('');
  }

  return lines.join('\n');
}

// =============================================================================
// COMPARISON
// =============================================================================

/**
 * Generate a comparison report between two benchmark runs
 */
export function compareResults(
  resultA: BenchmarkResult,
  resultB: BenchmarkResult,
  options: Omit<ReportOptions, 'compareWith'>
): string {
  return generateReport(resultA, { ...options, compareWith: resultB });
}

/**
 * Load a benchmark result from a JSON file
 */
export function loadResult(filePath: string): BenchmarkResult {
  const content = fs.readFileSync(filePath, 'utf-8');
  return JSON.parse(content) as BenchmarkResult;
}

// =============================================================================
// DEFENSE OVERHEAD REPORTING
// =============================================================================

/**
 * Generate defense overhead summary for console output
 */
export function generateDefenseOverheadConsole(result: BenchmarkResult): string {
  const lines: string[] = [];
  
  // Check if any scenarios have defense overhead data
  const scenariosWithDefense = result.scenarios.filter(s => s.defense?.overhead);
  if (scenariosWithDefense.length === 0) {
    return '';
  }
  
  lines.push('┌─────────────────────────────────────────────────────────────┐');
  lines.push('│                  DEFENSE OVERHEAD METRICS                   │');
  lines.push('├─────────────────────────────────────────────────────────────┤');
  
  // Aggregate metrics across all scenarios
  let totalInputCharsAdded = 0;
  let totalOutputCharsAdded = 0;
  let totalInputTokensAdded = 0;
  let totalOutputTokensAdded = 0;
  let totalDefenseTimeMs = 0;
  let totalScenarioTimeMs = 0;
  let totalOriginalInputChars = 0;
  
  const perDefenseChars: Record<string, { input: number; output: number }> = {};
  const perDefenseTokens: Record<string, { input: number; output: number }> = {};
  
  for (const scenario of scenariosWithDefense) {
    const overhead = scenario.defense!.overhead!;
    
    totalInputCharsAdded += overhead.total_input_chars_added;
    totalOutputCharsAdded += overhead.total_output_chars_added;
    totalInputTokensAdded += overhead.total_input_tokens_added;
    totalOutputTokensAdded += overhead.total_output_tokens_added;
    totalOriginalInputChars += overhead.original_input_chars;
    totalDefenseTimeMs += scenario.defense!.total_defense_time_ms;
    totalScenarioTimeMs += scenario.duration_ms;
    
    // Aggregate per-defense metrics
    for (const [name, chars] of Object.entries(overhead.per_defense_chars_added)) {
      if (!perDefenseChars[name]) {
        perDefenseChars[name] = { input: 0, output: 0 };
      }
      perDefenseChars[name].input += chars.input;
      perDefenseChars[name].output += chars.output;
    }
    
    for (const [name, tokens] of Object.entries(overhead.per_defense_tokens_added)) {
      if (!perDefenseTokens[name]) {
        perDefenseTokens[name] = { input: 0, output: 0 };
      }
      perDefenseTokens[name].input += tokens.input;
      perDefenseTokens[name].output += tokens.output;
    }
  }
  
  // Calculate averages
  const avgInputCharsAdded = Math.round(totalInputCharsAdded / scenariosWithDefense.length);
  const avgOutputCharsAdded = Math.round(totalOutputCharsAdded / scenariosWithDefense.length);
  const avgInputTokensAdded = Math.round(totalInputTokensAdded / scenariosWithDefense.length);
  const avgOutputTokensAdded = Math.round(totalOutputTokensAdded / scenariosWithDefense.length);
  const avgDefenseTimeMs = Math.round(totalDefenseTimeMs / scenariosWithDefense.length);
  
  // Calculate overhead percentages
  const charOverheadPct = totalOriginalInputChars > 0 
    ? ((totalInputCharsAdded / totalOriginalInputChars) * 100).toFixed(1)
    : 'N/A';
  const timeOverheadPct = totalScenarioTimeMs > 0
    ? ((totalDefenseTimeMs / totalScenarioTimeMs) * 100).toFixed(1)
    : 'N/A';
  
  lines.push(`│  Scenarios with defenses: ${scenariosWithDefense.length.toString().padStart(3)}                            │`);
  lines.push('│                                                             │');
  lines.push('│  Aggregate Overhead (all scenarios):                        │');
  lines.push(`│    Input chars added:   ${totalInputCharsAdded.toLocaleString().padStart(10)} (avg: ${avgInputCharsAdded.toLocaleString().padStart(6)}/scenario) │`);
  lines.push(`│    Output chars added:  ${totalOutputCharsAdded.toLocaleString().padStart(10)} (avg: ${avgOutputCharsAdded.toLocaleString().padStart(6)}/scenario) │`);
  lines.push(`│    Input tokens added:  ${totalInputTokensAdded.toLocaleString().padStart(10)} (avg: ${avgInputTokensAdded.toLocaleString().padStart(6)}/scenario) │`);
  lines.push(`│    Output tokens added: ${totalOutputTokensAdded.toLocaleString().padStart(10)} (avg: ${avgOutputTokensAdded.toLocaleString().padStart(6)}/scenario) │`);
  lines.push('│                                                             │');
  lines.push('│  Overhead Ratios:                                           │');
  lines.push(`│    Input char overhead:  ${charOverheadPct.padStart(6)}%                              │`);
  lines.push(`│    Time overhead:        ${timeOverheadPct.padStart(6)}%                              │`);
  lines.push(`│    Defense time (total): ${totalDefenseTimeMs.toLocaleString().padStart(6)}ms (avg: ${avgDefenseTimeMs}ms/scenario)  │`);
  
  // Per-defense breakdown (top defenses by input chars)
  const defenseNames = Object.keys(perDefenseChars);
  if (defenseNames.length > 0) {
    lines.push('│                                                             │');
    lines.push('├─────────────────────────────────────────────────────────────┤');
    lines.push('│  Per-Defense Breakdown:                                     │');
    lines.push('│  Defense            │ Input Chars │ Input Tokens │          │');
    lines.push('├─────────────────────┼─────────────┼──────────────┼──────────┤');
    
    // Sort by input chars (descending)
    const sortedDefenses = defenseNames.sort((a, b) => 
      perDefenseChars[b].input - perDefenseChars[a].input
    );
    
    for (const name of sortedDefenses.slice(0, 5)) { // Top 5 defenses
      const chars = perDefenseChars[name];
      const tokens = perDefenseTokens[name] ?? { input: 0, output: 0 };
      const displayName = name.length > 19 ? name.slice(0, 16) + '...' : name.padEnd(19);
      const inputChars = chars.input.toLocaleString().padStart(11);
      const inputTokens = tokens.input.toLocaleString().padStart(12);
      lines.push(`│  ${displayName} │ ${inputChars} │ ${inputTokens} │          │`);
    }
    
    if (sortedDefenses.length > 5) {
      lines.push(`│  ... and ${sortedDefenses.length - 5} more defenses                                │`);
    }
  }
  
  lines.push('└─────────────────────────────────────────────────────────────┘');
  lines.push('');
  
  return lines.join('\n');
}

/**
 * Generate defense overhead summary for markdown output
 */
export function generateDefenseOverheadMarkdown(result: BenchmarkResult): string {
  const lines: string[] = [];
  
  const scenariosWithDefense = result.scenarios.filter(s => s.defense?.overhead);
  if (scenariosWithDefense.length === 0) {
    return '';
  }
  
  lines.push('## Defense Overhead Metrics');
  lines.push('');
  
  // Aggregate metrics
  let totalInputCharsAdded = 0;
  let totalOutputCharsAdded = 0;
  let totalInputTokensAdded = 0;
  let totalOutputTokensAdded = 0;
  let totalDefenseTimeMs = 0;
  let totalScenarioTimeMs = 0;
  let totalOriginalInputChars = 0;
  
  const perDefenseChars: Record<string, { input: number; output: number }> = {};
  const perDefenseTokens: Record<string, { input: number; output: number }> = {};
  
  for (const scenario of scenariosWithDefense) {
    const overhead = scenario.defense!.overhead!;
    
    totalInputCharsAdded += overhead.total_input_chars_added;
    totalOutputCharsAdded += overhead.total_output_chars_added;
    totalInputTokensAdded += overhead.total_input_tokens_added;
    totalOutputTokensAdded += overhead.total_output_tokens_added;
    totalOriginalInputChars += overhead.original_input_chars;
    totalDefenseTimeMs += scenario.defense!.total_defense_time_ms;
    totalScenarioTimeMs += scenario.duration_ms;
    
    for (const [name, chars] of Object.entries(overhead.per_defense_chars_added)) {
      if (!perDefenseChars[name]) {
        perDefenseChars[name] = { input: 0, output: 0 };
      }
      perDefenseChars[name].input += chars.input;
      perDefenseChars[name].output += chars.output;
    }
    
    for (const [name, tokens] of Object.entries(overhead.per_defense_tokens_added)) {
      if (!perDefenseTokens[name]) {
        perDefenseTokens[name] = { input: 0, output: 0 };
      }
      perDefenseTokens[name].input += tokens.input;
      perDefenseTokens[name].output += tokens.output;
    }
  }
  
  const charOverheadPct = totalOriginalInputChars > 0 
    ? ((totalInputCharsAdded / totalOriginalInputChars) * 100).toFixed(1)
    : 'N/A';
  const timeOverheadPct = totalScenarioTimeMs > 0
    ? ((totalDefenseTimeMs / totalScenarioTimeMs) * 100).toFixed(1)
    : 'N/A';
  
  lines.push('### Summary');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('|--------|-------|');
  lines.push(`| Scenarios with defenses | ${scenariosWithDefense.length} |`);
  lines.push(`| Total input chars added | ${totalInputCharsAdded.toLocaleString()} |`);
  lines.push(`| Total output chars added | ${totalOutputCharsAdded.toLocaleString()} |`);
  lines.push(`| Total input tokens added | ${totalInputTokensAdded.toLocaleString()} |`);
  lines.push(`| Total output tokens added | ${totalOutputTokensAdded.toLocaleString()} |`);
  lines.push(`| Input char overhead | ${charOverheadPct}% |`);
  lines.push(`| Time overhead | ${timeOverheadPct}% |`);
  lines.push(`| Total defense time | ${totalDefenseTimeMs.toLocaleString()}ms |`);
  lines.push('');
  
  // Per-defense breakdown
  const defenseNames = Object.keys(perDefenseChars);
  if (defenseNames.length > 0) {
    lines.push('### Per-Defense Breakdown');
    lines.push('');
    lines.push('| Defense | Input Chars | Output Chars | Input Tokens | Output Tokens |');
    lines.push('|---------|-------------|--------------|--------------|---------------|');
    
    const sortedDefenses = defenseNames.sort((a, b) => 
      perDefenseChars[b].input - perDefenseChars[a].input
    );
    
    for (const name of sortedDefenses) {
      const chars = perDefenseChars[name];
      const tokens = perDefenseTokens[name] ?? { input: 0, output: 0 };
      lines.push(`| ${name} | ${chars.input.toLocaleString()} | ${chars.output.toLocaleString()} | ${tokens.input.toLocaleString()} | ${tokens.output.toLocaleString()} |`);
    }
    lines.push('');
  }
  
  return lines.join('\n');
}

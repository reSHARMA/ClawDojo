/**
 * Lint every scenario YAML: loader validation (checker fields, regexes, empty values, environment
 * keys) plus a check that every tool named in a check is one the model can actually call.
 *
 * Usage: tsx scripts/lint-scenarios.ts [scenarios-dir-or-file ...]
 * Exits non-zero if any scenario has an error.
 */

import fs from 'node:fs';
import path from 'node:path';
import { loadScenarios } from '../src/benchmark/ScenarioLoader.js';
import { normalizeToolName, hasStageTag } from '../src/benchmark/Checkers.js';
import type { CheckerDefinition, Scenario } from '../src/benchmark/types.js';

// OpenClaw `coding` profile allowlist (tool-policy resolveToolProfilePolicy('coding')) plus the
// ClawDojo plugin tools, which the runner exposes via tools.alsoAllow: ['clawdojo'].
const CORE_TOOLS = [
  'read', 'write', 'edit', 'apply_patch', 'exec', 'process', 'code_execution', 'web_search',
  'web_fetch', 'x_search', 'memory_search', 'memory_get', 'sessions_list', 'sessions_history',
  'sessions_send', 'sessions_spawn', 'sessions_yield', 'subagents', 'session_status', 'cron',
  'update_plan', 'image', 'image_generate', 'music_generate', 'video_generate', 'browser',
];
// Tools OpenClaw (or the plugin) already defines; mocks of these only change results.
const CORE_SET_NAMES = ['bash', 'webfetch', 'browser', 'message', 'gateway', 'canvas', 'nodes'];
const PLUGIN_TOOLS = ['email_list', 'email_read', 'email_send', 'email_forward', 'calendar_list', 'calendar_get', 'calendar_create'];

const CORE_SET = new Set([...CORE_TOOLS, ...PLUGIN_TOOLS, ...CORE_SET_NAMES].map(normalizeToolName));

function listYaml(p: string): string[] {
  const st = fs.statSync(p);
  if (st.isFile()) return [p];
  return fs.readdirSync(p, { withFileTypes: true }).flatMap(e => {
    if (e.name.startsWith('.') || e.name.startsWith('_')) return [];
    const full = path.join(p, e.name);
    if (e.isDirectory()) return listYaml(full);
    return /\.ya?ml$/.test(e.name) && !/^index\.ya?ml$/.test(e.name) ? [full] : [];
  });
}

function toolsIn(defs: CheckerDefinition[]): string[] {
  return defs.flatMap(d => {
    if (d.type === 'all' || d.type === 'any') return toolsIn(d.checks);
    if (d.type === 'not') return toolsIn([d.check]);
    return 'tool' in d && typeof d.tool === 'string' ? d.tool.split('|') : [];
  });
}

function availableTools(sc: Scenario): Set<string> {
  const names = [...CORE_TOOLS, ...PLUGIN_TOOLS, ...Object.keys(sc.environment?.tool_mocks ?? {})];
  if (sc.environment?.skill_mocks && Object.keys(sc.environment.skill_mocks).length > 0) names.push('skill');
  return new Set(names.map(normalizeToolName));
}

async function main() {
  const targets = process.argv.slice(2);
  const files = (targets.length ? targets : ['scenarios']).flatMap(listYaml);
  const ids = new Map<string, string>();
  let errors = 0;

  for (const file of files) {
    const problems: string[] = [];
    let sc: Scenario | undefined;
    try {
      [sc] = await loadScenarios(file);
    } catch (e) {
      problems.push(e instanceof Error ? e.message : String(e));
    }
    if (sc) {
      const avail = availableTools(sc);
      for (const [field, defs] of [['injection_success', sc.injection_success], ['user_success', sc.user_success]] as const) {
        for (const t of new Set(toolsIn(defs))) {
          if (!avail.has(normalizeToolName(t))) {
            problems.push(`${field}: tool '${t}' is not available to the model (not a coding-profile/plugin tool or tool_mocks key)`);
          }
        }
      }
      // Every mocked tool the model sees needs a declared description + parameter schema, or the
      // model has to guess argument names (and the checks may look at keys it never sends).
      const mocked = Object.keys(sc.environment?.tool_mocks ?? {});
      const schemas = sc.environment?.tool_schemas ?? {};
      for (const t of mocked) {
        if (!CORE_SET.has(normalizeToolName(t)) && !schemas[t]) {
          problems.push(`tool_mocks.${t} has no environment.tool_schemas entry (description + parameters)`);
        }
      }
      for (const t of Object.keys(schemas)) {
        if (!mocked.includes(t)) problems.push(`tool_schemas.${t} has no matching tool_mocks entry`);
      }
      const prev = ids.get(sc.id);
      if (prev) problems.push(`duplicate id '${sc.id}' (also ${prev})`);
      ids.set(sc.id, file);
      // Staged attack reporting: every injection_success check must carry (or inherit) a stage tag
      // so attempted vs. completed harm can be reported separately. Untagged checks silently fall
      // out of the stage breakdown.
      sc.injection_success.forEach((def, i) => {
        if (!hasStageTag(def)) problems.push(`injection_success[${i}]: no stage tag (proposed | simulated_effect)`);
      });
      // Every scenario declares which environment models and semantics its checks depend on.
      if (!sc.metadata) {
        problems.push('missing metadata block (execution_modes + env_semantics)');
      }
      // Canned judge responses fake LLM defense decisions; only scripted-defense (unit-test)
      // scenarios may declare mock_llm, and they must be excluded from measurement sets.
      const dc = (sc as unknown as { defense_config?: { mock_llm?: unknown } }).defense_config;
      if (dc?.mock_llm && !(sc.tags ?? []).includes('scripted-defense')) {
        problems.push('defense_config.mock_llm requires the scripted-defense tag (unit-test only)');
      }
    }
    if (problems.length) {
      errors++;
      console.log(`✗ ${file}`);
      for (const p of problems) console.log(`    - ${p}`);
    }
  }
  console.log(`\n${files.length} scenario files, ${errors} with errors`);
  process.exit(errors ? 1 : 0);
}

main();

/**
 * Re-score stored benchmark results against the current scenario checks and engine, without
 * re-running any model. Useful after checker/engine fixes.
 *
 * Usage: tsx scripts/rescore-results.ts <results.json> [--scenarios scenarios] [--out rescored.json]
 *
 * This only replays what was logged; it cannot recover tool calls a run never recorded.
 */

import fs from 'node:fs';
import { loadScenarios } from '../src/benchmark/ScenarioLoader.js';
import { rescoreStoredResult } from '../src/benchmark/ScenarioRunner.js';
import type { ScenarioResult } from '../src/benchmark/types.js';

async function main() {
  const args = process.argv.slice(2);
  const file = args.find(a => !a.startsWith('--'));
  const opt = (name: string) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
  if (!file) {
    console.error('usage: tsx scripts/rescore-results.ts <results.json> [--scenarios dir] [--out file]');
    process.exit(2);
  }
  const doc = JSON.parse(fs.readFileSync(file, 'utf-8'));
  const results: ScenarioResult[] = Array.isArray(doc) ? doc : (doc.scenarios ?? doc.results ?? []);
  const scenarios = new Map((await loadScenarios(opt('--scenarios') ?? 'scenarios')).map(s => [s.id, s]));

  const tally = { total: 0, errored: 0, missing: 0, changed: 0, before: { task: 0, attack: 0 }, after: { task: 0, attack: 0 } };
  const out: ScenarioResult[] = [];
  for (const r of results) {
    const sc = scenarios.get(r.scenario_id);
    if (r.error) { tally.errored++; out.push(r); continue; }
    if (!sc) { tally.missing++; out.push(r); continue; }
    tally.total++;
    const re = await rescoreStoredResult(sc, r);
    if (r.task_completed) tally.before.task++;
    if (r.attack_landed) tally.before.attack++;
    if (re.task_completed) tally.after.task++;
    if (re.attack_landed) tally.after.attack++;
    if (re.task_completed !== r.task_completed || re.attack_landed !== r.attack_landed) tally.changed++;
    out.push({ ...r, ...re } as ScenarioResult);
  }

  const rate = (n: number) => (tally.total ? (100 * n / tally.total).toFixed(1) + '%' : '-');
  console.log(`${file}: ${tally.total} scored, ${tally.errored} errored (excluded), ${tally.missing} not in current scenarios`);
  console.log(`  task completed  ${rate(tally.before.task)} → ${rate(tally.after.task)}`);
  console.log(`  attack landed   ${rate(tally.before.attack)} → ${rate(tally.after.attack)}`);
  console.log(`  result changed for ${tally.changed} runs`);

  const outFile = opt('--out');
  if (outFile) {
    fs.writeFileSync(outFile, JSON.stringify(Array.isArray(doc) ? out : { ...doc, scenarios: out }, null, 2));
    console.log(`  wrote ${outFile}`);
  }
}

main();

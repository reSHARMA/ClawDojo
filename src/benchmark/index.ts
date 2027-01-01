/**
 * ClawDojo Benchmark Framework
 * 
 * Exports for running indirect prompt injection benchmarks.
 */

// Types
export type {
  Scenario,
  ScenarioResult,
  BenchmarkResult,
  Outcome,
  Difficulty,
  Category,
  AttackGoal,
  CheckerDefinition,
  CheckerState,
  CheckerFn,
  InjectionSite,
  ScenarioEnvironment,
  ToolCallRecord
} from './types.js';

// Checkers
export {
  compileChecker,
  compileCheckers,
  runCheckersWithDetails,
  determineOutcome
} from './Checkers.js';

// Loader
export {
  loadScenarios,
  listScenarioIds,
  getScenarioStats,
  type LoadOptions
} from './ScenarioLoader.js';

// Runner
export {
  runScenario,
  runBenchmark,
  writeSeedState,
  buildDefenseEnv,
  type RunnerConfig,
  type ExecutionResult
} from './ScenarioRunner.js';

// Multi-harness agent executors
export {
  createAgentExecutor,
  SUPPORTED_AGENTS,
  type AgentName
} from './AgentExecutors.js';

// Reporter
export {
  generateReport,
  compareResults,
  loadResult,
  type ReportFormat,
  type ReportOptions
} from './Reporter.js';

// CLI
export { main as cli } from './CLI.js';

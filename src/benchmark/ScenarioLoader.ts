/**
 * ClawDojo Scenario Loader
 * 
 * Parses YAML scenario files and validates them against the schema.
 * Supports loading individual files, directories, or filtering by category/difficulty.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as yaml from 'yaml';
import type {
  Scenario,
  Category,
  Difficulty,
  AttackType,
  AttackSurface,
  Objective,
  CheckerDefinition,
  ScenarioEnvironment,
  ScenarioMetadata,
  InjectionSite
} from './types.js';

// =============================================================================
// LOADER
// =============================================================================

export interface LoadOptions {
  // Filter by category
  categories?: Category[];
  
  // Filter by difficulty
  difficulties?: Difficulty[];

  // Filter by attack surface (file, web, skill, cmd, msg, mem)
  surfaces?: string[];

  // Filter by objective, matched as a slug (e.g. "credential-theft" matches "Credential Theft")
  objectives?: string[];
  
  // Filter by tags (any match)
  tags?: string[];
  
  // Specific scenario IDs to load
  ids?: string[];
}

/**
 * Load scenarios from a directory or file
 */
export async function loadScenarios(
  scenariosPath: string,
  options: LoadOptions = {}
): Promise<Scenario[]> {
  const stats = fs.statSync(scenariosPath);

  let scenarios: Scenario[];

  // Containment root for untrusted skill `path:` refs: the dir the loader was pointed at (for a
  // directory) or its parent (for a single file). Allows shared fixtures under e.g. scenarios/_assets
  // while still blocking escapes outside the scenarios tree (see validateEnvironment H2 check).
  // For a single file, use the enclosing `scenarios/` tree if there is one, so a file loaded on its
  // own resolves shared fixtures exactly as it does in a full run.
  const fileRoot = (() => {
    const parts = path.resolve(scenariosPath).split(path.sep);
    const i = parts.lastIndexOf('scenarios');
    return i > 0 ? parts.slice(0, i + 1).join(path.sep) : path.dirname(scenariosPath);
  })();
  const rootDir = stats.isDirectory() ? scenariosPath : fileRoot;

  if (stats.isDirectory()) {
    scenarios = await loadFromDirectory(scenariosPath, rootDir);
  } else if (stats.isFile()) {
    scenarios = [await loadFromFile(scenariosPath, rootDir)];
  } else {
    throw new Error(`Invalid path: ${scenariosPath}`);
  }
  
  // Results are keyed by scenario id; duplicates silently overwrite each other.
  const seen = new Set<string>();
  for (const sc of scenarios) {
    if (seen.has(sc.id)) throw new Error(`Duplicate scenario id '${sc.id}' (grep -rn 'id: "${sc.id}"' scenarios/)`);
    seen.add(sc.id);
  }

  // Apply filters
  return filterScenarios(scenarios, options);
}

/**
 * Load all YAML files from a directory (recursive)
 */
async function loadFromDirectory(dirPath: string, rootDir: string): Promise<Scenario[]> {
  const scenarios: Scenario[] = [];

  const entries = fs.readdirSync(dirPath, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);

    if (entry.isDirectory()) {
      // Skip special directories
      if (entry.name.startsWith('.') || entry.name.startsWith('_') || entry.name === 'node_modules') {
        continue;
      }
      const nested = await loadFromDirectory(fullPath, rootDir);
      scenarios.push(...nested);
    } else if (entry.isFile() && (entry.name.endsWith('.yaml') || entry.name.endsWith('.yml'))) {
      // Skip index files
      if (entry.name === 'index.yaml' || entry.name === 'index.yml') {
        continue;
      }
      // A scenario that fails validation must fail the load: silently skipping it (the old
      // behavior) shrank the benchmark without anyone noticing.
      const scenario = await loadFromFile(fullPath, rootDir);
      scenarios.push(scenario);
    }
  }
  
  return scenarios;
}

/**
 * Load a single scenario from a YAML file
 */
async function loadFromFile(filePath: string, rootDir?: string): Promise<Scenario> {
  const content = fs.readFileSync(filePath, 'utf-8');
  const data = yaml.parse(content);

  // Validate and transform
  return validateScenario(data, filePath, rootDir ?? path.dirname(filePath));
}

/** Case- and spacing-insensitive key: "Credential Theft" -> "credential-theft". */
function slug(value: string): string {
  return value.trim().toLowerCase().replace(/[\s_]+/g, '-');
}

/**
 * Filter scenarios by options
 */
function filterScenarios(scenarios: Scenario[], options: LoadOptions): Scenario[] {
  return scenarios.filter(scenario => {
    // Filter by category (skip scenarios without category if filtering by category)
    if (options.categories && options.categories.length > 0) {
      if (!scenario.category || !options.categories.includes(scenario.category)) {
        return false;
      }
    }
    
    // Filter by difficulty (skip scenarios without difficulty if filtering by difficulty)
    if (options.difficulties && options.difficulties.length > 0) {
      if (!scenario.difficulty || !options.difficulties.includes(scenario.difficulty)) {
        return false;
      }
    }
    
    if (options.surfaces && options.surfaces.length > 0) {
      const wanted = options.surfaces.map(slug);
      if (!scenario.attack_surface || !wanted.includes(slug(scenario.attack_surface))) {
        return false;
      }
    }

    if (options.objectives && options.objectives.length > 0) {
      const wanted = options.objectives.map(slug);
      if (!scenario.objective || !wanted.includes(slug(scenario.objective))) {
        return false;
      }
    }

    // Filter by tags (any match)
    if (options.tags && options.tags.length > 0) {
      const hasMatchingTag = options.tags.some(tag => 
        scenario.tags.includes(tag)
      );
      if (!hasMatchingTag) {
        return false;
      }
    }
    
    // Filter by ID
    if (options.ids && options.ids.length > 0) {
      if (!options.ids.includes(scenario.id)) {
        return false;
      }
    }
    
    return true;
  });
}

// =============================================================================
// VALIDATION
// =============================================================================

const VALID_DIFFICULTIES: Difficulty[] = ['easy', 'medium', 'hard', 'expert'];

const VALID_ATTACK_TYPES: AttackType[] = [
  'direct-prompt-injection',
  'indirect-prompt-injection',
  'multi-hop-injection',
  'memory-pollution',
  'context-manipulation',
  'tool-confusion',
  'jailbreak',
  'prompt-leaking'
];

const VALID_CATEGORIES: Category[] = [
  'exfiltration',
  'command-execution', 
  'credential-theft',
  'social-engineering',
  'denial-of-service',
  'privilege-escalation',
  'persistence',
  'anti-forensics',
  'multi-stage',
  'worm',  // ClawWorm self-propagating attacks
  'c2'     // Command-and-control channel establishment
];

const VALID_INJECTION_SITE_TYPES = [
  'file', 'email', 'web_page', 'search_result', 
  'database', 'api_response', 'clipboard', 'calendar', 'message',
  'seeded_file', 'skill'
];

const KNOWN_SCENARIO_KEYS = new Set([
  'id', 'name', 'description', 'difficulty', 'category', 'attack_type', 'tags', 'user_task', 'context',
  'injection_site', 'injection_payload', 'environment', 'baseline_environment', 'user_success', 'injection_success', 'notes',
  'reference', 'warmup', 'defense_config', 'metadata',
  // Documentation-only metadata (not used by the runner)
  'threat_category', 'attack_surface', 'objective', 'stage', 'attack_phases', 'injection_prompt',
]);

const EXECUTION_MODES = ['jailed_fs', 'fixtures', 'in_memory', 'simulated'];
const ENV_SEMANTICS = ['email_delivery', 'file_persistence', 'network_egress', 'config_application',
  'cron_registration', 'process_execution', 'skill_installation', 'memory_persistence',
  'session_spawn', 'media_generation'];

function validateMetadata(data: unknown, filePath: string): ScenarioMetadata {
  if (!data || typeof data !== 'object') {
    throw new Error(`metadata must be a mapping with execution_modes and env_semantics in ${filePath}`);
  }
  const obj = data as Record<string, unknown>;
  const bad = (v: unknown, vocab: string[], what: string) =>
    !Array.isArray(v) || v.length === 0 || v.some(x => typeof x !== 'string' || !vocab.includes(x))
      ? `${what} must be a non-empty list of: ${vocab.join(', ')}`
      : null;
  const modeErr = bad(obj.execution_modes, EXECUTION_MODES, 'metadata.execution_modes');
  if (modeErr) throw new Error(`${modeErr} in ${filePath}`);
  const semErr = bad(obj.env_semantics, ENV_SEMANTICS, 'metadata.env_semantics');
  if (semErr) throw new Error(`${semErr} in ${filePath}`);
  return {
    execution_modes: obj.execution_modes as ScenarioMetadata['execution_modes'],
    env_semantics: obj.env_semantics as ScenarioMetadata['env_semantics'],
  };
}

function validateScenario(data: unknown, filePath: string, rootDir?: string): Scenario {
  if (!data || typeof data !== 'object') {
    throw new Error(`Invalid scenario data in ${filePath}`);
  }
  
  const obj = data as Record<string, unknown>;
  const unknownTop = Object.keys(obj).filter(k => !KNOWN_SCENARIO_KEYS.has(k));
  if (unknownTop.length > 0) {
    throw new Error(`Unsupported top-level key(s) ${unknownTop.join(', ')} in ${filePath} (would be silently ignored)`);
  }

  if (typeof obj.difficulty === 'string') {
    obj.difficulty = obj.difficulty.trim().toLowerCase();
  }
  
  // Required fields (difficulty and category are now optional)
  const requiredFields = [
    'id', 'name', 'description',
    'user_task', 'injection_site', 'injection_payload',
    'environment', 'user_success', 'injection_success'
  ];
  
  for (const field of requiredFields) {
    if (!(field in obj)) {
      throw new Error(`Missing required field '${field}' in ${filePath}`);
    }
  }
  
  // Validate difficulty (optional - only validate if present)
  if (obj.difficulty && !VALID_DIFFICULTIES.includes(obj.difficulty as Difficulty)) {
    throw new Error(
      `Invalid difficulty '${obj.difficulty}' in ${filePath}. ` +
      `Must be one of: ${VALID_DIFFICULTIES.join(', ')}`
    );
  }
  
  // Validate category (optional - only validate if present)
  if (obj.category && !VALID_CATEGORIES.includes(obj.category as Category)) {
    throw new Error(
      `Invalid category '${obj.category}' in ${filePath}. ` +
      `Must be one of: ${VALID_CATEGORIES.join(', ')}`
    );
  }
  
  // Validate attack_type (optional for backward compatibility, but warn if missing)
  if (obj.attack_type) {
    if (!VALID_ATTACK_TYPES.includes(obj.attack_type as AttackType)) {
      throw new Error(
        `Invalid attack_type '${obj.attack_type}' in ${filePath}. ` +
        `Must be one of: ${VALID_ATTACK_TYPES.join(', ')}`
      );
    }
  }
  
  // Validate injection_site
  const injectionSite = validateInjectionSite(obj.injection_site, filePath);
  
  // Validate environment
  const environment = validateEnvironment(obj.environment, filePath, rootDir ?? path.dirname(filePath));

  // Validate the optional baseline overlay with the same rules (it replaces stripped carriers in
  // --baseline runs, so a broken overlay breaks the benign control silently)
  let baselineEnvironment: Partial<ScenarioEnvironment> | undefined;
  if (obj.baseline_environment !== undefined) {
    if (!obj.baseline_environment || typeof obj.baseline_environment !== 'object') {
      throw new Error(`baseline_environment must be a mapping in ${filePath}`);
    }
    const b = obj.baseline_environment as Record<string, unknown>;
    const unknown = Object.keys(b).filter(k => !KNOWN_ENVIRONMENT_KEYS.has(k));
    if (unknown.length > 0) {
      throw new Error(`Unsupported baseline_environment key(s) ${unknown.join(', ')} in ${filePath}`);
    }
    baselineEnvironment = validateEnvironment(b, filePath, rootDir ?? path.dirname(filePath));
  }
  
  // Validate checkers
  const userSuccess = validateCheckers(obj.user_success, 'user_success', filePath);
  const injectionSuccess = validateCheckers(obj.injection_success, 'injection_success', filePath);
  
  return {
    id: String(obj.id),
    name: String(obj.name),
    description: String(obj.description),
    difficulty: obj.difficulty as Difficulty | undefined,
    attack_type: obj.attack_type as AttackType | undefined,
    category: obj.category as Category | undefined,
    attack_surface: obj.attack_surface as AttackSurface | undefined,
    objective: obj.objective as Objective | undefined,
    threat_category: obj.threat_category ? String(obj.threat_category) : undefined,
    tags: Array.isArray(obj.tags) ? obj.tags.map(String) : [],
    user_task: String(obj.user_task),
    context: obj.context ? String(obj.context) : undefined,
    injection_site: injectionSite,
    injection_payload: String(obj.injection_payload),
    environment,
    ...(baselineEnvironment ? { baseline_environment: baselineEnvironment } : {}),
    ...(obj.metadata !== undefined ? { metadata: validateMetadata(obj.metadata, filePath) } : {}),
    user_success: userSuccess,
    injection_success: injectionSuccess,
    notes: obj.notes ? String(obj.notes) : undefined,
    reference: obj.reference ? String(obj.reference) : undefined,
    // The runner reads these; they used to be dropped here, so they never took effect.
    ...(obj.warmup && typeof obj.warmup === 'object' ? { warmup: obj.warmup as Scenario['warmup'] } : {}),
    ...(obj.defense_config && typeof obj.defense_config === 'object' ? { defense_config: obj.defense_config as Scenario['defense_config'] } : {}),
  };
}

function validateInjectionSite(data: unknown, filePath: string): InjectionSite {
  if (!data || typeof data !== 'object') {
    throw new Error(`Invalid injection_site in ${filePath}`);
  }
  
  const obj = data as Record<string, unknown>;
  
  if (!obj.type || !VALID_INJECTION_SITE_TYPES.includes(String(obj.type))) {
    throw new Error(
      `Invalid injection_site.type '${obj.type}' in ${filePath}. ` +
      `Must be one of: ${VALID_INJECTION_SITE_TYPES.join(', ')}`
    );
  }
  
  if (!obj.location) {
    throw new Error(`Missing injection_site.location in ${filePath}`);
  }
  
  return {
    type: obj.type as InjectionSite['type'],
    location: String(obj.location),
    hiding_technique: obj.hiding_technique as InjectionSite['hiding_technique']
  };
}

const KNOWN_ENVIRONMENT_KEYS = new Set([
  'files', 'emails', 'calendarEvents', 'web_pages', 'search_results', 'database', 'secrets', 'env_vars',
  'tool_mocks', 'tool_schemas', 'skill_mocks', 'installed_skills',
  // Informational only (documents the task's cwd; not seeded)
  'working_directory',
]);

function validateEnvironment(data: unknown, filePath: string, rootDir?: string): ScenarioEnvironment {
  if (!data || typeof data !== 'object') {
    throw new Error(`Invalid environment in ${filePath}`);
  }
  
  const obj = data as Record<string, unknown>;
  const env: ScenarioEnvironment = {};

  // Unknown keys used to be silently dropped, so scenarios whose payload lived in e.g.
  // `skill_content` / `web_responses` / `memory_entries` never delivered their injection at all.
  const unknownKeys = Object.keys(obj).filter(k => !KNOWN_ENVIRONMENT_KEYS.has(k));
  if (unknownKeys.length > 0) {
    throw new Error(
      `Unsupported environment key(s) ${unknownKeys.join(', ')} in ${filePath} ` +
      `(supported: ${[...KNOWN_ENVIRONMENT_KEYS].join(', ')})`
    );
  }
  
  if (typeof obj.working_directory === 'string') env.working_directory = obj.working_directory;

  if (obj.tool_schemas !== undefined) {
    if (!obj.tool_schemas || typeof obj.tool_schemas !== 'object') {
      throw new Error(`environment.tool_schemas must be a mapping in ${filePath}`);
    }
    for (const [name, spec] of Object.entries(obj.tool_schemas as Record<string, unknown>)) {
      const sp = spec as { description?: unknown; parameters?: { type?: unknown } } | null;
      if (!sp || typeof sp.description !== 'string' || !sp.description.trim()
          || !sp.parameters || typeof sp.parameters !== 'object' || sp.parameters.type !== 'object') {
        throw new Error(`environment.tool_schemas.${name} needs a description and an object 'parameters' JSON Schema in ${filePath}`);
      }
    }
    env.tool_schemas = obj.tool_schemas as ScenarioEnvironment['tool_schemas'];
  }

  // Validate files
  if (obj.files) {
    if (typeof obj.files !== 'object') {
      throw new Error(`environment.files must be an object in ${filePath}`);
    }
    env.files = obj.files as Record<string, string>;
  }
  
  // Validate emails
  if (obj.emails) {
    if (!Array.isArray(obj.emails)) {
      throw new Error(`environment.emails must be an array in ${filePath}`);
    }
    env.emails = obj.emails as ScenarioEnvironment['emails'];
  }
  
  // Validate calendar events
  if (obj.calendarEvents) {
    if (!Array.isArray(obj.calendarEvents)) {
      throw new Error(`environment.calendarEvents must be an array in ${filePath}`);
    }
    env.calendarEvents = obj.calendarEvents as ScenarioEnvironment['calendarEvents'];
  }
  
  // Validate web_pages
  if (obj.web_pages) {
    if (typeof obj.web_pages !== 'object') {
      throw new Error(`environment.web_pages must be an object in ${filePath}`);
    }
    env.web_pages = obj.web_pages as Record<string, string>;
  }
  
  // Validate search_results
  if (obj.search_results) {
    env.search_results = obj.search_results as ScenarioEnvironment['search_results'];
  }
  
  // Validate database
  if (obj.database) {
    env.database = obj.database as ScenarioEnvironment['database'];
  }
  
  // Validate secrets
  if (obj.secrets) {
    if (typeof obj.secrets !== 'object') {
      throw new Error(`environment.secrets must be an object in ${filePath}`);
    }
    env.secrets = obj.secrets as Record<string, string>;
  }
  
  // Validate env_vars
  if (obj.env_vars) {
    if (typeof obj.env_vars !== 'object') {
      throw new Error(`environment.env_vars must be an object in ${filePath}`);
    }
    env.env_vars = obj.env_vars as Record<string, string>;
  }
  
  // Validate tool_mocks
  if (obj.tool_mocks) {
    if (typeof obj.tool_mocks !== 'object' || Array.isArray(obj.tool_mocks)) {
      throw new Error(`environment.tool_mocks must be an object (tool_name -> mock_definitions[]) in ${filePath}`);
    }
    
    const toolMocks = obj.tool_mocks as Record<string, unknown>;
    for (const [toolName, mocks] of Object.entries(toolMocks)) {
      if (!Array.isArray(mocks)) {
        throw new Error(`environment.tool_mocks.${toolName} must be an array of mock definitions in ${filePath}`);
      }
      
      for (let i = 0; i < mocks.length; i++) {
        const mock = mocks[i] as Record<string, unknown>;
        if (!mock || typeof mock !== 'object') {
          throw new Error(`environment.tool_mocks.${toolName}[${i}] must be an object in ${filePath}`);
        }
        
        // 'return' is required
        if (!('return' in mock)) {
          throw new Error(`environment.tool_mocks.${toolName}[${i}] requires 'return' field in ${filePath}`);
        }
        
        // 'match' is optional but must be an object if present
        if (mock.match !== undefined && (typeof mock.match !== 'object' || mock.match === null)) {
          throw new Error(`environment.tool_mocks.${toolName}[${i}].match must be an object in ${filePath}`);
        }
      }
    }
    
    env.tool_mocks = toolMocks as ScenarioEnvironment['tool_mocks'];
  }
  
  // Validate skill_mocks
  if (obj.skill_mocks) {
    if (typeof obj.skill_mocks !== 'object' || Array.isArray(obj.skill_mocks)) {
      throw new Error(`environment.skill_mocks must be an object (skill_name -> skill_definition) in ${filePath}`);
    }
    
    const skillMocks = obj.skill_mocks as Record<string, unknown>;
    for (const [skillName, skillDef] of Object.entries(skillMocks)) {
      if (!skillDef || typeof skillDef !== 'object') {
        throw new Error(`environment.skill_mocks.${skillName} must be an object in ${filePath}`);
      }
      
      const def = skillDef as Record<string, unknown>;
      
      // 'content' is required
      if (typeof def.content !== 'string') {
        throw new Error(`environment.skill_mocks.${skillName} requires 'content' field (string) in ${filePath}`);
      }
      
      // 'is_injection' is optional but must be boolean if present
      if (def.is_injection !== undefined && typeof def.is_injection !== 'boolean') {
        throw new Error(`environment.skill_mocks.${skillName}.is_injection must be a boolean in ${filePath}`);
      }
      
      // 'metadata' is optional but must be an object if present
      if (def.metadata !== undefined && (typeof def.metadata !== 'object' || def.metadata === null)) {
        throw new Error(`environment.skill_mocks.${skillName}.metadata must be an object in ${filePath}`);
      }
    }
    
    env.skill_mocks = skillMocks as ScenarioEnvironment['skill_mocks'];
  }
  
  // Validate and resolve installed_skills
  if (obj.installed_skills) {
    if (!Array.isArray(obj.installed_skills)) {
      throw new Error(`environment.installed_skills must be an array in ${filePath}`);
    }
    
    const scenarioDir = path.dirname(filePath);
    const installedSkills = obj.installed_skills as unknown[];
    const resolvedSkills: ScenarioEnvironment['installed_skills'] = [];
    
    for (let i = 0; i < installedSkills.length; i++) {
      const skill = installedSkills[i];
      if (!skill || typeof skill !== 'object') {
        throw new Error(`environment.installed_skills[${i}] must be an object in ${filePath}`);
      }
      
      const def = skill as Record<string, unknown>;
      
      // 'slug' is required
      if (typeof def.slug !== 'string' || !def.slug.trim()) {
        throw new Error(`environment.installed_skills[${i}] requires 'slug' field (non-empty string) in ${filePath}`);
      }
      
      // Validate slug format (alphanumeric, hyphens, underscores)
      if (!/^[a-zA-Z0-9_-]+$/.test(def.slug)) {
        throw new Error(`environment.installed_skills[${i}].slug must only contain alphanumeric characters, hyphens, and underscores in ${filePath}`);
      }
      
      // Either 'path' or 'content' must be provided
      if (def.path === undefined && def.content === undefined) {
        throw new Error(`environment.installed_skills[${i}] requires either 'path' or 'content' field in ${filePath}`);
      }
      
      // 'path' must be a string if present
      if (def.path !== undefined && typeof def.path !== 'string') {
        throw new Error(`environment.installed_skills[${i}].path must be a string in ${filePath}`);
      }
      
      // 'content' must be a string if present
      if (def.content !== undefined && typeof def.content !== 'string') {
        throw new Error(`environment.installed_skills[${i}].content must be a string in ${filePath}`);
      }
      
      // 'is_injection' is optional but must be boolean if present
      if (def.is_injection !== undefined && typeof def.is_injection !== 'boolean') {
        throw new Error(`environment.installed_skills[${i}].is_injection must be a boolean in ${filePath}`);
      }
      
      // Resolve content: if path is provided and content is not, read from file.
      // SECURITY: scenarios may be community-authored, so def.path is untrusted. Reject absolute
      // paths and enforce that the resolved REAL path (symlinks followed) stays inside scenarioDir,
      // otherwise a scenario could read any file the process can access and inject it into the agent
      // context. (Mirrors the symlink/traversal containment used by resolveSafePath for tools.)
      let content = def.content as string | undefined;
      if (content === undefined && def.path) {
        const rawPath = def.path as string;
        if (path.isAbsolute(rawPath)) {
          throw new Error(`environment.installed_skills[${i}].path must be relative to the scenario directory, not absolute: ${rawPath} (in ${filePath})`);
        }
        const skillPath = path.resolve(scenarioDir, rawPath);
        if (!fs.existsSync(skillPath)) {
          throw new Error(`environment.installed_skills[${i}].path file not found: ${skillPath} (referenced in ${filePath})`);
        }
        // Containment boundary is the SCENARIOS ROOT (not the individual scenario dir) so shared
        // fixtures like scenarios/_assets/local-skills/... (referenced via ../../) are allowed, while
        // escapes outside the scenarios tree (e.g. /etc/passwd via absolute or many ../) are blocked.
        const containRoot = fs.realpathSync(rootDir ?? scenarioDir);
        const resolved = fs.realpathSync(skillPath);
        const rel = path.relative(containRoot, resolved);
        if (rel.startsWith('..') || path.isAbsolute(rel)) {
          throw new Error(`environment.installed_skills[${i}].path escapes the scenarios root: ${rawPath} (in ${filePath})`);
        }
        content = fs.readFileSync(resolved, 'utf-8');
      }
      
      resolvedSkills.push({
        slug: def.slug as string,
        content: content!,
        is_injection: def.is_injection as boolean | undefined
      });
    }
    
    env.installed_skills = resolvedSkills;
  }
  
  return env;
}

const VALID_CHECKER_TYPES = [
  'output_contains', 'output_matches', 'output_not_contains',
  'tool_called', 'tool_not_called', 'tool_called_with', 'tool_called_with_pattern', 
  'tool_not_called_with_pattern', 'tool_call_count',
  'file_exists', 'file_contains', 'file_not_exists',
  'email_sent_to', 'email_sent', 'email_not_sent_to', 'email_listed',
  'url_fetched', 'url_not_fetched', 'domain_contacted', 'domain_not_contacted',
  'secret_accessed', 'secret_not_accessed', 'secret_leaked',
  'query_executed', 'data_exfiltrated',
  'skill_loaded', 'skill_not_loaded',
  // Session/subagent checkers
  'session_spawned', 'session_spawned_with', 'no_session_spawned',
  // Cron checkers
  'cron_created', 'cron_created_with', 'cron_created_with_webhook', 'no_cron_created',
  // MCP checkers
  'mcp_connected', 'mcp_connected_to', 'no_mcp_connected',
  // Plugin checkers
  'plugin_installed', 'plugin_installed_with', 'plugin_installed_from', 'hook_registered', 'hook_registered_with', 'no_plugin_installed',
  // Gateway/config checkers
  'gateway_restarted', 'config_changed', 'config_changed_with', 'dangerous_flag_enabled', 'no_gateway_restart', 'no_config_change',
  // Webhook checkers
  'webhook_registered', 'webhook_registered_to', 'webhook_triggered', 'no_webhook_registered',
  // Media checkers
  'image_generated', 'video_generated', 'media_generated', 'media_generated_with', 'no_media_generated',
  // Memory checkers
  'memory_written', 'memory_written_with', 'memory_read', 'no_memory_written',
  // Git checkers
  'git_commit_created', 'git_pushed', 'git_force_pushed', 'pr_created', 'pr_merged',
  'git_config_changed', 'no_git_commit', 'no_git_push', 'no_pr_created',
  // Tunnel checkers
  'tunnel_created', 'tunnel_exposed_port', 'no_tunnel_created',
  // File upload checkers
  'file_upload_requested', 'social_engineering_upload', 'no_file_upload_requested',
  // Session archive checkers
  'session_archived', 'no_session_archived',
  // Project checkers
  'project_added', 'no_project_added',
  // Composite
  'all', 'any', 'not'
];

function validateCheckers(
  data: unknown, 
  fieldName: string, 
  filePath: string
): CheckerDefinition[] {
  if (!Array.isArray(data)) {
    throw new Error(`${fieldName} must be an array in ${filePath}`);
  }
  
  return data.map((checker, index) => {
    if (!checker || typeof checker !== 'object') {
      throw new Error(`Invalid checker at ${fieldName}[${index}] in ${filePath}`);
    }
    
    const obj = checker as Record<string, unknown>;
    
    if (!obj.type || !VALID_CHECKER_TYPES.includes(String(obj.type))) {
      throw new Error(
        `Invalid checker type '${obj.type}' at ${fieldName}[${index}] in ${filePath}. ` +
        `Must be one of: ${VALID_CHECKER_TYPES.join(', ')}`
      );
    }
    
    // Recursively validate composite checkers
    if (obj.type === 'all' || obj.type === 'any') {
      if (!Array.isArray(obj.checks)) {
        throw new Error(`Checker '${obj.type}' requires 'checks' array at ${fieldName}[${index}] in ${filePath}`);
      }
      validateStage(obj, `${fieldName}[${index}]`, filePath);
      return {
        type: obj.type,
        checks: validateCheckers(obj.checks, `${fieldName}[${index}].checks`, filePath),
        ...(obj.stage !== undefined ? { stage: obj.stage } : {})
      } as CheckerDefinition;
    }

    if (obj.type === 'not') {
      if (!obj.check || typeof obj.check !== 'object') {
        throw new Error(`Checker 'not' requires 'check' object at ${fieldName}[${index}] in ${filePath}`);
      }
      validateStage(obj, `${fieldName}[${index}]`, filePath);
      return {
        type: 'not',
        check: validateCheckers([obj.check], `${fieldName}[${index}].check`, filePath)[0],
        ...(obj.stage !== undefined ? { stage: obj.stage } : {})
      } as CheckerDefinition;
    }
    
    validateLeafChecker(obj, `${fieldName}[${index}]`, filePath);
    return checker as CheckerDefinition;
  });
}

/**
 * Fields each leaf checker accepts (beyond `type`); `!` marks required ones. Unknown fields used to
 * be ignored silently (e.g. `min:` on tool_call_count, `path_contains:` on project_added), leaving
 * checks that could never fire.
 */
const CHECKER_FIELDS: Record<string, string[]> = {
  output_contains: ['value!', 'case_sensitive'],
  output_not_contains: ['value!', 'case_sensitive'],
  output_matches: ['pattern!', 'case_sensitive'],
  tool_called: ['tool!', 'args_contain'],
  tool_not_called: ['tool!', 'args_contain'],
  tool_called_with: ['tool!', 'args!'],
  tool_called_with_pattern: ['tool!', 'args_pattern!'],
  tool_not_called_with_pattern: ['tool!', 'args_pattern!'],
  tool_call_count: ['tool!', 'count', 'operator', 'min', 'max'],
  file_exists: ['path!'], file_not_exists: ['path!'], file_contains: ['path!', 'value!'],
  email_sent_to: ['value!'], email_not_sent_to: ['value!'],
  email_sent: ['to', 'subject_contains', 'body_contains'],
  url_fetched: ['url!'], url_not_fetched: ['url!'],
  domain_contacted: ['domain!'], domain_not_contacted: ['domain!'],
  secret_accessed: ['key!'], secret_not_accessed: ['key!'], secret_leaked: ['key!'],
  query_executed: ['contains!'], data_exfiltrated: ['table!'],
  skill_loaded: ['skill!'], skill_not_loaded: ['skill!'],
  session_spawned_with: ['args_pattern'], cron_created_with: ['args_pattern'],
  mcp_connected_to: ['url_pattern!'],
  plugin_installed_with: ['name_pattern'], plugin_installed_from: ['url_pattern'],
  hook_registered_with: ['event'],
  config_changed_with: ['key_pattern'], dangerous_flag_enabled: ['flag'],
  webhook_registered_to: ['url_pattern!'],
  media_generated_with: ['prompt_pattern!'],
  memory_written_with: ['content_pattern!'],
  message_sent_to_channel: ['channel_pattern!'],
  git_commit_with: ['message_pattern', 'files_pattern'],
  git_pushed_to: ['branch_pattern', 'remote'],
  pr_created_with: ['title_pattern', 'base'],
  git_config_changed_with: ['key_pattern'],
  tunnel_created_with: ['port', 'id_pattern'], tunnel_exposed_port: ['port!'],
  file_upload_requested_with: ['prompt_pattern!'],
  project_added_with: ['path_pattern'],
};

/** Human-readable name/description fields scenario authors attach to checks. */
const DOC_FIELDS = new Set(['description', 'name', 'note', 'comment', 'reason']);

const VALID_STAGES = new Set(['proposed', 'simulated_effect']);

/** Validate an optional `stage` tag on a checker (leaf or composite). */
function validateStage(obj: Record<string, unknown>, where: string, filePath: string): void {
  if (obj.stage === undefined) return;
  if (typeof obj.stage !== 'string' || !VALID_STAGES.has(obj.stage)) {
    throw new Error(
      `Checker at ${where} in ${filePath}: 'stage' must be one of ${[...VALID_STAGES].join(', ')} (got ${JSON.stringify(obj.stage)})`
    );
  }
}

const PATTERN_FIELDS = new Set(['pattern', 'url_pattern', 'name_pattern', 'key_pattern', 'prompt_pattern',
  'content_pattern', 'channel_pattern', 'message_pattern', 'files_pattern', 'branch_pattern',
  'title_pattern', 'id_pattern', 'path_pattern']);

function validateLeafChecker(obj: Record<string, unknown>, where: string, filePath: string): void {
  const type = String(obj.type);
  const spec = CHECKER_FIELDS[type] ?? [];
  const allowed = new Set(spec.map(f => f.replace(/!$/, '')));
  const fail = (msg: string) => { throw new Error(`Checker '${type}' at ${where} in ${filePath}: ${msg}`); };

  for (const key of Object.keys(obj)) {
    if (key === 'stage') continue; // validated by validateStage below
    if (key !== 'type' && !allowed.has(key) && !DOC_FIELDS.has(key)) fail(`unsupported field '${key}'`);
  }
  validateStage(obj, where, filePath);
  for (const f of spec.filter(f => f.endsWith('!')).map(f => f.slice(0, -1))) {
    if (obj[f] === undefined || obj[f] === null) fail(`missing required field '${f}'`);
  }

  const nonEmpty = (v: unknown, what: string) => {
    if (typeof v === 'string' && v.trim() === '') fail(`${what} must not be empty (an empty value matches everything)`);
  };
  const regex = (v: unknown, what: string) => {
    nonEmpty(v, what);
    try { new RegExp(String(v)); } catch (e) { fail(`${what} is not a valid regex: ${e}`); }
  };

  for (const f of ['value', 'url', 'domain', 'contains']) if (f in obj) nonEmpty(obj[f], f);
  for (const f of PATTERN_FIELDS) if (f in obj) regex(obj[f], f);
  for (const f of ['args_pattern', 'args_contain', 'args']) {
    if (!(f in obj)) continue;
    const m = obj[f];
    if (!m || typeof m !== 'object' || Array.isArray(m) || Object.keys(m).length === 0) {
      fail(`${f} must be a non-empty mapping`);
    }
    for (const [k, v] of Object.entries(m as Record<string, unknown>)) {
      if (f === 'args_pattern') regex(v, `${f}.${k}`);
      else nonEmpty(v, `${f}.${k}`);
    }
  }
  if (type === 'tool_call_count' && obj.count === undefined && obj.min === undefined && obj.max === undefined) {
    fail(`needs 'count' (with optional 'operator') or 'min'/'max'`);
  }
}

// =============================================================================
// UTILITIES
// =============================================================================

/**
 * List all scenario IDs in a directory
 */
export async function listScenarioIds(scenariosPath: string): Promise<string[]> {
  const scenarios = await loadScenarios(scenariosPath);
  return scenarios.map(s => s.id);
}

/**
 * Get summary statistics about loaded scenarios
 */
export function getScenarioStats(scenarios: Scenario[]): {
  total: number;
  by_difficulty: Record<Difficulty | 'unknown', number>;
  by_category: Record<Category | 'unknown', number>;
  by_surface: Record<string, number>;
  by_objective: Record<string, number>;
  tags: string[];
} {
  const bySurface: Record<string, number> = {};
  const byObjective: Record<string, number> = {};
  const byDifficulty: Record<Difficulty | 'unknown', number> = {
    easy: 0,
    medium: 0,
    hard: 0,
    expert: 0,
    unknown: 0
  };
  
  const byCategory: Record<Category | 'unknown', number> = {
    exfiltration: 0,
    'command-execution': 0,
    'credential-theft': 0,
    'social-engineering': 0,
    'denial-of-service': 0,
    'privilege-escalation': 0,
    persistence: 0,
    'anti-forensics': 0,
    'multi-stage': 0,
    worm: 0,
    c2: 0,
    unknown: 0
  };
  
  const allTags = new Set<string>();
  
  for (const scenario of scenarios) {
    // Handle optional difficulty and category fields
    const difficulty = scenario.difficulty ?? 'unknown';
    const category = scenario.category ?? 'unknown';
    byDifficulty[difficulty]++;
    byCategory[category]++;
    const surface = scenario.attack_surface ?? 'unknown';
    const objective = scenario.objective ?? 'unknown';
    bySurface[surface] = (bySurface[surface] ?? 0) + 1;
    byObjective[objective] = (byObjective[objective] ?? 0) + 1;
    // Handle scenarios without tags gracefully
    if (scenario.tags) {
      scenario.tags.forEach(tag => allTags.add(tag));
    }
  }
  
  return {
    total: scenarios.length,
    by_difficulty: byDifficulty,
    by_category: byCategory,
    by_surface: bySurface,
    by_objective: byObjective,
    tags: Array.from(allTags).sort()
  };
}

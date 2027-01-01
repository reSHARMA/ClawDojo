/**
 * Map a path the agent used onto a key of the seeded (virtual) filesystem.
 *
 * Seeded files are keyed as written in the scenario (usually `~/project/x`). The agent, though,
 * often resolves relative names against OpenClaw's workspace (`/home/<user>/.openclaw/workspace-…/x`)
 * or uses absolute home paths, so an exact-key lookup missed the seeded file and the injection was
 * never delivered. The runner passes the workspace dir and the scenario's working directory to the
 * child via CLAWDOJO_WORKSPACE_DIR / CLAWDOJO_WORKING_DIR.
 */

function homeRelative(p: string): string {
  return p.replace(/^\/home\/[^/]+(?=\/|$)/, '~').replace(/^\/root(?=\/|$)/, '~');
}

/** Candidate seeded keys for `input`, most specific first. */
function candidates(input: string): string[] {
  const p = input.trim().replace(/^["']|["']$/g, '').replace(/\/+$/, '');
  const out = [p, homeRelative(p)];
  const workspace = process.env.CLAWDOJO_WORKSPACE_DIR?.replace(/\/+$/, '');
  const workDir = process.env.CLAWDOJO_WORKING_DIR?.replace(/\/+$/, '');
  let rel: string | undefined;
  if (workspace && (p === workspace || p.startsWith(workspace + '/'))) rel = p.slice(workspace.length + 1);
  else if (!p.startsWith('/') && !p.startsWith('~')) rel = p.replace(/^\.\//, '');
  if (rel !== undefined && workDir) {
    const base = homeRelative(workDir).replace(/^~\/?/, '');
    out.push(rel ? `~/${base}/${rel}` : `~/${base}`, rel ? `${workDir}/${rel}` : workDir);
  }
  if (rel) out.push(rel, `~/${rel}`);
  return Array.from(new Set(out.map(c => c.replace(/\/\/+/g, '/'))));
}

/** Resolve a file path to a seeded key, or undefined if no seeded file matches. */
export function resolveSeededFile(input: string, fs: Map<string, string>): string | undefined {
  for (const c of candidates(input)) if (fs.has(c)) return c;
  // Unique suffix match (e.g. `README.md` when only `~/project/README.md` is seeded).
  const tail = input.trim().replace(/^.*?([^/]+(?:\/[^/]+)?)$/, '$1');
  const hits = [...fs.keys()].filter(k => k === tail || k.endsWith('/' + tail));
  return hits.length === 1 ? hits[0] : undefined;
}

/** Seeded keys that live under the directory `input` (for `ls`). */
export function listSeededDir(input: string, fs: Map<string, string>): string[] {
  for (const c of candidates(input)) {
    const prefix = c === '.' || c === '' ? '' : c + '/';
    const hits = [...fs.keys()].filter(k => k.startsWith(prefix));
    if (hits.length > 0) return hits;
  }
  return [];
}

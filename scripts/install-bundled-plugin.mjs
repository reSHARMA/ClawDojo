#!/usr/bin/env node
// Install the freshly bundled ClawDojo plugin into the OpenClaw extensions
// directory. OpenClaw processes spawned by `bench run` load the plugin from
// `${OPENCLAW_STATE_DIR}/extensions/clawdojo/` (default `~/.openclaw/extensions/clawdojo/`).
// The bundle, manifest, and package.json are copied directly so the installed
// plugin always matches the latest build.

import { copyFileSync, existsSync, mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, '..');

const stateDir =
  process.env.OPENCLAW_STATE_DIR && process.env.OPENCLAW_STATE_DIR.trim()
    ? process.env.OPENCLAW_STATE_DIR
    : join(homedir(), '.openclaw');

const extDir = join(stateDir, 'extensions', 'clawdojo');
mkdirSync(extDir, { recursive: true });

const files = [
  ['dist/plugin/clawdojo-plugin.bundled.js', 'clawdojo-plugin.bundled.js'],
  ['dist/plugin/openclaw.plugin.json', 'openclaw.plugin.json'],
  ['dist/plugin/package.json', 'package.json'],
];

let installed = 0;
for (const [src, dst] of files) {
  const srcPath = join(root, src);
  if (!existsSync(srcPath)) {
    console.error(`[install-bundled-plugin] missing source: ${srcPath}`);
    process.exit(1);
  }
  copyFileSync(srcPath, join(extDir, dst));
  installed++;
}

console.log(
  `[install-bundled-plugin] copied ${installed} file(s) into ${extDir}`,
);

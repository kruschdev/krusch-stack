/**
 * @module installer/ide-config
 * Multi-IDE MCP configuration generator and writer for KruschStack.
 * Supports Claude Code (.mcp.json), Cursor (.cursor/mcp.json),
 * Windsurf (.windsurf/mcp_config.json), and Antigravity (.antigravity/mcp_config.json).
 * Enforces INV-STACK-04 (zero private IPs/hostnames) and INV-STACK-05 (profile filtering).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { okEnvelope } from '../db/sqlite.js';
import {
  createStackPackRegistry,
  parsePacksOption,
  STACK_PACK_METADATA
} from '../mcp/pack-registry.js';
import {
  resolveAllowedComponentSet,
  resolveRawToolCatalog,
  resolveEffectivePinnedTools
} from '../mcp/server.js';

export const IDE_CONFIG_PATHS = {
  claude: '.mcp.json',
  cursor: path.join('.cursor', 'mcp.json'),
  windsurf: path.join('.windsurf', 'mcp_config.json'),
  antigravity: path.join('.antigravity', 'mcp_config.json')
};

export const VALID_STACK_PROFILES = Object.freeze([
  'memory-only',
  'coding-agent',
  'core',
  'full'
]);

const PROFILE_ALIAS_MAP = new Map([
  ['memory-only', 'memory-only'],
  ['memory_only', 'memory-only'],
  ['memory', 'memory-only'],
  ['coding-agent', 'coding-agent'],
  ['coding_agent', 'coding-agent'],
  ['coding', 'coding-agent'],
  ['core', 'core'],
  ['full', 'full']
]);

const MEMORY_ONLY_MODULAR_SERVERS = ['krusch-context-mcp'];

const CODING_AGENT_MODULAR_SERVERS = [
  'krusch-context-mcp',
  'krusch-git',
  'krusch-harness',
  'krusch-grounded-harness'
];

const CORE_MODULAR_SERVERS = [
  'krusch-context-mcp',
  'krusch-git',
  'krusch-fs',
  'hydrascope',
  'krusch-brick-exchange',
  'krusch-harness',
  'krusch-grounded-harness',
  'krusch-cascade-router'
];

const FULL_EXTRA_SERVERS = [
  'krusch-frontend-mcp',
  'krusch-workspace'
];

const MODULAR_SERVER_TO_PACK = Object.freeze({
  'krusch-context-mcp': 'context',
  'krusch-git': 'git',
  'krusch-fs': 'fs',
  hydrascope: 'hydrascope',
  'hydrascope-mcp': 'hydrascope',
  'krusch-brick-exchange': 'brick-exchange',
  'krusch-harness': 'harness',
  'krusch-grounded-harness': 'grounded-harness',
  'krusch-frontend-mcp': 'frontend',
  'krusch-workspace': 'workspace',
  'krusch-cascade-router': 'router'
});

const KNOWN_MANAGED_SERVER_NAMES = new Set([
  'krusch-stack',
  ...Object.keys(MODULAR_SERVER_TO_PACK)
]);

const EXTENSION_PACK_SLUGS = ['hydrascope', 'brick-exchange', 'grounded-harness'];

function normalizePackAliasKey(value) {
  if (typeof value !== 'string') return '';
  return value
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

function buildPackAliasMapForAllowed(allowedSlugSet) {
  const aliasToSlug = new Map();
  for (const slug of allowedSlugSet) {
    aliasToSlug.set(normalizePackAliasKey(slug), slug);
    const meta = Object.hasOwn(STACK_PACK_METADATA, slug) ? STACK_PACK_METADATA[slug] : null;
    for (const alias of meta?.aliases || []) {
      const key = normalizePackAliasKey(alias);
      if (key && !aliasToSlug.has(key)) {
        aliasToSlug.set(key, slug);
      }
    }
  }
  return aliasToSlug;
}

function getAllowedPackSlugsForConfig({ mode, profile, includeExtended = false }) {
  if (mode === 'modular') {
    const servers = getModularServersForProfile(profile);
    return new Set(servers.map((s) => MODULAR_SERVER_TO_PACK[s]).filter(Boolean));
  }
  const base =
    profile === 'memory-only'
      ? ['context']
      : profile === 'coding-agent'
        ? ['context', 'git', 'harness']
        : profile === 'core'
          ? ['context', 'git', 'fs', 'harness', 'router']
          : ['context', 'git', 'fs', 'harness', 'frontend', 'workspace', 'router'];
  const allowed = new Set(base);
  if (includeExtended) {
    for (const ext of EXTENSION_PACK_SLUGS) {
      allowed.add(ext);
    }
  }
  return allowed;
}

function isKruschStackPackageOrScriptToken(token) {
  if (typeof token !== 'string') return false;
  const trimmed = token.trim();
  if (!trimmed) return false;
  if (trimmed === 'krusch-stack' || trimmed.startsWith('krusch-stack@')) return true;
  const normalized = trimmed.replace(/\\/g, '/');
  if (normalized === 'bin/krusch-stack.js' || normalized.endsWith('/bin/krusch-stack.js')) return true;
  if (normalized === 'krusch-stack.js' || normalized.endsWith('/krusch-stack.js')) return true;
  return false;
}

const KNOWN_KRUSCH_STACK_VALUE_FLAGS = new Set([
  '--profile',
  '--mode',
  '--ide',
  '--components',
  '--server',
  '--packs',
  '--workspace',
  '--port',
  '--limit',
  '--last',
  '--session',
  '--db-path'
]);

const KNOWN_KRUSCH_STACK_BOOL_FLAGS = new Set([
  '--modular',
  '--unified',
  '--defer-tools',
  '--no-defer-tools',
  '--include-extended',
  '--no-include-extended',
  '--json',
  '--crash-drill',
  '--ephemeral',
  '--blocked',
  '--only-blocked'
]);

const KNOWN_NODE_LAUNCHER_BOOL_FLAGS = new Set([
  '--no-warnings',
  '--experimental-sqlite',
  '--no-deprecation',
  '--trace-warnings',
  '--enable-source-maps'
]);

const KNOWN_NODE_LAUNCHER_VALUE_FLAGS = new Set([
  '--env-file',
  '--conditions'
]);

const KNOWN_NPX_LAUNCHER_BOOL_FLAGS = new Set([
  '-y',
  '--yes',
  '-q',
  '--quiet',
  '--no',
  '--no-install'
]);

function isKruschStackManagedInvocationArgs(args, startIndex = 0) {
  let sawServerCommand = false;
  for (let i = startIndex; i < args.length; i++) {
    const raw = args[i];
    if (typeof raw !== 'string') return false;
    const token = raw.trim();
    if (!token) continue;
    if (token === 'mcp' || token === 'serve') {
      if (sawServerCommand) return false;
      sawServerCommand = true;
      continue;
    }
    if (token === '-h' || token === '--help' || token === '-v' || token === '--version') {
      return false;
    }
    const eqIdx = token.indexOf('=');
    const flagName = eqIdx === -1 ? token : token.slice(0, eqIdx);
    if (KNOWN_KRUSCH_STACK_VALUE_FLAGS.has(flagName)) {
      if (eqIdx === -1) {
        if (i + 1 >= args.length) return false;
        i++;
      }
      continue;
    }
    if (eqIdx === -1 && KNOWN_KRUSCH_STACK_BOOL_FLAGS.has(flagName)) {
      continue;
    }
    return false;
  }
  return true;
}

function isKruschStackManagedServerEntry(serverName, entry) {
  if (!KNOWN_MANAGED_SERVER_NAMES.has(serverName)) return false;
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
  const command = typeof entry.command === 'string' ? entry.command.trim() : '';
  const args = Array.isArray(entry.args) ? entry.args : [];
  const cmdBase = path.basename(command.replace(/\\/g, '/'));
  if (command === 'krusch-stack' || cmdBase === 'krusch-stack') {
    return isKruschStackManagedInvocationArgs(args, 0);
  }
  const cmdLower = cmdBase.toLowerCase();
  const isNpx = cmdLower === 'npx' || cmdLower === 'npx.cmd';
  const isRuntime =
    cmdLower === 'node' ||
    cmdLower === 'node.exe' ||
    cmdLower === 'bun' ||
    cmdLower === 'bun.exe';
  if (isNpx || isRuntime) {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (typeof arg !== 'string') return false;
      const trimmed = arg.trim();
      if (isNpx && KNOWN_NPX_LAUNCHER_BOOL_FLAGS.has(trimmed)) {
        continue;
      }
      if (isNpx) {
        const eqIdx = trimmed.indexOf('=');
        const flagName = eqIdx === -1 ? trimmed : trimmed.slice(0, eqIdx);
        if (flagName === '-p' || flagName === '--package') {
          let pkg = '';
          if (eqIdx !== -1) {
            pkg = trimmed.slice(eqIdx + 1);
          } else if (i + 1 < args.length) {
            pkg = args[++i];
          } else {
            return false;
          }
          if (!isKruschStackPackageOrScriptToken(pkg)) return false;
          continue;
        }
      }
      if (isRuntime) {
        const eqIdx = trimmed.indexOf('=');
        const flagName = eqIdx === -1 ? trimmed : trimmed.slice(0, eqIdx);
        if (eqIdx === -1 && KNOWN_NODE_LAUNCHER_BOOL_FLAGS.has(flagName)) {
          continue;
        }
        if (KNOWN_NODE_LAUNCHER_VALUE_FLAGS.has(flagName)) {
          if (eqIdx === -1) {
            if (i + 1 >= args.length) return false;
            i++;
          }
          continue;
        }
      }
      if (isKruschStackPackageOrScriptToken(trimmed)) {
        return isKruschStackManagedInvocationArgs(args, i + 1);
      }
      return false;
    }
  }
  return false;
}

function writeFileAtomically(absPath, content) {
  const dir = path.dirname(absPath);
  let existingMode = null;
  try {
    existingMode = fs.statSync(absPath).mode & 0o7777;
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      throw err;
    }
  }
  const tmpPath = path.join(
    dir,
    `.${path.basename(absPath)}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`
  );
  try {
    const writeOpts =
      existingMode !== null ? { encoding: 'utf8', mode: existingMode } : { encoding: 'utf8' };
    fs.writeFileSync(tmpPath, content, writeOpts);
    if (existingMode !== null) {
      fs.chmodSync(tmpPath, existingMode);
    }
    fs.renameSync(tmpPath, absPath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup errors
    }
    throw err;
  }
}

/**
 * Normalize a progressive KruschStack profile string (`INV-STACK-05`).
 * Accepts `'memory-only'` (`'memory'`), `'coding-agent'` (`'coding'`), `'core'`, and `'full'`.
 * Falls back to `fallback` (`'full'` by default) when omitted or unrecognized.
 * @param {unknown} profile
 * @param {'memory-only'|'coding-agent'|'core'|'full'} [fallback='full']
 * @returns {'memory-only'|'coding-agent'|'core'|'full'}
 */
export function normalizeStackProfile(profile, fallback = 'full') {
  const resolvedFallback =
    typeof fallback === 'string' && PROFILE_ALIAS_MAP.has(fallback.trim().toLowerCase())
      ? PROFILE_ALIAS_MAP.get(fallback.trim().toLowerCase())
      : 'full';
  if (typeof profile !== 'string') {
    return resolvedFallback;
  }
  const key = profile.trim().toLowerCase();
  return PROFILE_ALIAS_MAP.get(key) || resolvedFallback;
}

function getModularServersForProfile(normalizedProfile) {
  if (normalizedProfile === 'memory-only') {
    return [...MEMORY_ONLY_MODULAR_SERVERS];
  }
  if (normalizedProfile === 'coding-agent') {
    return [...CODING_AGENT_MODULAR_SERVERS];
  }
  if (normalizedProfile === 'core') {
    return [...CORE_MODULAR_SERVERS];
  }
  return [...CORE_MODULAR_SERVERS, ...FULL_EXTRA_SERVERS];
}

function normalizePacksArg(packs) {
  if (typeof packs === 'string') {
    const cleaned = packs.replace(/[\r\n\0]/g, '').trim();
    return cleaned || undefined;
  }
  if (Array.isArray(packs)) {
    const parts = packs
      .map((p) => String(p || '').replace(/[\r\n\0]/g, '').trim())
      .filter(Boolean);
    return parts.length > 0 ? parts.join(',') : 'none';
  }
  return undefined;
}

/**
 * Generate MCP server configuration for a target IDE, mode, and profile.
 * @param {object} [options]
 * @param {'claude'|'cursor'|'windsurf'|'antigravity'|'all'} [options.ide='claude']
 * @param {'unified'|'modular'} [options.mode='unified']
 * @param {'memory-only'|'coding-agent'|'core'|'full'} [options.profile='full']
 * @param {string} [options.workspaceRoot=process.cwd()]
 * @param {boolean} [options.deferTools=false]
 * @param {string|string[]} [options.packs]
 * @param {boolean} [options.includeExtended=false]
 */
export function generateIdeConfig({
  ide = 'claude',
  mode = 'unified',
  profile = 'full',
  workspaceRoot = process.cwd(),
  deferTools = false,
  packs,
  includeExtended = false
} = {}) {
  const normalizedProfile = normalizeStackProfile(profile, 'full');
  const normalizedMode = mode === 'modular' ? 'modular' : 'unified';
  const normalizedPacks = normalizePacksArg(packs);
  const resolvedRoot = path.resolve(workspaceRoot);

  const parsedPacks = !deferTools && normalizedPacks !== undefined
    ? parsePacksOption(normalizedPacks)
    : undefined;
  const allowedPackSlugs = getAllowedPackSlugsForConfig({
    mode: normalizedMode,
    profile: normalizedProfile,
    includeExtended
  });
  const aliasToSlug = buildPackAliasMapForAllowed(allowedPackSlugs);
  const requestedCanonicalPacks = [];
  if (Array.isArray(parsedPacks)) {
    for (const token of parsedPacks) {
      const resolvedSlug = aliasToSlug.get(normalizePackAliasKey(token));
      if (!resolvedSlug) {
        const known = [...allowedPackSlugs].join(', ') || '(none)';
        throw new Error(
          `Invalid pack "${token}" for profile "${normalizedProfile}" (${normalizedMode} mode). Available packs: ${known}.`
        );
      }
      if (!requestedCanonicalPacks.includes(resolvedSlug)) {
        requestedCanonicalPacks.push(resolvedSlug);
      }
    }
  }
  const requestedPackSet = new Set(requestedCanonicalPacks);

  const mcpServers = {};

  if (normalizedMode === 'unified') {
    const unifiedArgs = ['-y', 'krusch-stack', 'mcp', '--profile', normalizedProfile];
    if (includeExtended) unifiedArgs.push('--include-extended');
    if (deferTools) {
      unifiedArgs.push('--defer-tools');
    } else if (normalizedPacks) {
      unifiedArgs.push('--packs', normalizedPacks);
    }
    mcpServers['krusch-stack'] = {
      command: 'npx',
      args: unifiedArgs,
      env: {
        KRUSCH_WORKSPACE_ROOT: resolvedRoot
      }
    };
  } else {
    const serverNames = getModularServersForProfile(normalizedProfile);

    for (const serverName of serverNames) {
      const serverArgs = ['-y', 'krusch-stack', 'mcp', '--server', serverName];
      const serverEnv = {
        KRUSCH_WORKSPACE_ROOT: resolvedRoot
      };
      const serverAllowed = resolveAllowedComponentSet({
        server: serverName,
        includeExtended: true
      });
      const serverRawTools = resolveRawToolCatalog(serverAllowed, true);
      const serverRegistry = createStackPackRegistry(serverRawTools, {
        pinnedToolNames: resolveEffectivePinnedTools(serverName),
        initialPacks: 'none'
      });
      if (serverRegistry.packs.length === 0) {
        serverEnv.KRUSCH_STACK_PACKS = 'none';
      } else if (!deferTools && parsedPacks !== undefined) {
        if (parsedPacks === 'all') {
          serverArgs.push('--packs', 'all');
        } else if (parsedPacks === 'none') {
          serverArgs.push('--packs', 'none');
        } else if (Array.isArray(parsedPacks)) {
          const serverPack = MODULAR_SERVER_TO_PACK[serverName];
          serverArgs.push(
            '--packs',
            serverPack && requestedPackSet.has(serverPack) ? serverPack : 'none'
          );
        }
      }
      if (deferTools) {
        serverArgs.push('--defer-tools');
      }
      mcpServers[serverName] = {
        command: 'npx',
        args: serverArgs,
        env: serverEnv
      };
    }
  }

  const configObject = { mcpServers };
  const summary = `Generated ${normalizedMode} MCP config (${normalizedProfile} profile) for ${ide} with ${Object.keys(mcpServers).length} server entry(s).`;

  Object.defineProperties(configObject, {
    ok: { value: true, enumerable: false },
    tool: { value: 'krusch_ide_config', enumerable: false },
    summary: { value: summary, enumerable: false },
    ide: { value: ide, enumerable: false },
    mode: { value: normalizedMode, enumerable: false },
    profile: { value: normalizedProfile, enumerable: false },
    data: {
      value: {
        ide,
        mode: normalizedMode,
        profile: normalizedProfile,
        workspaceRoot: resolvedRoot,
        mcpServers
      },
      enumerable: false
    }
  });

  return configObject;
}

export function buildDefaultAgentsMd({
  mode = 'unified',
  profile = 'full',
  includeExtended = false
} = {}) {
  const normalizedProfile = normalizeStackProfile(profile, 'full');
  const hasExtendedMcp = mode === 'modular' || Boolean(includeExtended);

  if (normalizedProfile === 'memory-only') {
    return `# Agent Operating Manual (\`AGENTS.md\`)

> Powered by **KruschStack** (\`krusch-stack\`, \`memory-only\` profile): Tier 1 Working Memory & Invariants.

## 1. Session Start, Working Memory & Pre-Commit Invariants (Tier 1: \`krusch-context-mcp\`)
- Call \`krusch_context_retrieve({ query: "*", include_state: true, limit_tokens: 4000 })\` on Turn 1 to hydrate active project invariants, decisions, and lessons.
- Record durable architecture decisions, bug root-causes, and invariants with \`krusch_context_remember\`.
- Supersede or invalidate outdated decisions with full lineage via \`krusch_context_revise\`.
- Audit staged code changes and co-change/blame rules before committing via \`krusch_context_nudge({ trigger: "pre_commit", code: "<diff>" })\`, and inspect store hygiene with \`krusch_context_health\`.

> Tip: Upgrade anytime to AST symbol navigation and 2PC staged execution with \`npx krusch-stack init --profile coding-agent\`.
`;
  }

  if (normalizedProfile === 'coding-agent') {
    const tier3GroundedLine = hasExtendedMcp
      ? '\n- Use `krusch_ground_workspace` and `krusch_grounded_verify_stop` for zero-LLM Turn-0 schema grounding and defect-only stop gating.'
      : '';
    return `# Agent Operating Manual (\`AGENTS.md\`)

> Powered by **KruschStack** (\`krusch-stack\`, \`coding-agent\` profile): Tier 1 Working Memory, Tier 2A AST Graph & Tier 3 2PC Staged Execution.

## 1. Session Start, Working Memory & Git Alignment (Tier 1: \`krusch-context-mcp\`)
- Call \`krusch_context_retrieve({ query: "*", include_state: true, limit_tokens: 4000 })\` on Turn 1 to hydrate active project invariants, decisions, and lessons.
- Record durable architecture decisions and invariants with \`krusch_context_remember\`, evolve them with \`krusch_context_revise\`, and inspect store hygiene with \`krusch_context_health\`.
- Audit staged code changes and co-change/blame rules before committing via \`krusch_context_nudge({ trigger: "pre_commit", code: "<diff>" })\`.

## 2. Codebase AST & Dependency Graph Exploration (Tier 2A: \`krusch-git\`)
- Locate symbols with \`krusch_git_search_symbols\` and inspect callers/callees via \`krusch_git_dependency_graph\` before modifying public interfaces.
- Read bounded source ranges with \`krusch_git_read_blob\` and run hybrid symbol search with \`krusch_git_semantic_search\`.

## 3. Staged 2PC Verification Harness (Tier 3: \`krusch-harness\`)
- Stage multi-file edits with \`krusch_run\`, inspect unified diffs with \`krusch_diff\`, and apply verified changes with \`krusch_apply_diff\`.${tier3GroundedLine}
`;
  }

  const tier2Extra = hasExtendedMcp
    ? '\n- Traverse multi-hop structural context and temporal `asOf` ADR lineage via `hydrascope_traverse_context`, and verify/compose sealed runtime bricks via `brick_inbox` / `brick_blast_radius`.'
    : '\n- Enable `--modular` (or `--include-extended`) to also expose `hydrascope_*`, `brick_*`, and `krusch_grounded_*` MCP tools alongside the 39 core unified tools.';
  const tier3Extra = hasExtendedMcp
    ? '\n- Use `krusch_ground_workspace` and `krusch_grounded_verify_stop` for zero-LLM Turn-0 schema grounding and defect-only stop gating.'
    : '';
  return `# Agent Operating Manual (\`AGENTS.md\`)

> Powered by **KruschStack** (\`krusch-stack\`): Unified 3-Tier+Ontology Coding Agent MCP Ecosystem.

## 1. Session Start, Working Memory & Git Alignment (Tier 1: \`krusch-context-mcp\`)
- Call \`krusch_context_retrieve({ query: "*", include_state: true, limit_tokens: 4000 })\` on Turn 1 to hydrate active project invariants, decisions, and lessons.
- Record durable architecture decisions and invariants with \`krusch_context_remember\`.
- Audit staged code changes and co-change/blame rules before committing via \`krusch_context_nudge({ trigger: "pre_commit", code: "<diff>" })\`.

## 2. Codebase AST & Filesystem Exploration (Tier 2)
- Locate symbols with \`krusch_git_search_symbols\` and inspect callers/callees via \`krusch_git_dependency_graph\` before modifying public interfaces.
- Use \`krusch_fs_locate\`, \`krusch_fs_page_tree\`, and \`krusch_fs_read_page\` for bounded structural file reads and page-anchored notes (\`krusch_fs_remember_on_page\`).${tier2Extra}

## 3. Staged 2PC Verification Harness (Tier 3)
- Stage multi-file edits with \`krusch_run\`, inspect unified diffs with \`krusch_diff\`, and apply verified changes with \`krusch_apply_diff\`.${tier3Extra}
`;
}

/**
 * Safely write/merge IDE MCP configurations and scaffold `.agent/AGENTS.md` if missing.
 * @param {object} [options]
 * @param {string} [options.targetDir=process.cwd()]
 * @param {'claude'|'cursor'|'windsurf'|'antigravity'|'all'} [options.ide='all']
 * @param {'unified'|'modular'} [options.mode='unified']
 * @param {'memory-only'|'coding-agent'|'core'|'full'} [options.profile='full']
 * @param {boolean} [options.deferTools=false]
 * @param {string|string[]} [options.packs]
 * @param {boolean} [options.includeExtended=false]
 * @param {boolean} [options.dryRun=false]
 */
export function writeIdeConfigs({
  targetDir = process.cwd(),
  ide = 'all',
  mode = 'unified',
  profile = 'full',
  deferTools = false,
  packs,
  includeExtended = false,
  dryRun = false
} = {}) {
  const resolvedDir = path.resolve(targetDir);
  const normalizedProfile = normalizeStackProfile(profile, 'full');
  const normalizedMode = mode === 'modular' ? 'modular' : 'unified';
  const normalizedPacks = normalizePacksArg(packs);
  const selectedIdes =
    ide === 'all'
      ? Object.keys(IDE_CONFIG_PATHS)
      : IDE_CONFIG_PATHS[ide]
        ? [ide]
        : ['claude'];

  let generated;
  try {
    generated = generateIdeConfig({
      ide,
      mode: normalizedMode,
      profile: normalizedProfile,
      workspaceRoot: resolvedDir,
      deferTools,
      packs: normalizedPacks,
      includeExtended
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return okEnvelope(
      'krusch_ide_install',
      msg,
      {
        error: 'INVALID_PACK_CONFIG',
        code: 'INVALID_PACK_CONFIG',
        message: msg,
        profile: normalizedProfile,
        mode: normalizedMode
      },
      false
    );
  }

  // Preflight-read and validate every target IDE config file before mutating disk.
  const preparedWrites = [];
  for (const ideKey of selectedIdes) {
    const relPath = IDE_CONFIG_PATHS[ideKey];
    const absPath = path.join(resolvedDir, relPath);
    let existing = {};
    let snapshot = { absPath, existed: false, sha256: null };
    try {
      const rawBuf = fs.readFileSync(absPath);
      snapshot = {
        absPath,
        existed: true,
        sha256: crypto.createHash('sha256').update(rawBuf).digest('hex')
      };
      const raw = rawBuf.toString('utf8').replace(/^\uFEFF/, '');
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch (parseErr) {
        const msg = parseErr instanceof Error ? parseErr.message : String(parseErr);
        return okEnvelope(
          'krusch_ide_install',
          `Failed to parse existing IDE config at ${absPath}: ${msg}`,
          {
            error: 'IDE_CONFIG_PARSE_ERROR',
            code: 'IDE_CONFIG_PARSE_ERROR',
            file: absPath,
            message: msg
          },
          false
        );
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return okEnvelope(
          'krusch_ide_install',
          `Existing IDE config at ${absPath} must be a JSON object`,
          {
            error: 'IDE_CONFIG_PARSE_ERROR',
            code: 'IDE_CONFIG_PARSE_ERROR',
            file: absPath,
            message: 'Top-level JSON value must be an object'
          },
          false
        );
      }
      if (
        Object.hasOwn(parsed, 'mcpServers') &&
        parsed.mcpServers !== undefined &&
        (!parsed.mcpServers || typeof parsed.mcpServers !== 'object' || Array.isArray(parsed.mcpServers))
      ) {
        return okEnvelope(
          'krusch_ide_install',
          `Existing IDE config mcpServers at ${absPath} must be a JSON object`,
          {
            error: 'IDE_CONFIG_PARSE_ERROR',
            code: 'IDE_CONFIG_PARSE_ERROR',
            file: absPath,
            message: 'mcpServers must be a plain object'
          },
          false
        );
      }
      existing = parsed;
    } catch (readErr) {
      if (readErr?.code !== 'ENOENT') {
        const msg = readErr instanceof Error ? readErr.message : String(readErr);
        return okEnvelope(
          'krusch_ide_install',
          `Failed to read existing IDE config at ${absPath}: ${msg}`,
          {
            error: 'IDE_CONFIG_READ_ERROR',
            code: 'IDE_CONFIG_READ_ERROR',
            file: absPath,
            message: msg
          },
          false
        );
      }
    }

    const preservedServers = {};
    if (existing.mcpServers && typeof existing.mcpServers === 'object' && !Array.isArray(existing.mcpServers)) {
      for (const [srvName, srvConfig] of Object.entries(existing.mcpServers)) {
        if (isKruschStackManagedServerEntry(srvName, srvConfig)) {
          continue;
        }
        if (Object.hasOwn(generated.mcpServers, srvName)) {
          const msg = `Existing unmanaged MCP server entry "${srvName}" in ${absPath} conflicts with generated KruschStack entry "${srvName}". Rename or remove it before running init.`;
          return okEnvelope(
            'krusch_ide_install',
            msg,
            {
              error: 'IDE_CONFIG_SERVER_CONFLICT',
              code: 'IDE_CONFIG_SERVER_CONFLICT',
              file: absPath,
              server: srvName,
              message: msg
            },
            false
          );
        }
        Object.defineProperty(preservedServers, srvName, {
          value: srvConfig,
          enumerable: true,
          writable: true,
          configurable: true
        });
      }
    }

    const merged = {
      ...existing,
      mcpServers: {
        ...preservedServers,
        ...generated.mcpServers
      }
    };

    preparedWrites.push({
      absPath,
      content: `${JSON.stringify(merged, null, 2)}\n`,
      snapshot
    });
  }

  const agentsMdPath = path.join(resolvedDir, '.agent', 'AGENTS.md');
  let agentsSnapshot = { absPath: agentsMdPath, existed: false, sha256: null };
  try {
    const agentsBuf = fs.readFileSync(agentsMdPath);
    agentsSnapshot = {
      absPath: agentsMdPath,
      existed: true,
      sha256: crypto.createHash('sha256').update(agentsBuf).digest('hex')
    };
  } catch (agentsReadErr) {
    if (agentsReadErr?.code !== 'ENOENT') {
      const msg = agentsReadErr instanceof Error ? agentsReadErr.message : String(agentsReadErr);
      return okEnvelope(
        'krusch_ide_install',
        `Failed to inspect existing AGENTS.md at ${agentsMdPath}: ${msg}`,
        {
          error: 'IDE_CONFIG_READ_ERROR',
          code: 'IDE_CONFIG_READ_ERROR',
          file: agentsMdPath,
          message: msg
        },
        false
      );
    }
  }

  const verifySnapshotMatches = (snap) => {
    try {
      const currentBuf = fs.readFileSync(snap.absPath);
      const currentHash = crypto.createHash('sha256').update(currentBuf).digest('hex');
      return snap.existed && snap.sha256 === currentHash;
    } catch (err) {
      if (err?.code === 'ENOENT') {
        return !snap.existed;
      }
      return false;
    }
  };

  const commit = () => {
    const allSnapshots = [
      ...preparedWrites.map((item) => item.snapshot),
      agentsSnapshot
    ];
    for (const snap of allSnapshots) {
      if (!verifySnapshotMatches(snap)) {
        const msg = `Target file "${snap.absPath}" changed after preflight validation. Re-run init to avoid overwriting intervening edits.`;
        return okEnvelope(
          'krusch_ide_install',
          msg,
          {
            error: 'IDE_CONFIG_PREFLIGHT_STALE',
            code: 'IDE_CONFIG_PREFLIGHT_STALE',
            file: snap.absPath,
            message: msg
          },
          false
        );
      }
    }

    const filesWritten = [];
    for (const item of preparedWrites) {
      fs.mkdirSync(path.dirname(item.absPath), { recursive: true });
      writeFileAtomically(item.absPath, item.content);
      filesWritten.push(item.absPath);
    }

    let agentsMdCreated = false;
    if (!agentsSnapshot.existed) {
      fs.mkdirSync(path.dirname(agentsMdPath), { recursive: true });
      try {
        fs.writeFileSync(
          agentsMdPath,
          buildDefaultAgentsMd({
            mode: normalizedMode,
            profile: normalizedProfile,
            includeExtended
          }),
          { encoding: 'utf8', flag: 'wx' }
        );
        agentsMdCreated = true;
        filesWritten.push(agentsMdPath);
      } catch (err) {
        if (err?.code !== 'EEXIST') throw err;
        agentsMdCreated = false;
      }
    }

    const envelope = okEnvelope(
      'krusch_ide_install',
      `Configured ${selectedIdes.length} IDE config file(s) (${normalizedMode} mode, ${normalizedProfile} profile) in ${resolvedDir}.`,
      {
        target_dir: resolvedDir,
        ide,
        mode: normalizedMode,
        profile: normalizedProfile,
        files_written: filesWritten,
        filesWritten,
        agents_md_path: agentsMdPath,
        agentsMdPath,
        agents_md_created: agentsMdCreated,
        mcpServers: generated.mcpServers
      }
    );

    return {
      ...envelope,
      filesWritten,
      agentsMdPath,
      mcpServers: generated.mcpServers
    };
  };

  if (dryRun) {
    const agentsMdWillCreate = !fs.existsSync(agentsMdPath);
    const plannedFiles = preparedWrites.map((item) => item.absPath);
    if (agentsMdWillCreate) {
      plannedFiles.push(agentsMdPath);
    }
    const envelope = okEnvelope(
      'krusch_ide_install',
      `Validated ${selectedIdes.length} IDE config file(s) (${normalizedMode} mode, ${normalizedProfile} profile) in ${resolvedDir} (dry run).`,
      {
        dry_run: true,
        target_dir: resolvedDir,
        ide,
        mode: normalizedMode,
        profile: normalizedProfile,
        files_written: [],
        filesWritten: [],
        files_planned: plannedFiles,
        agents_md_path: agentsMdPath,
        agentsMdPath,
        agents_md_created: agentsMdWillCreate,
        mcpServers: generated.mcpServers
      }
    );
    const result = {
      ...envelope,
      filesWritten: [],
      agentsMdPath,
      mcpServers: generated.mcpServers
    };
    Object.defineProperty(result, 'commit', {
      value: commit,
      enumerable: false
    });
    return result;
  }

  return commit();
}

/**
 * @module mcp/pack-registry
 * Dynamic Pack-Aware MCP Tool Registry & Core Budget Gate for KruschStack.
 *
 * Harvested from permitzip/mutinybim (Apache-2.0) and Carbon-hardened via @krusch/toolkit/mcp:
 * - Collapses the 39-tool (or 62-tool extended) KruschStack catalog into <=10 default tools
 *   (6 pinned high-frequency core tools + `krusch_enable_pack`).
 * - Groups remaining tools into opt-in pillar packs (`context`, `git`, `fs`, `harness`,
 *   `frontend`, `workspace`, `router`, plus extended `hydrascope`, `brick-exchange`,
 *   `grounded-harness`) unlocked dynamically via MCP `notifications/tools/list_changed`.
 * - Enforces INV-STACK-02 universal envelopes and INV-STACK-03 4-boolean tool annotations.
 */

import { okEnvelope } from '../db/sqlite.js';
import { PINNED_CORE_TOOL_NAMES } from './deferred-bridge.js';

export const DEFAULT_CORE_TOOL_BUDGET = 10;
export const STACK_ENABLE_PACK_TOOL = 'krusch_enable_pack';

const RESERVED_PACK_SLUGS = new Set(['core', 'all', 'none']);

export const STACK_PACK_METADATA = Object.freeze({
  context: Object.freeze({
    purpose: 'Additional Tier 1 working memory tools (revise, health)',
    aliases: Object.freeze(['krusch-context-mcp', 'memory', 'tier1'])
  }),
  git: Object.freeze({
    purpose: 'Tier 2A Git DAG, tree/blob reader, AST symbols & blast-radius graph',
    aliases: Object.freeze(['krusch-git', 'ast', 'code', 'tier2a'])
  }),
  fs: Object.freeze({
    purpose: 'Tier 2B Page-anchored OS filesystem search, page trees & drift notes',
    aliases: Object.freeze(['krusch-fs', 'filesystem', 'pages', 'tier2b'])
  }),
  harness: Object.freeze({
    purpose: 'Tier 3A 2PC staged coding harness status, diff, apply, explain, reject & abort',
    aliases: Object.freeze(['krusch-harness', '2pc', 'staging', 'tier3'])
  }),
  frontend: Object.freeze({
    purpose: 'Design system palettes, Tailwind compiler, WCAG rules & Lego templates',
    aliases: Object.freeze(['krusch-frontend-mcp', 'ui', 'design'])
  }),
  workspace: Object.freeze({
    purpose: 'Local Workspace Hub steering, Drive RAG, file read/write & status',
    aliases: Object.freeze(['krusch-workspace', 'drive', 'docs'])
  }),
  router: Object.freeze({
    purpose: 'L1-L3 Cascade Router task classification & unified stack telemetry',
    aliases: Object.freeze(['krusch-cascade-router', 'cascade', 'status'])
  }),
  hydrascope: Object.freeze({
    purpose: 'Tier 2C HydraScope structural context traversal, answerability & temporal ontology',
    aliases: Object.freeze(['hydrascope-mcp', 'ontology', 'graph', 'tier2c'])
  }),
  'brick-exchange': Object.freeze({
    purpose: 'Tier 2D Ed25519-sealed Golden Bricks, blast-radius & 2-hop agent fan-out',
    aliases: Object.freeze(['krusch-brick-exchange', 'bricks', 'lego', 'tier2d'])
  }),
  'grounded-harness': Object.freeze({
    purpose: 'Tier 3B Turn-0 grounded workspace, scale profiles & defect-only stop gate',
    aliases: Object.freeze(['krusch-grounded-harness', 'grounded', 'tier3b'])
  })
});

function normalizePackKey(value) {
  if (typeof value !== 'string') return '';
  return value
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

function boundedLevenshtein(a, b, maxDist = 3) {
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > maxDist) return maxDist + 1;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = new Array(n + 1);
  let curr = new Array(n + 1);
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    let rowMin = i;
    const ca = a.charCodeAt(i - 1);
    for (let j = 1; j <= n; j++) {
      const cost = ca === b.charCodeAt(j - 1) ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
      if (curr[j] < rowMin) rowMin = curr[j];
    }
    if (rowMin > maxDist) return maxDist + 1;
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }
  return prev[n];
}

function suggestPackSlugs(query, slugs, limit = 4) {
  const q = normalizePackKey(query).slice(0, 64);
  if (!q) return slugs.slice(0, limit);
  const within = slugs.filter((s) => s.includes(q) || q.includes(s));
  const prefix = slugs.filter(
    (s) => !within.includes(s) && q.length >= 2 && s.slice(0, Math.min(4, q.length)) === q.slice(0, Math.min(4, q.length))
  );
  const fuzzy = slugs
    .filter((s) => !within.includes(s) && !prefix.includes(s))
    .map((s) => {
      const cap = Math.min(16, Math.max(2, Math.floor(Math.max(q.length, s.length) * 0.4)));
      return { slug: s, dist: boundedLevenshtein(q, s, cap), cap };
    })
    .filter((e) => e.dist <= e.cap)
    .sort((a, b) => a.dist - b.dist || (a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0))
    .map((e) => e.slug);
  return [...within, ...prefix, ...fuzzy].slice(0, limit);
}

/**
 * Parse a `--packs` CLI flag or `KRUSCH_STACK_PACKS` env value into
 * `'none'`, `'all'`, or a normalized array of pack slugs/aliases.
 * Returns `undefined` when unset.
 */
export function parsePacksOption(raw) {
  if (raw === undefined || raw === null) return undefined;
  if (Array.isArray(raw)) {
    const cleaned = raw.map((v) => String(v || '').trim()).filter(Boolean);
    if (cleaned.length === 0) return 'none';
    if (cleaned.length === 1 && cleaned[0].toLowerCase() === 'all') return 'all';
    if (cleaned.length === 1 && cleaned[0].toLowerCase() === 'none') return 'none';
    return cleaned;
  }
  if (typeof raw !== 'string') {
    throw new Error('[parsePacksOption] "packs" must be "none", "all", a comma-separated string, or an array.');
  }
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const lower = trimmed.toLowerCase();
  if (lower === 'none' || lower === 'all') return lower;
  const parts = trimmed
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts : 'none';
}

function stripComponent(tool) {
  const { component: _c, ...toolDef } = tool;
  return toolDef;
}

/**
 * Create a dynamic pack-aware MCP registry from KruschStack's raw component-tagged tool catalog.
 *
 * @param {Array<object>} rawTools - Tools from `resolveRawToolCatalog(...)` (each carrying `.component`)
 * @param {object} [options={}]
 * @returns {object}
 */
export function createStackPackRegistry(rawTools = [], options = {}) {
  if (!Array.isArray(rawTools)) {
    throw new Error('[createStackPackRegistry] "rawTools" must be an array.');
  }
  const maxCoreTools = options.maxCoreTools ?? DEFAULT_CORE_TOOL_BUDGET;
  if (!Number.isInteger(maxCoreTools) || maxCoreTools < 1) {
    throw new Error('[createStackPackRegistry] "maxCoreTools" must be a positive integer.');
  }
  const enforceBudget = options.enforceBudget !== false;
  const controlName =
    typeof options.enablePackToolName === 'string' && options.enablePackToolName.trim()
      ? options.enablePackToolName.trim()
      : STACK_ENABLE_PACK_TOOL;
  const onToolsChanged = typeof options.onToolsChanged === 'function' ? options.onToolsChanged : null;

  const pinnedSet = new Set(
    Array.isArray(options.pinnedToolNames) ? options.pinnedToolNames : PINNED_CORE_TOOL_NAMES
  );

  const coreTools = [];
  const coreToolMap = new Map();
  const seenPackToolNames = new Set();
  const groupedByComponent = new Map();
  const pinnedComponents = new Set();

  for (const rawTool of rawTools) {
    if (!rawTool || typeof rawTool !== 'object' || typeof rawTool.name !== 'string') continue;
    const cleanDef = stripComponent(rawTool);
    if (cleanDef.name === controlName) {
      throw new Error(`[createStackPackRegistry] Tool "${cleanDef.name}" collides with enablePackToolName.`);
    }
    const compSlug = normalizePackKey(rawTool.component || 'general') || 'general';
    if (pinnedSet.has(cleanDef.name)) {
      pinnedComponents.add(compSlug);
      if (!coreToolMap.has(cleanDef.name)) {
        coreToolMap.set(cleanDef.name, cleanDef);
        coreTools.push(cleanDef);
      }
      continue;
    }
    if (seenPackToolNames.has(cleanDef.name)) continue;
    seenPackToolNames.add(cleanDef.name);
    if (!groupedByComponent.has(compSlug)) {
      groupedByComponent.set(compSlug, []);
    }
    groupedByComponent.get(compSlug).push(cleanDef);
  }

  // If the filtered profile contains none of the global pinned names (e.g. --server krusch-frontend-mcp),
  // fall back to promoting the first up-to-(maxCoreTools-1) tools only if caller didn't supply pinnedToolNames.
  if (coreTools.length === 0 && !Array.isArray(options.pinnedToolNames) && rawTools.length > 0) {
    const promoteLimit = Math.max(1, maxCoreTools - 1);
    const promotedNames = new Set();
    for (const [slug, tools] of groupedByComponent.entries()) {
      while (coreTools.length < promoteLimit && tools.length > 0) {
        const nextTool = tools.shift();
        coreToolMap.set(nextTool.name, nextTool);
        coreTools.push(nextTool);
        promotedNames.add(nextTool.name);
      }
      if (tools.length === 0) {
        groupedByComponent.delete(slug);
        pinnedComponents.add(slug);
      }
      if (coreTools.length >= promoteLimit) break;
    }
    for (const name of promotedNames) {
      seenPackToolNames.delete(name);
    }
  }
  const packs = [];
  const packsBySlug = new Map();
  const aliasToSlug = new Map();
  const toolToPackSlug = new Map();
  const packToolMap = new Map();

  for (const [slug, tools] of groupedByComponent.entries()) {
    if (RESERVED_PACK_SLUGS.has(slug)) {
      throw new Error(`[createStackPackRegistry] Reserved pack slug is forbidden: "${slug}".`);
    }
    const meta = Object.hasOwn(STACK_PACK_METADATA, slug) ? STACK_PACK_METADATA[slug] : null;
    const aliases = [
      slug,
      ...(meta?.aliases || [])
    ]
      .map(normalizePackKey)
      .filter(Boolean);
    const uniqueAliases = [...new Set(aliases)];
    for (const alias of uniqueAliases) {
      if (RESERVED_PACK_SLUGS.has(alias)) {
        throw new Error(`[createStackPackRegistry] Reserved pack alias "${alias}" is forbidden on pack "${slug}".`);
      }
      if (!aliasToSlug.has(alias)) {
        aliasToSlug.set(alias, slug);
      }
    }
    for (const t of tools) {
      toolToPackSlug.set(t.name, slug);
      packToolMap.set(t.name, t);
    }
    const normalized = {
      id: slug,
      slug,
      purpose: meta?.purpose || `Optional ${slug} tools`,
      aliases: uniqueAliases,
      tools
    };
    packsBySlug.set(slug, normalized);
    packs.push(normalized);
  }

  const satisfiedAliasToSlug = new Map();
  for (const slug of pinnedComponents) {
    if (groupedByComponent.has(slug) || RESERVED_PACK_SLUGS.has(slug)) continue;
    const meta = Object.hasOwn(STACK_PACK_METADATA, slug) ? STACK_PACK_METADATA[slug] : null;
    const aliases = [slug, ...(meta?.aliases || [])]
      .map(normalizePackKey)
      .filter(Boolean);
    for (const alias of aliases) {
      if (
        !RESERVED_PACK_SLUGS.has(alias) &&
        !aliasToSlug.has(alias) &&
        !satisfiedAliasToSlug.has(alias)
      ) {
        satisfiedAliasToSlug.set(alias, slug);
      }
    }
  }

  const parsedInitial = parsePacksOption(options.initialPacks ?? 'none') ?? 'none';
  const enableAllInitially = parsedInitial === 'all';
  const enabledSlugs = new Set();

  if (enableAllInitially) {
    for (const p of packs) enabledSlugs.add(p.slug);
  } else if (Array.isArray(parsedInitial)) {
    for (const entry of parsedInitial) {
      const key = normalizePackKey(entry);
      const resolved = aliasToSlug.get(key);
      if (!resolved) {
        if (satisfiedAliasToSlug.has(key)) {
          continue;
        }
        const known = packs.map((p) => p.slug).join(', ') || '(none)';
        throw new Error(
          `[createStackPackRegistry] Unknown initial pack "${entry}". Available packs: ${known}.`
        );
      }
      enabledSlugs.add(resolved);
    }
  }

  const controlToolIncluded = packs.length > 0 && !enableAllInitially;
  const controlToolDef = controlToolIncluded
    ? {
        name: controlName,
        description:
          'List available opt-in KruschStack MCP tool packs (call with no arguments) or enable a named pillar pack for this session so its native tools appear in tools/list.',
        inputSchema: {
          type: 'object',
          properties: {
            pack: {
              type: 'string',
              description: `Pack slug or alias to enable (${packs.map((p) => p.slug).join(', ')}). Omit to list available packs.`
            },
            family: {
              type: 'string',
              description: 'Alias for "pack".'
            }
          },
          additionalProperties: false
        },
        annotations: {
          title: 'Enable KruschStack Tool Pack',
          readOnlyHint: false,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false
        }
      }
    : null;

  const coreSurfaceCount = coreTools.length + (controlToolIncluded ? 1 : 0);
  const initialEnabledToolCount = enableAllInitially
    ? packs.reduce((acc, p) => acc + p.tools.length, 0)
    : [...enabledSlugs].reduce((acc, s) => acc + (packsBySlug.get(s)?.tools.length || 0), 0);
  const totalDefaultCount = coreSurfaceCount;

  if (enforceBudget && coreSurfaceCount > maxCoreTools) {
    throw new Error(
      `[createStackPackRegistry] Core tool budget exceeded: ${coreSurfaceCount} core tools (${coreTools.length} core${controlToolIncluded ? ' + 1 pack switcher' : ''}) exceeds maxCoreTools=${maxCoreTools}.`
    );
  }

  function resolvePack(nameOrAlias) {
    const key = normalizePackKey(nameOrAlias);
    if (!key) return null;
    const slug = aliasToSlug.get(key);
    return slug ? packsBySlug.get(slug) || null : null;
  }

  function listTools() {
    const out = [...coreTools];
    if (controlToolDef) out.push(controlToolDef);
    for (const pack of packs) {
      if (enabledSlugs.has(pack.slug)) {
        out.push(...pack.tools);
      }
    }
    return out;
  }

  function isToolActive(toolName) {
    if (coreToolMap.has(toolName)) return true;
    if (controlToolDef && toolName === controlName) return true;
    const slug = toolToPackSlug.get(toolName);
    return Boolean(slug && enabledSlugs.has(slug));
  }

  function getToolDefinition(toolName) {
    if (coreToolMap.has(toolName)) return coreToolMap.get(toolName);
    if (controlToolDef && toolName === controlName) return controlToolDef;
    const slug = toolToPackSlug.get(toolName);
    if (slug && enabledSlugs.has(slug)) return packToolMap.get(toolName) || null;
    return null;
  }

  function getPackForTool(toolName) {
    return toolToPackSlug.get(toolName) || null;
  }

  function notifyChanged(event) {
    if (!onToolsChanged) return;
    try {
      const maybePromise = onToolsChanged(event);
      if (maybePromise && typeof maybePromise.then === 'function') {
        Promise.resolve(maybePromise).catch(() => {});
      }
    } catch {
      // Best-effort observer isolation after state commit
    }
  }

  function enablePack(nameOrAlias) {
    const pack = resolvePack(nameOrAlias);
    if (!pack) {
      const slugs = packs.map((p) => p.slug);
      const suggestions = suggestPackSlugs(nameOrAlias, slugs);
      const reqStr = typeof nameOrAlias === 'string' ? nameOrAlias : '';
      return {
        ok: false,
        error: 'UNKNOWN_PACK',
        requested: reqStr,
        suggestions,
        availablePacks: slugs,
        message: `Unknown KruschStack tool pack "${reqStr}".${suggestions.length > 0 ? ` Near: ${suggestions.join(', ')}.` : ''} Available: ${slugs.join(', ') || '(none)'}.`,
        listChanged: false
      };
    }
    const alreadyEnabled = enabledSlugs.has(pack.slug);
    if (!alreadyEnabled) {
      enabledSlugs.add(pack.slug);
      notifyChanged({ action: 'enable', pack: pack.slug, tools: pack.tools.map((t) => t.name) });
    }
    return {
      ok: true,
      pack: pack.slug,
      newlyEnabled: !alreadyEnabled,
      alreadyEnabled,
      toolsAdded: alreadyEnabled ? [] : pack.tools.map((t) => t.name),
      packTools: pack.tools.map((t) => t.name),
      activeToolCount: listTools().length,
      listChanged: !alreadyEnabled
    };
  }

  function disablePack(nameOrAlias) {
    const pack = resolvePack(nameOrAlias);
    if (!pack) {
      const slugs = packs.map((p) => p.slug);
      const suggestions = suggestPackSlugs(nameOrAlias, slugs);
      const reqStr = typeof nameOrAlias === 'string' ? nameOrAlias : '';
      return {
        ok: false,
        error: 'UNKNOWN_PACK',
        requested: reqStr,
        suggestions,
        availablePacks: slugs,
        message: `Unknown KruschStack tool pack "${reqStr}".${suggestions.length > 0 ? ` Near: ${suggestions.join(', ')}.` : ''} Available: ${slugs.join(', ') || '(none)'}.`,
        listChanged: false
      };
    }
    const wasEnabled = enabledSlugs.delete(pack.slug);
    if (wasEnabled) {
      notifyChanged({ action: 'disable', pack: pack.slug, tools: pack.tools.map((t) => t.name) });
    }
    return {
      ok: true,
      pack: pack.slug,
      newlyDisabled: wasEnabled,
      activeToolCount: listTools().length,
      listChanged: wasEnabled
    };
  }

  function handleControlTool(args = {}) {
    const safeArgs = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
    const hasPack = Object.hasOwn(safeArgs, 'pack') && safeArgs.pack !== undefined && safeArgs.pack !== null;
    const hasFamily = Object.hasOwn(safeArgs, 'family') && safeArgs.family !== undefined && safeArgs.family !== null;
    const requested = hasPack ? safeArgs.pack : hasFamily ? safeArgs.family : undefined;

    if (requested !== undefined && typeof requested !== 'string') {
      return {
        listChanged: false,
        envelope: okEnvelope(
          controlName,
          'Error: Argument "pack" must be a string.',
          { code: 'INVALID_ARGUMENTS' },
          false
        )
      };
    }

    if (requested === undefined || requested.trim() === '') {
      const lines = packs.map(
        (p) =>
          `- ${p.slug} (${p.tools.length} tools, ${enabledSlugs.has(p.slug) ? 'enabled' : 'off'}): ${p.purpose}`
      );
      return {
        listChanged: false,
        envelope: okEnvelope(
          controlName,
          `Available KruschStack tool packs (${packs.length}):\n${lines.join('\n')}`,
          {
            packs: packs.map((p) => ({
              slug: p.slug,
              purpose: p.purpose,
              aliases: p.aliases,
              enabled: enabledSlugs.has(p.slug),
              toolCount: p.tools.length,
              tools: p.tools.map((t) => t.name)
            })),
            activeToolCount: listTools().length,
            totalCatalogTools: rawTools.length
          }
        )
      };
    }

    const outcome = enablePack(requested);
    if (!outcome.ok) {
      return {
        listChanged: false,
        envelope: okEnvelope(
          controlName,
          outcome.message,
          {
            code: outcome.error,
            requested: outcome.requested,
            suggestions: outcome.suggestions,
            availablePacks: outcome.availablePacks
          },
          false
        )
      };
    }

    const summary = outcome.newlyEnabled
      ? `Enabled KruschStack pack "${outcome.pack}" (+${outcome.toolsAdded.length} tools; ${outcome.activeToolCount} active).`
      : `KruschStack pack "${outcome.pack}" is already enabled (${outcome.activeToolCount} active).`;

    return {
      listChanged: outcome.listChanged,
      envelope: okEnvelope(controlName, summary, outcome)
    };
  }

  function assertCoreToolBudget() {
    const violations = [];
    if (totalDefaultCount > maxCoreTools) {
      violations.push(
        `Default core tool list (${totalDefaultCount}) exceeds maxCoreTools (${maxCoreTools}).`
      );
    }
    return {
      ok: violations.length === 0,
      coreCount: coreTools.length,
      controlToolIncluded,
      totalDefaultCount,
      initialEnabledToolCount,
      activeToolCount: listTools().length,
      maxCoreTools,
      packCount: packs.length,
      totalCatalogTools: rawTools.length,
      violations
    };
  }

  function getState() {
    return {
      maxCoreTools,
      coreTools: coreTools.map((t) => t.name),
      enablePackToolName: controlToolDef ? controlName : null,
      enabledPacks: [...enabledSlugs].sort(),
      availablePacks: packs.map((p) => p.slug),
      activeTools: listTools().map((t) => t.name)
    };
  }

  return {
    maxCoreTools,
    enablePackToolName: controlToolDef ? controlName : null,
    coreTools,
    packs,
    listTools,
    resolvePack,
    enablePack,
    disablePack,
    handleControlTool,
    isToolActive,
    getToolDefinition,
    getPackForTool,
    assertCoreToolBudget,
    getState
  };
}

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

import {
  createKruschStack,
  ensureStackSchemaMigrations,
  openStackDatabase,
  generateIdeConfig,
  writeIdeConfigs,
  runStackDoctor
} from '../src/index.js';
import {
  getStackTools,
  dispatchStackTool,
  createStackPackRegistry,
  resolveAllowedComponentSet,
  resolveEffectivePinnedTools,
  STACK_ENABLE_PACK_TOOL
} from '../src/mcp/server.js';
import { parseCliArgs, startHttpGateway } from '../bin/krusch-stack.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'krusch-stack.js');

function makeTempDir(prefix = 'krusch-lens1-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rawSocketRequest(port, rawRequestText) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
      socket.write(rawRequestText);
    });
    const chunks = [];
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    socket.on('error', reject);
  });
}

describe('Dual-Audit Lens 1 Regression Suite (Transport, Persistence, CLI & Installer)', () => {
  test('P0-1: HTTP & MCP boundaries strip orgId alias on read/try/adopt/suggest/ontology while allowing orgId on seal', async () => {
    const ws = makeTempDir('krusch-l1-orgid-');
    let gw = null;
    try {
      const stack = createKruschStack({ workspaceRoot: ws, ephemeral: true });
      const sealedViaMcp = await dispatchStackTool(
        stack,
        'brick_seal',
        {
          orgId: 'org-alpha',
          authorId: 'alice',
          blueprint: {
            id: 'lens1-private-brick',
            exportName: 'calcDouble',
            inputSchema: {
              type: 'object',
              additionalProperties: false,
              required: ['n'],
              properties: { n: { type: 'number' } }
            },
            outputSchema: { type: 'object' }
          },
          source: 'export function calcDouble(input) { if (!input || input.n < 0) throw new Error("neg"); return { doubled: input.n * 2 }; }',
          positiveChecks: [{ name: 'ok', input: { n: 3 }, expectedOutput: { doubled: 6 } }],
          faultChecks: [{ name: 'neg', input: { n: -1 }, expectThrow: true, expectedErrorSubstring: 'neg' }],
          publish: true
        },
        { mcpBoundary: true }
      );
      assert.equal(sealedViaMcp.ok, true);
      assert.equal(sealedViaMcp.data.bundle.orgId, 'org-alpha');

      // MCP boundary strips both viewerOrgId and orgId on inbox, try, adopt, suggest, and hydrascope traverse
      const mcpInbox = await dispatchStackTool(
        stack,
        'brick_inbox',
        { viewerId: 'mallory', orgId: 'org-alpha', viewerOrgId: 'org-alpha' },
        { mcpBoundary: true }
      );
      assert.equal(mcpInbox.ok, true);
      assert.equal(mcpInbox.data.bricks.length, 0);

      const mcpSuggest = await dispatchStackTool(
        stack,
        'brick_suggest',
        { viewerId: 'mallory', orgId: 'org-alpha', viewerOrgId: 'org-alpha' },
        { mcpBoundary: true }
      );
      assert.equal(mcpSuggest.ok, true);
      assert.equal(mcpSuggest.data.authorizedBricks.length, 0);

      const mcpTry = await dispatchStackTool(
        stack,
        'brick_try_local',
        { brickId: 'lens1-private-brick', viewerId: 'mallory', orgId: 'org-alpha', sampleInput: { n: 5 } },
        { mcpBoundary: true }
      );
      assert.equal(mcpTry.ok, false);

      const adoptDir = path.join(ws, 'consumer');
      fs.mkdirSync(adoptDir, { recursive: true });
      const mcpAdopt = await dispatchStackTool(
        stack,
        'brick_adopt',
        {
          brickId: 'lens1-private-brick',
          viewerId: 'mallory',
          orgId: 'org-alpha',
          targetRepoDir: adoptDir
        },
        { mcpBoundary: true }
      );
      assert.equal(mcpAdopt.ok, false);

      gw = await startHttpGateway({ stack, workspaceRoot: ws, port: 0 });
      const baseUrl = `http://127.0.0.1:${gw.port}`;

      const httpInbox = await fetch(`${baseUrl}/brick-exchange/inbox`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ viewerId: 'mallory', orgId: 'org-alpha' })
      }).then((r) => r.json());
      assert.equal(httpInbox.ok, true);
      assert.equal(httpInbox.data.bricks.length, 0);

      const httpTry = await fetch(`${baseUrl}/brick-exchange/try`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ brickId: 'lens1-private-brick', viewerId: 'mallory', orgId: 'org-alpha', sampleInput: { n: 5 } })
      });
      assert.equal(httpTry.ok, false);

      const httpAdopt = await fetch(`${baseUrl}/brick-exchange/adopt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ brickId: 'lens1-private-brick', viewerId: 'mallory', orgId: 'org-alpha', targetRepoDir: adoptDir })
      });
      assert.equal(httpAdopt.ok, false);

      const httpCompose = await fetch(`${baseUrl}/brick-exchange/ontology-compose`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ viewerId: 'mallory', orgId: 'org-alpha', targetStack: 'node-esm' })
      }).then((r) => r.json());
      assert.equal(httpCompose.ok, true);
      assert.equal(httpCompose.data.graph.stats.authorizedBrickCount, 0);

      const httpHydra = await fetch(`${baseUrl}/hydrascope/traverse`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query: 'lens1-private-brick',
          includeBrickOntology: true,
          viewerId: 'mallory',
          orgId: 'org-alpha'
        })
      }).then((r) => r.json());
      assert.equal(httpHydra.ok, true);
      assert.equal(httpHydra.data.brickOntology.brickCount, 0);
    } finally {
      if (gw?.server) await new Promise((resolve) => gw.server.close(resolve));
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('P0-2: HTTP gateway returns 400 INVALID_REQUEST_URL on malformed request URL without crashing', async () => {
    const ws = makeTempDir('krusch-l1-url-');
    let gw = null;
    try {
      const stack = createKruschStack({ workspaceRoot: ws, ephemeral: true });
      gw = await startHttpGateway({ stack, workspaceRoot: ws, port: 0 });
      const rawRes = await rawSocketRequest(
        gw.port,
        'GET http://[invalid HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
      );
      assert.match(rawRes, /^HTTP\/1\.1 400\b/);
      assert.match(rawRes, /INVALID_REQUEST_URL/);

      // Server remains alive after malformed URL
      const health = await fetch(`http://127.0.0.1:${gw.port}/health`);
      assert.equal(health.status, 200);
    } finally {
      if (gw?.server) await new Promise((resolve) => gw.server.close(resolve));
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('P0-3: writeIdeConfigs handles UTF-8 BOM, refuses to overwrite corrupt/array/unreadable configs, and prunes stale managed entries', () => {
    const ws = makeTempDir('krusch-l1-ide-');
    try {
      const claudePath = path.join(ws, '.mcp.json');

      // 1. UTF-8 BOM + unrelated server + custom non-managed krusch-git + stale managed krusch-frontend-mcp
      const existingWithBom = `\uFEFF${JSON.stringify({
        customFlag: true,
        mcpServers: {
          'unrelated-tool': { command: 'node', args: ['custom.js'] },
          'krusch-git': { command: 'node', args: ['standalone-git.js'] },
          'krusch-frontend-mcp': { command: 'npx', args: ['-y', 'krusch-stack', 'mcp', '--server', 'krusch-frontend-mcp'] }
        }
      }, null, 2)}`;
      fs.writeFileSync(claudePath, existingWithBom, 'utf8');

      const bomRes = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        mode: 'unified',
        profile: 'memory-only'
      });
      assert.equal(bomRes.ok, true);
      const parsedAfterBom = JSON.parse(fs.readFileSync(claudePath, 'utf8'));
      assert.equal(parsedAfterBom.customFlag, true);
      assert.ok(parsedAfterBom.mcpServers['unrelated-tool']);
      assert.ok(parsedAfterBom.mcpServers['krusch-git']);
      assert.equal(parsedAfterBom.mcpServers['krusch-frontend-mcp'], undefined);
      assert.ok(parsedAfterBom.mcpServers['krusch-stack']);

      // 2. Corrupt JSON is NOT overwritten
      const corruptText = '{ bad json !!!';
      fs.writeFileSync(claudePath, corruptText, 'utf8');
      const corruptRes = writeIdeConfigs({ targetDir: ws, ide: 'claude', profile: 'full' });
      assert.equal(corruptRes.ok, false);
      assert.equal(corruptRes.data.error, 'IDE_CONFIG_PARSE_ERROR');
      assert.equal(fs.readFileSync(claudePath, 'utf8'), corruptText);

      // 3. Array mcpServers is NOT overwritten
      const arrayServersText = JSON.stringify({ mcpServers: ['bad'] });
      fs.writeFileSync(claudePath, arrayServersText, 'utf8');
      const arrayRes = writeIdeConfigs({ targetDir: ws, ide: 'claude', profile: 'full' });
      assert.equal(arrayRes.ok, false);
      assert.equal(arrayRes.data.error, 'IDE_CONFIG_PARSE_ERROR');
      assert.equal(fs.readFileSync(claudePath, 'utf8'), arrayServersText);

      // 4. Unreadable path (directory) returns IDE_CONFIG_READ_ERROR
      const wsDirErr = makeTempDir('krusch-l1-ide-dir-');
      try {
        fs.mkdirSync(path.join(wsDirErr, '.mcp.json'));
        const dirErrRes = writeIdeConfigs({ targetDir: wsDirErr, ide: 'claude', profile: 'full' });
        assert.equal(dirErrRes.ok, false);
        assert.equal(dirErrRes.data.error, 'IDE_CONFIG_READ_ERROR');
      } finally {
        fs.rmSync(wsDirErr, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('P1-4 & P1-5 & P1-12: startHttpGateway honors options.profile over stack.profile, blocks deferred meta-tools when deferTools=false, and wires packs', async () => {
    const ws = makeTempDir('krusch-l1-gw-');
    let gwProfile = null;
    let gwPacks = null;
    try {
      const fullStack = createKruschStack({ workspaceRoot: ws, ephemeral: true, profile: 'full' });

      // P1-4 + P1-5: Pass profile: 'memory-only' with a full stack and deferTools: false
      gwProfile = await startHttpGateway({
        stack: fullStack,
        workspaceRoot: ws,
        profile: 'memory-only',
        deferTools: false,
        port: 0
      });
      const base1 = `http://127.0.0.1:${gwProfile.port}`;
      const health1 = await fetch(`${base1}/health`).then((r) => r.json());
      assert.equal(health1.profile, 'memory-only');
      assert.equal(health1.tools_count, 5);

      const tools1 = await fetch(`${base1}/tools`).then((r) => r.json());
      assert.equal(tools1.count, 5);

      const metaBlocked = await fetch(`${base1}/call`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool: 'krusch_tool_search', arguments: { query: 'palette' } })
      });
      assert.equal(metaBlocked.status, 403);
      const metaBlockedJson = await metaBlocked.json();
      assert.equal(metaBlockedJson.data.code, 'TOOL_NOT_ENABLED');

      // P1-12: packs: 'none' enforced on /tools, /call, and /tool-graph/call
      gwPacks = await startHttpGateway({
        stack: fullStack,
        workspaceRoot: ws,
        profile: 'full',
        packs: 'none',
        port: 0
      });
      const base2 = `http://127.0.0.1:${gwPacks.port}`;
      const tools2 = await fetch(`${base2}/tools`).then((r) => r.json());
      assert.equal(tools2.count, 7);

      const disabledCall = await fetch(`${base2}/call`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool: 'generate_color_palette', arguments: {} })
      });
      assert.equal(disabledCall.status, 403);
      assert.equal((await disabledCall.json()).data.code, 'PACK_NOT_ENABLED');

      const disabledTg = await fetch(`${base2}/tool-graph/call`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'generate_color_palette', arguments: {} })
      });
      assert.equal(disabledTg.status, 403);
      assert.equal((await disabledTg.json()).data.code, 'PACK_NOT_ENABLED');

      const enableRes = await fetch(`${base2}/call`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool: STACK_ENABLE_PACK_TOOL, arguments: { pack: 'frontend' } })
      });
      assert.equal(enableRes.status, 200);

      const unlockedCall = await fetch(`${base2}/call`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool: 'generate_color_palette', arguments: {} })
      });
      assert.equal(unlockedCall.status, 200);
    } finally {
      if (gwProfile?.server) await new Promise((resolve) => gwProfile.server.close(resolve));
      if (gwPacks?.server) await new Promise((resolve) => gwPacks.server.close(resolve));
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('P1-6, P1-7, P1-8, P1-9, P1-10: unknown --server throws, --include-extended exposes 62 tools, modular pinned defaults, per-server packs, and init preflight validation', () => {
    // P1-6: Unknown server throws instead of falling back to full
    assert.throws(
      () => getStackTools({ server: 'nonexistent-server' }),
      /Unknown KruschStack server: nonexistent-server/
    );

    // P1-7: --profile full --include-extended exposes all 62 tools and works with --packs hydrascope
    const extendedFull = getStackTools({ profile: 'full', includeExtended: true });
    assert.equal(extendedFull.length, 62);
    const extendedHydraPack = getStackTools({
      profile: 'full',
      includeExtended: true,
      packs: 'hydrascope'
    });
    assert.ok(extendedHydraPack.some((t) => t.name === 'hydrascope_traverse_context'));

    // P1-8: Modular servers without global pinned tools expose >=1 usable tool under --packs none and --defer-tools
    const allServers = [
      'krusch-context-mcp',
      'krusch-git',
      'krusch-fs',
      'hydrascope',
      'hydrascope-mcp',
      'krusch-brick-exchange',
      'krusch-harness',
      'krusch-grounded-harness',
      'krusch-frontend-mcp',
      'krusch-workspace',
      'krusch-cascade-router'
    ];
    for (const srv of allServers) {
      const packed = getStackTools({ server: srv, packs: 'none' });
      const usablePacked = packed.filter((t) => t.name !== STACK_ENABLE_PACK_TOOL);
      assert.ok(usablePacked.length >= 1, `${srv} must expose >=1 usable tool under --packs none`);

      const deferred = getStackTools({ server: srv, deferTools: true });
      const usableDeferred = deferred.filter((t) => !t.name.startsWith('krusch_tool_'));
      assert.ok(usableDeferred.length >= 1, `${srv} must expose >=1 usable tool under --defer-tools`);
    }

    // Fallback promotion inside createStackPackRegistry when no global pinned tool matches
    const customRegistry = createStackPackRegistry([
      {
        name: 'custom_alpha',
        component: 'custom',
        description: 'Custom alpha tool',
        inputSchema: { type: 'object', properties: {} },
        annotations: {
          title: 'Custom Alpha',
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false
        }
      }
    ]);
    assert.equal(customRegistry.coreTools.length, 1);

    // P1-9: CSV packs scoped per modular server
    const modCfg = generateIdeConfig({ mode: 'modular', profile: 'core', packs: 'git' });
    assert.deepEqual(modCfg.mcpServers['krusch-git'].args.slice(-2), ['--packs', 'git']);
    assert.deepEqual(modCfg.mcpServers['krusch-fs'].args.slice(-2), ['--packs', 'none']);
    assert.deepEqual(modCfg.mcpServers['krusch-context-mcp'].args.slice(-2), ['--packs', 'none']);

    // P1-10: Invalid pack config fails BEFORE writing any files
    const ws = makeTempDir('krusch-l1-preflight-');
    try {
      const badInit = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        profile: 'memory-only',
        packs: 'git'
      });
      assert.equal(badInit.ok, false);
      assert.equal(badInit.data.error, 'INVALID_PACK_CONFIG');
      assert.equal(fs.existsSync(path.join(ws, '.mcp.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.agent', 'AGENTS.md')), false);

      const cliRes = spawnSync(
        process.execPath,
        [CLI_PATH, 'init', '--ide', 'claude', '--profile', 'memory-only', '--packs', 'git', '--workspace', ws, '--json'],
        { encoding: 'utf8' }
      );
      assert.equal(cliRes.status, 1);
      assert.equal(fs.existsSync(path.join(ws, '.mcp.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.krusch-stack', 'stack.db')), false);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('P1-11, P1-13, P1-14: KRUSCH_EPHEMERAL=1 respected, profile-filtered toolGraph, and dispatchStackTool argument validation', async () => {
    // P1-11: flags.ephemeral defaults to undefined and KRUSCH_EPHEMERAL=1 avoids creating stack.db
    assert.equal(parseCliArgs(['doctor']).flags.ephemeral, undefined);
    assert.equal(parseCliArgs(['doctor', '--ephemeral']).flags.ephemeral, true);

    const wsEphemeral = makeTempDir('krusch-l1-eph-');
    try {
      const out = execFileSync(
        process.execPath,
        [CLI_PATH, 'doctor', '--workspace', wsEphemeral, '--json'],
        {
          encoding: 'utf8',
          env: { ...process.env, KRUSCH_EPHEMERAL: '1' }
        }
      );
      const parsed = JSON.parse(out);
      assert.equal(parsed.ok, true);
      assert.equal(fs.existsSync(path.join(wsEphemeral, '.krusch-stack', 'stack.db')), false);
    } finally {
      fs.rmSync(wsEphemeral, { recursive: true, force: true });
    }

    // P1-13: createKruschStack default toolGraph respects profile
    const ws = makeTempDir('krusch-l1-tg-');
    try {
      const memStack = createKruschStack({ workspaceRoot: ws, ephemeral: true, profile: 'memory-only' });
      assert.equal(memStack.toolGraph.getStats().totalCatalogTools, 5);
      const blockedSpine = await memStack.toolGraph.callTool('krusch_run', { goal: 'test' });
      assert.equal(blockedSpine.ok, false);
      assert.equal(blockedSpine.error?.code, 'UNKNOWN_TOOL');

      const extStack = createKruschStack({
        workspaceRoot: ws,
        ephemeral: true,
        profile: 'full',
        includeExtended: true
      });
      assert.equal(extStack.toolGraph.getStats().totalCatalogTools, 22);

      // P1-14: Direct dispatchStackTool validates required fields & top-level primitive types
      const missingReq = await dispatchStackTool(extStack, 'krusch_context_remember', {
        category: 'decision'
      });
      assert.equal(missingReq.ok, false);
      assert.equal(missingReq.data.code, 'INVALID_ARGUMENTS');

      const badType = await dispatchStackTool(extStack, 'krusch_context_remember', {
        category: 'decision',
        content: 12345
      });
      assert.equal(badType.ok, false);
      assert.equal(badType.data.code, 'INVALID_ARGUMENTS');

      const badContainer = await dispatchStackTool(extStack, 'krusch_context_remember', ['not-an-object']);
      assert.equal(badContainer.ok, false);
      assert.equal(badContainer.data.code, 'INVALID_ARGUMENTS');
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('P1-15, P1-16, P1-17, P1-18: Transactional migrations, partial FTS5 rebuild, doctor recovery status, and pre_outcome_signature column', () => {
    const ws = makeTempDir('krusch-l1-db-');
    try {
      // P1-15 + P1-18: ensureStackSchemaMigrations works inside a caller-owned transaction and adds pre_outcome_signature
      const rawDb = new DatabaseSync(':memory:');
      rawDb.exec(`
        CREATE TABLE context_memories (id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT, content TEXT);
        CREATE TABLE grounded_sessions (session_id TEXT PRIMARY KEY, goal TEXT);
        CREATE TABLE action_harness_events (
          event_id TEXT PRIMARY KEY,
          session_id TEXT NOT NULL,
          call_signature TEXT NOT NULL DEFAULT '',
          created_at_ms INTEGER NOT NULL DEFAULT 0
        );
      `);
      rawDb.exec('BEGIN;');
      ensureStackSchemaMigrations(rawDb);
      rawDb.exec('COMMIT;');
      ensureStackSchemaMigrations(rawDb); // idempotent rerun

      const actionCols = new Set(
        rawDb.prepare('PRAGMA table_info(action_harness_events)').all().map((c) => c.name)
      );
      assert.equal(actionCols.has('pre_outcome_signature'), true);
      rawDb.close();

      // P1-16: Partially populated FTS5 index is rebuilt on reopen (baseCnt !== ftsCnt)
      const dbPath = path.join(ws, 'partial-fts.db');
      const db1 = openStackDatabase({ workspaceRoot: ws, dbPath, ephemeral: false });
      db1.prepare(`
        INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
        VALUES ('r', 'a.js', 'alphaFn', 'function', 'alphaFn()', 1, 2, 'h1', 'function alphaFn() {}'),
               ('r', 'b.js', 'betaFn', 'function', 'betaFn()', 1, 2, 'h2', 'function betaFn() {}'),
               ('r', 'c.js', 'gammaFn', 'function', 'gammaFn()', 1, 2, 'h3', 'function gammaFn() {}')
      `).run();
      // Simulate partial FTS5 docsize corruption by deleting 2 entries from shadow index
      db1.exec('DROP TRIGGER IF EXISTS git_symbols_fts_ad;');
      db1.exec("DELETE FROM git_symbols_fts WHERE rowid IN (1, 2);");
      const beforeDocsize = Number(
        db1.prepare('SELECT COUNT(*) AS cnt FROM git_symbols_fts_docsize').get().cnt
      );
      assert.notEqual(beforeDocsize, 3);
      db1.close();

      const db2 = openStackDatabase({ workspaceRoot: ws, dbPath, ephemeral: false });
      const afterDocsize = Number(
        db2.prepare('SELECT COUNT(*) AS cnt FROM git_symbols_fts_docsize').get().cnt
      );
      assert.equal(afterDocsize, 3);
      db2.close();

      // P1-17: Failed startup recovery & RECOVERY_PENDING rows degrade doctor
      const docDb = openStackDatabase({ ephemeral: true });
      const failedDoc = runStackDoctor({
        workspaceRoot: ws,
        db: docDb,
        profile: 'full',
        startupRecovery: {
          ok: false,
          data: { pending_errors: [{ task_id: 't1', error: 'disk error' }] }
        }
      });
      assert.equal(failedDoc.ok, false);
      assert.equal(failedDoc.data.startup_recovery_ok, false);
      assert.equal(failedDoc.data.recovery_pending_count, 1);
      assert.match(failedDoc.summary, /DEGRADED/);
      assert.match(failedDoc.summary, /Recovery=degraded\(errors=1\)/);

      docDb.prepare(`
        INSERT INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('t-pending', 'RECOVERY_PENDING', '[]')
      `).run();
      const pendingRowDoc = runStackDoctor({ workspaceRoot: ws, db: docDb, profile: 'full' });
      assert.equal(pendingRowDoc.ok, false);
      assert.equal(pendingRowDoc.data.recovery_pending_count, 1);
      docDb.close();
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R02-1 & R02-2: Unmanaged IDE entry with krusch-stack arg is preserved and existing file permissions survive atomic write', () => {
    const ws = makeTempDir('krusch-l1-r02-ide-');
    try {
      const claudePath = path.join(ws, '.mcp.json');
      const existing = {
        mcpServers: {
          'krusch-git': { command: 'node', args: ['standalone-git.js', '--repo', 'krusch-stack'] },
          'krusch-fs': { command: 'npx', args: ['-y', 'other-pkg', 'krusch-stack', 'mcp'] },
          'krusch-frontend-mcp': { command: 'npx', args: ['-y', 'krusch-stack@1.3.2', 'mcp', '--server', 'krusch-frontend-mcp'] },
          'krusch-workspace': { command: 'krusch-stack', args: ['mcp', '--server', 'krusch-workspace'] }
        }
      };
      fs.writeFileSync(claudePath, JSON.stringify(existing, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.chmodSync(claudePath, 0o640);

      const res = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        mode: 'unified',
        profile: 'memory-only'
      });
      assert.equal(res.ok, true);

      const parsed = JSON.parse(fs.readFileSync(claudePath, 'utf8'));
      assert.deepEqual(parsed.mcpServers['krusch-git'], existing.mcpServers['krusch-git']);
      assert.deepEqual(parsed.mcpServers['krusch-fs'], existing.mcpServers['krusch-fs']);
      assert.equal(parsed.mcpServers['krusch-frontend-mcp'], undefined);
      assert.equal(parsed.mcpServers['krusch-workspace'], undefined);
      assert.ok(parsed.mcpServers['krusch-stack']);

      const finalMode = fs.statSync(claudePath).mode & 0o7777;
      assert.equal(finalMode, 0o640);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R02-3: resolveAllowedComponentSet and resolveEffectivePinnedTools return defensive copies', () => {
    const allowed1 = resolveAllowedComponentSet({ profile: 'memory-only' });
    allowed1.add('harness');
    const allowed2 = resolveAllowedComponentSet({ profile: 'memory-only' });
    assert.equal(allowed2.has('harness'), false);
    assert.deepEqual([...allowed2], ['context']);

    const pins1 = resolveEffectivePinnedTools('krusch-cascade-router');
    pins1.push('evil_tool');
    const pins2 = resolveEffectivePinnedTools('krusch-cascade-router');
    assert.equal(pins2.includes('evil_tool'), false);
    assert.deepEqual(pins2, ['krusch_route_task', 'krusch_stack_status']);

    const callerPins = ['custom_a'];
    const pins3 = resolveEffectivePinnedTools('krusch-cascade-router', callerPins);
    pins3.push('custom_b');
    assert.deepEqual(callerPins, ['custom_a']);
  });

  test('R02-4: Invalid CLI init creates no DB directory or stack.db on disk', () => {
    const ws = makeTempDir('krusch-l1-r02-initdb-');
    try {
      const cliRes = spawnSync(
        process.execPath,
        [CLI_PATH, 'init', '--ide', 'claude', '--profile', 'memory-only', '--packs', 'git', '--workspace', ws, '--json'],
        { encoding: 'utf8' }
      );
      assert.equal(cliRes.status, 1);
      assert.equal(fs.existsSync(path.join(ws, '.mcp.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.agent', 'AGENTS.md')), false);
      assert.equal(fs.existsSync(path.join(ws, '.krusch-stack', 'stack.db')), false);
      assert.equal(fs.existsSync(path.join(ws, '.krusch-stack')), false);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R02-5: Fully pinned modular components omit --packs in ide-config and accept valid pinned pack names in pack-registry', () => {
    const modCfg = generateIdeConfig({ mode: 'modular', profile: 'core', packs: 'router' });
    assert.equal(modCfg.mcpServers['krusch-cascade-router'].args.includes('--packs'), false);
    assert.deepEqual(modCfg.mcpServers['krusch-git'].args.slice(-2), ['--packs', 'none']);

    const modCfgAll = generateIdeConfig({ mode: 'modular', profile: 'core', packs: 'all' });
    assert.equal(modCfgAll.mcpServers['krusch-cascade-router'].args.includes('--packs'), false);

    // Explicitly passing --packs router to the fully pinned router server is a no-op, not an error
    const routerTools = getStackTools({ server: 'krusch-cascade-router', packs: 'router' });
    assert.deepEqual(
      routerTools.map((t) => t.name).sort(),
      ['krusch_route_task', 'krusch_stack_status']
    );

    // Truly unknown/unowned pack names are still rejected
    assert.throws(
      () => getStackTools({ server: 'krusch-cascade-router', packs: 'git' }),
      /Unknown initial pack "git"/
    );
    assert.throws(
      () => getStackTools({ server: 'krusch-cascade-router', packs: 'nonexistent-pack' }),
      /Unknown initial pack "nonexistent-pack"/
    );

    // Promoted fallback component pack name is also accepted as already-satisfied
    const promotedRegistry = createStackPackRegistry(
      [
        {
          name: 'custom_alpha',
          component: 'custom',
          description: 'Custom alpha tool',
          inputSchema: { type: 'object', properties: {} },
          annotations: {
            title: 'Custom Alpha',
            readOnlyHint: true,
            destructiveHint: false,
            idempotentHint: true,
            openWorldHint: false
          }
        }
      ],
      { initialPacks: ['custom'] }
    );
    assert.equal(promotedRegistry.coreTools.length, 1);

    // CLI init --modular --profile core --packs router succeeds end-to-end
    const ws = makeTempDir('krusch-l1-r02-router-');
    try {
      const cliRes = spawnSync(
        process.execPath,
        [CLI_PATH, 'init', '--ide', 'claude', '--modular', '--profile', 'core', '--packs', 'router', '--workspace', ws, '--json'],
        { encoding: 'utf8' }
      );
      assert.equal(cliRes.status, 0, cliRes.stderr);
      const parsed = JSON.parse(fs.readFileSync(path.join(ws, '.mcp.json'), 'utf8'));
      assert.equal(parsed.mcpServers['krusch-cascade-router'].args.includes('--packs'), false);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R02-6: Injected toolGraph still enforces gateway profile and pack filtering on /tool-graph/call', async () => {
    const ws = makeTempDir('krusch-l1-r02-injtg-');
    let gwProfile = null;
    let gwPacks = null;
    try {
      const fullStack = createKruschStack({ workspaceRoot: ws, ephemeral: true, profile: 'full' });

      gwProfile = await startHttpGateway({
        stack: fullStack,
        toolGraph: fullStack.toolGraph,
        workspaceRoot: ws,
        profile: 'memory-only',
        deferTools: false,
        port: 0
      });
      const base1 = `http://127.0.0.1:${gwProfile.port}`;
      const blockedProfile = await fetch(`${base1}/tool-graph/call`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'krusch_run', arguments: { goal: 'escape' } })
      });
      assert.equal(blockedProfile.status, 403);
      assert.equal((await blockedProfile.json()).data.code, 'TOOL_NOT_ENABLED');

      const allowedProfile = await fetch(`${base1}/tool-graph/call`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'krusch_context_health', arguments: {} })
      });
      assert.equal(allowedProfile.status, 200);

      gwPacks = await startHttpGateway({
        stack: fullStack,
        toolGraph: fullStack.toolGraph,
        workspaceRoot: ws,
        profile: 'full',
        packs: 'none',
        port: 0
      });
      const base2 = `http://127.0.0.1:${gwPacks.port}`;
      const blockedPack = await fetch(`${base2}/tool-graph/call`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'generate_color_palette', arguments: {} })
      });
      assert.equal(blockedPack.status, 403);
      assert.equal((await blockedPack.json()).data.code, 'PACK_NOT_ENABLED');
    } finally {
      if (gwProfile?.server) await new Promise((resolve) => gwProfile.server.close(resolve));
      if (gwPacks?.server) await new Promise((resolve) => gwPacks.server.close(resolve));
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R02-7 & R02-8: brick_blast_radius accepts changedFiles alias and krusch_run validates nested edit required fields', async () => {
    const ws = makeTempDir('krusch-l1-r02-args-');
    try {
      fs.writeFileSync(path.join(ws, 'index.js'), 'export const ok = true;\n', 'utf8');
      const stack = createKruschStack({ workspaceRoot: ws, ephemeral: true, profile: 'full', includeExtended: true });

      // R02-7: changedFiles alias works without targetFiles
      const blastRes = await dispatchStackTool(stack, 'brick_blast_radius', {
        repoRoot: ws,
        changedFiles: ['index.js']
      });
      assert.equal(blastRes.ok, true);

      // Missing both targetFiles and changedFiles still fails validation
      const blastMissing = await dispatchStackTool(stack, 'brick_blast_radius', { repoRoot: ws });
      assert.equal(blastMissing.ok, false);
      assert.equal(blastMissing.data.code, 'INVALID_ARGUMENTS');

      // Non-array changedFiles fails validation
      const blastBadType = await dispatchStackTool(stack, 'brick_blast_radius', {
        repoRoot: ws,
        changedFiles: 'index.js'
      });
      assert.equal(blastBadType.ok, false);
      assert.equal(blastBadType.data.code, 'INVALID_ARGUMENTS');

      // R02-8: krusch_run validates nested required fields inside edits[]
      const missingEditContent = await dispatchStackTool(stack, 'krusch_run', {
        goal: 'update',
        edits: [{ file_path: 'index.js' }]
      });
      assert.equal(missingEditContent.ok, false);
      assert.equal(missingEditContent.data.code, 'INVALID_ARGUMENTS');
      assert.match(missingEditContent.summary, /edits\[0\]\.content/);

      const badEditType = await dispatchStackTool(stack, 'krusch_run', {
        goal: 'update',
        edits: [{ file_path: 'index.js', content: 42 }]
      });
      assert.equal(badEditType.ok, false);
      assert.equal(badEditType.data.code, 'INVALID_ARGUMENTS');
      assert.match(badEditType.summary, /edits\[0\]\.content/);

      const validEdit = await dispatchStackTool(stack, 'krusch_run', {
        goal: 'update',
        edits: [{ file_path: 'index.js', content: 'export const ok = false;\n' }]
      });
      assert.equal(validEdit.ok, true);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R03-1: Unmanaged same-name IDE server entry causes IDE_CONFIG_SERVER_CONFLICT during preflight before any write', () => {
    const ws = makeTempDir('krusch-l1-r03-conflict-');
    try {
      const cursorDir = path.join(ws, '.cursor');
      fs.mkdirSync(cursorDir, { recursive: true });
      const cursorPath = path.join(cursorDir, 'mcp.json');
      const unmanagedEntry = {
        mcpServers: {
          'krusch-git': { command: 'node', args: ['standalone-git.js', '--repo', 'krusch-stack'] }
        }
      };
      const originalCursorText = `${JSON.stringify(unmanagedEntry, null, 2)}\n`;
      fs.writeFileSync(cursorPath, originalCursorText, 'utf8');

      // Multi-IDE modular init must fail before touching .mcp.json (earlier in iteration order) or AGENTS.md
      const conflictRes = writeIdeConfigs({
        targetDir: ws,
        ide: 'all',
        mode: 'modular',
        profile: 'coding-agent'
      });
      assert.equal(conflictRes.ok, false);
      assert.equal(conflictRes.data.error, 'IDE_CONFIG_SERVER_CONFLICT');
      assert.equal(conflictRes.data.code, 'IDE_CONFIG_SERVER_CONFLICT');
      assert.equal(conflictRes.data.server, 'krusch-git');
      assert.match(conflictRes.summary, /krusch-git/);
      assert.equal(fs.readFileSync(cursorPath, 'utf8'), originalCursorText);
      assert.equal(fs.existsSync(path.join(ws, '.mcp.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.windsurf', 'mcp_config.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.antigravity', 'mcp_config.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.agent', 'AGENTS.md')), false);

      // CLI init also aborts before creating .krusch-stack DB or writing any file
      const cliRes = spawnSync(
        process.execPath,
        [CLI_PATH, 'init', '--ide', 'all', '--modular', '--profile', 'coding-agent', '--workspace', ws, '--json'],
        { encoding: 'utf8' }
      );
      assert.equal(cliRes.status, 1);
      const cliPayload = JSON.parse(cliRes.stdout);
      assert.equal(cliPayload.ok, false);
      assert.equal(cliPayload.data.error, 'IDE_CONFIG_SERVER_CONFLICT');
      assert.equal(cliPayload.data.server, 'krusch-git');
      assert.equal(fs.readFileSync(cursorPath, 'utf8'), originalCursorText);
      assert.equal(fs.existsSync(path.join(ws, '.mcp.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.krusch-stack')), false);
      assert.equal(fs.existsSync(path.join(ws, '.agent', 'AGENTS.md')), false);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R03-2: Implicit KruschStack MCP invocations are pruned on profile narrowing while unmanaged/non-MCP commands survive', () => {
    const ws = makeTempDir('krusch-l1-r03-implicit-');
    try {
      const claudePath = path.join(ws, '.mcp.json');
      const existing = {
        mcpServers: {
          // Implicit MCP invocations -> MUST be treated as managed
          'krusch-git': { command: 'npx', args: ['-y', 'krusch-stack', '--server', 'krusch-git'] },
          'krusch-fs': { command: 'node', args: ['/opt/tools/bin/krusch-stack.js', '--server', 'krusch-fs'] },
          'krusch-harness': { command: 'krusch-stack', args: ['--server', 'krusch-harness', '--defer-tools'] },
          'krusch-frontend-mcp': { command: 'npx', args: ['-y', '-p', 'krusch-stack', 'krusch-stack', '--server', 'krusch-frontend-mcp'] },
          'krusch-workspace': { command: 'node', args: ['/opt/tools/bin/krusch-stack.js'] },
          'krusch-stack': { command: 'npx', args: ['-y', 'krusch-stack@1.3.2', '--profile', 'core', '--db-path', 'custom.db'] },
          // Unmanaged or non-MCP invocations -> MUST be preserved
          hydrascope: { command: 'node', args: ['standalone-git.js', '--repo', 'krusch-stack'] },
          'krusch-brick-exchange': { command: 'npx', args: ['-y', 'other-pkg', 'krusch-stack', 'mcp'] },
          'krusch-cascade-router': { command: 'krusch-stack', args: ['route', 'hello'] },
          'krusch-grounded-harness': { command: 'krusch-stack', args: ['--workspace', ws, 'route', 'hello'] },
          'krusch-context-mcp': { command: 'krusch-stack', args: ['--help'] }
        }
      };
      fs.writeFileSync(claudePath, JSON.stringify(existing, null, 2), 'utf8');

      // Narrow to unified memory-only: managed modular entries pruned, krusch-stack replaced, unmanaged preserved
      const res = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        mode: 'unified',
        profile: 'memory-only'
      });
      assert.equal(res.ok, true);

      const parsed = JSON.parse(fs.readFileSync(claudePath, 'utf8'));
      assert.equal(parsed.mcpServers['krusch-git'], undefined);
      assert.equal(parsed.mcpServers['krusch-fs'], undefined);
      assert.equal(parsed.mcpServers['krusch-harness'], undefined);
      assert.equal(parsed.mcpServers['krusch-frontend-mcp'], undefined);
      assert.equal(parsed.mcpServers['krusch-workspace'], undefined);
      assert.deepEqual(parsed.mcpServers['krusch-stack'].args, ['-y', 'krusch-stack', 'mcp', '--profile', 'memory-only']);

      assert.deepEqual(parsed.mcpServers.hydrascope, existing.mcpServers.hydrascope);
      assert.deepEqual(parsed.mcpServers['krusch-brick-exchange'], existing.mcpServers['krusch-brick-exchange']);
      assert.deepEqual(parsed.mcpServers['krusch-cascade-router'], existing.mcpServers['krusch-cascade-router']);
      assert.deepEqual(parsed.mcpServers['krusch-grounded-harness'], existing.mcpServers['krusch-grounded-harness']);
      assert.deepEqual(parsed.mcpServers['krusch-context-mcp'], existing.mcpServers['krusch-context-mcp']);

      // Re-running modular coding-agent on a managed implicit krusch-git replaces it without conflict
      fs.writeFileSync(
        claudePath,
        JSON.stringify({
          mcpServers: {
            'krusch-git': { command: 'npx', args: ['-y', 'krusch-stack', '--server', 'krusch-git'] }
          }
        }, null, 2),
        'utf8'
      );
      const modRes = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        mode: 'modular',
        profile: 'coding-agent'
      });
      assert.equal(modRes.ok, true);
      const modParsed = JSON.parse(fs.readFileSync(claudePath, 'utf8'));
      assert.deepEqual(modParsed.mcpServers['krusch-git'].args, ['-y', 'krusch-stack', 'mcp', '--server', 'krusch-git']);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R03-3: Fully pinned krusch-cascade-router sets env.KRUSCH_STACK_PACKS="none" to block inherited pack crashes', () => {
    const defaultMod = generateIdeConfig({ mode: 'modular', profile: 'core' });
    const gitPackMod = generateIdeConfig({ mode: 'modular', profile: 'core', packs: 'git' });
    const routerPackMod = generateIdeConfig({ mode: 'modular', profile: 'core', packs: 'router' });
    const deferredMod = generateIdeConfig({ mode: 'modular', profile: 'core', deferTools: true });

    for (const cfg of [defaultMod, gitPackMod, routerPackMod, deferredMod]) {
      const router = cfg.mcpServers['krusch-cascade-router'];
      assert.equal(router.args.includes('--packs'), false);
      assert.equal(router.env.KRUSCH_STACK_PACKS, 'none');
    }
    assert.equal(defaultMod.mcpServers['krusch-git'].env.KRUSCH_STACK_PACKS, undefined);

    // End-to-end startup with inherited KRUSCH_STACK_PACKS=git overridden by generated router env
    const routerEnv = defaultMod.mcpServers['krusch-cascade-router'].env;
    const mcpMessages = [
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0.0' } }
      }),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })
    ].join('\n') + '\n';

    const proc = spawnSync(
      process.execPath,
      [CLI_PATH, 'mcp', '--server', 'krusch-cascade-router', '--ephemeral'],
      {
        encoding: 'utf8',
        input: mcpMessages,
        env: {
          ...process.env,
          KRUSCH_STACK_DEFER_TOOLS: '',
          KRUSCH_STACK_PROFILE: '',
          KRUSCH_STACK_COMPONENTS: '',
          KRUSCH_STACK_PACKS: 'git',
          ...routerEnv
        }
      }
    );
    assert.equal(proc.status, 0, proc.stderr);
    const lines = proc.stdout.trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
    const listResp = lines.find((msg) => msg.id === 2);
    assert.ok(listResp && listResp.result && Array.isArray(listResp.result.tools));
    assert.deepEqual(
      listResp.result.tools.map((t) => t.name).sort(),
      ['krusch_route_task', 'krusch_stack_status']
    );
  });

  test('R03-4: init leaves zero IDE/AGENTS writes when database initialization fails (e.g. .krusch-stack is a file)', () => {
    const ws = makeTempDir('krusch-l1-r03-dbinit-');
    try {
      // Dry-run validates without mutating disk and exposes commit()
      const dryRes = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        profile: 'coding-agent',
        dryRun: true
      });
      assert.equal(dryRes.ok, true);
      assert.equal(dryRes.data.dry_run, true);
      assert.deepEqual(dryRes.filesWritten, []);
      assert.equal(fs.existsSync(path.join(ws, '.mcp.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.agent', 'AGENTS.md')), false);
      assert.equal(typeof dryRes.commit, 'function');
      assert.equal(Object.hasOwn(JSON.parse(JSON.stringify(dryRes)), 'commit'), false);

      // Block DB directory creation by placing a regular file at .krusch-stack
      fs.writeFileSync(path.join(ws, '.krusch-stack'), 'not-a-directory\n', 'utf8');

      const cliRes = spawnSync(
        process.execPath,
        [CLI_PATH, 'init', '--ide', 'all', '--profile', 'coding-agent', '--workspace', ws, '--json'],
        {
          encoding: 'utf8',
          env: {
            ...process.env,
            DB_PATH: '',
            KRUSCH_DB_PATH: '',
            KRUSCH_EPHEMERAL: ''
          }
        }
      );
      assert.equal(cliRes.status, 1);
      assert.match(cliRes.stderr, /EEXIST|already exists|krusch-stack/i);
      assert.equal(fs.existsSync(path.join(ws, '.mcp.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.cursor', 'mcp.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.windsurf', 'mcp_config.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.antigravity', 'mcp_config.json')), false);
      assert.equal(fs.existsSync(path.join(ws, '.agent', 'AGENTS.md')), false);

      // Verify dryRes.commit() succeeds when called explicitly
      const committed = dryRes.commit();
      assert.equal(committed.ok, true);
      assert.equal(fs.existsSync(path.join(ws, '.mcp.json')), true);
      assert.equal(fs.existsSync(path.join(ws, '.agent', 'AGENTS.md')), true);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R04-1..3: Stale preflight commit rejected, trailing help/version preserved, and launcher options recognized', () => {
    const ws = makeTempDir('krusch-l1-r04-');
    try {
      // 1. Stale dryRun preflight rejects intervening edit with zero writes
      const dryRes = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        mode: 'modular',
        profile: 'coding-agent',
        dryRun: true
      });
      assert.equal(dryRes.ok, true);
      const claudePath = path.join(ws, '.mcp.json');
      const intervening = JSON.stringify({
        mcpServers: {
          'krusch-git': { command: 'node', args: ['custom-git.js', '--repo', 'krusch-stack'] }
        }
      }, null, 2);
      fs.writeFileSync(claudePath, intervening, 'utf8');
      const staleCommit = dryRes.commit();
      assert.equal(staleCommit.ok, false);
      assert.equal(staleCommit.data.error, 'IDE_CONFIG_PREFLIGHT_STALE');
      assert.equal(fs.readFileSync(claudePath, 'utf8'), intervening);
      assert.equal(fs.existsSync(path.join(ws, '.agent', 'AGENTS.md')), false);

      // 2. Trailing --help / --version after mcp/serve is preserved as unmanaged
      fs.writeFileSync(
        claudePath,
        JSON.stringify({
          mcpServers: {
            'krusch-git': { command: 'krusch-stack', args: ['--profile', 'core', 'mcp', '--help'] },
            'krusch-fs': { command: 'krusch-stack', args: ['serve', '--version'] }
          }
        }, null, 2),
        'utf8'
      );
      const narrowRes = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        mode: 'unified',
        profile: 'memory-only'
      });
      assert.equal(narrowRes.ok, true);
      const narrowParsed = JSON.parse(fs.readFileSync(claudePath, 'utf8'));
      assert.ok(narrowParsed.mcpServers['krusch-git'], 'mcp --help must be preserved');
      assert.ok(narrowParsed.mcpServers['krusch-fs'], 'serve --version must be preserved');
      assert.ok(narrowParsed.mcpServers['krusch-stack']);

      // 3. Valid launcher flags on node/npx are recognized as managed and replaced cleanly
      fs.writeFileSync(
        claudePath,
        JSON.stringify({
          mcpServers: {
            'krusch-git': { command: 'node', args: ['--no-warnings', '/opt/bin/krusch-stack.js', '--server', 'krusch-git'] },
            'krusch-context-mcp': { command: 'npx', args: ['--package=krusch-stack', 'krusch-stack', '--server', 'krusch-context-mcp'] }
          }
        }, null, 2),
        'utf8'
      );
      const replaceRes = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        mode: 'modular',
        profile: 'coding-agent'
      });
      assert.equal(replaceRes.ok, true);
      const replaced = JSON.parse(fs.readFileSync(claudePath, 'utf8'));
      assert.deepEqual(replaced.mcpServers['krusch-git'].args, ['-y', 'krusch-stack', 'mcp', '--server', 'krusch-git']);
      assert.deepEqual(replaced.mcpServers['krusch-context-mcp'].args, ['-y', 'krusch-stack', 'mcp', '--server', 'krusch-context-mcp']);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R05-1: Concurrent AGENTS.md creation after .mcp.json rename is preserved via exclusive wx create', () => {
    const ws = makeTempDir('krusch-l1-r05-agents-');
    const origRenameSync = fs.renameSync;
    try {
      const claudePath = path.join(ws, '.mcp.json');
      const agentsMdPath = path.join(ws, '.agent', 'AGENTS.md');
      const userAgentsContent = '# User Authored AGENTS.md\n\nDo not overwrite this file.\n';

      const dryRes = writeIdeConfigs({
        targetDir: ws,
        ide: 'claude',
        profile: 'coding-agent',
        dryRun: true
      });
      assert.equal(dryRes.ok, true);
      assert.equal(fs.existsSync(agentsMdPath), false);

      let injected = false;
      fs.renameSync = (src, dest) => {
        origRenameSync.call(fs, src, dest);
        if (!injected && path.resolve(String(dest)) === path.resolve(claudePath)) {
          injected = true;
          fs.mkdirSync(path.dirname(agentsMdPath), { recursive: true });
          fs.writeFileSync(agentsMdPath, userAgentsContent, 'utf8');
        }
      };

      const committed = dryRes.commit();
      assert.equal(injected, true);
      assert.equal(committed.ok, true);
      assert.equal(committed.data.agents_md_created, false);
      assert.equal(committed.data.files_written.includes(agentsMdPath), false);
      assert.equal(committed.filesWritten.includes(agentsMdPath), false);
      assert.equal(committed.data.files_written.includes(claudePath), true);
      assert.equal(fs.readFileSync(agentsMdPath, 'utf8'), userAgentsContent);
    } finally {
      fs.renameSync = origRenameSync;
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R05-2: CLI init exits non-zero and reports IDE_CONFIG_PREFLIGHT_STALE when target changes between preflight and commit', () => {
    const runWithStaleTarget = (extraArgs) => {
      const ws = makeTempDir('krusch-l1-r05-cli-');
      try {
        const claudePath = path.join(ws, '.mcp.json');
        const intervening = JSON.stringify({
          mcpServers: {
            'custom-user-server': { command: 'node', args: ['intervening.js'] }
          }
        }, null, 2);
        const hookPath = path.join(ws, 'inject-stale.mjs');
        fs.writeFileSync(
          hookPath,
          [
            "import fs from 'node:fs';",
            "import path from 'node:path';",
            `const target = path.resolve(${JSON.stringify(claudePath)});`,
            `const payload = ${JSON.stringify(intervening)};`,
            'const origReadFileSync = fs.readFileSync;',
            'let reads = 0;',
            'fs.readFileSync = function patchedReadFileSync(filePath, ...rest) {',
            "  if (typeof filePath === 'string' && path.resolve(filePath) === target) {",
            '    reads += 1;',
            '    if (reads === 2) {',
            "      fs.writeFileSync(target, payload, 'utf8');",
            '    }',
            '  }',
            '  return origReadFileSync.call(this, filePath, ...rest);',
            '};'
          ].join('\n'),
          'utf8'
        );

        const cliRes = spawnSync(
          process.execPath,
          ['--import', `file://${hookPath}`, CLI_PATH, 'init', '--ide', 'claude', '--workspace', ws, ...extraArgs],
          { encoding: 'utf8' }
        );
        return {
          cliRes,
          intervening,
          targetExists: fs.existsSync(claudePath),
          targetText: fs.existsSync(claudePath) ? fs.readFileSync(claudePath, 'utf8') : null,
          agentsExists: fs.existsSync(path.join(ws, '.agent', 'AGENTS.md'))
        };
      } finally {
        fs.rmSync(ws, { recursive: true, force: true });
      }
    };

    // JSON mode
    const jsonRun = runWithStaleTarget(['--json']);
    assert.equal(jsonRun.cliRes.status, 1);
    const jsonPayload = JSON.parse(jsonRun.cliRes.stdout);
    assert.equal(jsonPayload.ok, false);
    assert.equal(jsonPayload.data.error, 'IDE_CONFIG_PREFLIGHT_STALE');
    assert.equal(jsonPayload.data.code, 'IDE_CONFIG_PREFLIGHT_STALE');
    assert.equal(jsonRun.targetExists, true);
    assert.equal(jsonRun.targetText, jsonRun.intervening);
    assert.equal(jsonRun.agentsExists, false);

    // Human-readable stderr mode
    const textRun = runWithStaleTarget([]);
    assert.equal(textRun.cliRes.status, 1);
    assert.match(textRun.cliRes.stderr, /Error:.*changed after preflight validation/);
    assert.equal(textRun.targetExists, true);
    assert.equal(textRun.targetText, textRun.intervening);
    assert.equal(textRun.agentsExists, false);
  });
});

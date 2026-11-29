import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ToolListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';

import {
  createMcpServer,
  getStackTools,
  DEFAULT_CORE_TOOL_BUDGET,
  STACK_ENABLE_PACK_TOOL,
  PINNED_CORE_TOOL_NAMES,
  parsePacksOption
} from '../src/mcp/server.js';
import { parseCliArgs } from '../bin/krusch-stack.js';
import { generateIdeConfig, writeIdeConfigs } from '../src/installer/ide-config.js';

function makeTempWorkspace() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-stack-packs-'));
  fs.writeFileSync(path.join(dir, 'index.js'), 'export function hello() { return 42; }\n', 'utf8');
  return dir;
}

test('KruschStack --packs none collapses 39-tool catalog to 7 default tools (<=10 core budget) with INV-STACK-03 annotations', () => {
  const fullTools = getStackTools({ profile: 'full' });
  assert.equal(fullTools.length, 39);

  const packTools = getStackTools({ profile: 'full', packs: 'none' });
  assert.equal(packTools.length, 7);
  assert.ok(packTools.length <= DEFAULT_CORE_TOOL_BUDGET);
  assert.deepEqual(
    packTools.map((t) => t.name),
    [...PINNED_CORE_TOOL_NAMES, STACK_ENABLE_PACK_TOOL]
  );

  // Every tool satisfies INV-STACK-03 4-boolean behavioral annotations
  for (const t of packTools) {
    assert.equal(typeof t.annotations?.title, 'string');
    assert.equal(typeof t.annotations?.readOnlyHint, 'boolean');
    assert.equal(typeof t.annotations?.destructiveHint, 'boolean');
    assert.equal(typeof t.annotations?.idempotentHint, 'boolean');
    assert.equal(typeof t.annotations?.openWorldHint, 'boolean');
  }

  // --packs all restores full 39-tool parity without switcher
  const allPackTools = getStackTools({ profile: 'full', packs: 'all' });
  assert.equal(allPackTools.length, 39);
  assert.equal(allPackTools.some((t) => t.name === STACK_ENABLE_PACK_TOOL), false);

  // --packs git,fs pre-enables git + fs packs on top of core surface while keeping switcher active
  const csvPackTools = getStackTools({ profile: 'full', packs: 'git,fs' });
  assert.ok(csvPackTools.length > 7 && csvPackTools.length < 39);
  assert.ok(csvPackTools.some((t) => t.name === STACK_ENABLE_PACK_TOOL));
  assert.ok(csvPackTools.some((t) => t.name === 'krusch_git_dependency_graph'));
  assert.ok(csvPackTools.some((t) => t.name === 'krusch_fs_page_tree'));
  assert.equal(csvPackTools.some((t) => t.name === 'generate_color_palette'), false);

  // Enforces maxCoreTools budget when core surface exceeds budget
  assert.throws(
    () => getStackTools({ profile: 'full', packs: 'none', maxCoreTools: 5 }),
    /Core tool budget exceeded/
  );

  // CLI --packs flag parsing
  assert.equal(parseCliArgs(['mcp', '--packs', 'none']).flags.packs, 'none');
  assert.equal(parseCliArgs(['mcp', '--packs=git,harness']).flags.packs, 'git,harness');
  assert.deepEqual(parsePacksOption('git, harness'), ['git', 'harness']);
  assert.equal(parsePacksOption('all'), 'all');
});

test('KruschStack MCP server in pack mode emits notifications/tools/list_changed and dynamically unlocks pillar tools over MCP', async () => {
  const workspaceRoot = makeTempWorkspace();
  const { mcpServer, stack, packRegistry } = createMcpServer({
    workspaceRoot,
    ephemeral: true,
    profile: 'full',
    packs: 'none'
  });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'krusch-pack-test-client', version: '1.0.0' });
  let listChangedCount = 0;
  client.setNotificationHandler(ToolListChangedNotificationSchema, async () => {
    listChangedCount += 1;
  });

  await Promise.all([
    mcpServer.connect(serverTransport),
    client.connect(clientTransport)
  ]);

  try {
    assert.equal(client.getServerCapabilities()?.tools?.listChanged, true);
    assert.equal(packRegistry.assertCoreToolBudget().ok, true);

    const initial = await client.listTools();
    assert.equal(initial.tools.length, 7);

    // Calling a disabled-pack tool fails cleanly with PACK_NOT_ENABLED and tells agent exact pack
    const blocked = await client.callTool({ name: 'generate_color_palette', arguments: {} });
    assert.equal(blocked.isError, true);
    const blockedEnv = JSON.parse(blocked.content[0].text);
    assert.equal(blockedEnv.data.code, 'PACK_NOT_ENABLED');
    assert.equal(blockedEnv.data.pack, 'frontend');
    assert.equal(blockedEnv.data.enableTool, STACK_ENABLE_PACK_TOOL);

    // Calling switcher with no args lists all 7 pillar packs without emitting list_changed
    const listing = await client.callTool({ name: STACK_ENABLE_PACK_TOOL, arguments: {} });
    assert.equal(listing.isError, false);
    const listingEnv = JSON.parse(listing.content[0].text);
    assert.equal(listingEnv.data.packs.length, 7);
    assert.equal(listChangedCount, 0);

    // Enabling frontend pack by server alias (`krusch-frontend-mcp`) unlocks its 6 native tools & emits notification
    const enabled = await client.callTool({
      name: STACK_ENABLE_PACK_TOOL,
      arguments: { pack: 'krusch-frontend-mcp' }
    });
    assert.equal(enabled.isError, false);
    const enabledEnv = JSON.parse(enabled.content[0].text);
    assert.equal(enabledEnv.data.pack, 'frontend');
    assert.equal(enabledEnv.data.newlyEnabled, true);
    assert.equal(enabledEnv.data.toolsAdded.length, 6);

    await new Promise((r) => setTimeout(r, 25));
    assert.equal(listChangedCount, 1);

    const afterEnable = await client.listTools();
    assert.equal(afterEnable.tools.length, 13); // 7 default + 6 frontend tools
    assert.ok(afterEnable.tools.some((t) => t.name === 'generate_color_palette'));

    // Re-enabling is idempotent (no spurious notification)
    const repeat = await client.callTool({ name: STACK_ENABLE_PACK_TOOL, arguments: { pack: 'frontend' } });
    assert.equal(repeat.isError, false);
    assert.equal(JSON.parse(repeat.content[0].text).data.alreadyEnabled, true);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(listChangedCount, 1);

    // Now the unlocked native tool executes directly through dispatchStackTool
    const paletteRes = await client.callTool({
      name: 'generate_color_palette',
      arguments: { base_hex: '#00e5ff' }
    });
    assert.equal(paletteRes.isError, false);
    assert.equal(JSON.parse(paletteRes.content[0].text).ok, true);

    // Typo returns closest-name suggestion; non-string pack returns INVALID_ARGUMENTS
    const typo = await client.callTool({ name: STACK_ENABLE_PACK_TOOL, arguments: { pack: 'frontnd' } });
    assert.equal(typo.isError, true);
    assert.ok(JSON.parse(typo.content[0].text).data.suggestions.includes('frontend'));

    const nonStr = await client.callTool({ name: STACK_ENABLE_PACK_TOOL, arguments: { pack: 42 } });
    assert.equal(nonStr.isError, true);
    assert.equal(JSON.parse(nonStr.content[0].text).data.code, 'INVALID_ARGUMENTS');
  } finally {
    await client.close();
    await mcpServer.close();
    stack.db?.close?.();
    fs.rmSync(workspaceRoot, { recursive: true, force: true });
  }
});

test('KruschStack pack mode groups extended 62-tool catalog cleanly into 10 pillar packs under 10-tool core budget', () => {
  const workspaceRoot = makeTempWorkspace();
  const { stack, packRegistry } = createMcpServer({
    workspaceRoot,
    ephemeral: true,
    components: 'context,git,fs,harness,frontend,workspace,router,hydrascope,brick-exchange,grounded-harness',
    includeExtended: true,
    packs: 'none'
  });
  try {
    const budget = packRegistry.assertCoreToolBudget();
    assert.equal(budget.ok, true);
    assert.equal(budget.totalDefaultCount, 7);
    assert.equal(budget.totalCatalogTools, 62);
    assert.equal(budget.packCount, 10);
    assert.ok(packRegistry.resolvePack('hydrascope'));
    assert.ok(packRegistry.resolvePack('krusch-brick-exchange'));
    assert.ok(packRegistry.resolvePack('krusch-grounded-harness'));
  } finally {
    stack.db?.close?.();
    fs.rmSync(workspaceRoot, { recursive: true, force: true });
  }
});

test('KruschStack init / generateIdeConfig emits --packs args cleanly and respects deferTools precedence', () => {
  const workspaceRoot = makeTempWorkspace();
  try {
    const unifiedNone = generateIdeConfig({
      ide: 'claude',
      mode: 'unified',
      profile: 'full',
      workspaceRoot,
      packs: 'none'
    });
    assert.deepEqual(unifiedNone.mcpServers['krusch-stack'].args, [
      '-y',
      'krusch-stack',
      'mcp',
      '--profile',
      'full',
      '--packs',
      'none'
    ]);

    const unifiedCsv = generateIdeConfig({
      ide: 'cursor',
      mode: 'unified',
      profile: 'coding-agent',
      workspaceRoot,
      packs: ['git', 'harness']
    });
    assert.deepEqual(unifiedCsv.mcpServers['krusch-stack'].args, [
      '-y',
      'krusch-stack',
      'mcp',
      '--profile',
      'coding-agent',
      '--packs',
      'git,harness'
    ]);

    // deferTools takes precedence over packs (matches createMcpServer precedence)
    const deferPrecedence = generateIdeConfig({
      ide: 'claude',
      mode: 'unified',
      profile: 'full',
      workspaceRoot,
      deferTools: true,
      packs: 'none'
    });
    assert.ok(deferPrecedence.mcpServers['krusch-stack'].args.includes('--defer-tools'));
    assert.equal(deferPrecedence.mcpServers['krusch-stack'].args.includes('--packs'), false);

    // writeIdeConfigs persists --packs into .mcp.json
    const written = writeIdeConfigs({
      targetDir: workspaceRoot,
      ide: 'claude',
      mode: 'unified',
      profile: 'full',
      packs: 'none'
    });
    assert.equal(written.ok, true);
    const parsedMcp = JSON.parse(fs.readFileSync(path.join(workspaceRoot, '.mcp.json'), 'utf8'));
    assert.deepEqual(parsedMcp.mcpServers['krusch-stack'].args.slice(-2), ['--packs', 'none']);
  } finally {
    fs.rmSync(workspaceRoot, { recursive: true, force: true });
  }
});

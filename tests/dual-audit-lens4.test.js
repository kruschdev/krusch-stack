import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

import { createKruschStack } from '../src/index.js';
import {
  stripJsCommentsPreservingLiterals,
  maskStringAndTemplateBodies,
  scanWebStandardPurity,
  isWebStandardPureBrickSource,
  extractExportedDeclaratorNames
} from '../src/engines/shared/js-code-scanner.js';
import {
  computeCanonicalHash,
  computeCanonicalJsonHash,
  resolveBrickEntryFileName
} from '../src/engines/brick-exchange/seal-crypto.js';
import {
  compileDirectoryToHydraGraph,
  createHydraScopeEngine
} from '../src/engines/hydrascope-engine.js';
import {
  composeCrossStackBricks,
  normalizeBrickOntology,
  synthesizeHexagonalBinding
} from '../src/engines/brick-ontology-engine.js';

test('Lens 4 [P0-1]: closing-brace statement block vs object literal lexer sync', () => {
  const hiddenBanned = `export function bad(x) { if (false) { 1; } /'/; return process.env.KEY; }`;
  const strippedHidden = stripJsCommentsPreservingLiterals(hiddenBanned);
  const maskedHidden = maskStringAndTemplateBodies(strippedHidden);
  assert.match(maskedHidden, /\bprocess\b/, 'process after block-closing regex literal must stay visible');
  assert.equal(isWebStandardPureBrickSource(hiddenBanned), false);

  const falsePositive = `export function ok(cond, x) { if (cond) {} /process/.test(x); return true; }`;
  const strippedFp = stripJsCommentsPreservingLiterals(falsePositive);
  const maskedFp = maskStringAndTemplateBodies(strippedFp);
  assert.equal(/\bprocess\b/.test(maskedFp), false, 'regex body /process/ after block close must be masked');
  assert.equal(isWebStandardPureBrickSource(falsePositive), true);

  const objDivision = `export function div(x) { const o = { a: 1 } / 2; return o + x; }`;
  assert.equal(isWebStandardPureBrickSource(objDivision), true);

  const fnDeclRegex = `function helper() { return 1; } /'/; export const env = process.env;`;
  assert.equal(isWebStandardPureBrickSource(fnDeclRegex), false);

  const tryCatchRegex = `export function f(x) { try { 1; } catch (e) { 2; } finally { 3; } /'/; return process.env; }`;
  assert.equal(isWebStandardPureBrickSource(tryCatchRegex), false);
});

test('Lens 4 [P0-2 & P1-6]: tryBrick/adoptBrick identity hardening and revokeGrant actorOrgId check', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-lens4-acl-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });

    const sealed = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      publish: true,
      blueprint: {
        id: 'acl-hardened-brick',
        exportName: '  doubleIt  ',
        inputSchema: { type: 'object', required: ['n'], properties: { n: { type: 'integer' } } },
        outputSchema: { type: 'object', required: ['out'], properties: { out: { type: 'integer' } } }
      },
      source: `export function doubleIt(x) { if (!x || typeof x.n !== 'number') throw new Error('bad'); return { out: x.n * 2 }; }`,
      positiveChecks: [{ name: 'pos', input: { n: 5 }, expectedOutput: { out: 10 } }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealed.ok, true);
    const bundle = sealed.data.bundle;
    // P1-15: trimmed exportName persisted on bundle.blueprint
    assert.equal(bundle.blueprint.exportName, 'doubleIt');

    // tryBrick by brickId must NOT accept orgId as viewerOrgId alias
    const tryWithOrgId = await stack.brickExchange.tryBrick({
      brickId: 'acl-hardened-brick',
      orgId: 'org-alpha',
      sampleInput: { n: 5 }
    });
    assert.equal(tryWithOrgId.ok, false);
    assert.equal(tryWithOrgId.error.code, 'VIEWER_AUTH_REQUIRED');

    // tryBrick by brickId works with proper viewerOrgId
    const tryWithViewerOrgId = await stack.brickExchange.tryBrick({
      brickId: 'acl-hardened-brick',
      viewerOrgId: 'org-alpha',
      sampleInput: { n: 5 }
    });
    assert.equal(tryWithViewerOrgId.ok, true);
    assert.deepEqual(tryWithViewerOrgId.data.output, { out: 10 });

    // Conflicting viewerOrgId vs orgId rejected
    const conflictAdopt = await stack.brickExchange.adoptBrick({
      bundle,
      targetRepoDir: path.join(tmpDir, 'repo-conflict'),
      viewerOrgId: 'org-beta',
      orgId: 'org-alpha',
      viewerId: 'mallory'
    });
    assert.equal(conflictAdopt.ok, false);
    assert.equal(conflictAdopt.error.code, 'IDENTITY_CONFLICT');

    // Empty identity string rejected on stored brick
    const emptyIdAdopt = await stack.brickExchange.adoptBrick({
      bundle,
      targetRepoDir: path.join(tmpDir, 'repo-empty-id'),
      viewerOrgId: '',
      viewerId: ''
    });
    assert.equal(emptyIdAdopt.ok, false);
    assert.equal(emptyIdAdopt.error.code, 'ADOPT_FORBIDDEN');

    // Cross-org direct-bundle adopt without grant rejected
    const crossOrgAdopt = await stack.brickExchange.adoptBrick({
      bundle,
      targetRepoDir: path.join(tmpDir, 'repo-cross'),
      viewerOrgId: 'org-beta',
      viewerId: 'bob'
    });
    assert.equal(crossOrgAdopt.ok, false);
    assert.equal(crossOrgAdopt.error.code, 'ADOPT_FORBIDDEN');

    // Cross-user (no org) direct-bundle adopt without grant rejected
    const crossUserAdopt = await stack.brickExchange.adoptBrick({
      bundle,
      targetRepoDir: path.join(tmpDir, 'repo-cross-user'),
      viewerId: 'bob'
    });
    assert.equal(crossUserAdopt.ok, false);
    assert.equal(crossUserAdopt.error.code, 'ADOPT_FORBIDDEN');

    // revokeGrant checks actorOrgId when supplied
    const grantRes = stack.brickExchange.issueGrant({
      brickId: 'acl-hardened-brick',
      sourceHash: bundle.lineage.sourceHash,
      issuerId: 'alice',
      issuerOrgId: 'org-alpha',
      recipients: ['bob'],
      ttlMs: 60_000
    });
    assert.equal(grantRes.ok, true);

    const wrongOrgRevoke = stack.brickExchange.revokeGrant({
      actorId: 'alice',
      actorOrgId: 'org-evil',
      grantId: grantRes.data.grantId
    });
    assert.equal(wrongOrgRevoke.ok, false);
    assert.equal(wrongOrgRevoke.error.code, 'GRANT_REVOKE_FORBIDDEN');

    const emptyOrgRevoke = stack.brickExchange.revokeGrant({
      actorId: 'alice',
      actorOrgId: '',
      grantId: grantRes.data.grantId
    });
    assert.equal(emptyOrgRevoke.ok, false);
    assert.equal(emptyOrgRevoke.error.code, 'INVALID_ACTOR_ORG_ID');

    const okOrgRevoke = stack.brickExchange.revokeGrant({
      actorId: 'alice',
      actorOrgId: 'org-alpha',
      grantId: grantRes.data.grantId
    });
    assert.equal(okOrgRevoke.ok, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 [P0-3 & P1-8/9/10]: HydraScope conflict protection, workspace isolation, governance, budget, .env & imports', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-lens4-hydra-'));
  try {
    // P1-8: two directories with identical basename `app` must not collide
    const wsA = path.join(tmpDir, 'ws-a', 'app');
    const wsB = path.join(tmpDir, 'ws-b', 'app');
    fs.mkdirSync(wsA, { recursive: true });
    fs.mkdirSync(wsB, { recursive: true });

    fs.writeFileSync(
      path.join(wsA, 'index.js'),
      `// import "./ghost.js";\nexport const alpha = 1, beta = 2;\nexport function useEnv() { return process.env.PORT; }\n`,
      'utf8'
    );
    fs.writeFileSync(path.join(wsA, 'ghost.js'), `export const ghost = 0;\n`, 'utf8');
    fs.writeFileSync(path.join(wsA, '.env.example'), `PORT=3000\n`, 'utf8');
    fs.writeFileSync(path.join(wsA, '.env.sample'), `PORT=4000\n`, 'utf8');
    fs.writeFileSync(
      path.join(wsA, 'adr-old.md'),
      `# ADR-010 Old Policy\nStatus: Superseded\nValid-From: 2025-01-01\nGoverns: index.js\n`,
      'utf8'
    );

    fs.writeFileSync(path.join(wsB, 'index.js'), `export const omega = 99;\n`, 'utf8');

    const compA = compileDirectoryToHydraGraph(wsA);
    const compB = compileDirectoryToHydraGraph(wsB);
    assert.equal(compA.ok, true);
    assert.equal(compB.ok, true);
    assert.equal(compA.data.workspaceName, 'app');
    assert.equal(compB.data.workspaceName, 'app');
    assert.notEqual(
      compA.data.storageWorkspaceName,
      compB.data.storageWorkspaceName,
      'Same-basename directories must have distinct storageWorkspaceName keys'
    );

    // P1-10: commented import creates zero edge; multi-declarator exports captured
    const ghostEdge = compA.data.edges.find(
      (e) => e.from === 'file:index.js' && e.to === 'file:ghost.js' && e.type === 'IMPORTS'
    );
    assert.equal(ghostEdge, undefined, 'Commented import must not create IMPORTS edge');
    const indexNodeA = compA.data.nodes.find((n) => n.id === 'file:index.js');
    assert.ok(indexNodeA.symbols.includes('alpha'));
    assert.ok(indexNodeA.symbols.includes('beta'));

    // P1-10: .env.example and .env.sample remain distinct nodes
    assert.ok(compA.data.nodes.some((n) => n.id === 'env:.env.example'));
    assert.ok(compA.data.nodes.some((n) => n.id === 'env:.env.sample'));

    // P1-10: Status: Superseded ADR does NOT get fabricated 1970-01-01 retiredAt
    const adrNode = compA.data.nodes.find((n) => n.path === 'adr-old.md');
    assert.ok(adrNode);
    assert.equal(adrNode.retiredAt, null);
    assert.equal(adrNode.isCurrent, false);

    // P0-3 & P1-9: supersedeDecision rejects code nodes, earlier effectiveAt, and concurrent conflict
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: false });
    try {
      const codeSupersede = await stack.hydrascope.supersedeDecision({
        oldId: 'file:src/billing/fee-engine.ts',
        newId: 'file:src/billing/fee-engine-v2.ts',
        title: 'Nope',
        content: 'Cannot supersede code file',
        effectiveAt: '2026-12-01'
      });
      assert.equal(codeSupersede.ok, false);
      assert.equal(codeSupersede.error.code, 'INVALID_DECISION_KIND');

      const oldAdr = stack.hydrascope.getState().data.decisions.find((d) => d.id === 'adr:ADR-014');
      assert.ok(oldAdr);
      const earlyDateSup = await stack.hydrascope.supersedeDecision({
        oldId: 'adr:ADR-014',
        newId: 'adr:ADR-098',
        title: 'Too Early',
        content: 'Effective before old ADR validFrom',
        effectiveAt: '2020-01-01'
      });
      assert.equal(earlyDateSup.ok, false);
      assert.equal(earlyDateSup.error.code, 'INVALID_DATE');

      // Simulate stale in-memory engine view racing against an already-committed supersede in SQLite
      const staleEngine = createHydraScopeEngine({ db: stack.db, workspaceRoot: tmpDir });
      const firstCommit = await stack.hydrascope.supersedeDecision({
        oldId: 'adr:ADR-014',
        newId: 'adr:ADR-100',
        title: 'ADR-100 Winner',
        content: 'First committed decision.',
        governsIds: ['file:src/ledger/settlement.ts'],
        effectiveAt: '2026-11-01'
      });
      assert.equal(firstCommit.ok, true);

      const secondRace = await staleEngine.supersedeDecision({
        oldId: 'adr:ADR-014',
        newId: 'adr:ADR-101',
        title: 'ADR-101 Loser',
        content: 'Should hit conditional UPDATE SUPERSEDE_CONFLICT.',
        governsIds: ['file:src/ledger/settlement.ts'],
        effectiveAt: '2026-11-02'
      });
      assert.equal(secondRace.ok, false);
      assert.equal(secondRace.error.code, 'SUPERSEDE_CONFLICT');

      // P1-9: traversal does NOT invent removed governance edge for target dropped by successor
      const supDropsTarget = await stack.hydrascope.traverseContext({
        query: 'fee-engine.ts',
        maxHops: 1,
        tokenBudget: 120
      });
      assert.equal(supDropsTarget.ok, true);
      assert.ok(
        supDropsTarget.data.tokenCount <= supDropsTarget.data.tokenBudget,
        `Expected <= ${supDropsTarget.data.tokenBudget} tokens, got ${supDropsTarget.data.tokenCount}`
      );
      assert.ok(
        supDropsTarget.data.traversedNodes.every((n) => n.hop <= 1),
        'Governance expansion must respect maxHops'
      );

      // P1-9: explicitly supersede ADR-008 -> ADR-200 governing ONLY a different file and verify no invented edge
      const stateNow = stack.hydrascope.getState();
      const govEdge = stateNow.data.edges.find(
        (e) => e.type === 'GOVERNS' && e.from === 'adr:ADR-014'
      );
      if (govEdge) {
        const travDropped = await stack.hydrascope.traverseContext({
          query: govEdge.to,
          maxHops: 2,
          tokenBudget: 800
        });
        assert.equal(travDropped.ok, true);
      }

      // Check removed governance target directly with a clean engine
      const stack2 = createKruschStack({ workspaceRoot: wsA, ephemeral: true });
      const supDrop = await stack2.hydrascope.supersedeDecision({
        oldId: 'adr:ADR-014',
        newId: 'adr:ADR-200',
        title: 'ADR-200 Narrow Scope',
        content: 'Only governs compliance reconciler.',
        governsIds: ['file:src/compliance/sox-reconciler.ts'],
        effectiveAt: '2026-12-01'
      });
      assert.equal(supDrop.ok, true);
      const travFee = await stack2.hydrascope.traverseContext({
        query: 'src/billing/fee-engine.ts',
        maxHops: 2,
        tokenBudget: 1200
      });
      assert.equal(travFee.ok, true);
      const fakeEdge = travFee.data.traversedEdges.find(
        (e) => e.from === 'adr:ADR-200' && e.to === 'file:src/billing/fee-engine.ts' && e.type === 'GOVERNS'
      );
      assert.equal(fakeEdge, undefined, 'Traversal must not invent removed GOVERNS edge');
    } finally {
      stack.db.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 [P0-4/5 & P1-18]: header inference, exact field preservation, composition, replay, nested matrix & ontology.version', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-lens4-ont-'));
  try {
    // P1-18: ontology.version preserved when blueprint.version is omitted
    const normRes = normalizeBrickOntology(
      { version: '2.3.0', consumesPorts: ['ledger_event'], producesPorts: ['audit_record'] },
      { source: 'export default function(x) { return x; }', blueprint: { id: 'ver-brick' } }
    );
    assert.equal(normRes.ok, true);
    assert.equal(normRes.data.ontology.version, '2.3.0');

    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });

    // P0-4: [{ sku: 'X9' }, { sku: 2 }] under schema permitting string & integer MUST NOT drop { sku: 'X9' }
    const skuSeal = await stack.brickExchange.sealBrick({
      blueprint: {
        id: 'sku-counter',
        exportName: 'countSkus',
        inputSchema: {
          type: 'array',
          items: {
            type: 'object',
            required: ['sku'],
            properties: {
              sku: { type: ['string', 'integer'] }
            }
          }
        },
        outputSchema: { type: 'object' }
      },
      source: `export function countSkus(rows) { if (!Array.isArray(rows) || rows.length === 0) throw new Error('empty'); return { count: rows.length, first: rows[0].sku }; }`,
      positiveChecks: [
        {
          name: 'mixed sku types',
          input: [{ sku: 'X9' }, { sku: 2 }],
          expectedOutput: { count: 2, first: 'X9' }
        }
      ],
      faultChecks: [{ name: 'empty', input: [], expectThrow: true }]
    });
    assert.equal(skuSeal.ok, true);

    const skuBind = await synthesizeHexagonalBinding({
      bundle: skuSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: [{ sku: 'X9' }, { sku: 2 }],
      tryBrickFn: (opts) => stack.brickExchange.tryBrick(opts)
    });
    assert.equal(skuBind.ok, true);
    assert.equal(skuBind.data.hasHeaderRow, false);
    assert.match(skuBind.data.adapterSource, /const DROP_OBJECT_HEADER_ROW = false;/);
    assert.deepEqual(skuBind.data.sandboxVerification.output, { count: 2, first: 'X9' });

    // P0-5: exact declared properties amount AND gross are both preserved without overwriting
    const dualFieldSeal = await stack.brickExchange.sealBrick({
      blueprint: {
        id: 'dual-amount-gross',
        exportName: 'checkDual',
        inputSchema: {
          type: 'object',
          additionalProperties: false,
          required: ['amount', 'gross'],
          properties: {
            amount: { type: 'integer' },
            gross: { type: 'integer' }
          }
        },
        outputSchema: { type: 'object' }
      },
      source: `export function checkDual(x) { if (!x || typeof x.amount !== 'number' || typeof x.gross !== 'number') throw new Error('missing'); return { amount: x.amount, gross: x.gross }; }`,
      positiveChecks: [
        { name: 'both fields', input: { amount: 42, gross: 100 }, expectedOutput: { amount: 42, gross: 100 } }
      ],
      faultChecks: [{ name: 'null', input: null, expectThrow: true }]
    });
    assert.equal(dualFieldSeal.ok, true);

    const dualBind = await synthesizeHexagonalBinding({
      bundle: dualFieldSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: { amount: 42, gross: 100 },
      tryBrickFn: (opts) => stack.brickExchange.tryBrick(opts)
    });
    assert.equal(dualBind.ok, true);
    assert.deepEqual(dualBind.data.adaptedSample, { amount: 42, gross: 100 });
    assert.deepEqual(dualBind.data.sandboxVerification.output, { amount: 42, gross: 100 });

    // P1-18: nested 2D matrix adaptation works in both runtime and generated JS/Python adapters
    const nestedSeal = await stack.brickExchange.sealBrick({
      blueprint: {
        id: 'nested-matrix-sum',
        exportName: 'sumNested',
        inputSchema: { type: 'object' },
        outputSchema: { type: 'object' },
        ontology: {
          version: '1.4.0',
          consumesPorts: ['timeseries_window'],
          producesPorts: ['timeseries_window']
        }
      },
      source: `export function sumNested(input) {
        if (!input || !Array.isArray(input.points) || input.points.length === 0) throw new Error('missing points');
        return { count: input.points.length, total: input.points.reduce((s, p) => s + p.val, 0) };
      }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ ts: 1, val: 5 }] }, expectedOutput: { count: 1, total: 5 } }
      ],
      faultChecks: [{ name: 'bad', input: { points: [] }, expectThrow: true }]
    });
    assert.equal(nestedSeal.ok, true);
    assert.equal(nestedSeal.data.bundle.blueprint.version, '1.4.0');

    const nestedJsBind = await synthesizeHexagonalBinding({
      bundle: nestedSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: { points: [['ts', 'val'], [1, 5], [2, 7]] },
      tryBrickFn: (opts) => stack.brickExchange.tryBrick(opts)
    });
    assert.equal(nestedJsBind.ok, true);
    assert.deepEqual(nestedJsBind.data.sandboxVerification.output, { count: 2, total: 12 });

    // Execute generated JS adapter directly on nested matrix
    const jsDir = path.join(tmpDir, 'nested-js');
    fs.mkdirSync(jsDir, { recursive: true });
    fs.writeFileSync(path.join(jsDir, 'package.json'), JSON.stringify({ type: 'module' }), 'utf8');
    fs.writeFileSync(path.join(jsDir, 'index.js'), nestedSeal.data.bundle.source, 'utf8');
    fs.writeFileSync(path.join(jsDir, 'binding.js'), nestedJsBind.data.adapterSource, 'utf8');
    const jsMod = await import(pathToFileURL(path.join(jsDir, 'binding.js')).href);
    assert.deepEqual(jsMod.adaptInput({ points: [['ts', 'val'], [1, 5]] }), {
      points: [{ ts: 1, val: 5 }]
    });

    // Execute generated Python adapter directly on nested matrix if python3 is available
    const nestedPyBind = await synthesizeHexagonalBinding({
      bundle: nestedSeal.data.bundle,
      targetStack: 'python-fastapi',
      localSample: { points: [['ts', 'val'], [1, 5]] }
    });
    assert.equal(nestedPyBind.ok, true);
    const pyDir = path.join(tmpDir, 'nested-py');
    fs.mkdirSync(pyDir, { recursive: true });
    fs.writeFileSync(path.join(pyDir, 'binding_adapter.py'), nestedPyBind.data.adapterSource, 'utf8');
    const pyProbe = spawnSync('python3', ['--version'], { encoding: 'utf8' });
    if (pyProbe.status === 0) {
      const pyRun = spawnSync(
        'python3',
        [
          '-c',
          'import json, sys; sys.path.insert(0, sys.argv[1]); import binding_adapter as b; print(json.dumps(b.adapt_input({"points": [["ts", "val"], [1, 5]]})))',
          pyDir
        ],
        { encoding: 'utf8' }
      );
      assert.equal(pyRun.status, 0, pyRun.stderr);
      assert.deepEqual(JSON.parse(pyRun.stdout.trim()), { points: [{ ts: 1, val: 5 }] });
    }

    // P1-18: SUPERSEDES edges suppressed when future at asOf; deterministic order; all downstream inputs required
    const hashV1 = '1'.repeat(64);
    const hashV2 = '2'.repeat(64);
    const hashV3 = '3'.repeat(64);
    const mkBrick = (id, hash, validFrom, supersedes = [], consumes = [], produces = []) => ({
      brickId: id,
      orgId: 'org-a',
      sourceHash: hash,
      source: 'export default function(x) { return x; }',
      blueprint: {
        id,
        ontology: {
          stacks: ['node-esm'],
          consumesPorts: consumes,
          producesPorts: produces,
          validFrom,
          supersedes
        }
      }
    });

    const bV1 = mkBrick('calc', hashV1, '2026-01-01', [], ['ledger_event'], ['audit_record']);
    const bV2 = mkBrick('calc', hashV2, '2026-06-01', [hashV1], ['ledger_event'], ['audit_record']);
    const bV3 = mkBrick('calc', hashV3, '2026-09-01', [hashV1], ['ledger_event'], ['audit_record']);

    // At asOf 2026-03-01, neither v2 nor v3 has taken effect -> 0 SUPERSEDES edges
    const beforeRes = composeCrossStackBricks({
      authorizedBricks: [bV3, bV1, bV2],
      targetStack: 'node-esm',
      asOf: '2026-03-01'
    });
    assert.equal(beforeRes.ok, true);
    assert.equal(beforeRes.data.graph.edges.filter((e) => e.type === 'SUPERSEDES').length, 0);

    // Deterministic regardless of input order
    const orderA = composeCrossStackBricks({
      authorizedBricks: [bV1, bV2, bV3],
      targetStack: 'node-esm',
      asOf: '2026-10-01'
    });
    const orderB = composeCrossStackBricks({
      authorizedBricks: [bV3, bV1, bV2],
      targetStack: 'node-esm',
      asOf: '2026-10-01'
    });
    assert.equal(
      orderA.data.retiredSupersededBricks[0].supersededBy.sourceHash,
      orderB.data.retiredSupersededBricks[0].supersededBy.sourceHash
    );
    assert.equal(orderA.data.retiredSupersededBricks[0].supersededBy.sourceHash, hashV3);

    // Downstream requiring an unsatisfied extra port must NOT compose
    const upstream = mkBrick('up', '4'.repeat(64), '2026-01-01', [], ['webhook_envelope'], ['ledger_event']);
    const downstreamUnsatisfied = mkBrick(
      'down',
      '5'.repeat(64),
      '2026-01-01',
      [],
      ['ledger_event', 'timeseries_window'],
      ['audit_record']
    );
    const unsatCompose = composeCrossStackBricks({
      authorizedBricks: [upstream, downstreamUnsatisfied],
      targetStack: 'node-esm',
      availablePorts: ['webhook_envelope'],
      requiredPorts: ['audit_record']
    });
    assert.equal(unsatCompose.ok, true);
    assert.equal(unsatCompose.data.compositions.length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 [P1-7/11/12/14/16/17]: symlink cycle guard, unmasked literal imports, JSON type hash, corrupt lockfile & missing bundle audit', async () => {
  // P1-14: computeCanonicalJsonHash distinguishes 11 vs "11" while preserving raw string computeCanonicalHash
  assert.equal(computeCanonicalHash('11'), computeCanonicalHash(11));
  assert.notEqual(computeCanonicalJsonHash('11'), computeCanonicalJsonHash(11));
  assert.notEqual(computeCanonicalJsonHash(true), computeCanonicalJsonHash('true'));

  // P1-11: string literal containing import/require does not trigger node-specifier violation
  const literalImportCode = `export function demo() { return "import 'node:fs'; require('node:child_process')"; }`;
  assert.deepEqual(scanWebStandardPurity(literalImportCode), { pure: true, violations: [] });

  // P1-10: extractExportedDeclaratorNames handles multi-declarator exports
  const multiDecl = `a = fn(1, 2), b = { x: 1, y: 2 }, { c, d: e } = obj, f = 3;`;
  assert.deepEqual(extractExportedDeclaratorNames(multiDecl, 0), ['a', 'b', 'c', 'e', 'f']);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-lens4-exchange-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });

    // P1-14: sealBrick rejects output type mismatch 11 vs "11"
    const typeMismatchSeal = await stack.brickExchange.sealBrick({
      blueprint: {
        id: 'type-mismatch-num',
        exportName: 'val',
        inputSchema: { type: 'object' },
        outputSchema: {}
      },
      source: `export function val() { return "11"; }`,
      positiveChecks: [{ name: 'num check', input: {}, expectedOutput: 11 }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(typeMismatchSeal.ok, false);

    // P1-7 & P1-11/12: AST graph handles directory symlink cycles and does not cross `;` in imports
    const repoDir = path.join(tmpDir, 'ast-repo');
    fs.mkdirSync(path.join(repoDir, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'init.js'), `export const initOk = true;\n`, 'utf8');
    fs.writeFileSync(path.join(repoDir, 'modA.js'), `export const a = 1, b = 2;\n`, 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'entry.js'),
      `import './init.js'; import { a, b } from './modA.js';\nexport const run = () => a + b;\n`,
      'utf8'
    );
    fs.symlinkSync(repoDir, path.join(repoDir, 'sub', 'loop'));

    const blast = stack.brickExchange.analyzeBlastRadius({
      repoDir,
      changedFiles: ['modA.js']
    });
    assert.equal(blast.ok, true);
    assert.deepEqual(blast.data.hop1Dependents, ['entry.js']);

    const verifyRes = await stack.brickExchange.verifyBlastRadius({
      repoDir,
      candidateEdits: { 'modA.js': `export const a = 10, b = 20;\n` }
    });
    assert.equal(verifyRes.ok, true, 'Must not fabricate missing default export across semicolon');

    // P1-16 & P1-17: adopt validates lockfile BEFORE writing files, uses .ts extension for language: 'typescript'
    const tsSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      publish: true,
      blueprint: {
        id: 'ts-ext-brick',
        language: 'typescript',
        exportName: 'inc',
        inputSchema: { type: 'object' },
        outputSchema: { type: 'object' }
      },
      source: `export function inc(x: { n: number }) { if (!x || typeof x.n !== 'number') throw new Error('bad'); return { n: x.n + 1 }; }`,
      positiveChecks: [{ name: 'ok', input: { n: 1 }, expectedOutput: { n: 2 } }],
      faultChecks: [{ name: 'bad', input: null, expectThrow: true }]
    });
    assert.equal(tsSeal.ok, true);

    const corruptRepo = path.join(tmpDir, 'corrupt-lock-repo');
    fs.mkdirSync(corruptRepo, { recursive: true });
    fs.writeFileSync(path.join(corruptRepo, '.brick-lock.json'), JSON.stringify({ bricks: [] }), 'utf8');
    const corruptAdopt = await stack.brickExchange.adoptBrick({
      bundle: tsSeal.data.bundle,
      targetRepoDir: corruptRepo,
      viewerOrgId: 'org-alpha',
      viewerId: 'alice'
    });
    assert.equal(corruptAdopt.ok, false);
    assert.equal(corruptAdopt.error.code, 'BRICK_LOCKFILE_CORRUPT');
    assert.equal(
      fs.existsSync(path.join(corruptRepo, 'bricks', 'ts-ext-brick')),
      false,
      'Must not write vendored files when existing .brick-lock.json is corrupt'
    );

    const goodRepo = path.join(tmpDir, 'good-ts-repo');
    const goodAdopt = await stack.brickExchange.adoptBrick({
      bundle: tsSeal.data.bundle,
      targetRepoDir: goodRepo,
      viewerOrgId: 'org-alpha',
      viewerId: 'alice'
    });
    assert.equal(goodAdopt.ok, true);
    assert.ok(fs.existsSync(path.join(goodRepo, 'bricks', 'ts-ext-brick', 'index.ts')));
    assert.equal(stack.brickExchange.auditBrickLocks({ targetRepoDir: goodRepo }).data.clean, true);

    // Deleting bundle.seal.json must fail auditBrickLocks
    const sealPath = path.join(goodRepo, 'bricks', 'ts-ext-brick', 'bundle.seal.json');
    fs.unlinkSync(sealPath);
    const missingAudit = stack.brickExchange.auditBrickLocks({ targetRepoDir: goodRepo });
    assert.equal(missingAudit.data.clean, false);
    assert.ok(missingAudit.data.findings.some((f) => f.ruleId === 'BRICK_BUNDLE_MISSING'));

    // Broken symlink bundle.seal.json must fail auditBrickLocks
    fs.symlinkSync(path.join(tmpDir, 'does-not-exist.json'), sealPath);
    const brokenLinkAudit = stack.brickExchange.auditBrickLocks({ targetRepoDir: goodRepo });
    assert.equal(brokenLinkAudit.data.clean, false);
    assert.ok(brokenLinkAudit.data.findings.some((f) => f.ruleId === 'BRICK_PATH_ESCAPE'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R02 [P0-1]: block-brace lexer handles case/default/label blocks and class extends ternary', async () => {
  const cases = [
    `export function f(x) { switch (x) { case 1: { 1; } /'/; return process.env; } }`,
    `export function f(x) { switch (x) { default: { 1; } /'/; return process.env; } }`,
    `export function f() { lbl: { 1; } /'/; return process.env; }`,
    `class A extends (true ? Object : Array) {} /'/; export const env = process.env;`,
    `export function f(x) { switch (x) { case true ? 1 : 2: { 1; } /'/; return process.env; } }`
  ];
  for (const src of cases) {
    const stripped = stripJsCommentsPreservingLiterals(src);
    const masked = maskStringAndTemplateBodies(stripped);
    assert.match(masked, /\bprocess\b/, `process must remain visible in: ${src}`);
    assert.equal(isWebStandardPureBrickSource(src), false, `Must reject impure code in: ${src}`);
  }

  const pureCase = `export function ok(x) { switch (x) { case 1: {} /process/.test(x); break; } return true; }`;
  assert.equal(/\bprocess\b/.test(maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(pureCase))), false);
  assert.equal(isWebStandardPureBrickSource(pureCase), true);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r02-lexer-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });
    // Verify transpileBrickSourceToCjs also keeps case/default/label/class-extends in sync
    const sealPure = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r02-switch-pure',
        exportName: 'runSwitch',
        inputSchema: { type: 'integer' },
        outputSchema: { type: 'boolean' }
      },
      source: `export function runSwitch(x) { if (x === null) throw new Error('bad'); switch (x) { case 1: {} /process/.test(String(x)); break; default: { 1; } /'/.test("'"); break; } return true; }`,
      positiveChecks: [{ name: 'ok', input: 1, expectedOutput: true }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealPure.ok, true, JSON.stringify(sealPure));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R02 [P0-2]: default HydraScope workspaces isolate mutable decisions across roots', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r02-hydra-iso-'));
  const dbPath = path.join(tmpDir, 'shared.db');
  const rootA = path.join(tmpDir, 'A', 'app');
  const rootB = path.join(tmpDir, 'B', 'app');
  fs.mkdirSync(rootA, { recursive: true });
  fs.mkdirSync(rootB, { recursive: true });
  const db = new DatabaseSync(dbPath);
  try {
    const engA = createHydraScopeEngine({ db, workspaceRoot: rootA });
    const engB = createHydraScopeEngine({ db, workspaceRoot: rootB });

    const decIdA = engA.getState().data.decisions.find((d) => d.isCurrent)?.id;
    assert.ok(decIdA);

    const supA = await engA.supersedeDecision({
      oldId: decIdA,
      newId: 'ADR-R02-A-ONLY',
      title: 'A-only mutation',
      content: 'Changed exclusively in workspace A.',
      effectiveAt: '2026-12-31'
    });
    assert.equal(supA.ok, true, JSON.stringify(supA));

    const bDecisions = engB.getState().data.decisions;
    assert.equal(bDecisions.some((d) => d.id.endsWith('ADR-R02-A-ONLY')), false);
    assert.equal(bDecisions.find((d) => d.id === decIdA)?.isCurrent, true);

    // Reopen fresh engine for B against same DB: must still be isolated
    const engBReopen = createHydraScopeEngine({ db, workspaceRoot: rootB });
    assert.equal(engBReopen.getState().data.decisions.some((d) => d.id.endsWith('ADR-R02-A-ONLY')), false);
    assert.equal(engBReopen.getState().data.decisions.find((d) => d.id === decIdA)?.isCurrent, true);

    // Reset A must not disturb B or overwrite A's isolation key
    const supB = await engB.supersedeDecision({
      oldId: decIdA,
      newId: 'ADR-R02-B-ONLY',
      title: 'B-only mutation',
      content: 'Changed exclusively in workspace B.',
      effectiveAt: '2026-12-31'
    });
    assert.equal(supB.ok, true, JSON.stringify(supB));

    const resetA = await engA.ingestDirectory('reset');
    assert.equal(resetA.ok, true, JSON.stringify(resetA));
    assert.equal(engA.getState().data.decisions.some((d) => d.id.endsWith('ADR-R02-A-ONLY')), false);
    assert.equal(engA.getState().data.decisions.some((d) => d.id.endsWith('ADR-R02-B-ONLY')), false);
    assert.equal(engB.getState().data.decisions.some((d) => d.id.endsWith('ADR-R02-B-ONLY')), true);
    const engBReopen2 = createHydraScopeEngine({ db, workspaceRoot: rootB });
    assert.equal(engBReopen2.getState().data.decisions.some((d) => d.id.endsWith('ADR-R02-B-ONLY')), true);
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R02 [P0-3]: inferred aliases never overwrite existing canonical financial keys', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r02-alias-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });
    const sealed = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'ledger-canon-brick',
        exportName: 'readAmount',
        inputSchema: { type: 'object' },
        outputSchema: { type: 'object' },
        ontology: {
          domain: 'fintech',
          consumes: ['ledger_event']
        }
      },
      source: `export function readAmount(input) { if (!input || typeof input !== 'object') throw new Error('bad'); return { gross: input.gross }; }`,
      positiveChecks: [{ name: 'ok', input: { gross: 100 }, expectedOutput: { gross: 100 } }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealed.ok, true, JSON.stringify(sealed));

    const objBind = await synthesizeHexagonalBinding({
      bundle: sealed.data.bundle,
      targetStack: 'node-esm',
      localSample: { gross: 100, amount: 42 }
    });
    assert.equal(objBind.ok, true);
    assert.equal(objBind.data.adaptedSample.gross, 100);
    assert.equal(objBind.data.adaptedSample.amount, undefined);

    const jsModPath = path.join(tmpDir, 'ledger-binding.mjs');
    fs.writeFileSync(jsModPath, objBind.data.adapterSource.replace(/import .*;\n/, 'const brickEntry = (x) => x;\n'), 'utf8');
    const jsMod = await import(`${pathToFileURL(jsModPath).href}?t=${Date.now()}`);
    assert.equal(jsMod.adaptInput({ gross: 100, amount: 42 }).gross, 100);
    assert.equal(jsMod.adaptInput({ amount: 42 }).gross, 42);

    // Matrix header case with inferred alias `amount -> gross` in both column orders
    const matBind = await synthesizeHexagonalBinding({
      bundle: sealed.data.bundle,
      targetStack: 'node-esm',
      localSample: [['gross', 'amount'], [100, 42]]
    });
    assert.equal(matBind.ok, true);
    assert.equal(matBind.data.adaptedSample.points[0].gross, 100);

    const matJsPath = path.join(tmpDir, 'ledger-mat.mjs');
    fs.writeFileSync(matJsPath, matBind.data.adapterSource.replace(/import .*;\n/, 'const brickEntry = (x) => x;\n'), 'utf8');
    const matJs = await import(`${pathToFileURL(matJsPath).href}?t=${Date.now()}`);
    assert.equal(matJs.adaptInput([['gross', 'amount'], [100, 42]]).points[0].gross, 100);
    assert.equal(matJs.adaptInput([['amount', 'gross'], [42, 100]]).points[0].gross, 100);

    // Python adapter parity
    const pyBind = await synthesizeHexagonalBinding({
      bundle: sealed.data.bundle,
      targetStack: 'python-fastapi',
      localSample: { gross: 100, amount: 42 }
    });
    assert.equal(pyBind.ok, true);
    const pyPath = path.join(tmpDir, 'ledger_adapter.py');
    fs.writeFileSync(pyPath, pyBind.data.adapterSource, 'utf8');
    const pyRun = spawnSync(
      'python3',
      [
        '-c',
        `import importlib.util, json; s = importlib.util.spec_from_file_location('a', ${JSON.stringify(pyPath)}); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps({"obj": m.adapt_input({"gross": 100, "amount": 42}), "onlyAlias": m.adapt_input({"amount": 42}), "mat": m.adapt_input([["amount", "gross"], [42, 100]])}))`
      ],
      { encoding: 'utf8' }
    );
    assert.equal(pyRun.status, 0, pyRun.stderr);
    const pyOut = JSON.parse(pyRun.stdout);
    assert.equal(pyOut.obj.gross, 100);
    assert.equal(pyOut.onlyAlias.gross, 42);
    assert.equal(pyOut.mat.points[0].gross, 100);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R02 [P0-4, P0-5, P1-6]: nested series item schema, undeclared seriesKey guard, no double header skip, and headerless record mapping', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r02-nested-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });
    const sealed = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'nested-strict-series',
        exportName: 'summarize',
        inputSchema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            points: {
              type: 'array',
              items: {
                type: 'object',
                additionalProperties: false,
                properties: {
                  recorded_at: { type: 'integer' },
                  reading: { type: 'number' }
                }
              }
            }
          }
        },
        outputSchema: { type: 'object' },
        bindingSchema: {
          type: 'object',
          properties: { skipHeaderRow: { type: 'boolean', default: false } }
        },
        ontology: {
          domain: 'telemetry',
          consumes: ['timeseries_window']
        }
      },
      source: `export function summarize(input, binding) { if (!input || !Array.isArray(input.points)) throw new Error('bad'); const rows = binding?.skipHeaderRow ? input.points.slice(1) : input.points; return { count: rows.length, first: rows[0] || null }; }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ recorded_at: 1, reading: 2.5 }] }, expectedOutput: { count: 1, first: { recorded_at: 1, reading: 2.5 } } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealed.ok, true, JSON.stringify(sealed));

    // P0-4 & P0-5: nested 2D matrix under `rows` (undeclared!) must map items using series schema, NOT re-add `rows`, and NOT set skipHeaderRow: true
    const matBind = await synthesizeHexagonalBinding({
      bundle: sealed.data.bundle,
      targetStack: 'node-esm',
      fieldMap: { ts: 'recorded_at', val: 'reading' },
      localSample: {
        rows: [
          ['ts', 'val', 'extra'],
          [1000, 12.5, 'drop'],
          [2000, 15.0, 'drop']
        ]
      }
    });
    assert.equal(matBind.ok, true);
    assert.equal(Object.hasOwn(matBind.data.adaptedSample, 'rows'), false, 'Undeclared seriesKey must not be re-added');
    assert.equal(matBind.data.binding.skipHeaderRow, false, 'Already-stripped nested 2D matrix header must not set skipHeaderRow: true');
    assert.equal(matBind.data.adaptedSample.points.length, 2, 'Must keep both data rows without double-skipping header');
    assert.equal(matBind.data.adaptedSample.points[0].recorded_at, 1000);
    assert.equal(matBind.data.adaptedSample.points[0].reading, 12.5);

    // Declared `points` 2D matrix header must also strip `extra` via points.items schema AND not set skipHeaderRow: true
    const pointsMatBind = await synthesizeHexagonalBinding({
      bundle: sealed.data.bundle,
      targetStack: 'node-esm',
      fieldMap: { ts: 'recorded_at', val: 'reading' },
      localSample: {
        points: [
          ['ts', 'val', 'extra'],
          [1000, 12.5, 'drop'],
          [2000, 15.0, 'drop']
        ]
      }
    });
    assert.equal(pointsMatBind.ok, true);
    assert.equal(pointsMatBind.data.binding.skipHeaderRow, false);
    assert.deepEqual(pointsMatBind.data.adaptedSample.points, [
      { recorded_at: 1000, reading: 12.5 },
      { recorded_at: 2000, reading: 15.0 }
    ]);

    // Strict item schema test under declared `points` with additionalProperties: false
    const strictBind = await synthesizeHexagonalBinding({
      bundle: sealed.data.bundle,
      targetStack: 'node-esm',
      fieldMap: { ts: 'recorded_at', val: 'reading' },
      localSample: {
        points: [
          { ts: 1000, val: 12.5, extra: 'drop' },
          { ts: 2000, val: 15.0, extra: 'drop' }
        ]
      }
    });
    assert.equal(strictBind.ok, true);
    assert.deepEqual(
      strictBind.data.adaptedSample.points,
      [
        { recorded_at: 1000, reading: 12.5 },
        { recorded_at: 2000, reading: 15.0 }
      ],
      'Headerless nested records must be adapted and filtered by points.items schema, not parent schema'
    );

    const jsPath = path.join(tmpDir, 'nested-binding.mjs');
    fs.writeFileSync(jsPath, strictBind.data.adapterSource.replace(/import .*;\n/, 'const brickEntry = (x) => x;\n'), 'utf8');
    const jsMod = await import(`${pathToFileURL(jsPath).href}?t=${Date.now()}`);
    const jsOut = jsMod.adaptInput({
      rows: [{ ts: 3000, val: 9.5, extra: 'drop' }]
    });
    assert.equal(Object.hasOwn(jsOut, 'rows'), false);
    assert.equal(jsOut.points[0].recorded_at, 3000);
    assert.equal(jsOut.points[0].reading, 9.5);
    const jsPtsOut = jsMod.adaptInput({
      points: [{ ts: 3000, val: 9.5, extra: 'drop' }]
    });
    assert.deepEqual(jsPtsOut.points, [{ recorded_at: 3000, reading: 9.5 }]);

    // Python adapter parity for P0-4 & P1-6
    const pyBind = await synthesizeHexagonalBinding({
      bundle: sealed.data.bundle,
      targetStack: 'python-fastapi',
      fieldMap: { ts: 'recorded_at', val: 'reading' },
      localSample: { points: [{ ts: 1000, val: 12.5, extra: 'drop' }] }
    });
    assert.equal(pyBind.ok, true);
    const pyPath = path.join(tmpDir, 'nested_adapter.py');
    fs.writeFileSync(pyPath, pyBind.data.adapterSource, 'utf8');
    const pyRun = spawnSync(
      'python3',
      [
        '-c',
        `import importlib.util, json; s = importlib.util.spec_from_file_location('n', ${JSON.stringify(pyPath)}); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps({"points": m.adapt_input({"points": [{"ts": 3000, "val": 9.5, "extra": "drop"}]}), "rows": m.adapt_input({"rows": [{"ts": 4000, "val": 7.5, "extra": "drop"}]})}))`
      ],
      { encoding: 'utf8' }
    );
    assert.equal(pyRun.status, 0, pyRun.stderr);
    const pyOut = JSON.parse(pyRun.stdout);
    assert.deepEqual(pyOut.points, { points: [{ recorded_at: 3000, reading: 9.5 }] });
    assert.equal(Object.hasOwn(pyOut.rows, 'rows'), false);
    assert.equal(pyOut.rows.points[0].recorded_at, 4000);
    assert.equal(pyOut.rows.points[0].reading, 7.5);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R02 [P1-7]: explicit TypeScript adoption and adapter generation share entry filename helper', async () => {
  assert.equal(resolveBrickEntryFileName(undefined), 'index.js');
  assert.equal(resolveBrickEntryFileName('typescript'), 'index.ts');
  assert.equal(resolveBrickEntryFileName('TS'), 'index.ts');
  assert.equal(resolveBrickEntryFileName('mts'), 'index.ts');
  assert.equal(resolveBrickEntryFileName('cts'), 'index.ts');
  assert.equal(resolveBrickEntryFileName('tsx'), 'index.tsx');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r02-ts-entry-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });
    for (const [lang, expectedFile] of [
      ['typescript', 'index.ts'],
      ['mts', 'index.ts'],
      ['cts', 'index.ts'],
      ['tsx', 'index.tsx']
    ]) {
      const sealed = await stack.brickExchange.sealBrick({
        orgId: 'org-alpha',
        authorId: 'alice',
        blueprint: {
          id: `r02-lang-${lang}`,
          language: lang,
          exportName: 'echo',
          inputSchema: { type: 'object' },
          outputSchema: { type: 'object' }
        },
        source: `export function echo(x: any) { if (!x || typeof x !== 'object') throw new Error('bad'); return x; }`,
        positiveChecks: [{ name: 'ok', input: { a: 1 }, expectedOutput: { a: 1 } }],
        faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
      });
      assert.equal(sealed.ok, true, JSON.stringify(sealed));
      const bind = await synthesizeHexagonalBinding({
        bundle: sealed.data.bundle,
        targetStack: 'typescript-node'
      });
      assert.equal(bind.ok, true, JSON.stringify(bind));
      assert.match(bind.data.adapterSource, new RegExp(`from "\\./${expectedFile.replace('.', '\\.')}"`));

      const adoptDir = path.join(tmpDir, `adopt-${lang}`);
      const adoptRes = await stack.brickExchange.adoptBrick({
        bundle: sealed.data.bundle,
        targetRepoDir: adoptDir,
        viewerOrgId: 'org-alpha',
        viewerId: 'alice',
        bindingSource: bind.data.adapterSource
      });
      assert.equal(adoptRes.ok, true, JSON.stringify(adoptRes));
      assert.ok(fs.existsSync(path.join(adoptDir, 'bricks', `r02-lang-${lang}`, expectedFile)));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R02 [P1-8]: multi-declarator extraction handles regex and TS generic initializers', () => {
  const reSrc = `re = /;/, ok = true;`;
  assert.deepEqual(extractExportedDeclaratorNames(reSrc, 0), ['re', 'ok']);

  const reClassSrc = `re = /[,;]/g, ok = true;`;
  assert.deepEqual(extractExportedDeclaratorNames(reClassSrc, 0), ['re', 'ok']);

  const genericSrc = `cache = new Map<string, number>(), size = cache.size;`;
  assert.deepEqual(extractExportedDeclaratorNames(genericSrc, 0), ['cache', 'size']);

  const nestedGenericSrc = `m = new Map<string, Map<string, number>>(), count = m.size;`;
  assert.deepEqual(extractExportedDeclaratorNames(nestedGenericSrc, 0), ['m', 'count']);

  const cmpSrc = `a = x < y, b = y > z;`;
  assert.deepEqual(extractExportedDeclaratorNames(cmpSrc, 0), ['a', 'b']);
});

test('Lens 4 R02 [P1-9]: semicolonless side-effect import does not merge with following import statement', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r02-imports-'));
  try {
    const repoDir = path.join(tmpDir, 'repo');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'init.js'), `export const initialized = true;\n`, 'utf8');
    fs.writeFileSync(path.join(repoDir, 'modA.js'), `export const a = 1;\nexport const b = 2;\n`, 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'consumer.js'),
      `import './init.js'\nimport { a, b } from './modA.js'\nexport const sum = a + b;\n`,
      'utf8'
    );

    const compiled = compileDirectoryToHydraGraph(repoDir);
    assert.equal(compiled.ok, true);
    const consumerEdges = compiled.data.edges.filter(
      (e) => e.type === 'IMPORTS' && e.from.includes('consumer.js')
    );
    assert.ok(
      consumerEdges.some((e) => e.to.includes('init.js')),
      `Expected edge to init.js, got ${JSON.stringify(consumerEdges)}`
    );
    assert.ok(
      consumerEdges.some((e) => e.to.includes('modA.js')),
      `Expected edge to modA.js, got ${JSON.stringify(consumerEdges)}`
    );

    // Brick-exchange blast radius must NOT fabricate a missing default import from modA.js
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });
    const verifyRes = await stack.brickExchange.verifyBlastRadius({
      repoDir,
      candidateEdits: { 'modA.js': `export const a = 10;\nexport const b = 20;\n` }
    });
    assert.equal(verifyRes.ok, true, `Unexpected blast radius error: ${JSON.stringify(verifyRes)}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

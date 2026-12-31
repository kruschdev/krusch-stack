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
  isJsLineTerminator,
  stripJsCommentsPreservingLiterals,
  maskStringAndTemplateBodies,
  scanWebStandardPurity,
  isWebStandardPureBrickSource,
  extractStaticFromClauses,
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
    assert.deepEqual(
      matBind.data.adaptedSample,
      {
        points: [
          { recorded_at: 1000, reading: 12.5 },
          { recorded_at: 2000, reading: 15.0 }
        ]
      },
      'Promoted rows must strip extra via points.items.additionalProperties: false and keep both rows'
    );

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
      rows: [{ ts: 3000, val: 9.5, extra: 'drop', rogue: true }]
    });
    assert.deepEqual(jsOut, { points: [{ recorded_at: 3000, reading: 9.5 }] });
    const jsPtsOut = jsMod.adaptInput({
      points: [{ ts: 3000, val: 9.5, extra: 'drop' }]
    });
    assert.deepEqual(jsPtsOut, { points: [{ recorded_at: 3000, reading: 9.5 }] });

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
    assert.deepEqual(pyOut.rows, { points: [{ recorded_at: 4000, reading: 7.5 }] });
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

test('Lens 4 R03 [Items 1-2]: class extends headers and nested callback blocks stay in sync across all 3 lexers', async () => {
  const impureClassHeaders = [
    `class A extends mod.Base {} /'/; export const env = process.env;`,
    `class A extends mixin({ a: 1 }) {} /'/; export const env = process.env;`,
    `class A extends bases[0] {} /'/; export const env = process.env;`,
    `class A extends getBase(1) {} /'/; export const env = process.env;`,
    `class A extends (x?.y || Object) {} /'/; export const env = process.env;`,
    `class A extends getBase(\`a\`) {} /'/; export const env = process.env;`,
    `class A extends getBase(/a/) {} /'/; export const env = process.env;`,
    `class A extends (true ? class {} : Object) {} /'/; export const env = process.env;`,
    `class A extends (x.active ? Array : Object) {} /'/; export const env = process.env;`
  ];
  for (const src of impureClassHeaders) {
    const masked = maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(src));
    assert.match(masked, /\bprocess\b/, `process must stay visible in: ${src}`);
    assert.equal(isWebStandardPureBrickSource(src), false, `Must reject impure code in: ${src}`);
  }

  const pureClassHeaders = [
    `export function ok(mod) { class A extends mod.Base {} /process/.test("x"); return A; }`,
    `export function ok(bases) { class A extends bases[0] {} /process/.test("x"); return A; }`,
    `export function ok(x) { class A extends (x?.y || Object) {} /process/.test("x"); return A; }`,
    `export function ok(x) { class A extends (true ? class {} : Object) {} /process/.test("x"); return A; }`
  ];
  for (const src of pureClassHeaders) {
    const masked = maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(src));
    assert.equal(/\bprocess\b/.test(masked), false, `Regex /process/ must be masked in: ${src}`);
    assert.equal(isWebStandardPureBrickSource(src), true, `Must accept pure code in: ${src}`);
  }

  // Item 2: Nested callback switch/case/default/label blocks
  const nestedCallbackPure = `function f(x){[x].map(y=>{switch(y){case 1:{} /'/.test(y);break;}});} export const ok=true;`;
  const maskedCallback = maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(nestedCallbackPure));
  assert.match(maskedCallback, /\bexport const ok=true/, 'Trailing export must remain unswallowed');
  assert.equal(isWebStandardPureBrickSource(nestedCallbackPure), true);

  const nestedCallbackImpure = `function f(x){[x].map(y=>{switch(y){case 1:{} /'/.test(y);break;}});} export const env=process.env;`;
  assert.equal(isWebStandardPureBrickSource(nestedCallbackImpure), false);

  const nestedLabelImpure = `const f=x=>[x].map(y=>{lbl:{1;} /'/.test(y);return process.env;}); export const run=f;`;
  assert.equal(isWebStandardPureBrickSource(nestedLabelImpure), false);

  // Verify transpileBrickSourceToCjs (via sealBrick) keeps all of these in sync
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r03-lexer-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });
    const sealCallback = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r03-callback-class-pure',
        exportName: 'runAll',
        inputSchema: { type: 'integer' },
        outputSchema: { type: 'boolean' }
      },
      source: `export function runAll(x) {
        if (x === null) throw new Error('bad');
        const holder = { Base: class {}, active: true };
        class A extends holder.Base {} /'/.test("'");
        class B extends (holder.active ? class {} : Object) {} /process/.test("'");
        [x].map(y => { switch (y) { case 1: {} /'/.test(String(y)); break; } return Boolean(A && B); });
        return true;
      }`,
      positiveChecks: [{ name: 'ok', input: 1, expectedOutput: true }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealCallback.ok, true, JSON.stringify(sealCallback));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R03 [Items 3-4]: skipInitializer regex after control headers and TS generic arrows/type args', () => {
  const ctrlRegexSrc = `fn=x=>{if(x) /[{]/.test(x);}, ok=true;`;
  assert.deepEqual(extractExportedDeclaratorNames(ctrlRegexSrc, 0), ['fn', 'ok']);

  const recordFnTypeSrc = `r = new Map<string, () => void>(), ok = true;`;
  assert.deepEqual(extractExportedDeclaratorNames(recordFnTypeSrc, 0), ['r', 'ok']);

  const recTypeAnnotSrc = `cfg: Record<string, () => boolean> = {}, ok = true;`;
  assert.deepEqual(extractExportedDeclaratorNames(recTypeAnnotSrc, 0), ['cfg', 'ok']);

  const genericArrowSrc = `pick=<T,U>(a:T,b:U)=>b, size=1;`;
  assert.deepEqual(extractExportedDeclaratorNames(genericArrowSrc, 0), ['pick', 'size']);

  const genericArrowNestedSrc = `pick=<T extends Record<string, () => boolean>, U>(a:T,b:U)=>b, size=1;`;
  assert.deepEqual(extractExportedDeclaratorNames(genericArrowNestedSrc, 0), ['pick', 'size']);

  const genericArrowRegexSrc = `pick=<T,U>(a:T,b:U)=>{if(a) /[{]/.test(String(a)); return b;}, size=1;`;
  assert.deepEqual(extractExportedDeclaratorNames(genericArrowRegexSrc, 0), ['pick', 'size']);
});

test('Lens 4 R03 [Item 5]: named imports with $import or export-as aliases work in brick-exchange and hydrascope', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r03-import-aliases-'));
  try {
    const repoDir = path.join(tmpDir, 'repo');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'mod.js'),
      `export const a = 1;\nexport const b = 2;\nconst expVal = 3;\nexport { expVal as export };\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'consumer.js'),
      `import {a, b as $import} from './mod.js';\nimport { export as save, a as a2 } from './mod.js';\nexport const out = a + $import + save + a2;\n`,
      'utf8'
    );

    const compiled = compileDirectoryToHydraGraph(repoDir);
    assert.equal(compiled.ok, true);
    const hydraEdge = compiled.data.edges.find(
      (e) => e.type === 'IMPORTS' && e.from === 'file:consumer.js' && e.to === 'file:mod.js'
    );
    assert.ok(hydraEdge, `HydraScope must capture IMPORTS edge for $import/export-as specifiers: ${JSON.stringify(compiled.data.edges)}`);

    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });
    const blast = stack.brickExchange.analyzeBlastRadius({
      repoDir,
      changedFiles: ['mod.js']
    });
    assert.equal(blast.ok, true);
    assert.deepEqual(blast.data.hop1Dependents, ['consumer.js']);

    const verifyOk = await stack.brickExchange.verifyBlastRadius({
      repoDir,
      candidateEdits: {
        'mod.js': `export const a = 10;\nexport const b = 20;\nconst expVal = 30;\nexport { expVal as export };\n`
      }
    });
    assert.equal(verifyOk.ok, true, JSON.stringify(verifyOk));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R03 [Item 6]: legacy shared fintech-core root pointers migrate to isolated root-qualified workspaces', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r03-hydra-migrate-'));
  const dbPath = path.join(tmpDir, 'legacy.db');
  const rootA = path.join(tmpDir, 'root-a', 'app');
  const rootB = path.join(tmpDir, 'root-b', 'app');
  fs.mkdirSync(rootA, { recursive: true });
  fs.mkdirSync(rootB, { recursive: true });

  const db = new DatabaseSync(dbPath);
  try {
    // Seed a modern DB via rootA, then rewrite both A and B pointers/rows to emulate pre-R02 legacy 'fintech-core'
    const seed = createHydraScopeEngine({ db, workspaceRoot: rootA });
    const decId = seed.getState().data.decisions.find((d) => d.isCurrent)?.id;
    assert.ok(decId);
    const seedWsRow = db.prepare(`SELECT workspace_name FROM hydrascope_nodes WHERE kind = 'workspace_meta' LIMIT 1`).get();
    const seedWs = seedWsRow?.workspace_name;
    assert.match(seedWs, /^fintech-core#[0-9a-f]{10}$/);

    // Copy scoped rows into unscoped 'fintech-core' and rewrite pointers to emulate legacy DB created at 3b7a9f2
    const rows = db.prepare(`SELECT * FROM hydrascope_nodes WHERE workspace_name = ? AND kind != 'workspace_meta'`).all(seedWs);
    const edges = db.prepare(`SELECT * FROM hydrascope_edges WHERE workspace_name = ?`).all(seedWs);
    db.exec(`DELETE FROM hydrascope_nodes; DELETE FROM hydrascope_edges;`);
    const insNode = db.prepare(`
      INSERT INTO hydrascope_nodes (
        node_key, workspace_name, node_id, surrogate_id, kind, title,
        file_path, content, tokens, valid_from, retired_at, is_current,
        superseded_by, metadata_json, embedding, updated_at_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const insEdge = db.prepare(`
      INSERT INTO hydrascope_edges (
        edge_key, workspace_name, from_id, to_id, edge_type, weight,
        valid_from, metadata_json, created_at_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const r of rows) {
      insNode.run(
        `fintech-core::${r.node_id}`,
        'fintech-core',
        r.node_id,
        r.surrogate_id,
        r.kind,
        r.title,
        r.file_path,
        r.content,
        r.tokens,
        r.valid_from,
        r.retired_at,
        r.is_current,
        r.superseded_by,
        r.metadata_json,
        r.embedding,
        r.updated_at_ms
      );
    }
    for (const e of edges) {
      insEdge.run(
        `fintech-core::${e.from_id}|${e.edge_type}|${e.to_id}`,
        'fintech-core',
        e.from_id,
        e.to_id,
        e.edge_type,
        e.weight,
        e.valid_from,
        e.metadata_json,
        e.created_at_ms
      );
    }
    const { createHash } = await import('node:crypto');
    for (const root of [rootA, rootB]) {
      const digest = createHash('sha256').update(path.resolve(root), 'utf8').digest('hex');
      insNode.run(
        `__root_ptr__::${digest}`,
        'fintech-core',
        '__workspace_meta__',
        '0',
        'workspace_meta',
        'Workspace Active Pointer',
        '',
        '',
        0,
        '2025-01-01',
        null,
        0,
        null,
        JSON.stringify({ activeWorkspace: 'fintech-core', displayWorkspace: 'fintech-core', emptyIngested: false }),
        null,
        Date.now()
      );
    }

    // Reopen both roots -> each must migrate to its own scoped workspaceName
    const engA = createHydraScopeEngine({ db, workspaceRoot: rootA });
    const engB = createHydraScopeEngine({ db, workspaceRoot: rootB });
    const ptrDigest = (root) => createHash('sha256').update(path.resolve(root), 'utf8').digest('hex');
    const wsA = db.prepare(`SELECT workspace_name FROM hydrascope_nodes WHERE node_key = ?`).get(`__root_ptr__::${ptrDigest(rootA)}`)?.workspace_name;
    const wsB = db.prepare(`SELECT workspace_name FROM hydrascope_nodes WHERE node_key = ?`).get(`__root_ptr__::${ptrDigest(rootB)}`)?.workspace_name;
    assert.match(wsA, /^fintech-core#[0-9a-f]{10}$/);
    assert.match(wsB, /^fintech-core#[0-9a-f]{10}$/);
    assert.notEqual(wsA, wsB);

    const supA = await engA.supersedeDecision({
      oldId: decId,
      newId: 'ADR-R03-LEGACY-A',
      title: 'A migrated mutation',
      content: 'Must not leak into B.',
      effectiveAt: '2026-12-31'
    });
    assert.equal(supA.ok, true, JSON.stringify(supA));

    assert.equal(engB.getState().data.decisions.some((d) => d.id.endsWith('ADR-R03-LEGACY-A')), false);
    const engBReopen = createHydraScopeEngine({ db, workspaceRoot: rootB });
    assert.equal(engBReopen.getState().data.decisions.some((d) => d.id.endsWith('ADR-R03-LEGACY-A')), false);
    assert.equal(engBReopen.getState().data.decisions.find((d) => d.id === decId)?.isCurrent, true);
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R03 [Items 7-13]: discarded header, skipHeaderRow default, per-series fieldMaps, missing matrix cells, strict aliases & empty strict schema', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r03-ont-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });

    // Items 7 & 8: bindingSchema skipHeaderRow.default = true + discarded undeclared rows header
    const hdrSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r03-header-defaults',
        exportName: 'countPts',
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
          properties: { skipHeaderRow: { type: 'boolean', default: true } }
        },
        ontology: { domain: 'telemetry', consumes: ['timeseries_window'] }
      },
      source: `export function countPts(input, binding) {
        if (!input || !Array.isArray(input.points)) throw new Error('bad');
        const rows = binding?.skipHeaderRow ? input.points.slice(1) : input.points;
        return { count: rows.length };
      }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ recorded_at: 1, reading: 2 }] }, expectedOutput: { count: 1 } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(hdrSeal.ok, true, JSON.stringify(hdrSeal));

    // Item 7: discarded undeclared `rows` containing an object units header must NOT set skipHeaderRow: true
    const hdrFalseDefaultSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r03-header-discarded',
        exportName: 'countPts',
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
        ontology: { domain: 'telemetry', consumes: ['timeseries_window'] }
      },
      source: `export function countPts(input, binding) {
        if (!input || !Array.isArray(input.points)) throw new Error('bad');
        const rows = binding?.skipHeaderRow ? input.points.slice(1) : input.points;
        return { count: rows.length };
      }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ recorded_at: 1, reading: 2 }] }, expectedOutput: { count: 1 } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(hdrFalseDefaultSeal.ok, true, JSON.stringify(hdrFalseDefaultSeal));

    const discardedRes = await synthesizeHexagonalBinding({
      bundle: hdrFalseDefaultSeal.data.bundle,
      targetStack: 'node-esm',
      bindingOverrides: {},
      localSample: {
        points: [
          { recorded_at: 1000, reading: 10 },
          { recorded_at: 2000, reading: 20 }
        ],
        rows: [
          { recorded_at: 'ms', reading: 'm/s' },
          { recorded_at: 3000, reading: 30 }
        ]
      },
      tryBrickFn: (opts) => stack.brickExchange.tryBrick(opts)
    });
    assert.equal(discardedRes.ok, true);
    assert.equal(discardedRes.data.hasHeaderRow, false);
    assert.equal(discardedRes.data.binding.skipHeaderRow, false);
    assert.deepEqual(discardedRes.data.sandboxVerification.output, { count: 2 });
    assert.deepEqual(discardedRes.data.adaptedSample, {
      points: [
        { recorded_at: 1000, reading: 10 },
        { recorded_at: 2000, reading: 20 }
      ]
    });

    // Item 8: already-stripped matrix header MUST override bindingSchema default skipHeaderRow: true -> false
    const matDefaultRes = await synthesizeHexagonalBinding({
      bundle: hdrSeal.data.bundle,
      targetStack: 'node-esm',
      fieldMap: { ts: 'recorded_at', val: 'reading' },
      localSample: {
        points: [
          ['ts', 'val', 'extra'],
          [1000, 12.5, 'drop'],
          [2000, 15.0, 'drop']
        ]
      },
      tryBrickFn: (opts) => stack.brickExchange.tryBrick(opts)
    });
    assert.equal(matDefaultRes.ok, true);
    assert.equal(matDefaultRes.data.binding.skipHeaderRow, false);
    assert.deepEqual(matDefaultRes.data.sandboxVerification.output, { count: 2 });

    // Item 9: sibling series with separate fieldMaps (points maps amount->gross; samples keeps canonical amount)
    const siblingSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r03-sibling-series',
        exportName: 'runSibling',
        inputSchema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            points: {
              type: 'array',
              items: {
                type: 'object',
                additionalProperties: false,
                properties: { gross: { type: 'number' } }
              }
            },
            samples: {
              type: 'array',
              items: {
                type: 'object',
                additionalProperties: false,
                properties: { amount: { type: 'number' } }
              }
            }
          }
        },
        outputSchema: { type: 'object' },
        ontology: { domain: 'fintech', consumesPorts: ['ledger_event'] }
      },
      source: `export function runSibling(x) { if (!x) throw new Error('bad'); return { p: x.points[0]?.gross, s: x.samples[0]?.amount }; }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ gross: 10 }], samples: [{ amount: 99 }] }, expectedOutput: { p: 10, s: 99 } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(siblingSeal.ok, true, JSON.stringify(siblingSeal));

    const sibJs = await synthesizeHexagonalBinding({
      bundle: siblingSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: { points: [{ amount: 10 }], samples: [{ amount: 99 }] }
    });
    assert.equal(sibJs.ok, true);
    assert.deepEqual(sibJs.data.adaptedSample, { points: [{ gross: 10 }], samples: [{ amount: 99 }] });

    const sibJsPath = path.join(tmpDir, 'sib.mjs');
    fs.writeFileSync(sibJsPath, sibJs.data.adapterSource.replace(/import .*;\n/, 'const brickEntry = (x) => x;\n'), 'utf8');
    const sibMod = await import(`${pathToFileURL(sibJsPath).href}?t=${Date.now()}`);
    assert.deepEqual(sibMod.adaptInput({ points: [{ amount: 10 }], samples: [{ amount: 99 }] }), {
      points: [{ gross: 10 }],
      samples: [{ amount: 99 }]
    });

    const sibPy = await synthesizeHexagonalBinding({
      bundle: siblingSeal.data.bundle,
      targetStack: 'python-fastapi',
      localSample: { points: [{ amount: 10 }], samples: [{ amount: 99 }] }
    });
    assert.equal(sibPy.ok, true);
    const sibPyPath = path.join(tmpDir, 'sib.py');
    fs.writeFileSync(sibPyPath, sibPy.data.adapterSource, 'utf8');
    const sibPyRun = spawnSync(
      'python3',
      ['-c', `import importlib.util, json; s = importlib.util.spec_from_file_location('s', ${JSON.stringify(sibPyPath)}); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps(m.adapt_input({"points": [{"amount": 10}], "samples": [{"amount": 99}]})))`],
      { encoding: 'utf8' }
    );
    assert.equal(sibPyRun.status, 0, sibPyRun.stderr);
    assert.deepEqual(JSON.parse(sibPyRun.stdout), { points: [{ gross: 10 }], samples: [{ amount: 99 }] });

    // Item 10: missing trailing canonical cell [['amount', 'gross'], [42]] must NOT suppress populated alias
    const missCellSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r03-missing-cell',
        exportName: 'readGross',
        inputSchema: { type: 'object' },
        outputSchema: { type: 'object' },
        ontology: { domain: 'fintech', consumesPorts: ['ledger_event'] }
      },
      source: `export function readGross(x) { if (!x) throw new Error('bad'); return { gross: x.points[0].gross }; }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ gross: 42 }] }, expectedOutput: { gross: 42 } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(missCellSeal.ok, true, JSON.stringify(missCellSeal));

    const missJs = await synthesizeHexagonalBinding({
      bundle: missCellSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: [['amount', 'gross'], [42]]
    });
    assert.equal(missJs.ok, true);
    assert.deepEqual(missJs.data.adaptedSample, { points: [{ gross: 42 }] });

    const missJsPath = path.join(tmpDir, 'miss.mjs');
    fs.writeFileSync(missJsPath, missJs.data.adapterSource.replace(/import .*;\n/, 'const brickEntry = (x) => x;\n'), 'utf8');
    const missMod = await import(`${pathToFileURL(missJsPath).href}?t=${Date.now()}`);
    assert.deepEqual(missMod.adaptInput([['amount', 'gross'], [42]]), { points: [{ gross: 42 }] });

    const missPy = await synthesizeHexagonalBinding({
      bundle: missCellSeal.data.bundle,
      targetStack: 'python-fastapi',
      localSample: [['amount', 'gross'], [42]]
    });
    const missPyPath = path.join(tmpDir, 'miss.py');
    fs.writeFileSync(missPyPath, missPy.data.adapterSource, 'utf8');
    const missPyRun = spawnSync(
      'python3',
      ['-c', `import importlib.util, json; s = importlib.util.spec_from_file_location('m', ${JSON.stringify(missPyPath)}); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps(m.adapt_input([["amount", "gross"], [42]])))`],
      { encoding: 'utf8' }
    );
    assert.equal(missPyRun.status, 0, missPyRun.stderr);
    assert.deepEqual(JSON.parse(missPyRun.stdout), { points: [{ gross: 42 }] });

    // Item 12: alias targeting undeclared destination must be dropped under additionalProperties: false
    const strictAliasRes = await synthesizeHexagonalBinding({
      bundle: hdrSeal.data.bundle,
      targetStack: 'node-esm',
      fieldMap: { secret_alias: 'rogue_dest', ts: 'recorded_at', val: 'reading' },
      localSample: { points: [{ ts: 1, val: 2, secret_alias: 999 }] }
    });
    assert.equal(strictAliasRes.ok, true);
    assert.deepEqual(strictAliasRes.data.adaptedSample, { points: [{ recorded_at: 1, reading: 2 }] });

    const strictAliasJsPath = path.join(tmpDir, 'strict-alias.mjs');
    fs.writeFileSync(strictAliasJsPath, strictAliasRes.data.adapterSource.replace(/import .*;\n/, 'const brickEntry = (x) => x;\n'), 'utf8');
    const strictAliasMod = await import(`${pathToFileURL(strictAliasJsPath).href}?t=${Date.now()}`);
    assert.deepEqual(strictAliasMod.adaptInput({ points: [{ ts: 1, val: 2, secret_alias: 999 }] }), {
      points: [{ recorded_at: 1, reading: 2 }]
    });

    const strictAliasPy = await synthesizeHexagonalBinding({
      bundle: hdrSeal.data.bundle,
      targetStack: 'python-fastapi',
      fieldMap: { secret_alias: 'rogue_dest', ts: 'recorded_at', val: 'reading' },
      localSample: { points: [{ ts: 1, val: 2, secret_alias: 999 }] }
    });
    const strictAliasPyPath = path.join(tmpDir, 'strict_alias.py');
    fs.writeFileSync(strictAliasPyPath, strictAliasPy.data.adapterSource, 'utf8');
    const strictAliasPyRun = spawnSync(
      'python3',
      ['-c', `import importlib.util, json; s = importlib.util.spec_from_file_location('a', ${JSON.stringify(strictAliasPyPath)}); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps(m.adapt_input({"points": [{"ts": 1, "val": 2, "secret_alias": 999}]})))`],
      { encoding: 'utf8' }
    );
    assert.equal(strictAliasPyRun.status, 0, strictAliasPyRun.stderr);
    assert.deepEqual(JSON.parse(strictAliasPyRun.stdout), { points: [{ recorded_at: 1, reading: 2 }] });

    // Item 13: empty strict schema (properties: {}, additionalProperties: false) returns {}
    const emptyStrictSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r03-empty-strict',
        exportName: 'acceptEmpty',
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
        outputSchema: { type: 'boolean' }
      },
      source: `export function acceptEmpty(x) { if (!x || typeof x !== 'object') throw new Error('bad'); return Object.keys(x).length === 0; }`,
      positiveChecks: [{ name: 'ok', input: {}, expectedOutput: true }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(emptyStrictSeal.ok, true, JSON.stringify(emptyStrictSeal));

    const emptyJs = await synthesizeHexagonalBinding({
      bundle: emptyStrictSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: { rows: [{ ts: 1, val: 2 }] },
      tryBrickFn: (opts) => stack.brickExchange.tryBrick(opts)
    });
    assert.equal(emptyJs.ok, true);
    assert.deepEqual(emptyJs.data.adaptedSample, {});
    assert.equal(emptyJs.data.sandboxVerification.output, true);

    const emptyJsPath = path.join(tmpDir, 'empty-strict.mjs');
    fs.writeFileSync(emptyJsPath, emptyJs.data.adapterSource.replace(/import .*;\n/, 'const brickEntry = (x) => x;\n'), 'utf8');
    const emptyMod = await import(`${pathToFileURL(emptyJsPath).href}?t=${Date.now()}`);
    assert.deepEqual(emptyMod.adaptInput({ rows: [{ ts: 1, val: 2 }] }), {});

    const emptyPy = await synthesizeHexagonalBinding({
      bundle: emptyStrictSeal.data.bundle,
      targetStack: 'python-fastapi',
      localSample: { rows: [{ ts: 1, val: 2 }] }
    });
    const emptyPyPath = path.join(tmpDir, 'empty_strict.py');
    fs.writeFileSync(emptyPyPath, emptyPy.data.adapterSource, 'utf8');
    const emptyPyRun = spawnSync(
      'python3',
      ['-c', `import importlib.util, json; s = importlib.util.spec_from_file_location('e', ${JSON.stringify(emptyPyPath)}); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps(m.adapt_input({"rows": [{"ts": 1, "val": 2}]})))`],
      { encoding: 'utf8' }
    );
    assert.equal(emptyPyRun.status, 0, emptyPyRun.stderr);
    assert.deepEqual(JSON.parse(emptyPyRun.stdout), {});
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R04 [Items 1-4]: trailing series promotion guard, canonical matrix cell preservation, top-level array promotion, and open/aliased points.items enforcement', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r04-ont-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });

    const loadJsAdapter = async (source, name) => {
      const p = path.join(tmpDir, `${name}.mjs`);
      fs.writeFileSync(p, source.replace(/import .*;\n/, 'const brickEntry = (x) => x;\n'), 'utf8');
      return import(`${pathToFileURL(p).href}?t=${Date.now()}-${Math.random()}`);
    };
    const runPyAdapter = (source, name, expr) => {
      const p = path.join(tmpDir, `${name}.py`);
      fs.writeFileSync(p, source, 'utf8');
      const res = spawnSync(
        'python3',
        [
          '-c',
          `import importlib.util, json; s = importlib.util.spec_from_file_location('m', ${JSON.stringify(p)}); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps(${expr}))`
        ],
        { encoding: 'utf8' }
      );
      assert.equal(res.status, 0, res.stderr);
      return JSON.parse(res.stdout);
    };

    // Item 1: discarded trailing `rows` after promoted `samples` MUST NOT overwrite seriesFieldMaps.points
    const strictTsPtsSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r04-strict-ts-points',
        exportName: 'readPoints',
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
                  ts: { type: 'integer' },
                  val: { type: 'number' }
                }
              }
            }
          }
        },
        outputSchema: { type: 'object' },
        ontology: { domain: 'telemetry', consumesPorts: ['timeseries_window'] }
      },
      source: `export function readPoints(x) { if (!x || !Array.isArray(x.points)) throw new Error('bad'); return { n: x.points.length, first: x.points[0] }; }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ ts: 1, val: 2 }] }, expectedOutput: { n: 1, first: { ts: 1, val: 2 } } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(strictTsPtsSeal.ok, true, JSON.stringify(strictTsPtsSeal));

    const item1Sample = {
      samples: [{ recorded_at: 100, reading: 1.5, extra: 'drop' }],
      rows: [{ timestamp: 999, value: 9.9, extra: 'discarded' }]
    };
    const item1Js = await synthesizeHexagonalBinding({
      bundle: strictTsPtsSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: item1Sample
    });
    assert.equal(item1Js.ok, true);
    assert.deepEqual(item1Js.data.adaptedSample, { points: [{ ts: 100, val: 1.5 }] });
    assert.match(item1Js.data.adapterSource, /"recorded_at":\s*"ts"/);
    assert.doesNotMatch(item1Js.data.adapterSource, /"timestamp":\s*"ts"/);
    const item1Mod = await loadJsAdapter(item1Js.data.adapterSource, 'r04-item1');
    assert.deepEqual(item1Mod.adaptInput(item1Sample), { points: [{ ts: 100, val: 1.5 }] });
    assert.deepEqual(
      item1Mod.adaptInput({ samples: [{ recorded_at: 200, reading: 2.5, extra: 'x' }] }),
      { points: [{ ts: 200, val: 2.5 }] }
    );
    const item1Py = await synthesizeHexagonalBinding({
      bundle: strictTsPtsSeal.data.bundle,
      targetStack: 'python-fastapi',
      localSample: item1Sample
    });
    assert.deepEqual(
      runPyAdapter(item1Py.data.adapterSource, 'r04_item1', `m.adapt_input(${JSON.stringify(item1Sample)})`),
      { points: [{ ts: 100, val: 1.5 }] }
    );

    const strictPtsSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r04-strict-points',
        exportName: 'readPoints',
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
        ontology: { domain: 'telemetry', consumesPorts: ['timeseries_window'] }
      },
      source: `export function readPoints(x) { if (!x || !Array.isArray(x.points)) throw new Error('bad'); return { n: x.points.length, first: x.points[0] }; }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ recorded_at: 1, reading: 2 }] }, expectedOutput: { n: 1, first: { recorded_at: 1, reading: 2 } } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(strictPtsSeal.ok, true, JSON.stringify(strictPtsSeal));

    // Item 2: explicit alias { amount: 'gross' } MUST NOT erase declared canonical sibling column `amount`
    const siblingMatrixSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r04-matrix-canon',
        exportName: 'readBoth',
        inputSchema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            points: {
              type: 'array',
              items: {
                type: 'object',
                additionalProperties: false,
                properties: { gross: { type: 'number' } }
              }
            },
            samples: {
              type: 'array',
              items: {
                type: 'object',
                additionalProperties: false,
                properties: { amount: { type: 'number' } }
              }
            }
          }
        },
        outputSchema: { type: 'object' },
        ontology: { domain: 'fintech', consumesPorts: ['ledger_event'] }
      },
      source: `export function readBoth(x) { if (!x) throw new Error('bad'); return { p: x.points[0].gross, s: x.samples[0].amount }; }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ gross: 10 }], samples: [{ amount: 42 }] }, expectedOutput: { p: 10, s: 42 } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(siblingMatrixSeal.ok, true, JSON.stringify(siblingMatrixSeal));

    const item2Sample = {
      points: [['amount'], [10]],
      samples: [['amount'], [42]]
    };
    const item2Js = await synthesizeHexagonalBinding({
      bundle: siblingMatrixSeal.data.bundle,
      targetStack: 'node-esm',
      fieldMap: { amount: 'gross' },
      localSample: item2Sample
    });
    assert.equal(item2Js.ok, true);
    assert.deepEqual(item2Js.data.adaptedSample, {
      points: [{ gross: 10 }],
      samples: [{ amount: 42 }]
    });
    const item2Mod = await loadJsAdapter(item2Js.data.adapterSource, 'r04-item2');
    assert.deepEqual(item2Mod.adaptInput(item2Sample), {
      points: [{ gross: 10 }],
      samples: [{ amount: 42 }]
    });
    const item2Py = await synthesizeHexagonalBinding({
      bundle: siblingMatrixSeal.data.bundle,
      targetStack: 'python-fastapi',
      fieldMap: { amount: 'gross' },
      localSample: item2Sample
    });
    assert.deepEqual(
      runPyAdapter(item2Py.data.adapterSource, 'r04_item2', `m.adapt_input(${JSON.stringify(item2Sample)})`),
      { points: [{ gross: 10 }], samples: [{ amount: 42 }] }
    );

    // Item 3: top-level array promotion uses points.items schema (and empty strict root returns {})
    const topArrMat = [['gross', 'extra'], [42, 'drop']];
    const topArrObj = [{ gross: 42, extra: 'drop' }];
    const item3MatJs = await synthesizeHexagonalBinding({
      bundle: siblingMatrixSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: topArrMat
    });
    assert.equal(item3MatJs.ok, true);
    assert.deepEqual(item3MatJs.data.adaptedSample, { points: [{ gross: 42 }] });
    const item3MatMod = await loadJsAdapter(item3MatJs.data.adapterSource, 'r04-item3-mat');
    assert.deepEqual(item3MatMod.adaptInput(topArrMat), { points: [{ gross: 42 }] });
    assert.deepEqual(item3MatMod.adaptInput(topArrObj), { points: [{ gross: 42 }] });
    const item3MatPy = await synthesizeHexagonalBinding({
      bundle: siblingMatrixSeal.data.bundle,
      targetStack: 'python-fastapi',
      localSample: topArrMat
    });
    assert.deepEqual(
      runPyAdapter(item3MatPy.data.adapterSource, 'r04_item3_mat', `{"mat": m.adapt_input(${JSON.stringify(topArrMat)}), "obj": m.adapt_input(${JSON.stringify(topArrObj)})}`),
      { mat: { points: [{ gross: 42 }] }, obj: { points: [{ gross: 42 }] } }
    );

    const item3ObjJs = await synthesizeHexagonalBinding({
      bundle: siblingMatrixSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: topArrObj
    });
    assert.deepEqual(item3ObjJs.data.adaptedSample, { points: [{ gross: 42 }] });

    const emptyStrictSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r04-empty-strict-root',
        exportName: 'acceptEmpty',
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
        outputSchema: { type: 'boolean' }
      },
      source: `export function acceptEmpty(x) { if (!x || typeof x !== 'object') throw new Error('bad'); return Object.keys(x).length === 0; }`,
      positiveChecks: [{ name: 'ok', input: {}, expectedOutput: true }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(emptyStrictSeal.ok, true);
    const emptyArrJs = await synthesizeHexagonalBinding({
      bundle: emptyStrictSeal.data.bundle,
      targetStack: 'node-esm',
      localSample: [['gross'], [42]]
    });
    assert.deepEqual(emptyArrJs.data.adaptedSample, {});
    const emptyArrMod = await loadJsAdapter(emptyArrJs.data.adapterSource, 'r04-item3-empty');
    assert.deepEqual(emptyArrMod.adaptInput([['gross'], [42]]), {});
    assert.deepEqual(emptyArrMod.adaptInput([{ gross: 42 }]), {});
    const emptyArrPy = await synthesizeHexagonalBinding({
      bundle: emptyStrictSeal.data.bundle,
      targetStack: 'python-fastapi',
      localSample: [{ gross: 42 }]
    });
    assert.deepEqual(emptyArrPy.data.adaptedSample, {});
    assert.deepEqual(
      runPyAdapter(emptyArrPy.data.adapterSource, 'r04_item3_empty', `{"mat": m.adapt_input([["gross"], [42]]), "obj": m.adapt_input([{"gross": 42}])}`),
      { mat: {}, obj: {} }
    );

    // Item 4: promotion enforces strict points.items on open root AND with explicit fieldMap: { rows: 'points' }
    const openRootSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r04-open-root-strict-pts',
        exportName: 'readOpen',
        inputSchema: {
          type: 'object',
          additionalProperties: true,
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
        ontology: { domain: 'telemetry', consumesPorts: ['timeseries_window'] }
      },
      source: `export function readOpen(x) { if (!x || !Array.isArray(x.points)) throw new Error('bad'); return { points: x.points }; }`,
      positiveChecks: [
        { name: 'ok', input: { points: [{ recorded_at: 1, reading: 2 }] }, expectedOutput: { points: [{ recorded_at: 1, reading: 2 }] } }
      ],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(openRootSeal.ok, true);

    const openSample = { rows: [{ ts: 1000, val: 3.5, extra: 'strip-from-points' }] };
    const openJs = await synthesizeHexagonalBinding({
      bundle: openRootSeal.data.bundle,
      targetStack: 'node-esm',
      fieldMap: { ts: 'recorded_at', val: 'reading' },
      localSample: openSample
    });
    assert.deepEqual(openJs.data.adaptedSample.points, [{ recorded_at: 1000, reading: 3.5 }]);
    const openMod = await loadJsAdapter(openJs.data.adapterSource, 'r04-item4-open');
    assert.deepEqual(openMod.adaptInput(openSample).points, [{ recorded_at: 1000, reading: 3.5 }]);
    const openPy = await synthesizeHexagonalBinding({
      bundle: openRootSeal.data.bundle,
      targetStack: 'python-fastapi',
      fieldMap: { ts: 'recorded_at', val: 'reading' },
      localSample: openSample
    });
    assert.deepEqual(
      runPyAdapter(openPy.data.adapterSource, 'r04_item4_open', `m.adapt_input(${JSON.stringify(openSample)})`).points,
      [{ recorded_at: 1000, reading: 3.5 }]
    );

    const aliasRowsJs = await synthesizeHexagonalBinding({
      bundle: strictPtsSeal.data.bundle,
      targetStack: 'node-esm',
      fieldMap: { rows: 'points', ts: 'recorded_at', val: 'reading' },
      localSample: openSample
    });
    assert.deepEqual(aliasRowsJs.data.adaptedSample, { points: [{ recorded_at: 1000, reading: 3.5 }] });
    const aliasRowsMod = await loadJsAdapter(aliasRowsJs.data.adapterSource, 'r04-item4-alias');
    assert.deepEqual(aliasRowsMod.adaptInput(openSample), { points: [{ recorded_at: 1000, reading: 3.5 }] });
    assert.deepEqual(
      aliasRowsMod.adaptInput({ rows: [['ts', 'val', 'extra'], [2000, 4.5, 'drop']] }),
      { points: [{ recorded_at: 2000, reading: 4.5 }] }
    );
    const aliasRowsPy = await synthesizeHexagonalBinding({
      bundle: strictPtsSeal.data.bundle,
      targetStack: 'python-fastapi',
      fieldMap: { rows: 'points', ts: 'recorded_at', val: 'reading' },
      localSample: openSample
    });
    assert.deepEqual(
      runPyAdapter(aliasRowsPy.data.adapterSource, 'r04_item4_alias', `{"obj": m.adapt_input(${JSON.stringify(openSample)}), "mat": m.adapt_input({"rows": [["ts", "val", "extra"], [2000, 4.5, "drop"]]})}`),
      {
        obj: { points: [{ recorded_at: 1000, reading: 3.5 }] },
        mat: { points: [{ recorded_at: 2000, reading: 4.5 }] }
      }
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R04 [Items 5-8]: ASI class, static{}, function() callbacks, TS generic arrow defaults/returns, reserved re-export aliases + NBSP, and O(N) export extraction', async () => {
  // Item 5: ASI before class, ES2022 static { ... }, and traditional function(...) callbacks
  const asiClassSrc = `const base={Base:Object}\nclass A extends base.Base {} /'/.test("'"); export const ok=1;`;
  const asiClassMasked = maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(asiClassSrc));
  assert.match(asiClassMasked, /\bexport const ok=1/);
  assert.equal(isWebStandardPureBrickSource(asiClassSrc), true);

  const asiClassImpure = `const base={Base:Object}\nclass A extends base.Base {} /'/.test("'"); export const env=process.env;`;
  assert.equal(isWebStandardPureBrickSource(asiClassImpure), false);

  const staticBlockImpure = `class Outer { static { class Inner extends base.Base {} /'/.test("'"); } } export const env=process.env;`;
  assert.equal(isWebStandardPureBrickSource(staticBlockImpure), false);

  const staticBlockPure = `export function f(base) { class Outer { static { class Inner extends base.Base {} /process/.test("'"); } } return Outer; }`;
  assert.equal(isWebStandardPureBrickSource(staticBlockPure), true);

  const fnExprLabelImpure = `const f = [1].map(function(y) { lbl: { 1; } /'/.test(y); return process.env; }); export const run = f;`;
  assert.equal(isWebStandardPureBrickSource(fnExprLabelImpure), false);

  const fnExprSwitchPure = `export const run = function(x) { switch (x) { case 1: { 1; } /process/.test(String(x)); break; } return 1; } / 2;`;
  assert.equal(isWebStandardPureBrickSource(fnExprSwitchPure), true);

  const fnExprDeclExtract = `cb = function(y) { lbl: { 1; } /[{]/.test(y); switch (y) { case 1: {} /[,;]/.test(y); break; } }, ok = 1;`;
  assert.deepEqual(extractExportedDeclaratorNames(fnExprDeclExtract, 0), ['cb', 'ok']);

  const staticDeclExtract = `Outer = class { static { class Inner extends base.Base {} /[,;]/.test("'"); } }, ok = 1;`;
  assert.deepEqual(extractExportedDeclaratorNames(staticDeclExtract, 0), ['Outer', 'ok']);

  // Item 6: TS generic arrow defaults and generic return annotations
  assert.deepEqual(
    extractExportedDeclaratorNames(`pick = <T, U = string>(a: T, b: U) => b, ok = 1;`, 0),
    ['pick', 'ok']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`pick = <T = Record<string, number>>(a: T) => a, ok = 1;`, 0),
    ['pick', 'ok']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`pick = <T = Map<string, number>>(a: T): Record<string, T> => ({ a }), ok = 1;`, 0),
    ['pick', 'ok']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`pick = <T, U = string>(a: T, b: U): Record<string, U> => ({ x: b }), ok = 1;`, 0),
    ['pick', 'ok']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`a = x < (y = 1), SECOND = 2;`, 0),
    ['a', 'SECOND']
  );

  // Item 5 sealBrick (transpileBrickSourceToCjs) verification for ASI class + static{} + function() callback
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r04-lex-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });
    const sealed = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r04-lexer-sync',
        exportName: 'runLex',
        inputSchema: { type: 'integer' },
        outputSchema: { type: 'boolean' }
      },
      source: `export function runLex(x) {
        if (x === null) throw new Error('bad');
        const base = { Base: class {} }
        class A extends base.Base {} /'/.test("'");
        class Outer { static { class Inner extends base.Base {} /process/.test("'"); if (Inner) {} } }
        [x].map(function(y) { lbl: { 1; } /'/.test(String(y)); switch (y) { case 1: {} /process/.test("'"); break; } return y; });
        return Boolean(A && Outer);
      }`,
      positiveChecks: [{ name: 'ok', input: 1, expectedOutput: true }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealed.ok, true, JSON.stringify(sealed));

    // Item 7: reserved re-export aliases (`as import`, `* as export`) and NBSP (U+00A0)
    const repoDir = path.join(tmpDir, 'reexport-repo');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'x.js'), `export const read = 1;\n`, 'utf8');
    fs.writeFileSync(path.join(repoDir, 'm.js'), `export const val = 2;\n`, 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'barrel.js'),
      `export { read as import } from './x.js';\nexport * as export from './m.js';\nexport\u00A0{ val }\u00A0from\u00A0'./m.js';\n`,
      'utf8'
    );

    const compiled = compileDirectoryToHydraGraph(repoDir);
    assert.equal(compiled.ok, true);
    const barrelEdges = compiled.data.edges.filter(
      (e) => e.type === 'IMPORTS' && e.from === 'file:barrel.js'
    );
    assert.ok(barrelEdges.some((e) => e.to === 'file:x.js'), `Missing x.js edge: ${JSON.stringify(barrelEdges)}`);
    assert.ok(barrelEdges.some((e) => e.to === 'file:m.js'), `Missing m.js edge: ${JSON.stringify(barrelEdges)}`);

    const blastX = stack.brickExchange.analyzeBlastRadius({
      repoDir,
      changedFiles: ['x.js']
    });
    assert.equal(blastX.ok, true);
    assert.deepEqual(blastX.data.hop1Dependents, ['barrel.js']);
    const verifyX = await stack.brickExchange.verifyBlastRadius({
      repoDir,
      candidateEdits: { 'x.js': `export const read = 10;\n` }
    });
    assert.equal(verifyX.ok, true, `export { read as import } must not fabricate default import: ${JSON.stringify(verifyX)}`);

    const blastM = stack.brickExchange.analyzeBlastRadius({
      repoDir,
      changedFiles: ['m.js']
    });
    assert.equal(blastM.ok, true);
    assert.deepEqual(blastM.data.hop1Dependents, ['barrel.js']);

    // Item 8: 1,000 exported constants complete fast (O(N), well under 500ms even on slow CI; target <50ms locally)
    const manyDir = path.join(tmpDir, 'many-exports');
    fs.mkdirSync(manyDir, { recursive: true });
    const manySrc = Array.from({ length: 1000 }, (_, i) => `export const c${i} = ${i};`).join('\n');
    fs.writeFileSync(path.join(manyDir, 'many.js'), manySrc, 'utf8');
    const t0 = performance.now();
    const manyGraph = compileDirectoryToHydraGraph(manyDir);
    const hydraMs = performance.now() - t0;
    assert.equal(manyGraph.ok, true);
    const manyNode = manyGraph.data.nodes.find((n) => n.id === 'file:many.js');
    assert.equal(manyNode.symbols.length, 1000);
    assert.ok(hydraMs < 500, `HydraScope 1,000-export parse took ${hydraMs.toFixed(1)}ms (expected O(N) < 500ms)`);

    const t1 = performance.now();
    const manyBlast = stack.brickExchange.analyzeBlastRadius({
      repoDir: manyDir,
      changedFiles: ['many.js']
    });
    const blastMs = performance.now() - t1;
    assert.equal(manyBlast.ok, true);
    assert.ok(blastMs < 500, `Brick Exchange 1,000-export parse took ${blastMs.toFixed(1)}ms (expected O(N) < 500ms)`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R05 [Astra #1-#8, Carbon #1-#3]: line terminators, function/async ASI, class-body static{}, async generic arrows, ternary returns, import as/Unicode, top-level ASI & 2k perf', async () => {
  // Astra #3: shared isJsLineTerminator helper handles \n, \r, \u2028, \u2029
  for (const lt of ['\n', '\r', '\u2028', '\u2029']) {
    assert.equal(isJsLineTerminator(lt), true);
  }
  for (const nonLt of [' ', '\t', '\f', '\v', '\u00A0', 'a']) {
    assert.equal(isJsLineTerminator(nonLt), false);
  }

  // Astra #3: \u2028 and \u2029 before class declaration + regex quote
  for (const [label, lt] of [['U+2028', '\u2028'], ['U+2029', '\u2029']]) {
    const pureSrc = `const base=1${lt}class A {} /'/.test("'"); export const ok=1;`;
    const impureSrc = `const base=1${lt}class A {} /'/.test("'"); export const env=process.env;`;
    assert.match(maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(pureSrc)), /\bexport const ok=1/, label);
    assert.equal(isWebStandardPureBrickSource(pureSrc), true, label);
    assert.equal(isWebStandardPureBrickSource(impureSrc), false, label);

    const lineCommentSrc = `// trailing${lt}class A {} /'/.test("'"); export const env=process.env;`;
    assert.equal(isWebStandardPureBrickSource(lineCommentSrc), false, `${label} line comment`);
    const blockCommentSrc = `const base=1/*${lt}*/class A {} /'/.test("'"); export const env=process.env;`;
    assert.equal(isWebStandardPureBrickSource(blockCommentSrc), false, `${label} block comment`);
  }

  // Astra #1: ASI for function and async function declarations
  const fnAsiCases = [
    `"use strict"\nfunction f() {} /'/.test("a"); export const ok=1;`,
    `"use strict"\nasync function f() {} /'/.test("a"); export const ok=1;`,
    `const a = 1\nfunction f() {} /'/.test("a"); export const ok=1;`,
    `const a = 1\nasync function f() {} /'/.test("a"); export const ok=1;`
  ];
  for (const src of fnAsiCases) {
    assert.match(maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(src)), /\bexport const ok=1/, src);
    assert.equal(isWebStandardPureBrickSource(src), true, src);
    assert.equal(
      isWebStandardPureBrickSource(src.replace('export const ok=1;', 'export const env=process.env;')),
      false,
      src
    );
  }
  assert.equal(
    isWebStandardPureBrickSource(`export const f = async function() { return 1; } / 2;`),
    true
  );

  // Astra #2 & Carbon #3: class-body frame for static { ... } (declarations and expressions)
  const staticClassCases = [
    `class Outer { f(){} static { class Inner {} /'/.test("'"); } }\nexport const ok=1;`,
    `class Outer { static x = 1\nstatic { class Inner extends Base {} /'/.test("'"); const SENTINEL = 1; } }`,
    `class Outer { f = function() {}\nstatic { class Inner extends Base {} /'/.test("'"); const SENTINEL = 1; } }`,
    `const C = class { f(){} static { class Inner {} /'/.test("'"); } }; export const ok=1;`
  ];
  for (const src of staticClassCases) {
    assert.equal(
      isWebStandardPureBrickSource(src),
      true,
      `pure static block: ${src}`
    );
    const impureVariant = src.includes('SENTINEL')
      ? src.replace('const SENTINEL = 1;', 'const SENTINEL = process.env;')
      : src.replace('export const ok=1;', 'export const env=process.env;');
    assert.equal(
      isWebStandardPureBrickSource(impureVariant),
      false,
      `impure static block must be caught: ${impureVariant}`
    );
  }
  assert.deepEqual(
    extractExportedDeclaratorNames(
      `Outer = class { f(){} static { class Inner {} /[,;]/.test("'"); } }, ok = 1;`,
      0
    ),
    ['Outer', 'ok']
  );

  // Astra #4 & #5 & Carbon #2: async generic arrow defaults + ternary arrow return types
  assert.deepEqual(
    extractExportedDeclaratorNames(`pick = async <T = Record<string, number>>(a: T) => a, ok = 1;`, 0),
    ['pick', 'ok']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(
      `f = async <T, U = string>(a: T, b: U): Promise<Record<string, U>> => ({ x: b }), SECOND = 2;`,
      0
    ),
    ['f', 'SECOND']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(
      `pick = true\n  ? <T, U = string>(a:T,b:U): Record<string, U> => ({x:b})\n  : null, ok = 1;`,
      0
    ),
    ['pick', 'ok']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(
      `pick = true ? (a: number, b: string): Record<string, number> => ({ a }) : null, ok = 1;`,
      0
    ),
    ['pick', 'ok']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`cmp = async < (y = 1), SECOND = 2;`, 0),
    ['cmp', 'SECOND']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`x = cond ? foo() : bar => baz\nconst hidden = 1, leak = 2;`, 0),
    ['x']
  );

  // Astra #8: top-level ASI termination in skipInitializer
  assert.deepEqual(
    extractExportedDeclaratorNames(`v = 1\nconst x=2, hidden=3;`, 0),
    ['v']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`v = 1\u2028const x=2, hidden=3;`, 0),
    ['v']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`v = 1\nasync function f() {} const hidden=3;`, 0),
    ['v']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`v = 1\nexport interface Foo { a: number }`, 0),
    ['v']
  );

  // Astra #6 & #7 & Carbon #1: structural import `as` identifier + Unicode IdentifierName
  const importAsSrc = [
    `import as from './a.js';`,
    `import as, { b } from './b.js';`,
    `import as, * as export from './c.js';`,
    `export * as π from './p.js';`,
    `export * as 𝔭 from './p2.js';`
  ].join('\n');
  const maskedImportAs = maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(importAsSrc));
  const clauses = extractStaticFromClauses(maskedImportAs, importAsSrc, { includeExport: true });
  assert.deepEqual(
    clauses.map((c) => [c.kind, c.specifier]),
    [
      ['import', './a.js'],
      ['import', './b.js'],
      ['import', './c.js'],
      ['export', './p.js'],
      ['export', './p2.js']
    ]
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r05-lens4-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });

    // Verify transpileBrickSourceToCjs via sealBrick for \u2028, \u2029, function/async function ASI, and static{} classes
    const sealR05 = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r05-lexer-parity',
        exportName: 'runAll',
        inputSchema: { type: 'integer' },
        outputSchema: { type: 'object' }
      },
      source: [
        `"use strict"`,
        `function f1() {} /'/.test("a");`,
        `const pad = 1`,
        `async function f2() {} /'/.test("a");`,
        `const base2028 = 1\u2028class A2028 {} /'/.test("'");`,
        `const base2029 = 1\u2029class A2029 {} /'/.test("'");`,
        `class Base {}`,
        `class Outer1 { f(){} static { class Inner {} /'/.test("'"); } }`,
        `class Outer2 { static x = 1`,
        `static { class Inner extends Base {} /'/.test("'"); const SENTINEL = 1; void SENTINEL; } }`,
        `class Outer3 { f = function() {}`,
        `static { class Inner extends Base {} /'/.test("'"); const SENTINEL = 1; void SENTINEL; } }`,
        `const CExpr = class { f(){} static { class Inner {} /'/.test("'"); } };`,
        `export function runAll(n) { if (n === null) throw new Error('bad'); return { ok: Boolean(n && f1 && f2 && A2028 && A2029 && Outer1 && Outer2 && Outer3 && CExpr) }; }`
      ].join('\n'),
      positiveChecks: [{ name: 'ok', input: 1, expectedOutput: { ok: true } }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealR05.ok, true, JSON.stringify(sealR05));

    // Verify top-level export `ok` after \u2028 / \u2029 / function ASI / static {} still transpiles to CJS export
    const sealExportOk = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r05-export-ok',
        exportName: 'check',
        inputSchema: { type: 'integer' },
        outputSchema: { type: 'integer' }
      },
      source: `"use strict"\nasync function h() {} /'/.test("a");\nconst b=1\u2028class X {} /'/.test("'");\nexport function check(n) { if (n === null) throw new Error('bad'); return ok + n; }\nexport const ok = 41;`,
      positiveChecks: [{ name: 'ok', input: 1, expectedOutput: 42 }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealExportOk.ok, true, JSON.stringify(sealExportOk));

    // Verify HydraScope + Brick Exchange import/re-export graph for `import as` and Unicode `export * as π` / `𝔭`
    const repoDir = path.join(tmpDir, 'unicode-import-repo');
    fs.mkdirSync(repoDir, { recursive: true });
    for (const fname of ['a.js', 'b.js', 'c.js', 'p.js', 'p2.js']) {
      fs.writeFileSync(path.join(repoDir, fname), `export const v = 1;\nexport default 1;\n`, 'utf8');
    }
    fs.writeFileSync(path.join(repoDir, 'entry.js'), importAsSrc + '\n', 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'asi.js'),
      `"use strict"\nfunction f() {} /'/.test("a");\nconst base=1\u2028class A {} /'/.test("'");\nclass Outer { f(){} static { class Inner {} /'/.test("'"); } }\nexport const ok=1;\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'asi_stop.js'),
      `export const v = 1\nconst x=2, hidden=3;\n`,
      'utf8'
    );

    const compiled = compileDirectoryToHydraGraph(repoDir);
    assert.equal(compiled.ok, true);
    const entryEdges = compiled.data.edges
      .filter((e) => e.type === 'IMPORTS' && e.from === 'file:entry.js')
      .map((e) => e.to)
      .sort();
    assert.deepEqual(entryEdges, ['file:a.js', 'file:b.js', 'file:c.js', 'file:p.js', 'file:p2.js']);
    const asiNode = compiled.data.nodes.find((n) => n.id === 'file:asi.js');
    assert.ok(asiNode.symbols.includes('ok'), `Missing ok in ${JSON.stringify(asiNode.symbols)}`);
    const asiStopNode = compiled.data.nodes.find((n) => n.id === 'file:asi_stop.js');
    assert.deepEqual(asiStopNode.symbols, ['v']);

    for (const target of ['a.js', 'b.js', 'c.js', 'p.js', 'p2.js']) {
      const blast = stack.brickExchange.analyzeBlastRadius({ repoDir, changedFiles: [target] });
      assert.equal(blast.ok, true, target);
      assert.deepEqual(blast.data.hop1Dependents, ['entry.js'], `Brick Exchange missed edge for ${target}`);
    }

    // Verify 2,000 semicolon-free exports run in O(N) (<500ms budget) in both HydraScope and Brick Exchange
    const perfDir = path.join(tmpDir, 'many-no-semi');
    fs.mkdirSync(perfDir, { recursive: true });
    const noSemiSrc = Array.from({ length: 2000 }, (_, i) => `export const c${i} = ${i}`).join('\n');
    fs.writeFileSync(path.join(perfDir, 'many.js'), noSemiSrc, 'utf8');

    const t0 = performance.now();
    const perfGraph = compileDirectoryToHydraGraph(perfDir);
    const hydraMs = performance.now() - t0;
    assert.equal(perfGraph.ok, true);
    const perfNode = perfGraph.data.nodes.find((n) => n.id === 'file:many.js');
    assert.equal(perfNode.symbols.length, 2000);

    const t1 = performance.now();
    const perfBlast = stack.brickExchange.analyzeBlastRadius({
      repoDir: perfDir,
      changedFiles: ['many.js']
    });
    const blastMs = performance.now() - t1;
    assert.equal(perfBlast.ok, true);

    console.log(`[R05 perf] 2,000 semicolon-free exports: HydraScope=${hydraMs.toFixed(1)}ms, BrickExchange=${blastMs.toFixed(1)}ms`);
    assert.ok(hydraMs < 500, `HydraScope 2,000 semicolon-free exports took ${hydraMs.toFixed(1)}ms (expected O(N) < 500ms)`);
    assert.ok(blastMs < 500, `Brick Exchange 2,000 semicolon-free exports took ${blastMs.toFixed(1)}ms (expected O(N) < 500ms)`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Lens 4 R06 [Astra #1-#6, Carbon #1-#3]: class field named class, async generic arrow guard, ternary return-type lookahead & O(N) perf, multiline as/satisfies, brick CJS ASI guard', async () => {
  // Astra #1: class field named `class` followed by `static { ... }` and nested class decl + regex
  const classFieldSrc = `class C { class\nstatic { 1\nclass X {} /'/.test(0); } }\nexport const ok = 1;`;
  const classFieldImpure = classFieldSrc.replace('export const ok = 1;', 'export const env = process.env;');
  assert.match(
    maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(classFieldSrc)),
    /\bexport const ok = 1/,
    'class field named class must preserve following export in masking'
  );
  assert.equal(isWebStandardPureBrickSource(classFieldSrc), true);
  assert.equal(isWebStandardPureBrickSource(classFieldImpure), false);
  // Class expression inside class field initializer still enters class-expr frame
  const classFieldExprSrc = `class C { x = class { static { 1\nclass X {} /'/.test(0); } } }\nexport const ok = 1;`;
  assert.match(
    maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(classFieldExprSrc)),
    /\bexport const ok = 1/
  );
  assert.equal(isWebStandardPureBrickSource(classFieldExprSrc), true);
  assert.equal(
    isWebStandardPureBrickSource(classFieldExprSrc.replace('export const ok = 1;', 'export const env = process.env;')),
    false
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(
      `C = class { class\nstatic { 1\nclass X {} /[,;]/.test(0); } }, ok = 1;`,
      0
    ),
    ['C', 'ok']
  );

  // Astra #2: async generic arrow detection requires confirmed (params)[: RT] =>
  assert.deepEqual(
    extractExportedDeclaratorNames(`cmp = async < 3, second = 5 > (4);`, 0),
    ['cmp', 'second']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`f = async<string, number>, ok = 1;`, 0),
    ['f', 'ok']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(
      `f = async <T, U = string>(a: T, b: U): Promise<Record<string, U>> => ({ x: b }), SECOND = 2;`,
      0
    ),
    ['f', 'SECOND']
  );

  // Astra #3 & #4 / Carbon #1 & #2: ternary return-type lookahead & own-depth colon tracking
  const ternaryCases = [
    [`x = flag ? foo() : 1 < 2, second = 3 > 2 ? f => 1 : 0;`, ['x', 'second']],
    [`x = flag ? foo({k:1}) : v => v\nconst y=2, hidden=3;`, ['x']],
    [`x = cond ? ({ a: 1 }) : () => {}\nconst hidden = 1, leak = 2;`, ['x']],
    [`x = cond ? ({ a: 1 }) : (b) => b\nconst hidden = 1, leak = 2;`, ['x']],
    [`x = cond ? foo() : <T>(a: T) => a\nconst hidden = 1, leak = 2;`, ['x']],
    [`x = cond ? (a) : async <T = number>(b: T) => b\nconst hidden = 1, leak = 2;`, ['x']],
    [`x = cond ? (a) : (b: Array<number>) => b\nconst hidden = 1, leak = 2;`, ['x']],
    [`x = cond ? (function(a: number) { return a; }) : (b: Array<string>) => b\nconst hidden = 1, leak = 2;`, ['x']],
    [`x = cond ? ((a: number) => a) : (b: Array<string>) => b\nconst hidden = 1, leak = 2;`, ['x']],
    [`pick = true\n  ? <T, U = string>(a:T,b:U): Record<string, U> => ({x:b})\n  : null, ok = 1;`, ['pick', 'ok']]
  ];
  for (const [src, expected] of ternaryCases) {
    assert.deepEqual(extractExportedDeclaratorNames(src, 0), expected, `Failed ternary case: ${src}`);
  }

  // Astra #5: multiline TS `as`/`satisfies` assertion suppresses ASI stop on its type operand
  assert.deepEqual(
    extractExportedDeclaratorNames(`x = {a:1} as\nconst, y=2;`, 0),
    ['x', 'y']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`x = {a:1} satisfies\nRecord<string, number>, y=2;`, 0),
    ['x', 'y']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`x = {a:1}.as\nconst y=2, hidden=3;`, 0),
    ['x']
  );
  assert.deepEqual(
    extractExportedDeclaratorNames(`x = {a:1} as\nconst\nconst y=2, hidden=3;`, 0),
    ['x']
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruschstack-r06-lens4-'));
  try {
    const stack = createKruschStack({ workspaceRoot: tmpDir, ephemeral: true });

    // Astra #1: Brick CJS transpilation with class field named `class` + static {} + nested class + regex
    const classFieldSeal = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r06-class-field-class',
        exportName: 'run',
        inputSchema: { type: 'integer' },
        outputSchema: { type: 'integer' }
      },
      source: `class C { class\nstatic { 1\nclass X {} /'/.test(0); } }\nexport const ok = 1;\nexport function run(n) { if (n === null) throw new Error('bad'); return ok + n + (C ? 0 : 1); }`,
      positiveChecks: [{ name: 'ok', input: 41, expectedOutput: 42 }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(classFieldSeal.ok, true, JSON.stringify(classFieldSeal));

    // Astra #6 & Carbon #3: Brick CJS initializer ASI guard (LF, U+2028, U+2029)
    for (const [label, lt] of [['LF', '\n'], ['U+2028', '\u2028'], ['U+2029', '\u2029']]) {
      const src = `export const v = 1${lt}const x = 2, hidden = 3;`;
      const sealHidden = await stack.brickExchange.sealBrick({
        orgId: 'org-alpha',
        authorId: 'alice',
        blueprint: {
          id: `r06-asi-hidden-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
          exportName: 'hidden',
          inputSchema: { type: 'object' },
          outputSchema: { type: 'integer' }
        },
        source: src,
        positiveChecks: [{ name: 'pos', input: {}, expectedOutput: 3 }],
        faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
      });
      assert.equal(sealHidden.ok, false, `hidden must NOT be exported across ${label}: ${JSON.stringify(sealHidden)}`);

      const sealV = await stack.brickExchange.sealBrick({
        orgId: 'org-alpha',
        authorId: 'alice',
        blueprint: {
          id: `r06-asi-v-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
          exportName: 'check',
          inputSchema: { type: 'integer' },
          outputSchema: { type: 'integer' }
        },
        source: `${src}${lt}export function check(n) { if (n === null) throw new Error('bad'); return v + x + hidden + n; }`,
        positiveChecks: [{ name: 'pos', input: 0, expectedOutput: 6 }],
        faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
      });
      assert.equal(sealV.ok, true, `v should remain exported with ${label}: ${JSON.stringify(sealV)}`);
    }

    // Multiline expressions with contextual identifier names must NOT truncate early
    const sealTernaryCtx = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r06-ctx-ternary',
        exportName: 'ok',
        inputSchema: { type: 'integer' },
        outputSchema: { type: 'integer' }
      },
      source: `const type = 10, other = 20;\nexport const x = true ?\ntype : other, ok = (n) => { if (n === null) throw new Error('bad'); return x + n; };`,
      positiveChecks: [{ name: 'pos', input: 5, expectedOutput: 15 }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealTernaryCtx.ok, true, JSON.stringify(sealTernaryCtx));

    const sealPlusCtx = await stack.brickExchange.sealBrick({
      orgId: 'org-alpha',
      authorId: 'alice',
      blueprint: {
        id: 'r06-ctx-plus',
        exportName: 'ok',
        inputSchema: { type: 'integer' },
        outputSchema: { type: 'integer' }
      },
      source: `const type = 10;\nexport const x = 1 +\ntype, ok = (n) => { if (n === null) throw new Error('bad'); return x + n; };`,
      positiveChecks: [{ name: 'pos', input: 5, expectedOutput: 16 }],
      faultChecks: [{ name: 'flt', input: null, expectThrow: true }]
    });
    assert.equal(sealPlusCtx.ok, true, JSON.stringify(sealPlusCtx));

    // Astra #4 & Carbon #2: 2,000 ternary lines MUST run in O(N) (<200ms)
    const perfDir = path.join(tmpDir, 'many-ternaries');
    fs.mkdirSync(perfDir, { recursive: true });
    const ternaryPerfSrc = Array.from(
      { length: 2000 },
      (_, i) => `export const c${i} = flag ? foo() : 0`
    ).join('\n');
    fs.writeFileSync(path.join(perfDir, 'ternaries.js'), ternaryPerfSrc, 'utf8');

    const t0 = performance.now();
    const ternaryGraph = compileDirectoryToHydraGraph(perfDir);
    const ternaryMs = performance.now() - t0;
    assert.equal(ternaryGraph.ok, true);
    const ternaryNode = ternaryGraph.data.nodes.find((n) => n.id === 'file:ternaries.js');
    assert.equal(ternaryNode.symbols.length, 2000);
    console.log(`[R06 perf] 2,000 ternary exports: HydraScope=${ternaryMs.toFixed(1)}ms`);
    assert.ok(
      ternaryMs < 200,
      `HydraScope 2,000 ternary exports took ${ternaryMs.toFixed(1)}ms (expected O(N) < 200ms)`
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

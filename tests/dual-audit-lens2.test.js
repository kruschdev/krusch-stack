import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import { openStackDatabase } from '../src/db/sqlite.js';
import { createFsEngine, isSensitiveEnvFile } from '../src/engines/fs-engine.js';
import { createGitEngine, parseJavaSymbols } from '../src/engines/git-engine.js';
import {
  detectLegoBoilerplateViolations,
  parseUnifiedDiffFiles,
  evaluateCoChangeRules,
  findBlamedDiffMemories
} from '../src/engines/git-alignment-engine.js';
import { createContextEngine, evaluateSpanDrift, packStackTokenBudget } from '../src/engines/context-engine.js';
import { cosineSimilarity, estimateTokens } from '../src/engines/context-lexical.js';
import { detectStackConflicts } from '../src/engines/context-epistemic.js';
import { prunePostRetrieval, prunePreSynthesis } from '../src/engines/context-prune.js';
import {
  createRouterEngine,
  classifyTaskAndPillarsSystemOne
} from '../src/engines/router-engine.js';
import {
  createToolGraphEngine,
  extractGivenTypesFromTask
} from '../src/engines/tool-graph-engine.js';
import { createFrontendEngine } from '../src/engines/frontend-engine.js';
import { createWorkspaceEngine } from '../src/engines/workspace-engine.js';
import { createObservabilityEngine } from '../src/engines/observability-engine.js';

function withTempWorkspace(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), `${prefix}-out-`));
  try {
    return fn({ dir, outsideDir });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
}

describe('Dual Audit Lens 2 — Regression Suite (P0/P1 items 1..42)', () => {
  // === fs-engine.js (items 1..6) ===
  test('FS-1 & FS-2: sync() blocks external symlinks and cycles, and redacts *.env files', () => {
    withTempWorkspace('lens2-fs-', ({ dir, outsideDir }) => {
      const secretOutside = path.join(outsideDir, 'outside.txt');
      fs.writeFileSync(secretOutside, 'TOP_SECRET_EXTERNAL_TOKEN\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'prod.env'), 'API_KEY=supersecretvalue999\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'app.env.example'), 'API_KEY=placeholder\n', 'utf8');
      const subDir = path.join(dir, 'sub');
      fs.mkdirSync(subDir);
      fs.writeFileSync(path.join(subDir, 'note.md'), '# Real Heading\nhello world\n', 'utf8');

      fs.symlinkSync(secretOutside, path.join(dir, 'escape-file.txt'));
      fs.symlinkSync(outsideDir, path.join(dir, 'escape-dir'));
      fs.symlinkSync(dir, path.join(subDir, 'loop-root'));

      assert.equal(isSensitiveEnvFile('prod.env'), true);
      assert.equal(isSensitiveEnvFile('staging.env'), true);
      assert.equal(isSensitiveEnvFile('app.env.example'), false);

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const fsEng = createFsEngine({ db, workspaceRoot: dir });
        const syncRes = fsEng.sync({});
        assert.equal(syncRes.ok, true);

        const pages = db.prepare('SELECT file_path, page_text FROM fs_pages').all();
        const filePaths = pages.map((p) => p.file_path);
        assert.ok(!filePaths.some((fp) => fp.includes('escape')), 'External symlinks must be skipped');

        const envPage = pages.find((p) => p.file_path === 'prod.env');
        assert.ok(envPage, 'prod.env should be indexed with redaction');
        assert.ok(!envPage.page_text.includes('supersecretvalue999'), 'prod.env values must be redacted');
      } finally {
        db.close();
      }
    });
  });

  test('FS-3, FS-4, FS-5, FS-6: anchored glob locate(), delete reconciliation, fenced markdown, tight limit_tokens', () => {
    withTempWorkspace('lens2-fs2-', ({ dir }) => {
      fs.writeFileSync(path.join(dir, 'app.js'), 'export const a = 1;\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'app.jsx'), 'export const b = 2;\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"demo"}\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'ephemeral.md'), '# Ephemeral\nunique_deleted_token_xyz\n', 'utf8');
      fs.writeFileSync(
        path.join(dir, 'doc.md'),
        [
          '# Real One',
          '```bash',
          '# Fake Bash Comment Heading',
          'echo hi',
          '```',
          '~~~markdown',
          '## Fake Tilde Heading',
          '~~~',
          '## Real Two',
          'body line'
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const fsEng = createFsEngine({ db, workspaceRoot: dir });
        const locJs = fsEng.locate({ pattern: '*.js' });
        const located = locJs.data.files.map((f) => f.name);
        assert.deepEqual(located, ['app.js']);

        const locSub = fsEng.locate({ pattern: 'pack' });
        assert.ok(locSub.data.files.some((f) => f.name === 'package.json'));

        fsEng.sync({});
        const toc = fsEng.pageTree({ path: 'doc.md' });
        const titles = toc.data.pages.map((p) => p.section_title);
        assert.deepEqual(titles, ['Real One', 'Real Two']);

        // Preserve anchored memory after deletion while pruning searchable fs_pages
        fsEng.rememberOnPage({ path: 'ephemeral.md', page_number: 1, note: 'keep history' });
        fs.unlinkSync(path.join(dir, 'ephemeral.md'));
        const resync = fsEng.sync({});
        assert.ok(resync.data.pages_removed >= 1);
        const searchDeleted = fsEng.search({ query: 'unique_deleted_token_xyz' });
        assert.equal(searchDeleted.data.results.length, 0);
        const memCount = db.prepare('SELECT COUNT(*) AS cnt FROM fs_page_memories').get().cnt;
        assert.equal(memCount, 1);

        // Tight limit_tokens must not exceed budget even for the first result
        const tight = fsEng.search({ query: 'Real One', limit_tokens: 1 });
        assert.ok(tight.data.tokens_used <= 1);
        assert.equal(tight.data.results.length, 0);
      } finally {
        db.close();
      }
    });
  });

  // === git-engine.js (items 7..15) ===
  test('GIT-7..15: HEAD traversal guard, repo_not_found, basename collision, tx delete pruning, symlinks, LIKE escaping, AST accuracy, tight tokens', () => {
    withTempWorkspace('lens2-git-', ({ dir, outsideDir }) => {
      const secretFile = path.join(outsideDir, 'head-secret.txt');
      fs.writeFileSync(secretFile, 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n', 'utf8');
      const repoA = path.join(dir, 'alpha', 'service');
      const repoB = path.join(dir, 'beta', 'service');
      fs.mkdirSync(path.join(repoA, '.git'), { recursive: true });
      fs.mkdirSync(repoB, { recursive: true });

      const relEscape = path.relative(path.join(repoA, '.git'), secretFile).replace(/\\/g, '/');
      fs.writeFileSync(path.join(repoA, '.git', 'HEAD'), `ref: ${relEscape}\n`, 'utf8');

      fs.writeFileSync(
        path.join(repoA, 'sample.ts'),
        [
          'export function makeObj(x: number): { a: number; b: string } {',
          '  return buildObj(x);',
          '}',
          'export const plus = x => helperFn(x);',
          'export class Worker {',
          '  run(id: string): { ok: boolean } {',
          '    return executeTask(id);',
          '  }',
          '  idle() {',
          '    return sleepNow();',
          '  }',
          '}'
        ].join('\n'),
        'utf8'
      );
      fs.writeFileSync(
        path.join(repoA, 'sample.py'),
        [
          'def run_job(x: int) -> int:',
          '    # fake_comment_call(x)',
          '    s = "fake_string_call(x)"',
          '    return real_py_call(x)'
        ].join('\n'),
        'utf8'
      );
      fs.writeFileSync(
        path.join(repoA, 'guide.md'),
        ['# Guide', '```sh', '# not_a_heading', '```', '## Next'].join('\n'),
        'utf8'
      );
      fs.writeFileSync(path.join(repoA, 'temp_sym.js'), 'export function goneSoon() { return 1; }\n', 'utf8');
      fs.writeFileSync(path.join(repoA, 'foo_bar.js'), 'export function foo_bar() { return 1; }\n', 'utf8');
      fs.writeFileSync(path.join(repoA, 'fooXbar.js'), 'export function fooXbar() { return 2; }\n', 'utf8');
      fs.symlinkSync(path.join(repoA, 'nonexistent-target.js'), path.join(repoA, 'broken-link.js'));
      fs.symlinkSync(secretFile, path.join(repoA, 'outside-link.txt'));
      fs.writeFileSync(path.join(repoB, 'other.js'), 'export function fromRepoB() { return 42; }\n', 'utf8');

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const gitEng = createGitEngine({ db, workspaceRoot: repoA });
        const idxA = gitEng.indexRepo({ repoPath: repoA });
        assert.equal(idxA.ok, true);
        assert.equal(idxA.data.head_commit, 'working-tree', 'HEAD ref traversal must fall back to working-tree');

        const idxB = gitEng.indexRepo({ repoPath: repoB });
        assert.equal(idxB.ok, true);
        assert.notEqual(idxA.data.repo, idxB.data.repo, 'Same-basename repos must not overwrite each other');

        const explicitCollision = gitEng.indexRepo({ repoPath: repoB, repoName: idxA.data.repo });
        assert.equal(explicitCollision.ok, false);
        assert.equal(explicitCollision.data.error, 'repo_name_collision');

        // Unknown explicit repo must return repo_not_found
        const missingRepo = gitEng.searchSymbols({ repo: 'does-not-exist', query: 'makeObj' });
        assert.equal(missingRepo.ok, false);
        assert.equal(missingRepo.data.error, 'repo_not_found');

        // readTree survives broken symlinks and skips external symlinks
        const tree = gitEng.readTree({ repo: idxA.data.repo });
        assert.equal(tree.ok, true);
        const treeNames = tree.data.entries.map((e) => e.name);
        assert.ok(!treeNames.includes('broken-link.js'));
        assert.ok(!treeNames.includes('outside-link.txt'));

        // LIKE wildcards escaped
        const likeRes = gitEng.searchSymbols({ repo: idxA.data.repo, query: 'foo_bar' });
        assert.deepEqual(likeRes.data.symbols.map((s) => s.symbol_name), ['foo_bar']);

        // fileSymbols normalizes ./ and ../ segments
        const fsym = gitEng.fileSymbols({ repo: idxA.data.repo, file_path: './sub/../foo_bar.js' });
        assert.equal(fsym.ok, true);
        assert.equal(fsym.data.file_path, 'foo_bar.js');
        assert.equal(fsym.data.symbols.length, 1);

        // AST accuracy: TS object return annotations, concise arrow, class methods isolated
        const tsSyms = gitEng.fileSymbols({ repo: idxA.data.repo, file_path: 'sample.ts' });
        const tsNames = tsSyms.data.symbols.map((s) => s.symbol_name);
        assert.ok(tsNames.includes('makeObj'));
        assert.ok(tsNames.includes('plus'));
        assert.ok(tsNames.includes('Worker.run'));
        assert.ok(tsNames.includes('Worker.idle'));

        const makeObjDep = gitEng.dependencyGraph({ repo: idxA.data.repo, symbol: 'makeObj' });
        assert.ok(makeObjDep.data.outbound.some((e) => e.to_symbol === 'buildObj'));
        const plusDep = gitEng.dependencyGraph({ repo: idxA.data.repo, symbol: 'plus' });
        assert.ok(plusDep.data.outbound.some((e) => e.to_symbol === 'helperFn'));
        const workerRunDep = gitEng.dependencyGraph({ repo: idxA.data.repo, symbol: 'Worker.run' });
        assert.deepEqual(workerRunDep.data.outbound.map((e) => e.to_symbol), ['executeTask']);
        const workerIdleDep = gitEng.dependencyGraph({ repo: idxA.data.repo, symbol: 'Worker.idle' });
        assert.deepEqual(workerIdleDep.data.outbound.map((e) => e.to_symbol), ['sleepNow']);

        // Python return annotation + string/comment masking
        const pyDep = gitEng.dependencyGraph({ repo: idxA.data.repo, symbol: 'run_job' });
        assert.equal(pyDep.data.definitions.length, 1);
        const pyCallees = pyDep.data.outbound.map((e) => e.to_symbol);
        assert.ok(pyCallees.includes('real_py_call'));
        assert.ok(!pyCallees.includes('fake_comment_call'));
        assert.ok(!pyCallees.includes('fake_string_call'));

        // Markdown fenced code ignored
        const mdSyms = gitEng.fileSymbols({ repo: idxA.data.repo, file_path: 'guide.md' });
        assert.deepEqual(mdSyms.data.symbols.map((s) => s.symbol_name), ['Guide', 'Next']);

        // Deleted file pruned after re-index
        assert.equal(gitEng.searchSymbols({ repo: idxA.data.repo, query: 'goneSoon' }).data.symbols.length, 1);
        fs.unlinkSync(path.join(repoA, 'temp_sym.js'));
        gitEng.indexRepo({ repoPath: repoA, repoName: idxA.data.repo });
        assert.equal(gitEng.searchSymbols({ repo: idxA.data.repo, query: 'goneSoon' }).data.symbols.length, 0);

        // Oversized first result omitted instead of underreported
        const tightSem = gitEng.semanticSearch({ repo: idxA.data.repo, query: 'makeObj', limit_tokens: 1 });
        assert.equal(tightSem.data.results.length, 0);
        assert.equal(tightSem.data.tokens_used, 0);
      } finally {
        db.close();
      }
    });

    // Java same-class unqualified call resolution
    const javaParsed = parseJavaSymbols([
      'public class Ledger {',
      '  public int total(int x) { return helper(x); }',
      '  private int helper(int x) { return x + 1; }',
      '}'
    ].join('\n'));
    assert.ok(javaParsed.edges.some((e) => e.from_symbol === 'Ledger.total' && e.to_symbol === 'Ledger.helper'));
  });

  // === git-alignment-engine.js (items 16..19) ===
  test('ALIGN-16..19: plain diff -u after deleted file, hunk ---/+++ content, real a/ dir, HEAD preimage blame', () => {
    const plainDiff = [
      '--- a/deleted.js',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-const old = 1;',
      '--- a/second.js',
      '+++ b/second.js',
      '@@ -1,1 +1,1 @@',
      '-const x = 1;',
      '+const server = http.createServer();'
    ].join('\n');
    const legoHits = detectLegoBoilerplateViolations(plainDiff);
    assert.ok(legoHits.some((v) => v.matched_token === 'http.createServer('), 'File #2 after deleted file in plain diff -u must be inspected');

    const contentHeaderDiff = [
      '--- a/notes.txt',
      '+++ b/notes.txt',
      '@@ -1,2 +1,2 @@',
      '---- fake old',
      '++++ fake new',
      ' keep'
    ].join('\n');
    const parsedFiles = parseUnifiedDiffFiles(contentHeaderDiff);
    assert.equal(parsedFiles.length, 1);
    assert.equal(parsedFiles[0].oldPath, 'notes.txt');
    assert.equal(parsedFiles[0].newPath, 'notes.txt');

    // Real a/ directory path must not lose its prefix in evaluateCoChangeRules
    const coRes = evaluateCoChangeRules({
      changedFiles: ['a/mod.js'],
      rules: [{ id: 'r1', whenGlobs: ['a/*.js'], requireGlobs: ['a/*.test.js'] }]
    });
    assert.equal(coRes.passed, false);
    assert.deepEqual(coRes.touchedFiles, ['a/mod.js']);

    // Blame old-side diff against HEAD preimage even after working tree shifts lines
    withTempWorkspace('lens2-blame-', ({ dir }) => {
      execFileSync('git', ['init'], { cwd: dir });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
      execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir });
      const targetFile = path.join(dir, 'service.js');
      fs.writeFileSync(targetFile, 'line1\nline2\nline3\n', 'utf8');
      execFileSync('git', ['add', 'service.js'], { cwd: dir });
      execFileSync(
        'git',
        ['commit', '-m', 'Fix race condition', '-m', 'Must keep line3 ordered because downstream consumers rely on strict sequence.'],
        { cwd: dir }
      );
      const headSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();

      // Working tree now has only 1 line, while HEAD had 3 lines
      fs.writeFileSync(targetFile, 'replaced\n', 'utf8');
      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const diff = [
          'diff --git a/service.js b/service.js',
          '--- a/service.js',
          '+++ b/service.js',
          '@@ -3,1 +1,1 @@',
          '-line3',
          '+replaced'
        ].join('\n');
        const matches = findBlamedDiffMemories(diff, { workspaceRoot: dir, db });
        assert.ok(matches.length >= 1, 'HEAD preimage blame must match removed L3 even when working tree shrunk');
        assert.equal(matches[0].commit, headSha.slice(0, 7));
      } finally {
        db.close();
      }
    });
  });

  // === context-*.js (items 20..31) ===
  test('CTX-26..28: cosine dimension mismatch, independent numeric conflicts, short version dedup & code-only user prompt', () => {
    assert.equal(cosineSimilarity([1, 2], [1, 2, 3]), 0);

    const conflicts = detectStackConflicts(
      [
        { id: 1, status: 'active', content: 'Worker timeout 10s with retry 3 attempts for sync' },
        { id: 2, status: 'active', content: 'Worker timeout 20s with retry 3 attempts for sync' }
      ],
      ['worker', 'timeout', 'sync']
    );
    assert.equal(conflicts.length, 1);
    assert.equal(conflicts[0].conflict_type, 'value_contradiction');

    const deduped = prunePostRetrieval([
      { id: 1, content: 'Use API v1' },
      { id: 2, content: 'Use API v2' }
    ]);
    assert.equal(deduped.length, 2);

    const condensed = prunePreSynthesis(
      'USER: ```js\nconst alpha = 1;\nexport function run() {}\n``` | ASSISTANT: done',
      { maxChars: 200 }
    );
    assert.ok(condensed.includes('const alpha = 1') || condensed.includes('js code'), `Expected retained code summary, got: ${condensed}`);
  });

  test('CTX-20..25 & 29..31: revise guard, paginated health, symlink anchor, lineage, wildcard cat, L9999 drift, import relocation, old nudge rule', () => {
    withTempWorkspace('lens2-ctx-', ({ dir, outsideDir }) => {
      const outside = path.join(outsideDir, 'ext.txt');
      fs.writeFileSync(outside, 'secret outside content\n', 'utf8');
      fs.symlinkSync(outside, path.join(dir, 'link.txt'));
      fs.writeFileSync(path.join(dir, 'short.js'), 'const a = 1;\nconst b = 2;\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'caller.js'), 'import { myMovedFn } from "./missing.js";\nmyMovedFn();\n', 'utf8');

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const ctx = createContextEngine({ db, workspaceRoot: dir, ephemeral: true });

        // Item 20: double-supersede / invalidate superseded rejected
        const m1 = ctx.remember({ category: 'decision', content: 'Use option A' });
        const s1 = ctx.revise({ action: 'supersede', target_id: m1.data.id, new_content: 'Use option B' });
        assert.equal(s1.ok, true);
        const s2 = ctx.revise({ action: 'supersede', target_id: m1.data.id, new_content: 'Use option C' });
        assert.equal(s2.ok, false);
        assert.equal(s2.data.error, 'already_superseded');
        const inv = ctx.revise({ action: 'invalidate', target_id: m1.data.id });
        assert.equal(inv.ok, false);
        assert.equal(inv.data.error, 'already_superseded');

        // Item 23: include_lineage respected on wildcard retrieve
        const withLin = ctx.retrieve({ query: '*', include_lineage: true });
        assert.ok(withLin.data.items.some((it) => Array.isArray(it.lineage) && it.lineage.length >= 2));
        const noLin = ctx.retrieve({ query: '*', include_lineage: false });
        assert.ok(noLin.data.items.every((it) => it.lineage === undefined));

        // Item 22: symlink outside workspace not read during anchor hash
        const linkMem = ctx.remember({
          category: 'decision',
          content: 'linked',
          provenance: { file: 'link.txt', locator: 'L1' }
        });
        assert.equal(linkMem.ok, true);
        const linkDrift = evaluateSpanDrift(
          db.prepare('SELECT * FROM context_memories WHERE id = ?').get(linkMem.data.id),
          dir,
          db
        );
        assert.equal(linkDrift.status, 'STALE_DRIFT');

        // Item 29: out-of-range L9999 anchor classified as STALE_DRIFT
        const oorMem = ctx.remember({
          category: 'decision',
          content: 'out of range',
          provenance: { file: 'short.js', locator: 'L9999' }
        });
        const oorDrift = evaluateSpanDrift(
          db.prepare('SELECT * FROM context_memories WHERE id = ?').get(oorMem.data.id),
          dir,
          db
        );
        assert.equal(oorDrift.status, 'STALE_DRIFT');

        // Item 30: relocation ignores import-only lines for declaration symbol
        db.prepare(`
          INSERT INTO git_repositories (name, root_path, head_commit) VALUES ('r', ?, 'head')
        `).run(dir);
        db.prepare(`
          INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
          VALUES ('r', 'caller.js', 'myMovedFn', 'function', 'import { myMovedFn }', 1, 2, 'h', 'import { myMovedFn }')
        `).run();
        const relocDrift = evaluateSpanDrift(
          {
            provenance_file: 'missing.js',
            provenance_locator: 'L1',
            quoted_sentence: 'export function myMovedFn() { return 1; }',
            anchor_hash: null
          },
          dir,
          db
        );
        assert.equal(relocDrift.status, 'STALE_DRIFT');
        assert.equal(relocDrift.moved_candidate, undefined);

        // Item 24 & 21 & 31: old invariant beyond 250 newer lessons still visible to wildcard cat filter, health, and nudge
        ctx.remember({
          category: 'invariant',
          content: 'Never use `FORBIDDEN_ANCIENT_TOKEN` in production code.',
          _embedding: [0.1, 0.2, 0.3]
        });
        for (let i = 0; i < 260; i += 1) {
          ctx.remember({
            category: 'lesson',
            content: `Routine lesson #${i}`,
            _embedding: [0.1, 0.2, 0.3]
          });
        }
        const wildInv = ctx.retrieve({ query: '*', category: 'invariant' });
        assert.ok(wildInv.data.items.some((it) => it.content.includes('FORBIDDEN_ANCIENT_TOKEN')));

        const h = ctx.health();
        assert.ok(h.data.embedded_count >= 261, `Expected >=261 embedded rows, got ${h.data.embedded_count}`);

        const nudgeRes = ctx.nudge({ trigger: 'pre_commit', code: 'const x = FORBIDDEN_ANCIENT_TOKEN;' });
        assert.equal(nudgeRes.data.passed, false);
        assert.ok(nudgeRes.data.findings.some((f) => f.matched_token === 'FORBIDDEN_ANCIENT_TOKEN'));
      } finally {
        db.close();
      }
    });
  });

  // === router-engine.js (items 32..33) ===
  test('ROUTER-32 & 33: local_only beats referee task_type; unrounded threshold & confidence attribution', async () => {
    const router = createRouterEngine();
    const routed = router.routeTask({
      prompt: 'Perform formal security audit',
      task_type: 'referee',
      budget_tier: 'local_only'
    });
    assert.equal(routed.data.tier, 'L1_FAST_LOCAL');

    const s1 = await classifyTaskAndPillarsSystemOne({
      prompt: 'check config',
      fetchImpl: async () => ({
        ok: true,
        json: async () => ({
          answers: {
            tier: { choice: 'L1_FAST_LOCAL', confidence: 0.91, probabilities: { L1_FAST_LOCAL: 0.91, L2_SWE_MOE: 0.09 } },
            primary_pillar: { choice: 'context', confidence: 0.85, probabilities: { context: 0.85 } },
            needs_write_harness: { noul: 0.1 },
            needs_cloud_escalation: { noul: 0.79999 }
          }
        })
      })
    });
    assert.equal(s1.tier, 'L1_FAST_LOCAL', '0.79999 must not round up to 0.80 escalation');
    assert.equal(s1.tierPromoted, false);

    const s1Promoted = await classifyTaskAndPillarsSystemOne({
      prompt: 'audit keys',
      fetchImpl: async () => ({
        ok: true,
        json: async () => ({
          answers: {
            tier: { choice: 'L1_FAST_LOCAL', confidence: 0.62, probabilities: { L1_FAST_LOCAL: 0.62, L3_FRONTIER_REFEREE: 0.38 } },
            primary_pillar: { choice: 'context', confidence: 0.8, probabilities: { context: 0.8 } },
            needs_write_harness: { noul: 0.1 },
            needs_cloud_escalation: { noul: 0.92 }
          }
        })
      })
    });
    assert.equal(s1Promoted.tier, 'L3_FRONTIER_REFEREE');
    assert.equal(s1Promoted.tierPromoted, true);
    assert.equal(s1Promoted.classifierTierChoice, 'L1_FAST_LOCAL');
    assert.equal(s1Promoted.classifierTierConfidence, 0.62);
    assert.equal(s1Promoted.tierConfidence, 0.92);
  });

  // === tool-graph-engine.js (items 34..37) ===
  test('GRAPH-34..37: cyclic producer rejected, budget exhaustion flags incomplete, relative path classified, required args & inner ok:false preserved', async () => {
    const given = extractGivenTypesFromTask('Inspect src/main.js for bugs');
    assert.ok(given.givenTypes.includes('file_path'));
    assert.ok(!given.givenTypes.includes('repo_path'));

    const engine = createToolGraphEngine({
      tools: [
        {
          name: 'target_tool',
          description: 'Execute final target action',
          consumes: ['token_a'],
          produces: ['final_out'],
          inputSchema: { type: 'object', required: ['token_a'], properties: { token_a: { type: 'string' } } }
        },
        {
          name: 'cyclic_a',
          description: 'Cyclic producer A',
          consumes: ['token_b'],
          produces: ['token_a'],
          inputSchema: { type: 'object', properties: { token_b: { type: 'string' } } }
        },
        {
          name: 'cyclic_b',
          description: 'Cyclic producer B',
          consumes: ['token_a'],
          produces: ['token_b'],
          inputSchema: { type: 'object', properties: { token_a: { type: 'string' } } }
        },
        {
          name: 'good_producer',
          description: 'Acyclic producer for token_a',
          consumes: [],
          produces: ['token_a'],
          inputSchema: { type: 'object', properties: {} }
        }
      ],
      handlers: {
        target_tool: async () => ({ ok: false, tool: 'target_tool', summary: 'inner failure', error: { code: 'INNER_ERR' } })
      }
    });

    const plan = engine.findTools({ task: 'Execute final target action', budget: 4 });
    assert.ok(plan.data.selectedTools.includes('good_producer'));
    assert.ok(!plan.data.selectedTools.includes('cyclic_a'));

    const tightPlan = engine.findTools({ task: 'Execute final target action', budget: 1 });
    assert.equal(tightPlan.data.incomplete, true);
    assert.ok(Array.isArray(tightPlan.data.missingPrerequisites) && tightPlan.data.missingPrerequisites.length >= 1);

    const missingArg = await engine.callTool('target_tool', {});
    assert.equal(missingArg.ok, false);
    assert.equal(missingArg.error.code, 'MISSING_REQUIRED_ARGUMENT');

    const innerFail = await engine.callTool('target_tool', { token_a: 'abc' });
    assert.equal(innerFail.ok, false);
    assert.equal(innerFail.summary, 'inner failure');
  });

  // === frontend-engine.js, workspace-engine.js, observability-engine.js (items 38..42) ===
  test('FE-38, WS-39..40, OBS-41..42: CSS case preserved, STEERING.md imported, atomic write before DB, obs symlink/CRLF & SQL onlyBlocked', () => {
    const fe = createFrontendEngine();
    const tw = fe.cssToTailwind({ css: 'width: var(--PanelWidth); padding: calc(var(--GapSize) * 2);' });
    assert.ok(tw.data.classes.includes('w-[var(--PanelWidth)]'));
    assert.ok(tw.data.classes.includes('p-[calc(var(--GapSize)_*_2)]'));

    withTempWorkspace('lens2-ws-obs-', ({ dir, outsideDir }) => {
      const mirrorDir = path.join(dir, '.krusch-stack', 'workspace');
      fs.mkdirSync(mirrorDir, { recursive: true });
      const customSteering = '# Custom Steering\nKeep this file.\n';
      fs.writeFileSync(path.join(mirrorDir, 'STEERING.md'), customSteering, 'utf8');

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const ws = createWorkspaceEngine({ db, workspaceRoot: dir });
        const st = ws.getAgentSteering();
        assert.equal(st.data.content, customSteering);
        assert.equal(fs.readFileSync(path.join(mirrorDir, 'STEERING.md'), 'utf8'), customSteering);

        // Failed mirror write (target path is a directory) must not commit row to SQLite
        fs.mkdirSync(path.join(mirrorDir, 'blocked-dir.md'), { recursive: true });
        const badWrite = ws.writeDriveFile({ path: 'blocked-dir.md', content: 'should fail' });
        assert.equal(badWrite.ok, false);
        const row = db.prepare('SELECT * FROM workspace_files WHERE path = ?').get('blocked-dir.md');
        assert.equal(row, undefined);

        // OBS-41: fallback drift verifies realpath containment and normalizes CRLF
        fs.writeFileSync(path.join(dir, 'crlf.txt'), 'first line\r\nsecond line\r\n', 'utf8');
        const extFile = path.join(outsideDir, 'ext.txt');
        fs.writeFileSync(extFile, 'external quote\n', 'utf8');
        fs.symlinkSync(extFile, path.join(dir, 'obs-link.txt'));
        db.prepare(`
          INSERT INTO context_memories (category, content, status, provenance_file, quoted_sentence)
          VALUES ('decision', 'crlf ok', 'active', 'crlf.txt', 'first line\nsecond line')
        `).run();
        db.prepare(`
          INSERT INTO context_memories (category, content, status, provenance_file, quoted_sentence)
          VALUES ('decision', 'escape', 'active', 'obs-link.txt', 'external quote')
        `).run();

        const obs = createObservabilityEngine({ db, workspaceRoot: dir, contextEngine: null });
        const metrics = obs.getMetrics();
        assert.equal(metrics.data.memory.stale_drift, 1, 'CRLF quote is valid; symlink escape counts as drifted');

        // OBS-42: onlyBlocked applies in SQL before source LIMIT 200
        db.prepare(`
          INSERT INTO action_harness_events (event_id, session_id, tool_name, is_mutating, canonical_args_json, call_signature, decision, status, created_at_ms, updated_at_ms)
          VALUES ('ev-old-block', 'sess-1', 'write_file', 1, '{}', 'sig-0', 'BLOCK_DUPLICATE_WRITE', 'BLOCKED', 1000, 1000)
        `).run();
        const insAllow = db.prepare(`
          INSERT INTO action_harness_events (event_id, session_id, tool_name, is_mutating, canonical_args_json, call_signature, decision, status, created_at_ms, updated_at_ms)
          VALUES (?, 'sess-1', 'read_file', 0, '{}', 'sig-1', 'ALLOW', 'EXECUTED', ?, ?)
        `);
        for (let i = 0; i < 210; i += 1) {
          insAllow.run(`ev-allow-${i}`, 2000 + i, 2000 + i);
        }
        const blocked = obs.explainDecisions({ onlyBlocked: true, limit: 10 });
        assert.ok(blocked.data.decisions.some((d) => d.id === 'ev-old-block'));
      } finally {
        db.close();
      }
    });
  });

  // === R02 P0/P1 Regression Suite (items 1..14) ===
  test('R02-1 [P0]: git-engine generated repoName never overwrites colliding repository row', () => {
    withTempWorkspace('lens2-r02-gitcol-', ({ dir }) => {
      const repoA = path.join(dir, 'alpha', 'service');
      const repoB = path.join(dir, 'beta', 'service');
      fs.mkdirSync(repoA, { recursive: true });
      fs.mkdirSync(repoB, { recursive: true });
      fs.writeFileSync(path.join(repoA, 'a.js'), 'export function alphaFn() { return 1; }\n', 'utf8');
      fs.writeFileSync(path.join(repoB, 'b.js'), 'export function betaFn() { return 2; }\n', 'utf8');

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const gitEng = createGitEngine({ db, workspaceRoot: dir });
        const idxA = gitEng.indexRepo({ repoPath: repoA });
        assert.equal(idxA.ok, true);

        // Pre-seed the exact 8-char hash name that repoB would normally generate, pointing elsewhere
        const fakeOther = path.join(dir, 'other');
        fs.mkdirSync(fakeOther, { recursive: true });
        const realB = fs.realpathSync(repoB);
        // Compute expected sha256 via indexRepo's behavior by using node:crypto dynamic import-free approach:
        // insert collision via existing db row from repoA? Use createHash via fs/child_process or import.
        const hash8 = execFileSync(
          '/usr/bin/node',
          ['-e', `import('node:crypto').then(c => console.log(c.createHash('sha256').update(process.argv[1]).digest('hex').slice(0,8)))`, realB],
          { encoding: 'utf8' }
        ).trim();
        const collidingName = `service-${hash8}`;
        db.prepare(
          `INSERT INTO git_repositories (name, root_path, head_commit, indexed_at) VALUES (?, ?, 'deadbeef', datetime('now'))`
        ).run(collidingName, fakeOther);

        const idxB = gitEng.indexRepo({ repoPath: repoB });
        assert.equal(idxB.ok, true);
        assert.notEqual(idxB.data.repo, idxA.data.repo);
        assert.notEqual(idxB.data.repo, collidingName);

        const preserved = db.prepare('SELECT root_path FROM git_repositories WHERE name = ?').get(collidingName);
        assert.equal(preserved.root_path, fakeOther, 'Existing repository row must not be overwritten');
      } finally {
        db.close();
      }
    });
  });

  test('R02-2 [P0] & R02-12 [P1]: workspace-engine propagates STEERING read error and rolls back mirror on SQLite failure', () => {
    withTempWorkspace('lens2-r02-ws-', ({ dir }) => {
      const mirrorDir = path.join(dir, '.krusch-stack', 'workspace');
      fs.mkdirSync(mirrorDir, { recursive: true });
      const steeringPath = path.join(mirrorDir, 'STEERING.md');
      fs.writeFileSync(steeringPath, '# Custom Preserved Steering\n', 'utf8');

      // Use a directory named STEERING.md to guarantee a non-ENOENT read error even as root
      fs.unlinkSync(steeringPath);
      fs.mkdirSync(steeringPath);

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const ws = createWorkspaceEngine({ db, workspaceRoot: dir });
        assert.throws(() => ws.getAgentSteering(), /not a regular file|EISDIR/i);
        assert.equal(fs.statSync(steeringPath).isDirectory(), true, 'Must not overwrite existing STEERING.md path on non-ENOENT error');

        // Also test EACCES read error when running as non-root
        if (process.getuid && process.getuid() !== 0) {
          fs.rmdirSync(steeringPath);
          fs.writeFileSync(steeringPath, '# Secret Steering\n', 'utf8');
          fs.chmodSync(steeringPath, 0o000);
          try {
            assert.throws(() => ws.getAgentSteering(), /EACCES|permission/i);
            fs.chmodSync(steeringPath, 0o600);
            assert.equal(fs.readFileSync(steeringPath, 'utf8'), '# Secret Steering\n');
          } finally {
            try { fs.chmodSync(steeringPath, 0o600); } catch {}
          }
        }

        // R02-12: SQLite failure on update restores previous mirror bytes; on create unlinks new mirror
        const ok1 = ws.writeDriveFile({ path: 'notes.md', content: 'version-1' });
        assert.equal(ok1.ok, true);
        const notesDisk = path.join(mirrorDir, 'notes.md');
        assert.equal(fs.readFileSync(notesDisk, 'utf8'), 'version-1');

        db.exec(`
          CREATE TRIGGER block_ws_writes BEFORE UPDATE ON workspace_files
          BEGIN
            SELECT RAISE(ABORT, 'simulated sqlite update failure');
          END;
          CREATE TRIGGER block_ws_inserts BEFORE INSERT ON workspace_files
          WHEN NEW.path = 'brand-new.md'
          BEGIN
            SELECT RAISE(ABORT, 'simulated sqlite insert failure');
          END;
        `);

        const failUpdate = ws.writeDriveFile({ path: 'notes.md', content: 'version-2-uncommitted' });
        assert.equal(failUpdate.ok, false);
        assert.equal(fs.readFileSync(notesDisk, 'utf8'), 'version-1', 'Mirror must roll back to version-1 when SQLite update throws');

        const failInsert = ws.writeDriveFile({ path: 'brand-new.md', content: 'ghost' });
        assert.equal(failInsert.ok, false);
        assert.equal(fs.existsSync(path.join(mirrorDir, 'brand-new.md')), false, 'Newly created mirror must be unlinked when SQLite insert throws');
      } finally {
        db.close();
      }
    });
  });

  test('R02-3 [P1]: fs-engine redacts symlinked .env via both alias and target and prunes deleted directory descendants', () => {
    withTempWorkspace('lens2-r02-fs-', ({ dir }) => {
      fs.writeFileSync(path.join(dir, 'secret.env'), 'DB_PASS=ultra_secret_987\n', 'utf8');
      fs.symlinkSync(path.join(dir, 'secret.env'), path.join(dir, 'runtime-config.txt'));

      fs.writeFileSync(path.join(dir, 'plain.txt'), 'TOKEN=also_secret_654\n', 'utf8');
      fs.symlinkSync(path.join(dir, 'plain.txt'), path.join(dir, 'alias.env'));

      const docsDir = path.join(dir, 'docs');
      fs.mkdirSync(docsDir, { recursive: true });
      fs.writeFileSync(path.join(docsDir, 'note.md'), '# Doc Note\ndeleted_descendant_marker\n', 'utf8');

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const fsEng = createFsEngine({ db, workspaceRoot: dir });
        const syncRes = fsEng.sync({});
        assert.equal(syncRes.ok, true);

        const cfgPage = db.prepare('SELECT page_text FROM fs_pages WHERE file_path = ?').get('runtime-config.txt');
        assert.ok(cfgPage, 'Symlink to secret.env should be indexed');
        assert.ok(!cfgPage.page_text.includes('ultra_secret_987'), 'Target .env secret must be redacted');

        const aliasPage = db.prepare('SELECT page_text FROM fs_pages WHERE file_path = ?').get('alias.env');
        assert.ok(aliasPage, 'Symlink named alias.env should be indexed');
        assert.ok(!aliasPage.page_text.includes('also_secret_654'), 'Alias .env secret must be redacted');

        // Delete docs/ directory and targeted-sync ['docs']
        fs.rmSync(docsDir, { recursive: true, force: true });
        const targeted = fsEng.sync({ paths: ['docs'] });
        assert.ok(targeted.data.pages_removed >= 1);
        const remaining = db.prepare('SELECT file_path FROM fs_pages WHERE file_path LIKE ?').all('docs/%');
        assert.equal(remaining.length, 0, 'Deleted directory descendants must be pruned on targeted sync');
      } finally {
        db.close();
      }
    });
  });

  test('R02-4 [P1]: git-engine AST handles generic return types, multiline arrows, single-line class & delete(), Python f-strings/docstrings, and Java owner-qualified calls', () => {
    withTempWorkspace('lens2-r02-ast-', ({ dir }) => {
      fs.writeFileSync(
        path.join(dir, 'sample.ts'),
        [
          'async function load(): Promise<User> { return fetchUser(); }',
          'function unrelated() { return other(); }',
          'const format = (x) =>',
          '{ return render(x); };',
          'class Worker { run(){ go(); } idle(){ rest(); } delete(key){ remove(key); } }'
        ].join('\n'),
        'utf8'
      );
      fs.writeFileSync(
        path.join(dir, 'sample.py'),
        [
          'def greet(x):',
          '    """',
          '    def demo():',
          '        fake_call()',
          '    """',
          '    return f"result: {real(x)}"'
        ].join('\n'),
        'utf8'
      );
      const javaSrc = [
        'public class Ledger {',
        '  public static int helper() { return 1; }',
        '  public static int total() { return Ledger.helper(); }',
        '}'
      ].join('\n');

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const gitEng = createGitEngine({ db, workspaceRoot: dir });
        const idx = gitEng.indexRepo({ repoPath: dir });
        assert.equal(idx.ok, true);

        const loadEdges = db
          .prepare('SELECT to_symbol FROM git_edges WHERE repo_name = ? AND from_file = ? AND from_symbol = ?')
          .all(idx.data.repo, 'sample.ts', 'load')
          .map((r) => r.to_symbol);
        assert.deepEqual(loadEdges, ['fetchUser']);

        const formatEdges = db
          .prepare('SELECT to_symbol FROM git_edges WHERE repo_name = ? AND from_file = ? AND from_symbol = ?')
          .all(idx.data.repo, 'sample.ts', 'format')
          .map((r) => r.to_symbol);
        assert.deepEqual(formatEdges, ['render']);

        const tsSyms = db
          .prepare('SELECT symbol_name FROM git_symbols WHERE repo_name = ? AND file_path = ?')
          .all(idx.data.repo, 'sample.ts')
          .map((r) => r.symbol_name);
        assert.ok(tsSyms.includes('Worker.run'));
        assert.ok(tsSyms.includes('Worker.idle'));
        assert.ok(tsSyms.includes('Worker.delete'));

        const pySyms = db
          .prepare('SELECT symbol_name FROM git_symbols WHERE repo_name = ? AND file_path = ?')
          .all(idx.data.repo, 'sample.py')
          .map((r) => r.symbol_name);
        assert.deepEqual(pySyms, ['greet'], 'Docstring def demo() must not become a phantom symbol');

        const pyEdges = db
          .prepare('SELECT to_symbol FROM git_edges WHERE repo_name = ? AND from_file = ? AND from_symbol = ?')
          .all(idx.data.repo, 'sample.py', 'greet')
          .map((r) => r.to_symbol);
        assert.ok(pyEdges.includes('real'), 'f-string expression call real(x) must be captured');
        assert.ok(!pyEdges.includes('fake_call'), 'Docstring call must not be captured');

        const javaParsed = parseJavaSymbols(javaSrc);
        assert.ok(
          javaParsed.edges.some((e) => e.from_symbol === 'Ledger.total' && e.to_symbol === 'Ledger.helper'),
          'Same-class static Ledger.helper() call must resolve to Ledger.helper'
        );
      } finally {
        db.close();
      }
    });
  });

  test('R02-5 [P1]: git-alignment-engine avoids duplicate new-file entries, only strips paired a/b prefixes, and blames deleted HEAD files', () => {
    const newFileDiff = [
      'diff --git a/new.js b/new.js',
      'new file mode 100644',
      '--- /dev/null',
      '+++ b/new.js',
      '@@ -0,0 +1,2 @@',
      '+export const x = 1;',
      '+export const y = 2;'
    ].join('\n');
    const parsedNew = parseUnifiedDiffFiles(newFileDiff);
    assert.equal(parsedNew.length, 1, 'New-file git diff must produce exactly 1 entry');
    assert.equal(parsedNew[0].filePath, 'new.js');
    assert.equal(parsedNew[0].status, 'added');

    const unpairedPlainDiff = [
      '--- a/mod.js',
      '+++ a/mod.js',
      '@@ -1 +1 @@',
      '-old',
      '+new'
    ].join('\n');
    const parsedPlain = parseUnifiedDiffFiles(unpairedPlainDiff);
    assert.equal(parsedPlain.length, 1);
    assert.equal(parsedPlain[0].oldPath, 'a/mod.js', 'Unpaired plain diff prefix a/ must not be stripped');
    assert.equal(parsedPlain[0].newPath, 'a/mod.js');

    withTempWorkspace('lens2-r02-blame-', ({ dir }) => {
      execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'Tester'], { cwd: dir, stdio: 'ignore' });
      fs.writeFileSync(path.join(dir, 'gone.js'), 'export const keep = 1;\nexport const rule = 2;\n', 'utf8');
      execFileSync('git', ['add', 'gone.js'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'Add gone.js\n\nConstraint: preserve rule invariant'], {
        cwd: dir,
        stdio: 'ignore'
      });
      const headSha = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
      fs.unlinkSync(path.join(dir, 'gone.js'));

      const deleteDiff = [
        'diff --git a/gone.js b/gone.js',
        'deleted file mode 100644',
        '--- a/gone.js',
        '+++ /dev/null',
        '@@ -1,2 +0,0 @@',
        '-export const keep = 1;',
        '-export const rule = 2;'
      ].join('\n');

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const ctxEng = createContextEngine({ db, workspaceRoot: dir, ephemeral: true });
        ctxEng.remember({
          category: 'invariant',
          content: `Keep rule export from commit ${headSha}`,
          provenance: { file: 'gone.js', locator: 'L1-L2' }
        });
        const blamed = findBlamedDiffMemories(deleteDiff, { workspaceRoot: dir, db });
        assert.ok(blamed.length >= 1, 'Deleted tracked file must still blame removed HEAD lines');
        assert.ok(blamed.some((b) => String(b.commit_sha || '').startsWith(headSha) || String(b.summary || b.content || '').includes('rule')));
      } finally {
        db.close();
      }
    });
  });

  test('R02-6, R02-7, R02-10 [P1]: context-engine include_lineage=false, markdown budget enforcement with conflicts, and masked relocation checks', () => {
    withTempWorkspace('lens2-r02-ctx-', ({ dir }) => {
      // File with declaration ONLY inside a string literal
      fs.writeFileSync(
        path.join(dir, 'docs.js'),
        "const info = 'example: function myMovedFn() {}';\nexport { info };\n",
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const ctxEng = createContextEngine({ db, workspaceRoot: dir, ephemeral: true });

        // R02-6: include_lineage: false must not leak superseded history
        const v1 = ctxEng.remember({
          category: 'decision',
          content: 'Deprecated zephyr legacy protocol version one'
        });
        const rev = ctxEng.revise({
          action: 'supersede',
          target_id: v1.data.id,
          new_content: 'Adopted modern borealis protocol version two',
          reason: 'upgrade'
        });
        const noLin = ctxEng.retrieve({
          query: 'zephyr legacy',
          include_lineage: false
        });
        assert.equal(noLin.ok, true);
        assert.ok(noLin.data.items.every((it) => !it.lineage));
        assert.ok(!noLin.data.chronological_order.includes(v1.data.id), 'Superseded ID must not leak into chronological_order');
        assert.ok(!String(noLin.data.rendered_context).includes('zephyr legacy protocol version one'));
        assert.ok(!noLin.data.items.some((it) => it.id === rev.data.new_id), 'Superseded-only query must not surface child via lineage when include_lineage=false');

        // R02-7: include_markdown: true respects token budget for 150, 320, 400 with conflicting decisions
        ctxEng.remember({
          category: 'decision',
          content: 'Always enable strict TLS certificate pinning on gateway webhook dispatcher connections for production safety'
        });
        ctxEng.remember({
          category: 'decision',
          content: 'Never enable strict TLS certificate pinning on gateway webhook dispatcher connections for production safety'
        });
        for (const budget of [150, 320, 400]) {
          const res = ctxEng.retrieve({
            query: 'strict TLS certificate pinning gateway webhook dispatcher',
            limit_tokens: budget,
            include_markdown: true
          });
          assert.equal(res.ok, true);
          const actualTokens = estimateTokens(res.data.rendered_context);
          assert.ok(
            actualTokens <= budget,
            `rendered_context (${actualTokens} tokens) must fit within budget ${budget}`
          );
        }

        // R02-10: Relocation must not accept declaration text inside a string literal as ast_symbol_name
        db.prepare(`
          INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run('repo', 'docs.js', 'myMovedFn', 'function', 'function myMovedFn()', 1, 1, 'abc', "const info = 'example: function myMovedFn() {}';");
        const drift = evaluateSpanDrift(
          {
            provenance_file: 'missing.js',
            provenance_locator: 'L1',
            quoted_sentence: 'function myMovedFn(reformattedArg) {}',
            anchor_hash: null
          },
          dir,
          db
        );
        assert.equal(drift.moved_candidate, undefined, 'String-literal example declaration must not be suggested as ast_symbol_name relocation');
      } finally {
        db.close();
      }
    });
  });

  test('R02-8 & R02-9 [P1]: epistemic metric contexts are disjoint-safe & symmetric; prune preserves short uppercase identifiers', () => {
    const disjoint = detectStackConflicts([
      { id: 1, content: 'Set worker service cache ttl 60s for reads' },
      { id: 2, content: 'Set worker service retry backoff 5s for reads' }
    ]);
    assert.equal(disjoint.length, 0, 'Disjoint non-empty metric contexts must not conflict');

    const orderA = detectStackConflicts([
      { id: 1, content: 'Configure worker service timeout 10s' },
      { id: 2, content: 'Configure worker service timeout 10s and delay 20s' }
    ]);
    const orderB = detectStackConflicts([
      { id: 2, content: 'Configure worker service timeout 10s and delay 20s' },
      { id: 1, content: 'Configure worker service timeout 10s' }
    ]);
    assert.equal(orderA.length, 0);
    assert.equal(orderB.length, 0, 'Contextual metric conflict check must be order-independent');

    const pruned = prunePostRetrieval([
      { id: 1, content: 'Use region US' },
      { id: 2, content: 'Use region EU' }
    ]);
    assert.equal(pruned.length, 2, 'Short uppercase region identifiers US/EU must not collapse');
  });

  test('R02-11 [P1]: tool-graph rejects infeasible/cyclic transitions on primary and learned paths and normalizes dispatcher ok:false', async () => {
    const catalog = [
      { name: 'seed_a', description: 'Produce alpha seed', inputSchema: { type: 'object', properties: {} }, consumes: [], produces: ['Alpha'] },
      { name: 'bad_target', description: 'Needs infeasible CycA output', inputSchema: { type: 'object', properties: {} }, consumes: ['CycA'], produces: ['BadOut'] },
      { name: 'cyc_1', description: 'Cycle one', inputSchema: { type: 'object', properties: {} }, consumes: ['CycB'], produces: ['CycA'] },
      { name: 'cyc_2', description: 'Cycle two', inputSchema: { type: 'object', properties: {} }, consumes: ['CycA'], produces: ['CycB'] }
    ];
    const tg = createToolGraphEngine({
      tools: catalog,
      dispatcher: async (name) => {
        if (name === 'seed_a') return { ok: false, error: 'dispatcher_boom' };
        return { ok: true };
      }
    });

    tg.reportOutcome({ task: 'run alpha seed', tools: ['seed_a', 'bad_target'], success: true });
    tg.reportOutcome({ task: 'run alpha seed', tools: ['seed_a', 'bad_target'], success: true });
    tg.reportOutcome({ task: 'run alpha seed', tools: ['seed_a', 'cyc_1'], success: true });
    tg.reportOutcome({ task: 'run alpha seed', tools: ['seed_a', 'cyc_1'], success: true });

    const found = tg.findTools({ task: 'run alpha seed', budget: 4 });
    const names = found.data.tools.map((t) => t.name);
    assert.ok(names.includes('seed_a'));
    assert.ok(!names.includes('bad_target'), 'Infeasible learned target must not be admitted');
    assert.ok(!names.includes('cyc_1'), 'Cyclic learned target must not be admitted');

    const primaryBad = tg.findTools({ task: 'bad_target infeasible cyca', budget: 4 });
    assert.ok(!primaryBad.data.tools.some((t) => t.name === 'bad_target'), 'Infeasible primary target must not be admitted');

    const called = await tg.callTool({ name: 'seed_a', arguments: {} });
    assert.equal(called.ok, false, 'Dispatcher { ok: false } must be normalized to error envelope');
  });

  test('R02-13 [P1]: observability-engine applies onlyBlocked before LIMIT on ID-scoped explainDecisions branches', () => {
    withTempWorkspace('lens2-r02-obs-', ({ dir }) => {
      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        db.prepare(`
          INSERT INTO action_harness_events (event_id, session_id, tool_name, is_mutating, canonical_args_json, call_signature, decision, status, created_at_ms, updated_at_ms)
          VALUES ('ah-old-block', 'sess-id-1', 'write_file', 1, '{}', 's0', 'BLOCK_DUPLICATE_WRITE', 'BLOCKED', 1000, 1000)
        `).run();
        const insAh = db.prepare(`
          INSERT INTO action_harness_events (event_id, session_id, tool_name, is_mutating, canonical_args_json, call_signature, decision, status, created_at_ms, updated_at_ms)
          VALUES (?, 'sess-id-1', 'read_file', 0, '{}', 's1', 'ALLOW', 'EXECUTED', ?, ?)
        `);
        for (let i = 0; i < 210; i += 1) insAh.run(`ah-allow-${i}`, 2000 + i, 2000 + i);

        db.prepare(`
          INSERT INTO grounded_events (event_id, session_id, tool_name, is_mutating, canonical_args_json, call_signature, decision, status, created_at_ms, updated_at_ms)
          VALUES ('gh-old-block', 'sess-id-2', 'edit_file', 1, '{}', 'g0', 'REJECT_UNGROUNDED', 'REJECTED', 1000, 1000)
        `).run();
        const insGh = db.prepare(`
          INSERT INTO grounded_events (event_id, session_id, tool_name, is_mutating, canonical_args_json, call_signature, decision, status, created_at_ms, updated_at_ms)
          VALUES (?, 'sess-id-2', 'read_file', 0, '{}', 'g1', 'ALLOW', 'EXECUTED', ?, ?)
        `);
        for (let i = 0; i < 210; i += 1) insGh.run(`gh-allow-${i}`, 2000 + i, 2000 + i);

        const obs = createObservabilityEngine({ db, workspaceRoot: dir, contextEngine: null });
        const ahRes = obs.explainDecisions({ id: 'sess-id-1', onlyBlocked: true, limit: 10 });
        assert.ok(ahRes.data.decisions.some((d) => d.id === 'ah-old-block'), 'ID-scoped action_harness onlyBlocked must find blocked row beyond 200 newer ALLOW rows');

        const ghRes = obs.explainDecisions({ id: 'sess-id-2', onlyBlocked: true, limit: 10 });
        assert.ok(ghRes.data.decisions.some((d) => d.id === 'gh-old-block'), 'ID-scoped grounded_events onlyBlocked must find blocked row beyond 200 newer ALLOW rows');
      } finally {
        db.close();
      }
    });
  });

  test('R02-14 [P1]: frontend-engine preserves Unicode CSS custom property case while lowercasing ASCII tokens', () => {
    const fe = createFrontendEngine();
    const res = fe.cssToTailwind({
      css: '.box { width: var(--GrößeMax); border-radius: ToString; }'
    });
    assert.equal(res.ok, true);
    const out = JSON.stringify(res.data);
    assert.ok(out.includes('--GrößeMax'), `Expected --GrößeMax to preserve Unicode case in: ${out}`);
    assert.ok(out.includes('rounded-[tostring]'), `Expected CB-09 rounded-[tostring] in: ${out}`);
  });

  // === R03 P0/P1 Regression Tests (Lens 2) ===
  test('R03-1 [P0]: workspace-engine uses bounded temp basenames on long filenames and propagates rollback errors', () => {
    withTempWorkspace('lens2-r03-ws-', ({ dir }) => {
      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const ws = createWorkspaceEngine({ db, workspaceRoot: dir });
        // 245-char basename (242 + '.md') leaves <10 chars before 255-byte ext4/tmpfs NAME_MAX
        const longName = `${'a'.repeat(242)}.md`;
        const first = ws.writeDriveFile({ path: longName, content: 'v1 content' });
        assert.equal(first.ok, true);
        const diskPath = first.data.mirror_path;
        assert.equal(fs.readFileSync(diskPath, 'utf8'), 'v1 content');

        // Force DB write failure to trigger rollback using bounded temp basename
        const origPrepare = db.prepare.bind(db);
        let failInsert = true;
        db.prepare = (sql) => {
          if (failInsert && /INSERT INTO workspace_files/i.test(String(sql))) {
            return {
              run() {
                throw new Error('simulated_db_failure');
              }
            };
          }
          return origPrepare(sql);
        };

        const failedWrite = ws.writeDriveFile({ path: longName, content: 'v2 content' });
        assert.equal(failedWrite.ok, false);
        assert.match(String(failedWrite.data.error), /simulated_db_failure/);
        assert.equal(fs.readFileSync(diskPath, 'utf8'), 'v1 content', 'Rollback must restore v1 without ENAMETOOLONG');

        // Verify rollback failures are propagated instead of swallowed
        const origRenameSync = fs.renameSync;
        let renameCalls = 0;
        fs.renameSync = (...args) => {
          renameCalls += 1;
          if (renameCalls === 2) {
            const e = new Error('simulated_rollback_rename_failure');
            e.code = 'EIO';
            throw e;
          }
          return origRenameSync(...args);
        };
        try {
          const failedRollback = ws.writeDriveFile({ path: longName, content: 'v3 content' });
          assert.equal(failedRollback.ok, false);
          assert.match(
            String(failedRollback.data.error),
            /simulated_db_failure.*workspace mirror rollback failed.*simulated_rollback_rename_failure/
          );
        } finally {
          fs.renameSync = origRenameSync;
          failInsert = false;
          db.prepare = origPrepare;
        }
      } finally {
        db.close();
      }
    });
  });

  test('R03-2..6 [P1]: git-engine handles string/multiline arrows, User.from, Python f-string format specs, and Java owner-qualified stopwords', () => {
    withTempWorkspace('lens2-r03-git-', ({ dir }) => {
      fs.writeFileSync(
        path.join(dir, 'arrows.js'),
        [
          "const label = () => 'hello'",
          'const run = () => execute()',
          "const tag = () => 'world'",
          'const runBlock = () => { execBlock(); }',
          'const re = () => /foo/',
          'const afterRe = () => nextCall()',
          'const format = x =>',
          '  x ?',
          '    render(x) :',
          '    fallback()',
          'const tail = () => afterFormat()',
          'class User {',
          '  static from(row) { return decode(row) }',
          '  delete() { remove() }',
          '}'
        ].join('\n'),
        'utf8'
      );

      fs.writeFileSync(
        path.join(dir, 'fstrings.py'),
        [
          'def fmt_hex(n):',
          '    return f"{n:#04x} {label(n)}"',
          '',
          'def fmt_nested(n):',
          '    return f"{n:#{width(n)}x} {fmt_tail(n)}"',
          '',
          'def fmt_comment(n):',
          '    return f"{',
          '        n # fake_comment_in_fstring()',
          '        + real_expr(n)',
          '    }"'
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const git = createGitEngine({ db, workspaceRoot: dir });
        const idx = git.indexRepo({ repoPath: dir, repoName: 'r03-git' });
        assert.equal(idx.ok, true);

        // R03-2: masked string-returning arrows must not absorb subsequent declarations
        const labelSyms = git.searchSymbols({ repo: 'r03-git', query: 'label' }).data.symbols;
        const labelSym = labelSyms.find((s) => s.symbol_name === 'label');
        assert.ok(labelSym);
        assert.equal(labelSym.end_line, 1, 'label must end on line 1');
        assert.deepEqual(git.dependencyGraph({ repo: 'r03-git', symbol: 'label' }).data.outbound, []);
        assert.deepEqual(
          git.dependencyGraph({ repo: 'r03-git', symbol: 'run' }).data.outbound.map((e) => e.to_symbol),
          ['execute']
        );

        const tagSym = git.searchSymbols({ repo: 'r03-git', query: 'tag' }).data.symbols.find((s) => s.symbol_name === 'tag');
        assert.ok(tagSym);
        assert.equal(tagSym.end_line, 3, 'tag must end on line 3 before block arrow');
        assert.deepEqual(
          git.dependencyGraph({ repo: 'r03-git', symbol: 'runBlock' }).data.outbound.map((e) => e.to_symbol),
          ['execBlock']
        );

        const reSym = git.searchSymbols({ repo: 'r03-git', query: 're' }).data.symbols.find((s) => s.symbol_name === 're');
        assert.ok(reSym);
        assert.equal(reSym.end_line, 5, 'regex-returning arrow must not treat closing / as division continuation');
        assert.deepEqual(git.dependencyGraph({ repo: 'r03-git', symbol: 're' }).data.outbound, []);

        // R03-3: multiline concise arrow expressions preserve calls
        const fmtOut = git.dependencyGraph({ repo: 'r03-git', symbol: 'format' }).data.outbound.map((e) => e.to_symbol).sort();
        assert.deepEqual(fmtOut, ['fallback', 'render']);
        assert.deepEqual(
          git.dependencyGraph({ repo: 'r03-git', symbol: 'tail' }).data.outbound.map((e) => e.to_symbol),
          ['afterFormat']
        );

        // R03-4: class static factory method `from` extracted with its calls
        const fileSyms = git.fileSymbols({ repo: 'r03-git', file_path: 'arrows.js' }).data.symbols.map((s) => s.symbol_name);
        assert.ok(fileSyms.includes('User.from'), 'User.from must be extracted');
        assert.ok(fileSyms.includes('User.delete'), 'User.delete must be extracted');
        assert.deepEqual(
          git.dependencyGraph({ repo: 'r03-git', symbol: 'User.from' }).data.outbound.map((e) => e.to_symbol),
          ['decode']
        );
        assert.deepEqual(
          git.dependencyGraph({ repo: 'r03-git', symbol: 'User.delete' }).data.outbound.map((e) => e.to_symbol),
          ['remove']
        );

        // R03-5: Python f-string format spec `#` must not suppress subsequent expressions
        assert.deepEqual(
          git.dependencyGraph({ repo: 'r03-git', symbol: 'fmt_hex' }).data.outbound.map((e) => e.to_symbol),
          ['label']
        );
        const nestedOut = git.dependencyGraph({ repo: 'r03-git', symbol: 'fmt_nested' }).data.outbound.map((e) => e.to_symbol).sort();
        assert.deepEqual(nestedOut, ['fmt_tail', 'width']);
        const commentOut = git.dependencyGraph({ repo: 'r03-git', symbol: 'fmt_comment' }).data.outbound.map((e) => e.to_symbol);
        assert.deepEqual(commentOut, ['real_expr']);
      } finally {
        db.close();
      }
    });

    // R03-6: Java owner-qualified calls bypass JS stopwords
    const javaParsed = parseJavaSymbols([
      'public class Ledger {',
      '  public static Ledger from(String raw) { return new Ledger(); }',
      '  public static void delete(String id) {}',
      '  public void rebuild(String raw, String id) {',
      '    Ledger.delete(id);',
      '    Ledger.from(raw);',
      '    delete(id);',
      '  }',
      '}'
    ].join('\n'));
    assert.ok(
      javaParsed.edges.some((e) => e.from_symbol === 'Ledger.rebuild' && e.to_symbol === 'Ledger.delete'),
      'Ledger.delete() call must resolve despite JS stopword'
    );
    assert.ok(
      javaParsed.edges.some((e) => e.from_symbol === 'Ledger.rebuild' && e.to_symbol === 'Ledger.from'),
      'Ledger.from() call must resolve despite JS stopword'
    );
  });

  test('R03-7 [P1]: git-alignment-engine preserves real directory names on --no-prefix deletions and additions', () => {
    const noPrefixDel = [
      'diff --git a/mod.js a/mod.js',
      'deleted file mode 100644',
      '--- a/mod.js',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-export const a = 1;'
    ].join('\n');
    const parsedNoPrefix = parseUnifiedDiffFiles(noPrefixDel);
    assert.equal(parsedNoPrefix.length, 1);
    assert.equal(parsedNoPrefix[0].oldPath, 'a/mod.js');
    assert.equal(parsedNoPrefix[0].newPath, null);
    assert.equal(parsedNoPrefix[0].filePath, 'a/mod.js');

    const prefixedDel = [
      'diff --git a/mod.js b/mod.js',
      'deleted file mode 100644',
      '--- a/mod.js',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-export const a = 1;'
    ].join('\n');
    const parsedPrefixed = parseUnifiedDiffFiles(prefixedDel);
    assert.equal(parsedPrefixed.length, 1);
    assert.equal(parsedPrefixed[0].oldPath, 'mod.js');
    assert.equal(parsedPrefixed[0].newPath, null);
    assert.equal(parsedPrefixed[0].filePath, 'mod.js');

    const noPrefixAddB = [
      'diff --git b/new.js b/new.js',
      'new file mode 100644',
      '--- /dev/null',
      '+++ b/new.js',
      '@@ -0,0 +1,1 @@',
      '+export const b = 2;'
    ].join('\n');
    const parsedAddB = parseUnifiedDiffFiles(noPrefixAddB);
    assert.equal(parsedAddB.length, 1);
    assert.equal(parsedAddB[0].newPath, 'b/new.js');
    assert.equal(parsedAddB[0].filePath, 'b/new.js');
  });

  test('R03-8 [P1]: context-engine masks JS/TS regex literals containing quotes during relocation checks', () => {
    withTempWorkspace('lens2-r03-ctx-', ({ dir }) => {
      const fakeRelocFile = path.join(dir, 'regex-trap.js');
      fs.writeFileSync(
        fakeRelocFile,
        [
          "const esc1 = s => s.replace(/'/g, '&#39;');",
          'const esc2 = s => s.replace(/\'/g, "&#39;");',
          "const apostrophe = /'/g;",
          "const info = 'example: function myMovedFn() {}';",
          "const charClass = /[/']/g;",
          "const retRe = () => { return /'/g; };",
          "const fakeAfterRet = 'function otherFakeFn() {}';"
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        db.prepare(`
          INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          'demo',
          'regex-trap.js',
          'myMovedFn',
          'function',
          'function myMovedFn()',
          4,
          4,
          'hash-fake-1',
          "const info = 'example: function myMovedFn() {}';"
        );
        db.prepare(`
          INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          'demo',
          'regex-trap.js',
          'otherFakeFn',
          'function',
          'function otherFakeFn()',
          7,
          7,
          'hash-fake-2',
          "const fakeAfterRet = 'function otherFakeFn() {}';"
        );

        const drift1 = evaluateSpanDrift(
          {
            provenance_file: 'deleted-origin.js',
            provenance_locator: 'L1',
            quoted_sentence: 'function myMovedFn(reformattedArg) {}',
            anchor_hash: null
          },
          dir,
          db
        );
        assert.equal(drift1.status, 'STALE_DRIFT', 'String after regex-with-quote must not trigger false relocation');
        assert.equal(drift1.moved_candidate, undefined, `Must not relocate to regex-trap.js string literal: ${JSON.stringify(drift1)}`);

        const drift2 = evaluateSpanDrift(
          {
            provenance_file: 'deleted-origin-2.js',
            provenance_locator: 'L1',
            quoted_sentence: 'function otherFakeFn(reformattedArg) {}',
            anchor_hash: null
          },
          dir,
          db
        );
        assert.equal(drift2.status, 'STALE_DRIFT', 'String after return /regex-with-quote/ must not trigger false relocation');
        assert.equal(drift2.moved_candidate, undefined, `Must not relocate to regex-trap.js string literal: ${JSON.stringify(drift2)}`);
      } finally {
        db.close();
      }
    });
  });

  test('R03-9 [P1]: context-epistemic strips copula words so metric contexts stay intact in both orders', () => {
    const a = { id: 1, status: 'active', content: 'API database connection timeout is 30s' };
    const b = {
      id: 2,
      status: 'active',
      content: 'API database connection timeout is 30s and periodic cache refresh interval is 120s'
    };
    const c = { id: 3, status: 'active', content: 'API database connection timeout is 60s' };

    const ab = detectStackConflicts([a, b], ['api', 'database', 'connection', 'timeout']);
    const ba = detectStackConflicts([b, a], ['api', 'database', 'connection', 'timeout']);
    assert.equal(ab.length, 0, 'Timeout 30s vs timeout 30s + interval 120s must produce 0 conflicts (A,B)');
    assert.equal(ba.length, 0, 'Timeout 30s vs timeout 30s + interval 120s must produce 0 conflicts (B,A)');

    const ac = detectStackConflicts([a, c], ['api', 'database', 'connection', 'timeout']);
    assert.equal(ac.length, 1, 'Conflicting timeout 30s vs 60s must still be detected');
    assert.equal(ac[0].conflict_type, 'value_contradiction');
  });

  test('R03-10 [P1]: frontend-engine preserves Unicode symbol chars inside CSS custom property names', () => {
    const fe = createFrontendEngine();
    const res = fe.cssToTailwind({
      css: '.box { width: var(--Temp°CMax); height: var(--Icon★Active, FallbackMax); border-radius: ToString; }'
    });
    assert.equal(res.ok, true);
    const out = JSON.stringify(res.data);
    assert.ok(out.includes('--Temp°CMax'), `Expected --Temp°CMax case preservation in: ${out}`);
    assert.ok(out.includes('--Icon★Active'), `Expected --Icon★Active case preservation in: ${out}`);
    assert.ok(out.includes('fallbackmax'), `Expected ASCII fallback FallbackMax to lowercase to fallbackmax in: ${out}`);
    assert.ok(out.includes('rounded-[tostring]'), `Expected CB-09 rounded-[tostring] in: ${out}`);
  });

  // === R04 P1 Regression Suite (Lens 2, items 1..6) ===
  test('R04-1 [P1]: Python f-string :=#06x alignment specifier preserves format spec masking and walrus parens', () => {
    withTempWorkspace('lens2-r04-py-', ({ dir }) => {
      fs.writeFileSync(
        path.join(dir, 'align.py'),
        [
          'def fmt_align(n):',
          '    return f"{n:=#06x} {label(n)}"',
          '',
          'def after_fn(x):',
          '    return next_call(x)',
          '',
          'def fmt_walrus(x):',
          '    return f"{(y := get_val(x))} {tail(x)}"'
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const git = createGitEngine({ db, workspaceRoot: dir });
        const idx = git.indexRepo({ repoPath: dir, repoName: 'r04-py' });
        assert.equal(idx.ok, true);

        const alignOut = git.dependencyGraph({ repo: 'r04-py', symbol: 'fmt_align' }).data.outbound.map((e) => e.to_symbol);
        assert.deepEqual(alignOut, ['label']);

        const afterOut = git.dependencyGraph({ repo: 'r04-py', symbol: 'after_fn' }).data.outbound.map((e) => e.to_symbol);
        assert.deepEqual(afterOut, ['next_call']);

        const walrusOut = git.dependencyGraph({ repo: 'r04-py', symbol: 'fmt_walrus' }).data.outbound.map((e) => e.to_symbol).sort();
        assert.deepEqual(walrusOut, ['get_val', 'tail']);
      } finally {
        db.close();
      }
    });
  });

  test('R04-2 [P1]: Concise arrow body scanning handles !, comma declarators, JSX closing tags, multiline templates, and leading-op ternaries', () => {
    withTempWorkspace('lens2-r04-arrows-', ({ dir }) => {
      fs.writeFileSync(
        path.join(dir, 'cases.tsx'),
        [
          'const user = () => lookup()!',
          'const next = () => save()',
          'const getId = (x: Item) => x.id!',
          'const afterId = () => runAfter()',
          'const Badge = () => <span>ok</span>',
          'const Page = () => renderPage()',
          'const Icon = () => <Logo />',
          'const AfterIcon = () => paintIcon()',
          'const label = () => `first',
          'second`.trim()',
          'const afterTpl = () => finish()',
          'const format = x =>',
          '  x',
          '    // leading ternary operator after comment',
          '    ? render(x)',
          '    : fallback()',
          'const tail = () => afterFormat()',
          'const multiA = () => firstOp(), multiB = () => secondOp()',
          'const commentAfterQ = x =>',
          '  x ?',
          '    // comment-only line after ?',
          '    branchA(x)',
          '    : branchB(x)',
          'const afterCommentQ = () => doneCommentQ()',
          'const spreadStop = () => baseCall()',
          '...restItems',
          'const afterSpread = () => doneSpread()'
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const git = createGitEngine({ db, workspaceRoot: dir });
        const idx = git.indexRepo({ repoPath: dir, repoName: 'r04-arrows' });
        assert.equal(idx.ok, true);

        const symOf = (name) =>
          git.fileSymbols({ repo: 'r04-arrows', file_path: 'cases.tsx' }).data.symbols.find((s) => s.symbol_name === name);
        const outOf = (name) =>
          git.dependencyGraph({ repo: 'r04-arrows', symbol: name }).data.outbound.map((e) => e.to_symbol).sort();

        assert.equal(symOf('user').end_line, 1);
        assert.deepEqual(outOf('user'), ['lookup']);
        assert.deepEqual(outOf('next'), ['save']);

        assert.equal(symOf('getId').end_line, 3);
        assert.deepEqual(outOf('afterId'), ['runAfter']);

        assert.equal(symOf('Badge').end_line, 5);
        assert.deepEqual(outOf('Page'), ['renderPage']);

        assert.equal(symOf('Icon').end_line, 7);
        assert.deepEqual(outOf('AfterIcon'), ['paintIcon']);

        assert.equal(symOf('label').end_line, 10, 'Multiline template arrow must keep line 10');
        assert.deepEqual(outOf('label'), ['trim']);
        assert.deepEqual(outOf('afterTpl'), ['finish']);

        assert.deepEqual(outOf('format'), ['fallback', 'render']);
        assert.deepEqual(outOf('tail'), ['afterFormat']);

        assert.deepEqual(outOf('multiA'), ['firstOp']);
        assert.equal(symOf('multiA').end_line, 18);

        assert.deepEqual(outOf('commentAfterQ'), ['branchA', 'branchB']);
        assert.deepEqual(outOf('afterCommentQ'), ['doneCommentQ']);

        assert.equal(symOf('spreadStop').end_line, 25);
        assert.deepEqual(outOf('spreadStop'), ['baseCall']);
      } finally {
        db.close();
      }
    });
  });

  test('R04-3 [P1]: Java imported owners preserve JS-stopword method calls like Ledger.delete and Ledger.from', () => {
    const serviceParsed = parseJavaSymbols([
      'package example;',
      'import example.Ledger;',
      'public class Service {',
      '  public void rebuild(String raw, String id) {',
      '    Ledger.delete(id);',
      '    Ledger.from(raw);',
      '  }',
      '}'
    ].join('\n'));
    assert.ok(
      serviceParsed.edges.some((e) => e.from_symbol === 'Service.rebuild' && e.to_symbol === 'Ledger.delete'),
      `Expected Service.rebuild -> Ledger.delete, got: ${JSON.stringify(serviceParsed.edges)}`
    );
    assert.ok(
      serviceParsed.edges.some((e) => e.from_symbol === 'Service.rebuild' && e.to_symbol === 'Ledger.from'),
      `Expected Service.rebuild -> Ledger.from, got: ${JSON.stringify(serviceParsed.edges)}`
    );

    const staticParsed = parseJavaSymbols([
      'package example;',
      'import static example.Ledger.*;',
      'public class StaticCaller {',
      '  public void run(String raw, String id) {',
      '    Ledger.delete(id);',
      '    Ledger.from(raw);',
      '  }',
      '}'
    ].join('\n'));
    assert.ok(
      staticParsed.edges.some((e) => e.from_symbol === 'StaticCaller.run' && e.to_symbol === 'Ledger.delete')
    );
    assert.ok(
      staticParsed.edges.some((e) => e.from_symbol === 'StaticCaller.run' && e.to_symbol === 'Ledger.from')
    );
  });

  test('R04-4 [P1]: context-engine maskCodeLiteralsAndComments handles </ JSX, i++ / total, value! / 100, !/re/, and export default /re/', () => {
    withTempWorkspace('lens2-r04-ctx-', ({ dir }) => {
      const files = [
        {
          name: 'jsx-trap.jsx',
          sym: 'jsxFakeFn',
          lines: [
            'export const Badge = () => <span>ok</span>;',
            "const note = 'example: function jsxFakeFn() {}';"
          ]
        },
        {
          name: 'div-trap.ts',
          sym: 'divFakeFn',
          lines: [
            'const r1 = i++ / total;',
            'const r2 = value! / 100;',
            "const note = 'example: function divFakeFn() {}';"
          ]
        },
        {
          name: 'default-re-trap.js',
          sym: 'defaultReFakeFn',
          lines: [
            "export default /'/g;",
            "const info = 'example: function defaultReFakeFn() {}';"
          ]
        },
        {
          name: 'bang-re-trap.js',
          sym: 'bangReFakeFn',
          lines: [
            "const ok = !/'/.test(s);",
            "const info = 'example: function bangReFakeFn() {}';"
          ]
        }
      ];

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        for (const f of files) {
          fs.writeFileSync(path.join(dir, f.name), f.lines.join('\n'), 'utf8');
          db.prepare(`
            INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run('demo', f.name, f.sym, 'function', `function ${f.sym}()`, f.lines.length, f.lines.length, `hash-${f.sym}`, f.lines[f.lines.length - 1]);

          const drift = evaluateSpanDrift(
            {
              provenance_file: `gone-${f.name}`,
              provenance_locator: 'L1',
              quoted_sentence: `function ${f.sym}(arg) {}`,
              anchor_hash: null
            },
            dir,
            db
          );
          assert.equal(drift.status, 'STALE_DRIFT', `${f.name} must not falsely relocate`);
          assert.equal(drift.moved_candidate, undefined, `${f.name} unexpected moved_candidate: ${JSON.stringify(drift)}`);
        }

        // Also confirm real declarations AFTER division / JSX closing tags ARE still detected!
        const realJs = [
          'const r1 = i++ / total;',
          'const r2 = value! / 100;',
          'export function realAfterDiv() { return 1; }'
        ].join('\n');
        fs.writeFileSync(path.join(dir, 'real-after-div.ts'), realJs, 'utf8');
        db.prepare(`
          INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run('demo', 'real-after-div.ts', 'realAfterDiv', 'function', 'export function realAfterDiv()', 3, 3, 'hash-real', 'export function realAfterDiv() { return 1; }');
        const realDrift = evaluateSpanDrift(
          {
            provenance_file: 'old-real.ts',
            provenance_locator: 'L1',
            quoted_sentence: 'export function realAfterDiv(oldArg) { return 1; }',
            anchor_hash: null
          },
          dir,
          db
        );
        assert.equal(realDrift.moved_candidate?.file, 'real-after-div.ts', 'Real declaration after i++ / total and value! / 100 must still relocate');

        const realJsx = [
          'const a = () => <div>ok</div>;',
          'const b = () => <span>mid</span>;',
          'export function realAfterJsx() { return 2; }'
        ].join('\n');
        fs.writeFileSync(path.join(dir, 'real-after-jsx.jsx'), realJsx, 'utf8');
        db.prepare(`
          INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run('demo', 'real-after-jsx.jsx', 'realAfterJsx', 'function', 'export function realAfterJsx()', 3, 3, 'hash-real-jsx', 'export function realAfterJsx() { return 2; }');
        const realJsxDrift = evaluateSpanDrift(
          {
            provenance_file: 'old-jsx.jsx',
            provenance_locator: 'L1',
            quoted_sentence: 'export function realAfterJsx(oldArg) { return 2; }',
            anchor_hash: null
          },
          dir,
          db
        );
        assert.equal(realJsxDrift.moved_candidate?.file, 'real-after-jsx.jsx', 'Real declaration after JSX closing tags must still relocate');
      } finally {
        db.close();
      }
    });
  });

  test('R04-5 [P1]: context-epistemic normalizes : and = metric separators in both orders and through packStackTokenBudget', () => {
    const a = { id: 1, status: 'active', category: 'decision', content: 'API database connection timeout is 30s' };
    const bColon = { id: 2, status: 'active', category: 'decision', content: 'API database connection timeout: 60s' };
    const bEq = { id: 3, status: 'active', category: 'decision', content: 'API database connection timeout = 60s' };

    for (const [label, pair] of [
      ['is vs :', [a, bColon]],
      [': vs is', [bColon, a]],
      ['is vs =', [a, bEq]],
      ['= vs is', [bEq, a]]
    ]) {
      const conflicts = detectStackConflicts(pair, ['api', 'database', 'connection', 'timeout']);
      assert.equal(conflicts.length, 1, `Expected 1 conflict for ${label}, got ${JSON.stringify(conflicts)}`);
      assert.equal(conflicts[0].conflict_type, 'value_contradiction');

      const packed = packStackTokenBudget(pair, 4000, ['api', 'database', 'connection', 'timeout']);
      assert.equal(packed.conflicts.length, 1, `Expected 1 packed conflict for ${label}, got ${JSON.stringify(packed.conflicts)}`);
      assert.equal(packed.conflicts[0].conflict_type, 'value_contradiction');
    }
  });

  test('R04-6 [P1]: git-alignment-engine preserves spaced no-prefix paths in symmetric diff --git headers', () => {
    const spacedNoPrefixDel = [
      'diff --git a/plan b/mod.js a/plan b/mod.js',
      'deleted file mode 100644',
      '--- a/plan b/mod.js',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-export const x = 1;'
    ].join('\n');
    const parsedDel = parseUnifiedDiffFiles(spacedNoPrefixDel);
    assert.equal(parsedDel.length, 1);
    assert.equal(parsedDel[0].oldPath, 'a/plan b/mod.js');
    assert.equal(parsedDel[0].newPath, null);
    assert.equal(parsedDel[0].filePath, 'a/plan b/mod.js');

    const spacedNoPrefixMod = [
      'diff --git a/plan b/mod.js a/plan b/mod.js',
      '--- a/plan b/mod.js',
      '+++ a/plan b/mod.js',
      '@@ -1,1 +1,1 @@',
      '-export const x = 1;',
      '+export const x = 2;'
    ].join('\n');
    const parsedMod = parseUnifiedDiffFiles(spacedNoPrefixMod);
    assert.equal(parsedMod.length, 1);
    assert.equal(parsedMod[0].oldPath, 'a/plan b/mod.js');
    assert.equal(parsedMod[0].newPath, 'a/plan b/mod.js');
    assert.equal(parsedMod[0].filePath, 'a/plan b/mod.js');
  });

  // === R05 P1 Regression Suite (Lens 2, Astra #1..#9 + Carbon #1) ===
  test('R05-1 [P1]: Python f-string adjacent fields emit delimiter instead of phantom call edges', () => {
    withTempWorkspace('lens2-r05-py-', ({ dir }) => {
      fs.writeFileSync(
        path.join(dir, 'fmt.py'),
        [
          'def fmt(n, m):',
          '    return f"{n:=#06x} {(m + 1)}"',
          '',
          'def fmt_spec_and_call(n):',
          '    return f"{n:#<10} {label(n)}"',
          '',
          'def fmt_dict_and_next(d, m):',
          '    return f"{d[\'k\']} {(m + 2)}"',
          '',
          'def fmt_lambda(x, m):',
          '    return f"{(lambda v: v + 1)(x)} {(m + 3)}"',
          '',
          'def fmt_nested(n, x):',
          '    return f"{n:{width(x)}} {(n + 1)}"',
          '',
          'def fmt_walrus(x):',
          '    return f"{(y := get_val(x))} {(y + 1)}"'
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const git = createGitEngine({ db, workspaceRoot: dir });
        const idx = git.indexRepo({ repoPath: dir, repoName: 'r05-py' });
        assert.equal(idx.ok, true);

        const outOf = (sym) =>
          git.dependencyGraph({ repo: 'r05-py', symbol: sym }).data.outbound.map((e) => e.to_symbol).sort();

        assert.deepEqual(outOf('fmt'), [], 'Adjacent f-string fields must not merge into fmt -> n');
        assert.deepEqual(outOf('fmt_spec_and_call'), ['label']);
        assert.deepEqual(outOf('fmt_dict_and_next'), []);
        assert.deepEqual(outOf('fmt_lambda'), []);
        assert.deepEqual(outOf('fmt_nested'), ['width']);
        assert.deepEqual(outOf('fmt_walrus'), ['get_val']);
      } finally {
        db.close();
      }
    });
  });

  test('R05-2/3/4/5 [P1]: Concise arrow handles prefix ! vs TS postfix !, JSX nesting/commas, TS type args, and decimal literals', () => {
    withTempWorkspace('lens2-r05-arrows-', ({ dir }) => {
      fs.writeFileSync(
        path.join(dir, 'cases.tsx'),
        [
          'const deny = () => !',
          '  allowed()',
          'const afterDeny = () => doneDeny()',
          'const valBang = () => val!',
          'const afterValBang = () => nextVal()',
          'const callBang = () => lookup()!',
          'const afterCallBang = () => nextCall()',
          'const ViewComma = () => <div>Hello, {label()}</div>;',
          'const afterComma = () => doneComma()',
          'const ViewSelfClose = () => <div>',
          '  <Icon />',
          '  {renderBody()}</div>;',
          'const afterSelfClose = () => doneSelfClose()',
          'const ViewNested = () => <div>',
          '  <b>Hi</b>',
          '  {renderNested()}</div>;',
          'const afterNested = () => doneNested()',
          'const ViewFrag = () => <>',
          '  <span>A, {fragA()}</span>',
          '  {fragB()}</>',
          'const afterFrag = () => doneFrag()',
          'const load = () => fetchAs<Key, Value>(getUrl());',
          'const afterLoad = () => doneLoad()',
          'const decStop = () => read()',
          '.5 * afterDec()',
          'const cmpStop = () => a < b',
          'const afterCmp = () => doneCmp()'
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const git = createGitEngine({ db, workspaceRoot: dir });
        const idx = git.indexRepo({ repoPath: dir, repoName: 'r05-arrows' });
        assert.equal(idx.ok, true);

        const symOf = (name) =>
          git.fileSymbols({ repo: 'r05-arrows', file_path: 'cases.tsx' }).data.symbols.find((s) => s.symbol_name === name);
        const outOf = (name) =>
          git.dependencyGraph({ repo: 'r05-arrows', symbol: name }).data.outbound.map((e) => e.to_symbol).sort();

        // Astra R05 #2: prefix ! continues, postfix ! stops
        assert.equal(symOf('deny').end_line, 2, 'Prefix ! must continue onto next line');
        assert.deepEqual(outOf('deny'), ['allowed']);
        assert.deepEqual(outOf('afterDeny'), ['doneDeny']);

        assert.equal(symOf('valBang').end_line, 4, 'Postfix val! must not absorb next line');
        assert.deepEqual(outOf('valBang'), []);
        assert.deepEqual(outOf('afterValBang'), ['nextVal']);

        assert.equal(symOf('callBang').end_line, 6, 'Postfix lookup()! must not absorb next line');
        assert.deepEqual(outOf('callBang'), ['lookup']);
        assert.deepEqual(outOf('afterCallBang'), ['nextCall']);

        // Astra R05 #3: JSX depth tracking across commas, self-closing tags, nested tags, and fragments
        assert.equal(symOf('ViewComma').end_line, 8);
        assert.deepEqual(outOf('ViewComma'), ['label']);
        assert.deepEqual(outOf('afterComma'), ['doneComma']);

        assert.equal(symOf('ViewSelfClose').end_line, 12);
        assert.deepEqual(outOf('ViewSelfClose'), ['renderBody']);
        assert.deepEqual(outOf('afterSelfClose'), ['doneSelfClose']);

        assert.equal(symOf('ViewNested').end_line, 16);
        assert.deepEqual(outOf('ViewNested'), ['renderNested']);
        assert.deepEqual(outOf('afterNested'), ['doneNested']);

        assert.equal(symOf('ViewFrag').end_line, 20);
        assert.deepEqual(outOf('ViewFrag'), ['fragA', 'fragB']);
        assert.deepEqual(outOf('afterFrag'), ['doneFrag']);

        // Astra R05 #4: TS generic type-arg commas do not split concise arrow
        assert.equal(symOf('load').end_line, 22);
        assert.deepEqual(outOf('load'), ['getUrl']);
        assert.deepEqual(outOf('afterLoad'), ['doneLoad']);

        // Astra R05 #5: leading decimal literal does not continue concise arrow
        assert.equal(symOf('decStop').end_line, 24);
        assert.deepEqual(outOf('decStop'), ['read']);

        // Binary < comparison does not trigger JSX depth
        assert.equal(symOf('cmpStop').end_line, 26);
        assert.deepEqual(outOf('cmpStop'), []);
        assert.deepEqual(outOf('afterCmp'), ['doneCmp']);
      } finally {
        db.close();
      }
    });
  });

  test('R05-6 [P1]: Java shadowed parameters and locals do not resolve via importedOwners', () => {
    const paramShadowed = parseJavaSymbols([
      'package example;',
      'import example.Ledger;',
      'public class Service {',
      '  public void run(Other Ledger) {',
      '    Ledger.delete(1);',
      '    Ledger.from("x");',
      '  }',
      '}'
    ].join('\n'));
    assert.ok(
      !paramShadowed.edges.some((e) => e.from_symbol === 'Service.run' && e.to_symbol === 'Ledger.delete'),
      `Param-shadowed Ledger must not resolve to importedOwners: ${JSON.stringify(paramShadowed.edges)}`
    );
    assert.ok(
      !paramShadowed.edges.some((e) => e.from_symbol === 'Service.run' && e.to_symbol === 'Ledger.from'),
      `Param-shadowed Ledger.from must not resolve to importedOwners: ${JSON.stringify(paramShadowed.edges)}`
    );

    const localShadowed = parseJavaSymbols([
      'package example;',
      'import example.Ledger;',
      'public class LocalService {',
      '  public void run() {',
      '    final Other Ledger = new Other();',
      '    Ledger.delete(1);',
      '    Ledger.save(2);',
      '  }',
      '  public void unshadowed() {',
      '    Ledger.delete(9);',
      '  }',
      '}'
    ].join('\n'));
    assert.ok(
      !localShadowed.edges.some((e) => e.from_symbol === 'LocalService.run' && e.to_symbol === 'Ledger.delete'),
      `Local-shadowed Ledger.delete must not resolve via importedOwners: ${JSON.stringify(localShadowed.edges)}`
    );
    assert.ok(
      !localShadowed.edges.some((e) => e.from_symbol === 'LocalService.run' && e.to_symbol === 'Ledger.save'),
      `Local-shadowed Ledger.save must not resolve via importedOwners: ${JSON.stringify(localShadowed.edges)}`
    );
    assert.ok(
      localShadowed.edges.some((e) => e.from_symbol === 'LocalService.unshadowed' && e.to_symbol === 'Ledger.delete'),
      `Unshadowed Ledger.delete must still resolve via importedOwners: ${JSON.stringify(localShadowed.edges)}`
    );
  });

  test('R05-7/8 [P1]: context-engine masks !/re/ after control headers, blocks, and newlines, and rejects n < /re/ as closing tag', () => {
    withTempWorkspace('lens2-r05-ctx-', ({ dir }) => {
      const trapFiles = [
        { name: 'if-cond.js', sym: 'fakeIfCond', line: "if (cond) !/'/.test(s);" },
        { name: 'bare-block.js', sym: 'fakeBareBlock', line: "{ doWork(); } !/'/.test(s);" },
        { name: 'if-block.js', sym: 'fakeIfBlock', line: "if (x) { a(); } !/'/.test(s);" },
        { name: 'nl-call.js', sym: 'fakeNlCall', line: "const x = foo()\n!/'/.test(s)" },
        { name: 'nl-num.js', sym: 'fakeNlNum', line: "const x = 1\n!/'/.test(s)" },
        { name: 'nl-arr.js', sym: 'fakeNlArr', line: "const arr = [1, 2]\n!/'/.test(s)" },
        { name: 'tsx-lt-regex.tsx', sym: 'fakeTsxLtRe', line: "const ok = n < /'/.source.length;" }
      ];

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        for (const f of trapFiles) {
          const content = `${f.line}\nconst note = 'example: function ${f.sym}() {}';\n`;
          const totalLines = content.trimEnd().split('\n').length;
          fs.writeFileSync(path.join(dir, f.name), content, 'utf8');
          db.prepare(`
            INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run('demo', f.name, f.sym, 'function', `function ${f.sym}()`, totalLines, totalLines, `hash-${f.sym}`, `const note = 'example: function ${f.sym}() {}';`);

          const drift = evaluateSpanDrift(
            {
              provenance_file: `gone-${f.name}`,
              provenance_locator: 'L1',
              quoted_sentence: `function ${f.sym}(arg) {}`,
              anchor_hash: null
            },
            dir,
            db
          );
          assert.equal(drift.status, 'STALE_DRIFT', `${f.name} must not falsely relocate`);
          assert.equal(drift.moved_candidate, undefined, `${f.name} unexpected moved_candidate: ${JSON.stringify(drift)}`);
        }

        // Real declaration after if (ready) !/'/.test(text) && run(); MUST still be detected
        const realAfterIf = "if (ready) !/'/.test(text) && run(); export function real() {}\n";
        fs.writeFileSync(path.join(dir, 'real-after-if.js'), realAfterIf, 'utf8');
        db.prepare(`
          INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run('demo', 'real-after-if.js', 'real', 'function', 'export function real()', 1, 1, 'hash-real-if', realAfterIf.trim());
        const realIfDrift = evaluateSpanDrift(
          {
            provenance_file: 'old-real-if.js',
            provenance_locator: 'L1',
            quoted_sentence: 'export function real(oldArg) {}',
            anchor_hash: null
          },
          dir,
          db
        );
        assert.equal(realIfDrift.moved_candidate?.file, 'real-after-if.js', 'Real declaration after if (ready) !/\'/.test(text) must relocate');

        // Division/non-null forms (same-line and across newline) MUST NOT open a regex literal
        const divCases = [
          'value! / 100',
          'fn()! / 100',
          '(a ?? b)! / 100',
          'i++ / total',
          'value!\n/ 100',
          'i++\n/ total'
        ];
        for (let idx = 0; idx < divCases.length; idx += 1) {
          const fname = `real-div-${idx}.ts`;
          const sym = `realDiv${idx}`;
          const content = `const r = ${divCases[idx]};\nexport function ${sym}() { return 1; }\n`;
          const lineNo = content.trimEnd().split('\n').length;
          fs.writeFileSync(path.join(dir, fname), content, 'utf8');
          db.prepare(`
            INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run('demo', fname, sym, 'function', `export function ${sym}()`, lineNo, lineNo, `hash-${sym}`, `export function ${sym}() { return 1; }`);

          const d = evaluateSpanDrift(
            {
              provenance_file: `old-${fname}`,
              provenance_locator: 'L1',
              quoted_sentence: `export function ${sym}(oldArg) { return 1; }`,
              anchor_hash: null
            },
            dir,
            db
          );
          assert.equal(d.moved_candidate?.file, fname, `Real declaration after ${divCases[idx]} must still relocate`);
        }
      } finally {
        db.close();
      }
    });
  });

  test('R05-9 [P1]: context-epistemic strips numeric qualifiers before normalizing : and = separators', () => {
    const a = { id: 1, status: 'active', category: 'decision', content: 'API database connection timeout: 30s' };
    const b = { id: 2, status: 'active', category: 'decision', content: 'API database connection timeout: exactly 60s' };
    const bEq = { id: 3, status: 'active', category: 'decision', content: 'API database connection timeout = strictly 60s' };

    for (const [label, pair] of [
      [': vs : exactly', [a, b]],
      [': exactly vs :', [b, a]],
      [': vs = strictly', [a, bEq]],
      ['= strictly vs :', [bEq, a]]
    ]) {
      const conflicts = detectStackConflicts(pair, ['api', 'database', 'connection', 'timeout']);
      assert.equal(conflicts.length, 1, `Expected 1 conflict for ${label}, got ${JSON.stringify(conflicts)}`);
      assert.equal(conflicts[0].conflict_type, 'value_contradiction');

      const packed = packStackTokenBudget(pair, 4000, ['api', 'database', 'connection', 'timeout']);
      assert.equal(packed.conflicts.length, 1, `Expected 1 packed conflict for ${label}, got ${JSON.stringify(packed.conflicts)}`);
      assert.equal(packed.conflicts[0].conflict_type, 'value_contradiction');
    }
  });

  // === R06 Lens 2 P1 Regression Suite (Astra #1-#8, Carbon #1-#2) ===
  test('R06-1 [P1] (Astra #1): consecutive postfix !! vs prefix !! and contextual identifier `of!`', () => {
    withTempWorkspace('lens2-r06-bang-', ({ dir }) => {
      fs.writeFileSync(
        path.join(dir, 'bang.ts'),
        [
          'const f1 = () => value!!',
          'const g1 = () => next1()',
          'const f2 = () => fn()!!',
          'const g2 = () => next2()',
          'const f3 = () => !!',
          '  allowed()',
          'const g3 = () => next3()',
          'const f4 = () => of!',
          'const g4 = () => next4();'
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const git = createGitEngine({ db, workspaceRoot: dir });
        git.indexRepo({ repoPath: dir, repoName: 'r06-bang' });

        const symOf = (name) =>
          git.fileSymbols({ repo: 'r06-bang', file_path: 'bang.ts' }).data.symbols.find((s) => s.symbol_name === name);
        const outOf = (name) =>
          git.dependencyGraph({ repo: 'r06-bang', symbol: name }).data.outbound.map((e) => e.to_symbol).sort();

        assert.equal(symOf('f1').end_line, 1);
        assert.deepEqual(outOf('f1'), []);
        assert.deepEqual(outOf('g1'), ['next1']);

        assert.equal(symOf('f2').end_line, 3);
        assert.deepEqual(outOf('f2'), ['fn']);
        assert.deepEqual(outOf('g2'), ['next2']);

        assert.equal(symOf('f3').end_line, 6);
        assert.deepEqual(outOf('f3'), ['allowed']);
        assert.deepEqual(outOf('g3'), ['next3']);

        assert.equal(symOf('f4').end_line, 8);
        assert.deepEqual(outOf('f4'), []);
        assert.deepEqual(outOf('g4'), ['next4']);
      } finally {
        db.close();
      }
    });
  });

  test('R06-2/3/4/5 [P1] (Astra #2-#5, Carbon #1): JSX closing tag regex guard, non-JSX .ts isolation, TS generics, ternary <, non-exec span blanking', () => {
    withTempWorkspace('lens2-r06-jsx-ts-', ({ dir }) => {
      fs.writeFileSync(
        path.join(dir, 'views.tsx'),
        [
          'const A = () => <div><b>Hi</b></div>;',
          'const afterA = () => nextA();',
          'const B = () => <><span>A</span></>;',
          'const afterB = () => nextB();',
          'const C = () => <div><span>1</span><span>2</span></div>;',
          'const afterC = () => nextC();',
          'const D = () => <div>{items.map(x => <span>{x}</span>)}</div>;',
          'const afterD = () => nextD();',
          'const jsxText = () => <div>Hi, use save() here {label()}</div>;',
          'const afterJsxText = () => nextJsxText();',
          'const tsObjType = () => fetchAs<Key, { run(): void }>(getUrl());',
          'const afterTsObjType = () => nextTsObjType();',
          'const tsCondType = () => fetchAs<T extends Base ? A : B>(getCond());',
          'const afterTsCondType = () => nextTsCondType();',
          'const genTsx = () => <T extends Item>(x: T) => wrap(x);',
          'const afterGenTsx = () => nextGenTsx();',
          'const genCommaTsx = () => <T, U>(x: T, y: U) => combine(x, y);',
          'const afterGenCommaTsx = () => nextGenCommaTsx();',
          'const cmpTern = () => (a < b) ? c > (limit + 1) : false;',
          'const afterCmpTern = () => nextCmpTern();',
          'const cmpBare = () => a < b ? c > (limit + 1) : false;',
          'const afterCmpBare = () => nextCmpBare();'
        ].join('\n'),
        'utf8'
      );

      fs.writeFileSync(
        path.join(dir, 'plain.ts'),
        [
          'const gen = () => <T extends Item>(x: T) => wrap(x);',
          'const afterGen = () => nextGen();',
          'const cast = () => <Result>read();',
          'const afterCast = () => nextCast();',
          'const tsTypeArgs = () => fetchAs<Key, { run(): void }>(getUrl());',
          'const afterTsTypeArgs = () => nextTsTypeArgs();',
          'const cmpTs = () => (a < b) ? c > (limit + 1) : false;',
          'const afterCmpTs = () => nextCmpTs();'
        ].join('\n'),
        'utf8'
      );

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        const git = createGitEngine({ db, workspaceRoot: dir });
        git.indexRepo({ repoPath: dir, repoName: 'r06-jsx' });

        const symOf = (fp, name) =>
          git.fileSymbols({ repo: 'r06-jsx', file_path: fp }).data.symbols.find((s) => s.symbol_name === name);
        const outOf = (fp, name) =>
          git.dependencyGraph({ repo: 'r06-jsx', symbol: name }).data.outbound.map((e) => e.to_symbol).sort();

        // Astra #2 & Carbon #1: closing tags never wiped as regex
        assert.equal(symOf('views.tsx', 'A').end_line, 1);
        assert.deepEqual(outOf('views.tsx', 'afterA'), ['nextA']);
        assert.equal(symOf('views.tsx', 'B').end_line, 3);
        assert.deepEqual(outOf('views.tsx', 'afterB'), ['nextB']);
        assert.equal(symOf('views.tsx', 'C').end_line, 5);
        assert.deepEqual(outOf('views.tsx', 'afterC'), ['nextC']);
        assert.equal(symOf('views.tsx', 'D').end_line, 7);
        assert.ok(outOf('views.tsx', 'D').includes('map'));
        assert.deepEqual(outOf('views.tsx', 'afterD'), ['nextD']);

        // Astra #5: JSX text & TS type-arg interior blanked from call extraction
        assert.equal(symOf('views.tsx', 'jsxText').end_line, 9);
        assert.deepEqual(outOf('views.tsx', 'jsxText'), ['label']);
        assert.deepEqual(outOf('views.tsx', 'afterJsxText'), ['nextJsxText']);

        assert.equal(symOf('views.tsx', 'tsObjType').end_line, 11);
        assert.deepEqual(outOf('views.tsx', 'tsObjType'), ['getUrl']);
        assert.deepEqual(outOf('views.tsx', 'afterTsObjType'), ['nextTsObjType']);

        assert.equal(symOf('views.tsx', 'tsCondType').end_line, 13);
        assert.deepEqual(outOf('views.tsx', 'tsCondType'), ['getCond']);
        assert.deepEqual(outOf('views.tsx', 'afterTsCondType'), ['nextTsCondType']);

        // Astra #3: TS generic arrows rejected inside .tsx
        assert.equal(symOf('views.tsx', 'genTsx').end_line, 15);
        assert.deepEqual(outOf('views.tsx', 'genTsx'), ['wrap']);
        assert.deepEqual(outOf('views.tsx', 'afterGenTsx'), ['nextGenTsx']);

        assert.equal(symOf('views.tsx', 'genCommaTsx').end_line, 17);
        assert.deepEqual(outOf('views.tsx', 'genCommaTsx'), ['combine']);
        assert.deepEqual(outOf('views.tsx', 'afterGenCommaTsx'), ['nextGenCommaTsx']);

        // Astra #4: ternary comparisons never parsed as TS type args
        assert.equal(symOf('views.tsx', 'cmpTern').end_line, 19);
        assert.deepEqual(outOf('views.tsx', 'afterCmpTern'), ['nextCmpTern']);
        assert.equal(symOf('views.tsx', 'cmpBare').end_line, 21);
        assert.deepEqual(outOf('views.tsx', 'afterCmpBare'), ['nextCmpBare']);

        // Astra #3: non-JSX .ts never pushes JSX frames
        assert.equal(symOf('plain.ts', 'gen').end_line, 1);
        assert.deepEqual(outOf('plain.ts', 'gen'), ['wrap']);
        assert.deepEqual(outOf('plain.ts', 'afterGen'), ['nextGen']);

        assert.equal(symOf('plain.ts', 'cast').end_line, 3);
        assert.deepEqual(outOf('plain.ts', 'cast'), ['read']);
        assert.deepEqual(outOf('plain.ts', 'afterCast'), ['nextCast']);

        assert.equal(symOf('plain.ts', 'tsTypeArgs').end_line, 5);
        assert.deepEqual(outOf('plain.ts', 'tsTypeArgs'), ['getUrl']);
        assert.deepEqual(outOf('plain.ts', 'afterTsTypeArgs'), ['nextTsTypeArgs']);

        assert.equal(symOf('plain.ts', 'cmpTs').end_line, 7);
        assert.deepEqual(outOf('plain.ts', 'afterCmpTs'), ['nextCmpTs']);
      } finally {
        db.close();
      }
    });
  });

  test('R06-6 [P1] (Astra #6, Carbon #2): Java scope-and-offset-aware shadowing across blocks, try-with-resources, for, and multi-declarators', () => {
    const parsed = parseJavaSymbols([
      'package example;',
      'import example.Ledger;',
      'public class ScopedService {',
      '  public void blockScope() {',
      '    Ledger.before(1);',
      '    {',
      '      Other Ledger = null;',
      '      Ledger.inside(2);',
      '    }',
      '    Ledger.after(3);',
      '  }',
      '  public void tryScope() throws Exception {',
      '    try (Other Ledger = open()) {',
      '      Ledger.insideTry(1);',
      '    } catch (Exception e) {',
      '      Ledger.inCatch(2);',
      '    }',
      '    Ledger.afterTry(3);',
      '  }',
      '  public void forScope() {',
      '    for (Other a = x(), Ledger = y(); Ledger.cond(); Ledger.step()) {',
      '      Ledger.inLoop(1);',
      '    }',
      '    Ledger.afterLoop(2);',
      '  }',
      '  public void multiDeclScope() {',
      '    Ledger.beforeMulti(0);',
      '    Other first = new Other(), Ledger = new Other();',
      '    Ledger.afterMulti(1);',
      '  }',
      '  public void initializerSelf() {',
      '    Other Ledger = Ledger.create();',
      '    Ledger.afterSelf(1);',
      '  }',
      '  public void typeMatchesVar() {',
      '    Other Other = new Other(), Ledger = new Other();',
      '    Ledger.afterSame(1);',
      '  }',
      '}'
    ].join('\n'));

    const calls = (from) =>
      parsed.edges
        .filter((e) => e.from_symbol === from && e.edge_type === 'calls')
        .map((e) => e.to_symbol)
        .sort();

    // Inner block scope: before/after remain Ledger.*, inside is shadowed
    assert.ok(calls('ScopedService.blockScope').includes('Ledger.before'));
    assert.ok(calls('ScopedService.blockScope').includes('Ledger.after'));
    assert.ok(!calls('ScopedService.blockScope').includes('Ledger.inside'));
    assert.ok(calls('ScopedService.blockScope').includes('inside'));

    // Try-with-resources with constructor/method call: insideTry shadowed, catch & after not shadowed
    assert.ok(!calls('ScopedService.tryScope').includes('Ledger.insideTry'));
    assert.ok(calls('ScopedService.tryScope').includes('insideTry'));
    assert.ok(calls('ScopedService.tryScope').includes('Ledger.inCatch'));
    assert.ok(calls('ScopedService.tryScope').includes('Ledger.afterTry'));

    // For header with comma-separated initialized declarators: cond/step/inLoop shadowed, afterLoop not
    assert.ok(!calls('ScopedService.forScope').includes('Ledger.cond'));
    assert.ok(!calls('ScopedService.forScope').includes('Ledger.step'));
    assert.ok(!calls('ScopedService.forScope').includes('Ledger.inLoop'));
    assert.ok(calls('ScopedService.forScope').includes('Ledger.afterLoop'));

    // Multi-declarator with initializers: beforeMulti not shadowed, afterMulti shadowed
    assert.ok(calls('ScopedService.multiDeclScope').includes('Ledger.beforeMulti'));
    assert.ok(!calls('ScopedService.multiDeclScope').includes('Ledger.afterMulti'));
    assert.ok(calls('ScopedService.multiDeclScope').includes('afterMulti'));

    // Initializer referencing imported owner before local declaration completes
    assert.ok(calls('ScopedService.initializerSelf').includes('Ledger.create'));
    assert.ok(!calls('ScopedService.initializerSelf').includes('Ledger.afterSelf'));

    // Type name identical to first variable name must not confuse multi-declarator tail
    assert.ok(!calls('ScopedService.typeMatchesVar').includes('Ledger.afterSame'));
  });

  test('R06-7/8 [P1] (Astra #7 & #8): context-engine handles expression class/function bodies and rejects </> closing tag in plain JS/TS', () => {
    withTempWorkspace('lens2-r06-ctx-', ({ dir }) => {
      const trapFiles = [
        {
          name: 'class-expr.ts',
          sym: 'fakeClassExpr',
          content: "const ratio = +new class { valueOf() { return 6; } }! / 2; const note = '/ function fakeClassExpr() {}';\n"
        },
        {
          name: 'class-expr-nospace.ts',
          sym: 'fakeClassNoSpace',
          content: "const ratio = +new class{ valueOf() { return 6; } }! / 2; const note = '/ function fakeClassNoSpace() {}';\n"
        },
        {
          name: 'fn-expr.ts',
          sym: 'fakeFnExpr',
          content: "const ratio = +function() { return 6; }! / 2; const note = '/ function fakeFnExpr() {}';\n"
        },
        {
          name: 'class-stmt-bang-re.ts',
          sym: 'fakeClassStmt',
          content: "class Decl { m() {} } !/'/.test(s);\nconst note = 'example: function fakeClassStmt() {}';\n"
        },
        ...['js', 'mjs', 'cjs', 'ts', 'mts', 'cts'].map((ext) => ({
          name: `frag-trap.${ext}`,
          sym: `fakeFrag_${ext}`,
          content: `const x = n</> function fakeFrag_${ext}() {}/.source.length;\n`
        }))
      ];

      const db = openStackDatabase({ dbPath: ':memory:' });
      try {
        for (const f of trapFiles) {
          const lineCount = f.content.trimEnd().split('\n').length;
          fs.writeFileSync(path.join(dir, f.name), f.content, 'utf8');
          db.prepare(`
            INSERT INTO git_symbols (repo_name, file_path, symbol_name, symbol_type, signature, start_line, end_line, symbol_hash, snippet)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run('demo', f.name, f.sym, 'function', `function ${f.sym}()`, lineCount, lineCount, `hash-${f.sym}`, f.content.trim());

          const drift = evaluateSpanDrift(
            {
              provenance_file: `gone-${f.name}`,
              provenance_locator: 'L1',
              quoted_sentence: `function ${f.sym}(arg) {}`,
              anchor_hash: null
            },
            dir,
            db
          );
          assert.equal(drift.status, 'STALE_DRIFT', `${f.name} must not falsely relocate`);
          assert.equal(drift.moved_candidate, undefined, `${f.name} unexpected moved_candidate: ${JSON.stringify(drift)}`);
        }
      } finally {
        db.close();
      }
    });
  });
});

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
import { createContextEngine, evaluateSpanDrift } from '../src/engines/context-engine.js';
import { cosineSimilarity } from '../src/engines/context-lexical.js';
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
});

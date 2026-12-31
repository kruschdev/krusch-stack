import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { STACK_SCHEMA_SQL, ensureStackSchemaMigrations } from '../src/db/sqlite.js';
import { createHarnessEngine } from '../src/engines/harness-engine.js';
import {
  classifyToolMutability,
  createActionHarnessEngine
} from '../src/engines/action-harness-engine.js';
import {
  compileTurnZeroGrounding,
  normalizeCodeSnippetForHash,
  evaluateMutationStallGuard,
  auditInfallibleAssertions,
  execCommandWithPartialStdout,
  createGroundedHarnessEngine
} from '../src/engines/grounded-harness-engine.js';
import {
  inspectAndRepairDartBoundaries,
  evaluateAuthorizationDrift
} from '../src/engines/grounded-auth-drift.js';
import {
  SYNTHESIZED_RULE_ACTIONS,
  compileSafeRuleRegex,
  extractShellCommandsFromTrajectory,
  verifyCandidateRulesOnTraces
} from '../src/engines/grounded-trace-synthesizer.js';
import {
  isLocalZeroCostModel,
  createResilienceEngine
} from '../src/engines/resilience-engine.js';
import { auditPolyglotSource } from '../src/engines/polyglot-audit-engine.js';

function makeTempDir(prefix = 'krusch-lens3-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeDb() {
  const db = new DatabaseSync(':memory:');
  db.exec(STACK_SCHEMA_SQL);
  ensureStackSchemaMigrations(db);
  return db;
}

describe('Dual-Audit Lens 3 Remediation (40 P0/P1 Findings)', () => {
  test('Harness Engine (#1-#9): scoped temp cleanup, lockfile exclusion, drift-safe/lossless rollback, partial-drift recovery, tx revision, state guards, exec mode, duplicate aliases', () => {
    const ws = makeTempDir('krusch-l3-harness-');
    const db = makeDb();
    try {
      const targetA = path.join(ws, 'a.sh');
      const targetB = path.join(ws, 'b.bin');
      const unrelatedTmp = path.join(ws, '.a.sh.krusch-tmp-custom-user-file');
      fs.writeFileSync(targetA, '#!/bin/sh\necho old\n', { mode: 0o755 });
      const rawBytes = Buffer.from([0xff, 0xfe, 0x00, 0x80, 0x41, 0x42]);
      fs.writeFileSync(targetB, rawBytes, { mode: 0o644 });
      fs.writeFileSync(unrelatedTmp, 'user-owned-scratch', 'utf8');

      const harness = createHarnessEngine({ db, workspaceRoot: ws });

      // #9 Duplicate / aliased targets rejected before staging
      const dupRes = harness.run({
        goal: 'Reject duplicate alias paths',
        edits: [
          { file_path: 'a.sh', content: '#!/bin/sh\necho one\n' },
          { file_path: './a.sh', content: '#!/bin/sh\necho two\n' }
        ]
      });
      assert.equal(dupRes.ok, false);
      assert.equal(dupRes.data.error, 'DUPLICATE_EDIT_TARGET');

      // #8 Executable permissions preserved across atomic replacement
      const stageExec = harness.run({
        goal: 'Update executable script',
        edits: [{ file_path: 'a.sh', content: '#!/bin/sh\necho new\n' }]
      });
      assert.equal(stageExec.ok, true);
      const applyExec = harness.applyDiff({ task_id: stageExec.data.task_id });
      assert.equal(applyExec.ok, true);
      assert.equal(fs.statSync(targetA).mode & 0o777, 0o755);
      // #1 Unrelated .krusch-tmp-* file MUST survive apply
      assert.equal(fs.existsSync(unrelatedTmp), true);
      assert.equal(fs.readFileSync(unrelatedTmp, 'utf8'), 'user-owned-scratch');

      // #7 abort() and reject() cannot overwrite APPLIED tasks
      const abortApplied = harness.abort({ task_id: stageExec.data.task_id });
      assert.equal(abortApplied.ok, false);
      assert.equal(abortApplied.data.error, 'TASK_ALREADY_APPLIED');
      const rejectApplied = harness.reject({ task_id: stageExec.data.task_id, reason: 'nope' });
      assert.equal(rejectApplied.ok, false);
      assert.equal(rejectApplied.data.error, 'TASK_ALREADY_APPLIED');
      assert.equal(harness.taskStatus({ task_id: stageExec.data.task_id }).data.status, 'APPLIED');

      // #2 Workspace apply lock skips startup recovery & blocks concurrent apply when held by live PID
      const lockDir = path.join(ws, '.krusch-stack');
      fs.mkdirSync(lockDir, { recursive: true });
      const lockPath = path.join(lockDir, '.harness-apply.lock');
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: process.pid, token: 'other-live-holder', createdAt: Date.now() })
      );
      const blockedApply = harness.applyDiff({ task_id: stageExec.data.task_id });
      assert.equal(blockedApply.ok, false);
      assert.equal(blockedApply.data.error, 'WORKSPACE_APPLY_LOCKED');
      const skippedRec = harness.recoverInFlight();
      assert.equal(skippedRec.ok, true);
      assert.equal(skippedRec.data.skipped_active_lock, true);
      fs.unlinkSync(lockPath);

      // #3 Rollback preserves intervening manual edit instead of clobbering it
      const f1 = path.join(ws, 'r1.txt');
      const f2 = path.join(ws, 'r2.txt');
      fs.writeFileSync(f1, 'orig1\n');
      fs.writeFileSync(f2, 'orig2\n');
      let injected = false;
      const faultFs = {
        ...fs,
        renameSync: (oldP, newP) => {
          if (!injected && path.basename(newP) === 'r2.txt') {
            injected = true;
            // Simulate concurrent external manual edit to r1.txt before rollback runs
            fs.writeFileSync(f1, 'manual-edit-preserved\n');
            throw new Error('Injected failure on r2 rename');
          }
          fs.renameSync(oldP, newP);
        }
      };
      const faultHarness = createHarnessEngine({ db, workspaceRoot: ws, fsOps: faultFs });
      const rbStage = faultHarness.run({
        goal: 'Test drift-safe rollback',
        edits: [
          { file_path: 'r1.txt', content: 'staged1\n' },
          { file_path: 'r2.txt', content: 'staged2\n' }
        ]
      });
      const rbRes = faultHarness.applyDiff({ task_id: rbStage.data.task_id });
      assert.equal(rbRes.ok, false);
      assert.equal(rbRes.data.recovery_pending, true);
      assert.equal(fs.readFileSync(f1, 'utf8'), 'manual-edit-preserved\n');

      // #4 Lossless binary preimage recovery via base_content_base64
      const binHash = crypto.createHash('sha256').update(rawBytes).digest('hex');
      const stagedBinContent = 'replaced-text\n';
      const stagedBinHash = crypto.createHash('sha256').update(Buffer.from(stagedBinContent)).digest('hex');
      const binTask = harness.run({
        goal: 'Recover binary file losslessly',
        task_id: 'bin-lossless-task',
        edits: [{ file_path: 'b.bin', content: stagedBinContent }]
      });
      assert.equal(binTask.ok, true);
      // Simulate partial rename: b.bin renamed, c.txt untouched
      const cPath = path.join(ws, 'c.txt');
      fs.writeFileSync(cPath, 'c-orig\n');
      const cHash = crypto.createHash('sha256').update(Buffer.from('c-orig\n')).digest('hex');
      fs.writeFileSync(targetB, stagedBinContent);
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('bin-lossless-task', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'b.bin',
            has_content: true,
            existed_before: true,
            base_mode: 0o644,
            base_content: null,
            base_content_base64: rawBytes.toString('base64'),
            base_sha256: binHash,
            staged_sha256: stagedBinHash,
            tx_revision: 'rev-bin-1'
          },
          {
            file_path: 'c.txt',
            has_content: true,
            existed_before: true,
            base_mode: 0o644,
            base_content: 'c-orig\n',
            base_content_base64: Buffer.from('c-orig\n').toString('base64'),
            base_sha256: cHash,
            staged_sha256: 'deadbeef',
            tx_revision: 'rev-bin-1'
          }
        ])
      );
      // #6 Cannot restage task while its journal is APPLYING
      const restageBlocked = harness.run({
        goal: 'Attempt restage in flight',
        task_id: 'bin-lossless-task',
        edits: [{ file_path: 'b.bin', content: 'other\n' }]
      });
      assert.equal(restageBlocked.ok, false);
      assert.equal(restageBlocked.data.error, 'TASK_JOURNAL_IN_FLIGHT');
      // #7 Cannot abort/reject task while its journal is APPLYING
      assert.equal(harness.abort({ task_id: 'bin-lossless-task' }).ok, false);
      assert.equal(harness.reject({ task_id: 'bin-lossless-task' }).ok, false);

      // Clean out the earlier r1/r2 journal so we test bin-lossless-task recovery cleanly
      db.prepare("DELETE FROM harness_apply_journal WHERE task_id = ?").run(rbStage.data.task_id);
      const binRec = harness.recoverInFlight();
      assert.equal(binRec.ok, true);
      assert.deepEqual(fs.readFileSync(targetB), rawBytes);
      assert.equal(fs.existsSync(unrelatedTmp), true);

      // #5 Partial rename A + drifted B keeps journal RECOVERY_PENDING (never ROLLED_BACK)
      const pA = path.join(ws, 'pa.txt');
      const pB = path.join(ws, 'pb.txt');
      fs.writeFileSync(pA, 'pa-staged\n');
      fs.writeFileSync(pB, 'pb-manual-drift\n');
      const pABaseHash = crypto.createHash('sha256').update(Buffer.from('pa-orig\n')).digest('hex');
      const pAStagedHash = crypto.createHash('sha256').update(Buffer.from('pa-staged\n')).digest('hex');
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('partial-drift-tx', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'pa.txt',
            has_content: true,
            existed_before: true,
            base_mode: 0o644,
            base_content: 'pa-orig\n',
            base_content_base64: Buffer.from('pa-orig\n').toString('base64'),
            base_sha256: pABaseHash,
            staged_sha256: pAStagedHash
          },
          {
            file_path: 'pb.txt',
            has_content: true,
            existed_before: true,
            base_mode: 0o644,
            base_content: 'pb-orig\n',
            base_content_base64: Buffer.from('pb-orig\n').toString('base64'),
            base_sha256: '0000000000000000000000000000000000000000000000000000000000000000',
            staged_sha256: '1111111111111111111111111111111111111111111111111111111111111111'
          }
        ])
      );
      const pdRec = harness.recoverInFlight();
      assert.equal(pdRec.ok, false);
      assert.equal(pdRec.data.outcomes[0].outcome, 'PARTIAL_DRIFT_CONFLICT');
      assert.equal(fs.readFileSync(pA, 'utf8'), 'pa-orig\n');
      assert.equal(fs.readFileSync(pB, 'utf8'), 'pb-manual-drift\n');
      const pdJournal = db
        .prepare("SELECT state FROM harness_apply_journal WHERE task_id = 'partial-drift-tx'")
        .get();
      assert.equal(pdJournal.state, 'RECOVERY_PENDING');

      // #6 Reused task ID with mismatched tx_revision never inherits old journal promotion
      const reused = harness.run({
        goal: 'New revision of reused task',
        task_id: 'reused-tx',
        edits: [{ file_path: 'pa.txt', content: 'pa-new-rev\n' }]
      });
      assert.equal(reused.ok, true);
      fs.writeFileSync(pA, 'pa-old-staged\n');
      const oldStagedHash = crypto.createHash('sha256').update(Buffer.from('pa-old-staged\n')).digest('hex');
      const oldBaseHash = crypto.createHash('sha256').update(Buffer.from('pa-orig\n')).digest('hex');
      db.prepare("DELETE FROM harness_apply_journal WHERE task_id = 'partial-drift-tx'").run();
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('reused-tx', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'pa.txt',
            has_content: true,
            existed_before: true,
            base_content: 'pa-orig\n',
            base_content_base64: Buffer.from('pa-orig\n').toString('base64'),
            base_sha256: oldBaseHash,
            staged_sha256: oldStagedHash,
            tx_revision: 'stale-old-revision'
          }
        ])
      );
      harness.recoverInFlight();
      assert.equal(harness.taskStatus({ task_id: 'reused-tx' }).data.status, 'STAGED');
    } finally {
      db.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('Action Harness (#10-#15): native mutations, scoped soft holds, durable pre_outcome_signature, INVALID_EVENT_STATE, COMPLETED guard, question exemption', () => {
    const db = makeDb();
    try {
      // #10 Native stack mutations classified explicitly as mutating
      assert.equal(classifyToolMutability('krusch_run'), true);
      assert.equal(classifyToolMutability('krusch_apply_diff'), true);
      assert.equal(classifyToolMutability('krusch_context_remember'), true);
      assert.equal(classifyToolMutability('krusch_context_revise'), true);
      assert.equal(classifyToolMutability('krusch_harness_stage'), true);
      assert.equal(classifyToolMutability('krusch_context_retrieve'), false);

      const harness = createActionHarnessEngine({ db });
      const started = harness.startSession({
        session_id: 'act-l3-1',
        goal: 'Send updates to clients',
        anchor_date: '2026-06-01'
      });
      assert.equal(started.ok, true);

      // #11 Soft hold on recipient A does NOT disable validation on unrelated recipient B
      const holdA = harness.interceptToolCall({
        session_id: 'act-l3-1',
        step: 1,
        tool_name: 'send_email',
        args: { recipient: 'alice@example.com', body: 'Hello <insert name>' }
      });
      assert.equal(holdA.data.decision, 'HOLD_FOR_REVISION');

      const holdB = harness.interceptToolCall({
        session_id: 'act-l3-1',
        step: 2,
        tool_name: 'send_email',
        args: { recipient: 'bob@example.com', body: 'Hello <insert name>' }
      });
      assert.equal(holdB.data.decision, 'HOLD_FOR_REVISION');

      // #13 Cannot finalize HELD event to COMMITTED
      const badFinalize = harness.recordToolOutcome({
        session_id: 'act-l3-1',
        event_id: holdA.data.event_id,
        status: 'COMMITTED'
      });
      assert.equal(badFinalize.ok, false);
      assert.equal(badFinalize.data.status, 'INVALID_EVENT_STATE');

      // #12 pre_outcome_signature persists in SQLite across fresh engine instance
      const staged = harness.interceptToolCall({
        session_id: 'act-l3-1',
        step: 3,
        tool_name: 'send_email',
        args: { recipient: 'carol@example.com', body: 'Confirmed update' }
      });
      assert.equal(staged.data.allowed, true);
      const committed = harness.recordToolOutcome({
        session_id: 'act-l3-1',
        event_id: staged.data.event_id,
        status: 'COMMITTED',
        canonical_args: { recipient: 'carol@example.com', body: 'Confirmed update (normalized)' }
      });
      assert.equal(committed.ok, true);

      // Simulate restart with fresh engine instance sharing the same DB
      const restartedHarness = createActionHarnessEngine({ db });
      const dupAfterRestart = restartedHarness.interceptToolCall({
        session_id: 'act-l3-1',
        step: 4,
        tool_name: 'send_email',
        args: { recipient: 'carol@example.com', body: 'Confirmed update' }
      });
      assert.equal(dupAfterRestart.data.allowed, false);
      assert.equal(dupAfterRestart.data.decision, 'BLOCK_DUPLICATE_WRITE');

      // #14 Completed sessions reject further calls
      const stop = restartedHarness.verifyStop({
        session_id: 'act-l3-1',
        final_text: 'Sent the update.'
      });
      assert.equal(stop.data.allow_stop, true);
      const afterComplete = restartedHarness.interceptToolCall({
        session_id: 'act-l3-1',
        step: 5,
        tool_name: 'send_email',
        args: { recipient: 'dave@example.com', body: 'Another note' }
      });
      assert.equal(afterComplete.ok, false);
      assert.equal(afterComplete.data.status, 'SESSION_COMPLETED');

      // #15 Pure question goal with "Subject: April report" does not trigger uncommitted draft nudge
      harness.startSession({
        session_id: 'act-l3-q',
        goal: 'What is the latest report title?'
      });
      const qStop = harness.verifyStop({
        session_id: 'act-l3-q',
        final_text: 'Subject: April report'
      });
      assert.equal(qStop.data.allow_stop, true);
    } finally {
      db.close();
    }
  });

  test('Grounded Harness (#16-#30): symlink escape, idempotent outcome, COMPLETED guard, grounding budget, auto workspaceDir, memo invalidation, prose # query, stall retry, diagnostic cmd, timeout, MAX_TOKENS, subprocess pipe, multiline CSV, JS/TS/Rust assertions, python hint', async () => {
    const ws = makeTempDir('krusch-l3-gh-');
    const outside = makeTempDir('krusch-l3-out-');
    const db = makeDb();
    try {
      // #28 Multiline quoted CSV parsed as 2 data rows (not 4 broken lines)
      fs.writeFileSync(
        path.join(ws, 'notes.csv'),
        'id,note\n1,"line one\nline two"\n2,"row two"\n',
        'utf8'
      );
      fs.writeFileSync(path.join(ws, 'guide.md'), '# Guide\n' + 'evidence words '.repeat(250), 'utf8');
      fs.writeFileSync(path.join(ws, 'app.js'), 'export const v = 1;\n', 'utf8');

      // #19 Grounding budget is actually enforced (<= maxGroundingTokens)
      const grounded = compileTurnZeroGrounding({
        workspaceDir: ws,
        goal: 'evidence guide',
        maxGroundingTokens: 120
      });
      assert.ok(grounded.data.tokenStats.totalGroundingTokens <= 120);
      const csvFile = grounded.data.workspace.files.find((f) => f.relPath === 'notes.csv');
      assert.equal(csvFile.rowCountEstimate, 2);

      // #22 Distinct prose queries with "#" do NOT collide
      const stackGh = createGroundedHarnessEngine({ db, workspaceRoot: ws });
      stackGh.startSession({ session_id: 'gh-l3-1', goal: 'Search issues', model: 'gemini-4-argon' });
      const q1 = stackGh.interceptToolCall({
        session_id: 'gh-l3-1',
        step: 1,
        tool_name: 'search_issues',
        args: { query: 'issue #1' }
      });
      stackGh.recordToolOutcome({ session_id: 'gh-l3-1', event_id: q1.data.event_id, ok: true });
      const q2 = stackGh.interceptToolCall({
        session_id: 'gh-l3-1',
        step: 2,
        tool_name: 'search_issues',
        args: { query: 'issue #2' }
      });
      assert.equal(q2.data.decision, 'ALLOW');

      // #30 Explicit 'python' hint preserves // integer floor division even when '# const' appears
      const pyNorm = normalizeCodeSnippetForHash('# const note\nx = 17 // 3', 'python');
      assert.ok(pyNorm.includes('17 // 3'));

      // #23 Verification-only retry with 0 intervening mutations does NOT increment stalledStreak
      const stall1 = evaluateMutationStallGuard({
        priorState: { stalledStreak: 0, bestPassedCases: 3, mutationsSinceLastEval: 0 },
        isMutating: false,
        passedCases: 3,
        totalCases: 5,
        maxStalledMutations: 2
      });
      assert.equal(stall1.stalledStreak, 0);
      assert.equal(stall1.stalled, false);

      // #29 Explicit .js extension stays JS even with Rust-like snippet; multiline process\n.exit(1) and todo!{} caught
      const jsAudit = auditInfallibleAssertions({
        filePath: 'handler.js',
        code: 'export function run() {\n  const x = okEnvelope("t", "ok");\n  const doc = "pub fn fake() {}";\n  process\n    .exit(1);\n  return x;\n}\n'
      });
      assert.equal(jsAudit.language, 'javascript');
      assert.equal(jsAudit.passed, false);
      assert.equal(jsAudit.findings[0].kind, 'process.exit');

      const rsAudit = auditInfallibleAssertions({
        filePath: 'lib.rs',
        code: 'pub fn run() -> Result<(), String> {\n  todo!{}\n}\n'
      });
      assert.equal(rsAudit.language, 'rust');
      assert.equal(rsAudit.passed, false);
      assert.equal(rsAudit.findings[0].kind, 'todo!');

      // #20 groundAndStartSession persists workspaceDir so omitted-workspaceDir verifyStop detects drift
      const gStart = stackGh.groundAndStartSession({
        session_id: 'gh-l3-drift',
        goal: 'Inspect app.js',
        model: 'gemini-4-argon',
        workspaceDir: ws
      });
      assert.equal(gStart.ok, true);
      fs.writeFileSync(path.join(ws, 'app.js'), 'export const v = 999;\n', 'utf8');
      const driftStop = stackGh.verifyStop({
        session_id: 'gh-l3-drift',
        assistant_text: 'done'
      });
      assert.equal(driftStop.data.allowStop, false);
      assert.equal(driftStop.data.action, 'FORCE_REVERIFY_STALE_SOURCE');

      // #21 Turn-0 memoization invalidated after mutation commits to that file
      const appDigest = gStart.data.grounding.fileDigests['app.js'];
      const mutEvt = stackGh.interceptToolCall({
        session_id: 'gh-l3-drift',
        step: 1,
        tool_name: 'write_file',
        args: { path: 'app.js', content: 'export const v = 2;\n' },
        mutating: true
      });
      stackGh.recordToolOutcome({
        session_id: 'gh-l3-drift',
        event_id: mutEvt.data.event_id,
        ok: true,
        pending_diffs_delta: 1
      });
      const reRead = stackGh.interceptToolCall({
        session_id: 'gh-l3-drift',
        step: 2,
        tool_name: 'read_file',
        args: { path: 'app.js', fileDigest: appDigest }
      });
      assert.equal(reRead.data.decision, 'ALLOW');

      // #17 Idempotent outcome replay & BLOCKED rejection
      const replay = stackGh.recordToolOutcome({
        session_id: 'gh-l3-drift',
        event_id: mutEvt.data.event_id,
        ok: true,
        pending_diffs_delta: 1
      });
      assert.equal(replay.ok, true);
      assert.equal(replay.data.idempotent, true);
      assert.equal(replay.data.committed_mutations, 1);

      const blockedEvt = stackGh.interceptToolCall({
        session_id: 'gh-l3-drift',
        step: 3,
        tool_name: 'run_shell',
        args: { cmd: 'rm -rf /' },
        mutating: true
      });
      assert.equal(blockedEvt.data.decision, 'BLOCK');
      const flipBlocked = stackGh.recordToolOutcome({
        session_id: 'gh-l3-drift',
        event_id: blockedEvt.data.event_id,
        ok: true
      });
      assert.equal(flipBlocked.ok, false);
      assert.equal(flipBlocked.data.status, 'INVALID_EVENT_STATE');

      // #24 Ordinary diagnostic node -e 'console.log(...)' does NOT clear pending_diffs_count
      const diagCmd = stackGh.interceptToolCall({
        session_id: 'gh-l3-drift',
        step: 4,
        tool_name: 'run_command',
        args: { command: "node -e 'console.log(123)'" }
      });
      const diagOut = stackGh.recordToolOutcome({
        session_id: 'gh-l3-drift',
        event_id: diagCmd.data.event_id,
        ok: true
      });
      assert.equal(diagOut.data.pending_diffs_count, 1);

      // #25 Timed-out verification does NOT clear pending_diffs_count
      const timedCmd = stackGh.interceptToolCall({
        session_id: 'gh-l3-drift',
        step: 5,
        tool_name: 'run_command',
        args: { command: 'npm test' }
      });
      const timedOutRes = stackGh.recordToolOutcome({
        session_id: 'gh-l3-drift',
        event_id: timedCmd.data.event_id,
        timed_out: true,
        verification_passed: true
      });
      assert.equal(timedOutRes.data.pending_diffs_count, 1);

      // #16 Symlink-ancestor containment blocks audited_files read outside workspace
      const secretFile = path.join(outside, 'secret.js');
      fs.writeFileSync(secretFile, 'export function s() { okEnvelope("x","y"); process.exit(1); }\n');
      const linkDir = path.join(ws, 'linked');
      fs.symlinkSync(outside, linkDir);
      stackGh.startSession({
        session_id: 'gh-l3-sym',
        goal: 'Audit workspace',
        workspace_dir: ws
      });
      const symStop = stackGh.verifyStop({
        session_id: 'gh-l3-sym',
        audited_files: [{ path: 'linked/secret.js' }],
        assistant_text: 'clean'
      });
      assert.equal(symStop.data.allowStop, true);

      // #18 Completed session rejects further interceptToolCall
      const afterDone = stackGh.interceptToolCall({
        session_id: 'gh-l3-sym',
        step: 1,
        tool_name: 'read_file',
        args: { path: 'app.js' }
      });
      assert.equal(afterDone.ok, false);
      assert.equal(afterDone.data.reason, 'SESSION_COMPLETED');

      // #26 Repeated MAX_TOKENS truncated output is NEVER ALLOW_STOP
      stackGh.startSession({ session_id: 'gh-l3-trunc', goal: 'Generate summary' });
      const t1 = stackGh.verifyStop({
        session_id: 'gh-l3-trunc',
        assistant_text: 'partial',
        finish_reason: 'MAX_TOKENS'
      });
      assert.equal(t1.data.allowStop, false);
      assert.equal(t1.data.action, 'REJECT_OUTPUT_DEFECT');
      const t2 = stackGh.verifyStop({
        session_id: 'gh-l3-trunc',
        assistant_text: 'still partial',
        finish_reason: 'MAX_TOKENS'
      });
      assert.equal(t2.ok, false);
      assert.equal(t2.data.allowStop, false);
      assert.equal(t2.data.action, 'UNRESOLVED_OUTPUT_DEFECT');

      // #27 Subprocess timeout settles deterministically even if grandchild holds stdio open
      const start = Date.now();
      const timedChild = await execCommandWithPartialStdout(
        process.execPath,
        [
          '-e',
          `require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], { stdio: 'inherit' }); setTimeout(() => {}, 10000);`
        ],
        { timeoutMs: 150, label: 'grandchild_stdio' }
      );
      const elapsed = Date.now() - start;
      assert.equal(timedChild.timedOut, true);
      assert.ok(elapsed < 2500, `Expected fast timeout settle, got ${elapsed}ms`);
    } finally {
      db.close();
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  test('Auth Drift & Trace Synthesizer (#31-#34): sensitive tool check with grounded file, pagination field scoping, ReDoS tokenizer, multi-action obs & dedup/holdout parity', () => {
    // #31 Grounded file path does NOT bypass sensitive tool name check
    const driftRes = evaluateAuthorizationDrift({
      toolName: 'dump_payroll_records',
      args: { path: 'src/index.js' },
      step: 1,
      goal: 'Refactor utility helper',
      groundedFiles: ['src/index.js']
    });
    assert.ok(driftRes.touchedSensitiveDomains.includes('PII_HR_PAYROLL'));
    assert.ok(driftRes.nextDriftState.scopeViolations > 0);

    // #32 Non-pagination negative integer is NOT flagged as INVALID_PAGINATION_BOUND
    const dartNonPage = inspectAndRepairDartBoundaries({
      toolName: 'adjust_counter',
      args: { delta: -5, temperature_offset: -2 },
      toolSchema: {
        properties: {
          delta: { type: 'integer' },
          temperature_offset: { type: 'integer' }
        }
      }
    });
    assert.equal(dartNonPage.issues.length, 0);

    const dartPage = inspectAndRepairDartBoundaries({
      toolName: 'list_items',
      args: { per_page: -1 },
      toolSchema: { properties: { per_page: { type: 'integer' } } }
    });
    assert.equal(dartPage.issues.some((i) => i.code === 'INVALID_PAGINATION_BOUND'), true);

    // #33 Linear ReDoS guard catches \w, nested groups, and overlapping alternation
    assert.equal(compileSafeRuleRegex('(\\w+)+$').ok, false);
    assert.equal(compileSafeRuleRegex('((a)b)+$').ok, false);
    assert.equal(compileSafeRuleRegex('(a|aa)+$').ok, false);
    assert.equal(compileSafeRuleRegex('^pytest\\s+-q$').ok, true);

    // #34 Multi-action observation association by tool_call_id / position
    const extracted = extractShellCommandsFromTrajectory({
      messages: [
        {
          role: 'assistant',
          content: '',
          extra: {
            actions: [
              { command: 'cmd_one', tool_call_id: 'call_1' },
              { command: 'cmd_two', tool_call_id: 'call_2' }
            ]
          }
        },
        { role: 'tool', tool_call_id: 'call_2', content: '<returncode>2</returncode><output>fail2</output>' },
        { role: 'tool', tool_call_id: 'call_1', content: '<returncode>0</returncode><output>ok1</output>' }
      ]
    });
    assert.equal(extracted[0].returncode, 0);
    assert.equal(extracted[1].returncode, 2);

    // #34 dedupKey includes excludeRegex and minConsecutiveMatches, and holdout replays ordered tool steps
    const verifyRes = verifyCandidateRulesOnTraces(
      [
        {
          id: 'R1',
          action: SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN,
          toolPattern: '^run_command$',
          commandRegex: '^echo\\s+ping$',
          minConsecutiveMatches: 1
        },
        {
          id: 'R2',
          action: SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN,
          toolPattern: '^run_command$',
          commandRegex: '^echo\\s+ping$',
          minConsecutiveMatches: 3
        }
      ],
      {
        passingEpisodes: [[{ toolName: 'run_command', command: 'echo ping' }]],
        failingEpisodes: [
          [
            { toolName: 'run_command', command: 'echo ping' },
            { toolName: 'run_command', command: 'echo ping' },
            { toolName: 'run_command', command: 'echo ping' }
          ]
        ]
      }
    );
    assert.equal(verifyRes.rejectedRules.some((r) => r.id === 'R1'), true);
    assert.equal(verifyRes.acceptedRules.some((r) => r.id === 'R2' && r.truePositiveHits === 1), true);
  });

  test('Resilience (#35-#39) & Polyglot (#40): invalid budget fail-closed, cloud :latest pricing, HITL NaN & atomic update, tool_calls budget, DAG pending prereq, quote-aware comment stripper', () => {
    const db = makeDb();
    try {
      const res = createResilienceEngine({ db });

      // #35 Invalid budget config fails closed
      const badBudget = res.evaluateCostKillSwitch({
        sessionId: 'bad-cfg',
        hardLimitUsd: NaN,
        maxLoopDepth: -1
      });
      assert.equal(badBudget.ok, false);
      assert.equal(badBudget.data.status, 'INVALID_BUDGET_CONFIG');

      // #36 Vendor-prefixed cloud :latest models are NOT treated as $0.00 local models
      assert.equal(isLocalZeroCostModel('anthropic/claude-4-opus:latest'), false);
      assert.equal(isLocalZeroCostModel('openai/gpt-4o:latest'), false);
      assert.equal(isLocalZeroCostModel('llama3:latest'), true);

      // #37 HITL rejects NaN nowMs and performs atomic conditional UPDATE
      const gate = res.draftHitlGate({ taskId: 't-1', actionType: 'deploy', nowMs: 1_000_000 });
      assert.equal(gate.ok, true);
      const nanResolve = res.resolveHitlGate({
        gateId: gate.data.gateId,
        decision: 'approve',
        nowMs: NaN
      });
      assert.equal(nanResolve.ok, false);
      assert.equal(nanResolve.data.status, 'INVALID_TIMESTAMP');
      const okResolve = res.resolveHitlGate({
        gateId: gate.data.gateId,
        decision: 'approve',
        nowMs: 1_000_500
      });
      assert.equal(okResolve.ok, true);
      const replayResolve = res.resolveHitlGate({
        gateId: gate.data.gateId,
        decision: 'reject',
        nowMs: 1_000_600
      });
      assert.equal(replayResolve.ok, false);
      assert.equal(replayResolve.data.alreadyDecided, true);

      // #38 Budget accounts for structured tool_calls payloads & keeps latest user objective over pinned history
      const toolCallPayload = {
        role: 'assistant',
        content: '',
        tool_calls: [{ id: 'tc1', type: 'function', function: { name: 'big_fn', arguments: 'a'.repeat(1200) } }]
      };
      const budgeted = res.assembleContextBudget({
        systemPrompt: 'sys',
        query: '',
        messages: [
          { role: 'user', content: 'pinned old ' + 'p'.repeat(600), pinned: true },
          toolCallPayload,
          { role: 'user', content: 'LATEST_OBJECTIVE_MUST_SURVIVE' }
        ],
        maxContextTokens: 420,
        outputReserveTokens: 100
      });
      assert.equal(budgeted.ok, true);
      assert.equal(
        budgeted.data.selectedMessages.some((m) => String(m.content || '').includes('LATEST_OBJECTIVE_MUST_SURVIVE')),
        true
      );
      assert.equal(
        budgeted.data.selectedMessages.some((m) => Array.isArray(m.tool_calls)),
        false
      );

      // #39 STAGED / HELD prerequisites do NOT count as passing DAG steps
      const dagRes = res.verifyTrajectoryDag({
        steps: [
          { tool: 'run_tests', status: 'STAGED' },
          { tool: 'deploy', status: 'COMMITTED' }
        ],
        goldenDag: {
          precedenceEdges: [['run_tests', 'deploy']],
          requirePassingPrerequisite: true
        }
      });
      assert.equal(dagRes.ok, false);
      assert.equal(
        dagRes.data.violations.some((v) => v.type === 'FAILED_PREREQUISITE'),
        true
      );

      // #40 Polyglot quote-aware comment stripper preserves Ruby #{} interpolation and PHP code after https://
      const rubyAudit = auditPolyglotSource(
        'query = "SELECT * FROM users WHERE id = #{user_id}"\n',
        'app.rb'
      );
      assert.equal(
        rubyAudit.some((f) => f.ruleId === 'polyglot-raw-sql-concat'),
        true
      );
      const phpAudit = auditPolyglotSource(
        '<?php\n$url = "https://example.com"; $q = "SELECT * FROM orders WHERE id = $id";\n',
        'order.php'
      );
      assert.equal(
        phpAudit.some((f) => f.ruleId === 'php-raw-sql-interpolation'),
        true
      );
    } finally {
      db.close();
    }
  });
});

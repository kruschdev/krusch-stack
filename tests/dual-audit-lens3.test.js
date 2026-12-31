import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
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
  hasInlineVerifyAssertionEvidence,
  verifyCandidateRulesOnTraces
} from '../src/engines/grounded-trace-synthesizer.js';
import {
  isLocalZeroCostModel,
  computeModelCostUsd,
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

      // R02 #4: Second recoverInFlight() call MUST preserve RECOVERY_PENDING (never clear to ROLLED_BACK/REJECTED)
      const pdRec2 = harness.recoverInFlight();
      assert.equal(pdRec2.ok, false);
      assert.equal(pdRec2.data.outcomes[0].outcome, 'PARTIAL_DRIFT_CONFLICT');
      const pdJournal2 = db
        .prepare("SELECT state FROM harness_apply_journal WHERE task_id = 'partial-drift-tx'")
        .get();
      assert.equal(pdJournal2.state, 'RECOVERY_PENDING');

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

  test('R02 P0/P1 Remediation (#1-#22): pre-rename drift check, atomic task claim & rev check, live/uninitialized lock grace, partial-drift persistence, terminal abort/reject guards, duplicate files[], native grounded mutators, to_email/fallback target keys, COMPLETED outcome guard, grounded outcome tx race, canonical mutated paths, SQL syntax prose, quoted inline assert, failing case counts, quoted empty CSV, maxGroundingTokens 0, obs stealing, streak flat corpus, :latest pricing, metadata-overhead objective truncation, DAG status precedence, Rust lifetimes', () => {
    const ws = makeTempDir('krusch-l3-r02-');
    const db = makeDb();
    try {
      // --- R02 #1: Intervening edit between temp staging and renameSync triggers drift rollback ---
      const d1 = path.join(ws, 'd1.txt');
      const d2 = path.join(ws, 'd2.txt');
      fs.writeFileSync(d1, 'orig-d1\n');
      fs.writeFileSync(d2, 'orig-d2\n');
      let driftInjected = false;
      const preRenameDriftFs = {
        ...fs,
        fsyncSync: (fd) => {
          if (!driftInjected && fs.existsSync(d2)) {
            driftInjected = true;
            // Mutate d2.txt after pre-flight SHA check & temp write, before renameSync
            fs.writeFileSync(d2, 'external-intervening-edit\n');
          }
          fs.fsyncSync(fd);
        }
      };
      const driftHarness = createHarnessEngine({ db, workspaceRoot: ws, fsOps: preRenameDriftFs });
      const dTask = driftHarness.run({
        goal: 'Detect pre-rename intervening edit',
        edits: [
          { file_path: 'd1.txt', content: 'staged-d1\n' },
          { file_path: 'd2.txt', content: 'staged-d2\n' }
        ]
      });
      const dApply = driftHarness.applyDiff({ task_id: dTask.data.task_id });
      assert.equal(dApply.ok, false);
      assert.equal(dApply.data.error, 'WORKING_TREE_DRIFT_DETECTED');
      assert.equal(dApply.data.drifted_file, 'd2.txt');
      assert.equal(fs.readFileSync(d1, 'utf8'), 'orig-d1\n');
      assert.equal(fs.readFileSync(d2, 'utf8'), 'external-intervening-edit\n');

      // --- R02 #2: Reused task ID claimed before temp staging & APPLIED promotion checks tx_revision ---
      const harness = createHarnessEngine({ db, workspaceRoot: ws });
      const revTarget = path.join(ws, 'rev.txt');
      fs.writeFileSync(revTarget, 'rev-orig\n');
      const restageDuringClaimFs = {
        ...fs,
        openSync: (p, flags, mode) => {
          if (String(p).includes('.rev.txt.krusch-tmp-')) {
            // During Phase 1 temp staging, journal must ALREADY be APPLYING so restage is rejected!
            const blocked = harness.run({
              goal: 'Attempt restage during Phase 1 temp staging',
              task_id: 'claim-before-temp-tx',
              edits: [{ file_path: 'rev.txt', content: 'hijacked\n' }]
            });
            assert.equal(blocked.ok, false);
            assert.equal(blocked.data.error, 'TASK_JOURNAL_IN_FLIGHT');
          }
          return fs.openSync(p, flags, mode);
        }
      };
      const claimHarness = createHarnessEngine({ db, workspaceRoot: ws, fsOps: restageDuringClaimFs });
      const claimTask = claimHarness.run({
        goal: 'Claim before temp staging',
        task_id: 'claim-before-temp-tx',
        edits: [{ file_path: 'rev.txt', content: 'rev-new\n' }]
      });
      assert.equal(claimTask.ok, true);
      const claimApply = claimHarness.applyDiff({ task_id: 'claim-before-temp-tx' });
      assert.equal(claimApply.ok, true);
      assert.equal(fs.readFileSync(revTarget, 'utf8'), 'rev-new\n');

      // --- R02 #2b: If task row's tx_revision changes before Phase 4 commit, APPLIED promotion is rejected ---
      const revMismatchFile = path.join(ws, 'revm.txt');
      fs.writeFileSync(revMismatchFile, 'v0\n');
      let mutatedDbRev = false;
      const revMismatchFs = {
        ...fs,
        renameSync: (oldP, newP) => {
          fs.renameSync(oldP, newP);
          if (!mutatedDbRev && path.basename(newP) === 'revm.txt') {
            mutatedDbRev = true;
            // Simulate stale/overwritten task revision right before Phase 4
            db.prepare('UPDATE harness_tasks SET files_json = ? WHERE task_id = ?').run(
              JSON.stringify([{ file_path: 'revm.txt', content: 'other\n', tx_revision: 'other-rev-999' }]),
              'rev-phase4-tx'
            );
          }
        }
      };
      const revMismatchHarness = createHarnessEngine({ db, workspaceRoot: ws, fsOps: revMismatchFs });
      revMismatchHarness.run({
        goal: 'Phase 4 revision check',
        task_id: 'rev-phase4-tx',
        edits: [{ file_path: 'revm.txt', content: 'v1\n' }]
      });
      const revMismatchApply = revMismatchHarness.applyDiff({ task_id: 'rev-phase4-tx' });
      assert.equal(revMismatchApply.ok, false);
      assert.equal(revMismatchApply.data.recovery_pending, true);
      assert.equal(harness.taskStatus({ task_id: 'rev-phase4-tx' }).data.status, 'STAGED');
      db.prepare("DELETE FROM harness_apply_journal WHERE task_id = 'rev-phase4-tx'").run();

      // --- R02 #3: Live PID lock preserved regardless of age; freshly-created empty lock respected ---
      const lockDir = path.join(ws, '.krusch-stack');
      fs.mkdirSync(lockDir, { recursive: true });
      const lockPath = path.join(lockDir, '.harness-apply.lock');
      const oldCreatedAt = Date.now() - 60 * 60 * 1000; // 1 hour old, but LIVE PID!
      fs.writeFileSync(lockPath, JSON.stringify({ pid: process.pid, token: 'live-old', createdAt: oldCreatedAt }));
      const liveOldRes = harness.applyDiff({ task_id: 'claim-before-temp-tx' });
      assert.equal(liveOldRes.ok, false);
      assert.equal(liveOldRes.data.error, 'WORKSPACE_APPLY_LOCKED');
      assert.equal(fs.existsSync(lockPath), true);
      // Fresh empty lockfile (initializing) must NOT be reclaimed within grace window
      fs.writeFileSync(lockPath, '');
      const emptyFreshRes = harness.applyDiff({ task_id: 'claim-before-temp-tx' });
      assert.equal(emptyFreshRes.ok, false);
      assert.equal(emptyFreshRes.data.error, 'WORKSPACE_APPLY_LOCKED');
      assert.equal(fs.existsSync(lockPath), true);
      // Aged empty lockfile past grace window IS reclaimed cleanly
      const pastDate = new Date(Date.now() - 10_000);
      fs.utimesSync(lockPath, pastDate, pastDate);
      const staleEmptyTask = harness.run({
        goal: 'Apply after aged empty lock reclaimed',
        edits: [{ file_path: 'rev.txt', content: 'rev-after-stale-lock\n' }]
      });
      const reclaimedApply = harness.applyDiff({ task_id: staleEmptyTask.data.task_id });
      assert.equal(reclaimedApply.ok, true);

      // --- R02 #4: Partial-drift recovery keeps RECOVERY_PENDING on 2nd call (also covered above) ---
      const pA = path.join(ws, 'r02_pa.txt');
      const pB = path.join(ws, 'r02_pb.txt');
      fs.writeFileSync(pA, 'pa-staged\n');
      fs.writeFileSync(pB, 'pa-external-drift\n');
      const paBase = crypto.createHash('sha256').update(Buffer.from('pa-orig\n')).digest('hex');
      const paStaged = crypto.createHash('sha256').update(Buffer.from('pa-staged\n')).digest('hex');
      harness.run({
        goal: 'Partial drift task',
        task_id: 'r02-pd-task',
        edits: [{ file_path: 'r02_pa.txt', content: 'pa-staged\n' }]
      });
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('r02-pd-task', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'r02_pa.txt',
            has_content: true,
            existed_before: true,
            base_content_base64: Buffer.from('pa-orig\n').toString('base64'),
            base_sha256: paBase,
            staged_sha256: paStaged
          },
          {
            file_path: 'r02_pb.txt',
            has_content: true,
            existed_before: true,
            base_content_base64: Buffer.from('pb-orig\n').toString('base64'),
            base_sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            staged_sha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
          }
        ])
      );
      assert.equal(harness.recoverInFlight().ok, false);
      assert.equal(harness.recoverInFlight().ok, false);
      assert.equal(
        db.prepare("SELECT state FROM harness_apply_journal WHERE task_id = 'r02-pd-task'").get().state,
        'RECOVERY_PENDING'
      );
      assert.equal(harness.taskStatus({ task_id: 'r02-pd-task' }).data.status, 'STAGED');
      db.prepare("DELETE FROM harness_apply_journal WHERE task_id = 'r02-pd-task'").run();

      // --- R02 #5: ABORTED <-> REJECTED cross-transitions rejected atomically ---
      const tTermA = harness.run({
        goal: 'Abort then try reject',
        edits: [{ file_path: 'term_a.txt', content: 'a\n' }]
      });
      assert.equal(harness.abort({ task_id: tTermA.data.task_id }).ok, true);
      const rejAfterAbort = harness.reject({ task_id: tTermA.data.task_id, reason: 'cross' });
      assert.equal(rejAfterAbort.ok, false);
      assert.equal(rejAfterAbort.data.error, 'TASK_STATE_CONFLICT');
      assert.equal(harness.taskStatus({ task_id: tTermA.data.task_id }).data.status, 'ABORTED');

      const tTermR = harness.run({
        goal: 'Reject then try abort',
        edits: [{ file_path: 'term_r.txt', content: 'r\n' }]
      });
      assert.equal(harness.reject({ task_id: tTermR.data.task_id, reason: 'no' }).ok, true);
      const abortAfterRej = harness.abort({ task_id: tTermR.data.task_id });
      assert.equal(abortAfterRej.ok, false);
      assert.equal(abortAfterRej.data.error, 'TASK_STATE_CONFLICT');
      assert.equal(harness.taskStatus({ task_id: tTermR.data.task_id }).data.status, 'REJECTED');

      // --- R02 #6: Duplicate content edits via `files` return DUPLICATE_EDIT_TARGET ---
      const dupFilesRes = harness.run({
        goal: 'Duplicate content edit in files array',
        edits: [{ file_path: 'dup.txt', content: 'first\n' }],
        files: [{ file_path: './dup.txt', content: 'second\n' }]
      });
      assert.equal(dupFilesRes.ok, false);
      assert.equal(dupFilesRes.data.error, 'DUPLICATE_EDIT_TARGET');

      // --- R02 #7: Native mutators include krusch_grounded_intercept & krusch_grounded_verify_stop ---
      assert.equal(classifyToolMutability('krusch_grounded_intercept'), true);
      assert.equal(classifyToolMutability('krusch_grounded_verify_stop'), true);

      // --- R02 #8: to_email and unrecognized target keys do NOT share empty retry allowance ---
      const act = createActionHarnessEngine({ db });
      act.startSession({ session_id: 'r02-act-1', goal: 'Email recipients' });
      const holdTo1 = act.interceptToolCall({
        session_id: 'r02-act-1',
        step: 1,
        tool_name: 'send_email',
        args: { to_email: 'one@example.com', body: 'Hello <insert name>' }
      });
      const holdTo2 = act.interceptToolCall({
        session_id: 'r02-act-1',
        step: 2,
        tool_name: 'send_email',
        args: { to_email: 'two@example.com', body: 'Hello <insert name>' }
      });
      assert.equal(holdTo1.data.decision, 'HOLD_FOR_REVISION');
      assert.equal(holdTo2.data.decision, 'HOLD_FOR_REVISION');

      const holdUnk1 = act.interceptToolCall({
        session_id: 'r02-act-1',
        step: 3,
        tool_name: 'send_email',
        args: { custom_dest: 'alpha', body: 'Hello <insert name>' }
      });
      const holdUnk2 = act.interceptToolCall({
        session_id: 'r02-act-1',
        step: 4,
        tool_name: 'send_email',
        args: { custom_dest: 'beta', body: 'Hello <insert name>' }
      });
      assert.equal(holdUnk1.data.decision, 'HOLD_FOR_REVISION');
      assert.equal(holdUnk2.data.decision, 'HOLD_FOR_REVISION');

      // --- R02 #9: COMPLETED sessions reject outstanding staged outcomes, allow exact same-state replay ---
      const stagedAct = act.interceptToolCall({
        session_id: 'r02-act-1',
        step: 5,
        tool_name: 'send_email',
        args: { to_email: 'ok@example.com', body: 'Clean note' }
      });
      const stagedAct2 = act.interceptToolCall({
        session_id: 'r02-act-1',
        step: 6,
        tool_name: 'send_email',
        args: { to_email: 'pending@example.com', body: 'Still staged' }
      });
      assert.equal(
        act.recordToolOutcome({
          session_id: 'r02-act-1',
          event_id: stagedAct.data.event_id,
          status: 'COMMITTED'
        }).ok,
        true
      );
      assert.equal(act.verifyStop({ session_id: 'r02-act-1', final_text: 'Done' }).data.allow_stop, true);
      // Exact same-state replay remains allowed
      const replayAct = act.recordToolOutcome({
        session_id: 'r02-act-1',
        event_id: stagedAct.data.event_id,
        status: 'COMMITTED'
      });
      assert.equal(replayAct.ok, true);
      assert.equal(replayAct.data.idempotent, true);
      // New state transition on outstanding staged event MUST fail
      const lateOutcome = act.recordToolOutcome({
        session_id: 'r02-act-1',
        event_id: stagedAct2.data.event_id,
        status: 'COMMITTED'
      });
      assert.equal(lateOutcome.ok, false);
      assert.equal(lateOutcome.data.status, 'SESSION_COMPLETED');

      // Grounded COMPLETED session outcome guard + R02 #10 atomic outcome read
      const gh = createGroundedHarnessEngine({ db, workspaceRoot: ws });
      gh.startSession({ session_id: 'r02-gh-done', goal: 'Run check', model: 'gemini-4-argon' });
      const ghEvt = gh.interceptToolCall({
        session_id: 'r02-gh-done',
        step: 1,
        tool_name: 'read_file',
        args: { path: 'd1.txt' }
      });
      const ghPending = gh.interceptToolCall({
        session_id: 'r02-gh-done',
        step: 2,
        tool_name: 'read_file',
        args: { path: 'd2.txt' }
      });
      assert.equal(gh.recordToolOutcome({ session_id: 'r02-gh-done', event_id: ghEvt.data.event_id, ok: true }).ok, true);
      assert.equal(gh.verifyStop({ session_id: 'r02-gh-done', assistant_text: 'done' }).data.allowStop, true);
      const ghReplay = gh.recordToolOutcome({ session_id: 'r02-gh-done', event_id: ghEvt.data.event_id, ok: true });
      assert.equal(ghReplay.ok, true);
      assert.equal(ghReplay.data.idempotent, true);
      const ghLate = gh.recordToolOutcome({ session_id: 'r02-gh-done', event_id: ghPending.data.event_id, ok: true });
      assert.equal(ghLate.ok, false);
      assert.equal(ghLate.data.status, 'SESSION_COMPLETED');

      // --- R02 #11: Equivalent mutation paths (src/./a.js vs src/a.js) invalidate Turn-0 memoization ---
      fs.mkdirSync(path.join(ws, 'src'), { recursive: true });
      fs.writeFileSync(path.join(ws, 'src/a.js'), 'export const a = 1;\n');
      const gMemo = gh.groundAndStartSession({
        session_id: 'r02-gh-memo',
        goal: 'Edit src/a.js',
        model: 'gemini-4-argon',
        workspaceDir: ws
      });
      const srcADigest = gMemo.data.grounding.fileDigests['src/a.js'];
      assert.ok(srcADigest);
      const mEvt = gh.interceptToolCall({
        session_id: 'r02-gh-memo',
        step: 1,
        tool_name: 'write_file',
        args: { path: 'src/./a.js', content: 'export const a = 2;\n' },
        mutating: true
      });
      gh.recordToolOutcome({
        session_id: 'r02-gh-memo',
        event_id: mEvt.data.event_id,
        ok: true,
        pending_diffs_delta: 1
      });
      const reReadCanon = gh.interceptToolCall({
        session_id: 'r02-gh-memo',
        step: 2,
        tool_name: 'read_file',
        args: { path: 'src/a.js', fileDigest: srcADigest }
      });
      assert.equal(reReadCanon.data.decision, 'ALLOW');

      // --- R02 #12: Prose beginning with SQL keyword ("Update issue #1" vs "Update issue #2") does NOT collide ---
      gh.startSession({ session_id: 'r02-gh-prose', goal: 'Search tickets', model: 'gemini-4-argon' });
      const u1 = gh.interceptToolCall({
        session_id: 'r02-gh-prose',
        step: 1,
        tool_name: 'search_tickets',
        args: { query: 'Update issue #1' }
      });
      gh.recordToolOutcome({ session_id: 'r02-gh-prose', event_id: u1.data.event_id, ok: true });
      const u2 = gh.interceptToolCall({
        session_id: 'r02-gh-prose',
        step: 2,
        tool_name: 'search_tickets',
        args: { query: 'Update issue #2' }
      });
      assert.equal(u2.data.decision, 'ALLOW');

      // --- R02 #13: Quoted diagnostic text node -e 'console.log("assert")' gets NO verification credit ---
      const qAssert = gh.interceptToolCall({
        session_id: 'r02-gh-memo',
        step: 3,
        tool_name: 'run_command',
        args: { command: 'node -e \'console.log("assert")\'' }
      });
      const qAssertOut = gh.recordToolOutcome({
        session_id: 'r02-gh-memo',
        event_id: qAssert.data.event_id,
        ok: true
      });
      assert.equal(qAssertOut.data.pending_diffs_count, 1);
      assert.equal(qAssertOut.data.latest_verification_passed, 0);

      // Verify trace synthesizer also rejects quoted-only inline verify credit
      const quotedSynth = verifyCandidateRulesOnTraces(
        [
          {
            id: 'GH-EVO-03-TEST',
            action: SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY,
            toolPattern: '^(?:bash|run_command)$',
            commandRegex: 'node\\s+-e\\s+.*assert'
          }
        ],
        {
          failingCommands: ['node -e \'console.log("assert")\'']
        }
      );
      assert.equal(quotedSynth.acceptedRules[0].truePositiveHits, 0);

      // --- R02 #14: Explicit failing case counts (passed_cases: 1, total_cases: 3) override inline verify credit ---
      const failCaseCmd = gh.interceptToolCall({
        session_id: 'r02-gh-memo',
        step: 4,
        tool_name: 'run_command',
        args: { command: 'npm test' }
      });
      const failCaseOut = gh.recordToolOutcome({
        session_id: 'r02-gh-memo',
        event_id: failCaseCmd.data.event_id,
        ok: true,
        passed_cases: 1,
        total_cases: 3
      });
      assert.equal(failCaseOut.data.pending_diffs_count, 1);
      assert.equal(failCaseOut.data.latest_verification_passed, 0);
      const stopBlocked = gh.verifyStop({ session_id: 'r02-gh-memo', assistant_text: 'done' });
      assert.equal(stopBlocked.data.allowStop, false);
      assert.equal(stopBlocked.data.action, 'FORCE_VERIFY');

      // --- R02 #15: Quoted empty CSV record ("") preserved including at EOF ---
      const csvDir = makeTempDir('krusch-l3-csv-');
      try {
        fs.writeFileSync(path.join(csvDir, 'empty_quoted.csv'), 'note\n""', 'utf8');
        const csvG = compileTurnZeroGrounding({ workspaceDir: csvDir, goal: 'csv' });
        const eqFile = csvG.data.workspace.files.find((f) => f.relPath === 'empty_quoted.csv');
        assert.equal(eqFile.rowCountEstimate, 1);
      } finally {
        fs.rmSync(csvDir, { recursive: true, force: true });
      }

      // --- R02 #16: Explicit maxGroundingTokens: 0 returns 0-token empty grounding ---
      const zeroG = compileTurnZeroGrounding({
        workspaceDir: ws,
        goal: 'anything',
        maxGroundingTokens: 0
      });
      assert.equal(zeroG.data.tokenStats.maxGroundingTokens, 0);
      assert.equal(zeroG.data.tokenStats.totalGroundingTokens, 0);
      assert.equal(zeroG.data.retrievedChunks.length, 0);
      assert.equal(zeroG.data.workspace.schemaSummaryText, '');

      // --- R02 #17: Trace synthesizer does NOT steal observation carrying conflicting call_id/id ---
      const noSteal = extractShellCommandsFromTrajectory({
        messages: [
          {
            role: 'assistant',
            content: '',
            extra: {
              actions: [
                { command: 'cmd_missing', tool_call_id: 'missing_id' },
                { command: 'cmd_second', call_id: 'c2' }
              ]
            }
          },
          { role: 'tool', call_id: 'c2', content: '<returncode>7</returncode><output>second</output>' }
        ]
      });
      assert.equal(noSteal[0].returncode, null);
      assert.equal(noSteal[1].returncode, 7);

      // --- R02 #18: verifyCandidateRulesOnTraces ignores minConsecutiveMatches > 1 on flat command corpora ---
      const streakFlat = verifyCandidateRulesOnTraces(
        [
          {
            id: 'STREAK-2',
            action: SYNTHESIZED_RULE_ACTIONS.HOLD_PSEUDO_COMPLETION_LOOP,
            toolPattern: '^run_command$',
            commandRegex: '^echo\\s+done$',
            minConsecutiveMatches: 2
          }
        ],
        {
          passingCommands: ['echo done'],
          failingCommands: ['echo done']
        }
      );
      assert.equal(streakFlat.acceptedRules.length, 1);
      assert.equal(streakFlat.acceptedRules[0].truePositiveHits, 0);
      assert.equal(streakFlat.rejectedRules.length, 0);

      // --- R02 #19: Paid :latest models use real pricing, NOT fallback $0.25/$2.50 ---
      assert.equal(computeModelCostUsd('claude-4-opus:latest', 100_000, 0), 1.5);
      assert.equal(computeModelCostUsd('anthropic/claude-4-opus:latest', 100_000, 0), 1.5);
      assert.equal(computeModelCostUsd('gemini-3.8-flash:latest', 1_000_000, 0), 0.15);

      // --- R02 #20: Latest user objective with metadata overhead truncated cleanly instead of evicted ---
      const res = createResilienceEngine({ db });
      const metaBudget = res.assembleContextBudget({
        systemPrompt: 'sys',
        query: '',
        messages: [
          {
            role: 'user',
            name: 'operator_with_long_name',
            tool_calls: [{ id: 'tc1', type: 'function', function: { name: 'noop', arguments: '{}' } }],
            content: 'MUST_KEEP_START ' + 'x'.repeat(800)
          }
        ],
        maxContextTokens: 200,
        outputReserveTokens: 50
      });
      assert.equal(metaBudget.ok, true);
      assert.equal(
        metaBudget.data.selectedMessages.some((m) => String(m.content || '').startsWith('MUST_KEEP_START')),
        true
      );

      // --- R02 #21: DAG prerequisites fail on { ok: true, status: 'STAGED' } and statusless { tool: 'check' } ---
      const dagStagedOk = res.verifyTrajectoryDag({
        steps: [
          { tool: 'check', ok: true, status: 'STAGED' },
          { tool: 'deploy', status: 'COMMITTED' }
        ],
        goldenDag: {
          precedenceEdges: [['check', 'deploy']],
          requirePassingPrerequisite: true
        }
      });
      assert.equal(dagStagedOk.ok, false);
      assert.equal(dagStagedOk.data.violations.some((v) => v.type === 'FAILED_PREREQUISITE'), true);

      const dagStatusless = res.verifyTrajectoryDag({
        steps: [
          { tool: 'check' },
          { tool: 'deploy', status: 'COMMITTED' }
        ],
        goldenDag: {
          precedenceEdges: [['check', 'deploy']],
          requirePassingPrerequisite: true
        }
      });
      assert.equal(dagStatusless.ok, false);
      assert.equal(dagStatusless.data.violations.some((v) => v.type === 'FAILED_PREREQUISITE'), true);

      // --- R02 #22: Rust lifetimes ('static, 'a, '_) are not mistaken for single-quoted strings ---
      const rustFindings = auditPolyglotSource(
        "fn label(x: &'static str) -> &'static str { x } // price.round(2)\n",
        'pricing.rs'
      );
      assert.equal(
        rustFindings.some((f) => /round/i.test(f.message || '') || /float/i.test(f.ruleId || '')),
        false
      );
    } finally {
      db.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R03 P0/P1 Remediation (#1-#8): preparing-only recovery safety, serialized stale-lock reclaim, drift-conflict retry preservation, empty recipient soft-hold fallback, strict SQL detection, shell-tokenized inline verify, empty ID alias extraction, allowlisted DAG statuses', async () => {
    const ws = makeTempDir('krusch-l3-r03-');
    const db = makeDb();
    try {
      const harness = createHarnessEngine({ db, workspaceRoot: ws });

      // --- R03 #1: Pre-staging (PREPARING / temp_name: null) crash recovery NEVER deletes externally created files ---
      const extNewPath = path.join(ws, 'ext_new.txt');
      const extNewStagedContent = 'external-created-exact-match\n';
      const extNewStagedHash = crypto
        .createHash('sha256')
        .update(Buffer.from(extNewStagedContent))
        .digest('hex');
      const recordedTmp = path.join(ws, '.ext_new.txt.krusch-tmp-12345-abcdef012345');
      fs.writeFileSync(extNewPath, extNewStagedContent, 'utf8');
      fs.writeFileSync(recordedTmp, 'stale-temp', 'utf8');

      harness.run({
        goal: 'Prepare-only new file task',
        task_id: 'r03-prep-task',
        edits: [{ file_path: 'ext_new.txt', content: extNewStagedContent }]
      });
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('r03-prep-task', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'ext_new.txt',
            has_content: true,
            phase: 'PREPARING',
            rename_capable: false,
            existed_before: false,
            base_content: null,
            base_content_base64: null,
            base_sha256: null,
            staged_sha256: extNewStagedHash,
            temp_name: path.basename(recordedTmp),
            tx_revision: 'rev-prep-1'
          }
        ])
      );

      const prepRec = harness.recoverInFlight();
      assert.equal(prepRec.ok, true);
      assert.equal(fs.existsSync(extNewPath), true, 'externally created target must survive');
      assert.equal(fs.readFileSync(extNewPath, 'utf8'), extNewStagedContent);
      assert.equal(fs.existsSync(recordedTmp), false, 'recorded temp file should be cleaned');
      assert.equal(
        db.prepare("SELECT state FROM harness_apply_journal WHERE task_id = 'r03-prep-task'").get()
          .state,
        'ROLLED_BACK'
      );
      assert.equal(harness.taskStatus({ task_id: 'r03-prep-task' }).data.status, 'STAGED');

      // Also verify temp_name: null without phase never deletes externally created files
      const extNullPath = path.join(ws, 'ext_null_tmp.txt');
      fs.writeFileSync(extNullPath, 'created-externally\n', 'utf8');
      harness.run({
        goal: 'Null temp_name prepare task',
        task_id: 'r03-null-tmp-task',
        edits: [{ file_path: 'ext_null_tmp.txt', content: 'staged-different\n' }]
      });
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('r03-null-tmp-task', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'ext_null_tmp.txt',
            has_content: true,
            existed_before: false,
            base_content: null,
            base_sha256: null,
            staged_sha256: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
            temp_name: null
          }
        ])
      );
      const nullTmpRec = harness.recoverInFlight();
      assert.equal(nullTmpRec.ok, true);
      assert.equal(fs.existsSync(extNullPath), true);
      assert.equal(fs.readFileSync(extNullPath, 'utf8'), 'created-externally\n');

      // Verify Phase 2 flips journal entries to phase: 'APPLYING', rename_capable: true before rename
      let observedPhaseDuringRename = null;
      let observedRenameCapable = null;
      const inspectRenameFs = {
        ...fs,
        renameSync: (oldP, newP) => {
          if (path.basename(newP) === 'phase_flip.txt') {
            const jRow = db
              .prepare("SELECT entries_json FROM harness_apply_journal WHERE task_id = 'r03-phase-flip'")
              .get();
            const entries = JSON.parse(jRow.entries_json);
            observedPhaseDuringRename = entries[0]?.phase;
            observedRenameCapable = entries[0]?.rename_capable;
          }
          fs.renameSync(oldP, newP);
        }
      };
      const inspectHarness = createHarnessEngine({ db, workspaceRoot: ws, fsOps: inspectRenameFs });
      inspectHarness.run({
        goal: 'Verify phase flip',
        task_id: 'r03-phase-flip',
        edits: [{ file_path: 'phase_flip.txt', content: 'flipped\n' }]
      });
      assert.equal(inspectHarness.applyDiff({ task_id: 'r03-phase-flip' }).ok, true);
      assert.equal(observedPhaseDuringRename, 'APPLYING');
      assert.equal(observedRenameCapable, true);

      // --- R03 #2: Serialized stale-lock reclamation via .harness-apply.lock.reclaim ---
      const lockDir = path.join(ws, '.krusch-stack');
      const lockPath = path.join(lockDir, '.harness-apply.lock');
      const reclaimPath = path.join(lockDir, '.harness-apply.lock.reclaim');
      fs.mkdirSync(lockDir, { recursive: true });
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: 999999, token: 'dead-owner', createdAt: Date.now() - 60000 })
      );
      fs.writeFileSync(
        reclaimPath,
        JSON.stringify({ pid: process.pid, token: 'active-reclaimer', createdAt: Date.now() })
      );
      const blockedByReclaim = harness.recoverInFlight();
      assert.equal(blockedByReclaim.ok, true);
      assert.equal(blockedByReclaim.data.skipped_active_lock, true);
      assert.equal(fs.existsSync(lockPath), true, 'stale lock must not be unlinked while reclaim guard is held');

      fs.unlinkSync(reclaimPath);
      const reclaimedRec = harness.recoverInFlight();
      assert.equal(reclaimedRec.ok, true);
      assert.equal(Boolean(reclaimedRec.data.skipped_active_lock), false);
      assert.equal(fs.existsSync(reclaimPath), false, 'reclaim guard must be cleaned up');
      assert.equal(fs.existsSync(lockPath), false, 'lockfile must be released after recovery');

      // Concurrent stale-lock reclaimers in separate child processes must not displace a live winner
      const raceWs = makeTempDir('krusch-l3-lockrace-');
      try {
        const raceLockDir = path.join(raceWs, '.krusch-stack');
        const raceLockPath = path.join(raceLockDir, '.harness-apply.lock');
        fs.mkdirSync(raceLockDir, { recursive: true });
        fs.writeFileSync(
          raceLockPath,
          JSON.stringify({ pid: 999998, token: 'stale-dead', createdAt: Date.now() - 60000 })
        );
        const engineUrl = new URL('../src/engines/harness-engine.js', import.meta.url).href;
        const dbUrl = new URL('../src/db/sqlite.js', import.meta.url).href;
        const childScript = `
          import fs from 'node:fs';
          import path from 'node:path';
          import { DatabaseSync } from 'node:sqlite';
          import { STACK_SCHEMA_SQL, ensureStackSchemaMigrations } from ${JSON.stringify(dbUrl)};
          import { createHarnessEngine } from ${JSON.stringify(engineUrl)};
          const ws = process.argv[1];
          const workerIdx = process.argv[2];
          const db = new DatabaseSync(':memory:');
          db.exec(STACK_SCHEMA_SQL);
          ensureStackSchemaMigrations(db);
          const slowFs = {
            ...fs,
            renameSync(oldP, newP) {
              Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 400);
              fs.renameSync(oldP, newP);
            }
          };
          const h = createHarnessEngine({ db, workspaceRoot: ws, fsOps: slowFs });
          const st = h.run({ goal: 'race', edits: [{ file_path: 'r_' + process.pid + '.txt', content: 'ok\\n' }] });
          const lockDirPath = path.join(ws, '.krusch-stack');
          fs.writeFileSync(path.join(lockDirPath, 'ready_' + workerIdx), '1');
          const waitBuf = new Int32Array(new SharedArrayBuffer(4));
          const deadline = Date.now() + 5000;
          while (Date.now() < deadline && !(fs.existsSync(path.join(lockDirPath, 'ready_0')) && fs.existsSync(path.join(lockDirPath, 'ready_1')))) {
            Atomics.wait(waitBuf, 0, 0, 5);
          }
          const res = h.applyDiff({ task_id: st.data.task_id });
          console.log(JSON.stringify({ ok: res.ok, error: res.data?.error || null }));
          db.close();
        `;
        const runWorker = (workerIdx) =>
          new Promise((resolve, reject) => {
            const child = spawn(process.execPath, ['--input-type=module', '-e', childScript, raceWs, String(workerIdx)], {
              stdio: ['ignore', 'pipe', 'pipe']
            });
            let stdout = '';
            let stderr = '';
            child.stdout.on('data', (c) => (stdout += c));
            child.stderr.on('data', (c) => (stderr += c));
            child.on('error', reject);
            child.on('close', (code) => {
              if (code !== 0) reject(new Error(`Worker exit ${code}: ${stderr}`));
              else resolve(JSON.parse(stdout.trim()));
            });
          });
        const results = await Promise.all([runWorker(0), runWorker(1)]);
        const winners = results.filter((r) => r.ok);
        assert.equal(winners.length, 1, `expected exactly 1 lock winner, got ${JSON.stringify(results)}`);
        assert.equal(
          results.filter((r) => !r.ok && r.error === 'WORKSPACE_APPLY_LOCKED').length,
          1
        );
      } finally {
        fs.rmSync(raceWs, { recursive: true, force: true });
      }

      // --- R03 #3: Transient recovery fault (EIO) preserves WORKING_TREE_DRIFT_CONFLICT prefix ---
      const driftFile = path.join(ws, 'r03_drift.txt');
      fs.writeFileSync(driftFile, 'external-drift\n', 'utf8');
      harness.run({
        goal: 'Persistent drift conflict across EIO',
        task_id: 'r03-drift-eio',
        edits: [{ file_path: 'r03_drift.txt', content: 'staged-v1\n' }]
      });
      const baseConflictMsg =
        'WORKING_TREE_DRIFT_CONFLICT: preserved drifted [r03_drift.txt], restored renamed [other.txt]';
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json, last_error)
        VALUES ('r03-drift-eio', 'RECOVERY_PENDING', ?, ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'r03_drift.txt',
            has_content: true,
            phase: 'APPLYING',
            rename_capable: true,
            existed_before: true,
            base_content_base64: Buffer.from('orig-v0\n').toString('base64'),
            base_sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            staged_sha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            temp_name: '.r03_drift.txt.krusch-tmp-deadbeef'
          }
        ]),
        baseConflictMsg
      );
      const eioFs = {
        ...fs,
        readFileSync(p, ...rest) {
          if (path.basename(String(p)) === 'r03_drift.txt') {
            const err = new Error('EIO: simulated transient disk fault');
            err.code = 'EIO';
            throw err;
          }
          return fs.readFileSync(p, ...rest);
        }
      };
      const eioHarness = createHarnessEngine({ db, workspaceRoot: ws, fsOps: eioFs });
      const eioRec = eioHarness.recoverInFlight();
      assert.equal(eioRec.ok, false);
      const afterEio = db
        .prepare("SELECT state, last_error FROM harness_apply_journal WHERE task_id = 'r03-drift-eio'")
        .get();
      assert.equal(afterEio.state, 'RECOVERY_PENDING');
      assert.equal(afterEio.last_error.startsWith('WORKING_TREE_DRIFT_CONFLICT:'), true);
      assert.match(afterEio.last_error, /;\s*retry_error:.*EIO/);

      // Subsequent recovery without fault MUST keep RECOVERY_PENDING and NOT downgrade to ROLLED_BACK/REJECTED
      const postEioRec = harness.recoverInFlight();
      assert.equal(postEioRec.ok, false);
      const afterPostEio = db
        .prepare("SELECT state, last_error FROM harness_apply_journal WHERE task_id = 'r03-drift-eio'")
        .get();
      assert.equal(afterPostEio.state, 'RECOVERY_PENDING');
      assert.equal(afterPostEio.last_error.startsWith('WORKING_TREE_DRIFT_CONFLICT:'), true);
      assert.equal(harness.taskStatus({ task_id: 'r03-drift-eio' }).data.status, 'STAGED');
      db.prepare("DELETE FROM harness_apply_journal WHERE task_id = 'r03-drift-eio'").run();

      // --- R03 #4: Empty recipient fields (cc: [], to_email: '') fall back to canonical arg hash ---
      const actionHarness = createActionHarnessEngine({ db, workspaceRoot: ws });
      const ahSess = actionHarness.startSession({
        session_id: 'r03-empty-recip',
        goal: 'Send distinct notifications with empty cc/to_email'
      });
      assert.equal(ahSess.ok, true);
      const holdAlpha = actionHarness.interceptToolCall({
        session_id: 'r03-empty-recip',
        step: 1,
        tool_name: 'send_notification',
        args: { cc: [], custom_dest: 'alpha', subject: 'Hello', body: 'Hello <insert name>' }
      });
      const holdBeta = actionHarness.interceptToolCall({
        session_id: 'r03-empty-recip',
        step: 2,
        tool_name: 'send_notification',
        args: { cc: [], custom_dest: 'beta', subject: 'Hello', body: 'Hello <insert name>' }
      });
      assert.equal(holdAlpha.data.decision, 'HOLD_FOR_REVISION');
      assert.equal(holdBeta.data.decision, 'HOLD_FOR_REVISION');

      const holdEmptyTo1 = actionHarness.interceptToolCall({
        session_id: 'r03-empty-recip',
        step: 3,
        tool_name: 'send_notification',
        args: { to_email: '', custom_dest: 'gamma', subject: 'Hi', body: 'Hello <insert name>' }
      });
      const holdEmptyTo2 = actionHarness.interceptToolCall({
        session_id: 'r03-empty-recip',
        step: 4,
        tool_name: 'send_notification',
        args: { to_email: '   ', custom_dest: 'delta', subject: 'Hi', body: 'Hello <insert name>' }
      });
      assert.equal(holdEmptyTo1.data.decision, 'HOLD_FOR_REVISION');
      assert.equal(holdEmptyTo2.data.decision, 'HOLD_FOR_REVISION');

      // --- R03 #5: Prose searches ("Select account from ticket #1" vs "#2") do NOT collapse ---
      const gh = createGroundedHarnessEngine({ db, workspaceRoot: ws });
      gh.startSession({ session_id: 'r03-sql-prose', goal: 'Search tickets', model: 'gemini-4-argon' });
      const s1 = gh.interceptToolCall({
        session_id: 'r03-sql-prose',
        step: 1,
        tool_name: 'search_tickets',
        args: { query: 'Select account from ticket #1' }
      });
      gh.recordToolOutcome({ session_id: 'r03-sql-prose', event_id: s1.data.event_id, ok: true });
      const s2 = gh.interceptToolCall({
        session_id: 'r03-sql-prose',
        step: 2,
        tool_name: 'search_tickets',
        args: { query: 'Select account from ticket #2' }
      });
      assert.equal(s2.data.decision, 'ALLOW');

      const st1 = gh.interceptToolCall({
        session_id: 'r03-sql-prose',
        step: 3,
        tool_name: 'search_tickets',
        args: { statement: 'Select account from ticket #1' }
      });
      gh.recordToolOutcome({ session_id: 'r03-sql-prose', event_id: st1.data.event_id, ok: true });
      const st2 = gh.interceptToolCall({
        session_id: 'r03-sql-prose',
        step: 4,
        tool_name: 'search_tickets',
        args: { statement: 'Select account from ticket #2' }
      });
      assert.equal(st2.data.decision, 'ALLOW');

      // Real SQL query with comments still canonicalizes consistently
      assert.equal(
        normalizeCodeSnippetForHash('SELECT id, name FROM users -- note 1', 'sql'),
        normalizeCodeSnippetForHash('SELECT id, name FROM users -- note 2', 'sql')
      );

      // --- R03 #6: Chained/trailing quoted shell args vs genuine inline assertions ---
      assert.equal(hasInlineVerifyAssertionEvidence('node -e \'require("node:assert")(true)\''), true);
      assert.equal(hasInlineVerifyAssertionEvidence('node -e \'require("assert").strictEqual(1, 1)\''), true);
      assert.equal(hasInlineVerifyAssertionEvidence('node -e "import assert from \'node:assert\'; assert.ok(1)"'), true);
      assert.equal(hasInlineVerifyAssertionEvidence('node -e \'console.log("ready")\' && npm test'), true);
      assert.equal(hasInlineVerifyAssertionEvidence('python3 -c \'assert 1 == 1\''), true);

      assert.equal(hasInlineVerifyAssertionEvidence('node -e \'console.log("assert")\''), false);
      assert.equal(hasInlineVerifyAssertionEvidence('node -e \'console.log("require(\\"node:assert\\")")\''), false);
      assert.equal(hasInlineVerifyAssertionEvidence('node -e \'console.log(process.argv[1])\' \'assert\''), false);
      assert.equal(hasInlineVerifyAssertionEvidence('node -e \'console.log("hi")\' && echo \'assert\''), false);
      assert.equal(hasInlineVerifyAssertionEvidence('node -e "console.log(1)" && echo "assert passed"'), false);
      assert.equal(hasInlineVerifyAssertionEvidence('python3 -c \'print("assert")\''), false);

      // End-to-end grounded harness inline verification credit
      gh.startSession({ session_id: 'r03-inline-verify', goal: 'Verify fix', model: 'gemini-4-argon' });
      const editEv = gh.interceptToolCall({
        session_id: 'r03-inline-verify',
        step: 1,
        tool_name: 'write_file',
        is_mutating: true,
        args: { path: 'src/a.js', content: 'export const a = 1;\n' }
      });
      gh.recordToolOutcome({ session_id: 'r03-inline-verify', event_id: editEv.data.event_id, ok: true, pending_diffs_delta: 1 });

      for (const fakeCmd of [
        'node -e \'console.log(process.argv[1])\' \'assert\'',
        'node -e \'console.log("hi")\' && echo \'assert\'',
        'node -e "console.log(1)" && echo "assert passed"'
      ]) {
        const fakeEv = gh.interceptToolCall({
          session_id: 'r03-inline-verify',
          step: 2,
          tool_name: 'run_command',
          args: { command: fakeCmd }
        });
        const fakeOut = gh.recordToolOutcome({
          session_id: 'r03-inline-verify',
          event_id: fakeEv.data.event_id,
          ok: true
        });
        assert.equal(fakeOut.data.latest_verification_passed, 0, `false credit for: ${fakeCmd}`);
        assert.equal(fakeOut.data.pending_diffs_count, 1);
      }

      const realInlineEv = gh.interceptToolCall({
        session_id: 'r03-inline-verify',
        step: 3,
        tool_name: 'run_command',
        args: { command: 'node -e \'require("node:assert")(true)\'' }
      });
      const realInlineOut = gh.recordToolOutcome({
        session_id: 'r03-inline-verify',
        event_id: realInlineEv.data.event_id,
        ok: true
      });
      assert.equal(realInlineOut.data.latest_verification_passed, 1);
      assert.equal(realInlineOut.data.pending_diffs_count, 0);

      // Re-dirty and verify compound command with standalone npm test segment credits verification
      const editEv2 = gh.interceptToolCall({
        session_id: 'r03-inline-verify',
        step: 4,
        tool_name: 'write_file',
        is_mutating: true,
        args: { path: 'src/a.js', content: 'export const a = 2;\n' }
      });
      gh.recordToolOutcome({ session_id: 'r03-inline-verify', event_id: editEv2.data.event_id, ok: true, pending_diffs_delta: 1 });
      const chainedTestEv = gh.interceptToolCall({
        session_id: 'r03-inline-verify',
        step: 5,
        tool_name: 'run_command',
        args: { command: 'node -e \'console.log("ready")\' && npm test' }
      });
      const chainedTestOut = gh.recordToolOutcome({
        session_id: 'r03-inline-verify',
        event_id: chainedTestEv.data.event_id,
        ok: true
      });
      assert.equal(chainedTestOut.data.latest_verification_passed, 1);
      assert.equal(chainedTestOut.data.pending_diffs_count, 0);

      // --- R03 #7: Empty ID aliases must not allow observation stealing ---
      const emptyAliasSteps = extractShellCommandsFromTrajectory({
        messages: [
          {
            role: 'assistant',
            content: '',
            extra: {
              actions: [
                { command: 'cmd_missing', tool_call_id: 'missing_id' },
                { command: 'cmd_second', tool_call_id: '', call_id: 'c2' }
              ]
            }
          },
          {
            role: 'tool',
            tool_call_id: '',
            call_id: 'c2',
            content: '<returncode>9</returncode><output>second</output>'
          }
        ]
      });
      assert.equal(emptyAliasSteps[0].returncode, null);
      assert.equal(emptyAliasSteps[1].returncode, 9);

      const wsAliasSteps = extractShellCommandsFromTrajectory({
        messages: [
          {
            role: 'assistant',
            content: '',
            extra: {
              actions: [
                { command: 'cmd_unmatched', tool_call_id: '   ', call_id: '', id: 'a1' },
                { command: 'cmd_other', tool_call_id: '   ', call_id: '', id: 'c3' }
              ]
            }
          },
          {
            role: 'tool',
            tool_call_id: '   ',
            call_id: '',
            id: 'c3',
            content: '<returncode>5</returncode><output>c3</output>'
          }
        ]
      });
      assert.equal(wsAliasSteps[0].returncode, null);
      assert.equal(wsAliasSteps[1].returncode, 5);

      // --- R03 #8: Explicit passing-status allowlist for DAG prerequisites ---
      const res = createResilienceEngine({ db });
      for (const badStatus of ['RECOVERY_PENDING', 'ROLLED_BACK', 'DENIED', 'NOT_FOUND', 'CUSTOM_UNKNOWN']) {
        const dagBad = res.verifyTrajectoryDag({
          steps: [
            { tool: 'check', ok: true, status: badStatus },
            { tool: 'deploy', status: 'COMMITTED' }
          ],
          goldenDag: {
            precedenceEdges: [['check', 'deploy']],
            requirePassingPrerequisite: true
          }
        });
        assert.equal(dagBad.ok, false, `expected failure for status ${badStatus}`);
        assert.equal(dagBad.data.violations.some((v) => v.type === 'FAILED_PREREQUISITE'), true);
      }

      assert.equal(
        res.verifyTrajectoryDag({
          steps: [
            { tool: 'check', status: 'COMMITTED', ok: false },
            { tool: 'deploy', status: 'COMMITTED' }
          ],
          goldenDag: { precedenceEdges: [['check', 'deploy']], requirePassingPrerequisite: true }
        }).ok,
        false
      );
      assert.equal(
        res.verifyTrajectoryDag({
          steps: [
            { tool: 'check', status: 'COMMITTED', error: 'boom' },
            { tool: 'deploy', status: 'COMMITTED' }
          ],
          goldenDag: { precedenceEdges: [['check', 'deploy']], requirePassingPrerequisite: true }
        }).ok,
        false
      );
      for (const goodStatus of ['COMMITTED', 'VERIFIED', 'ALLOWED', 'APPROVED', 'PASSED', 'COMPLETED']) {
        assert.equal(
          res.verifyTrajectoryDag({
            steps: [
              { tool: 'check', status: goodStatus },
              { tool: 'deploy', status: 'COMMITTED' }
            ],
            goldenDag: { precedenceEdges: [['check', 'deploy']], requirePassingPrerequisite: true }
          }).ok,
          true,
          `expected pass for status ${goodStatus}`
        );
      }
    } finally {
      db.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R04 Lens 3 Remediation (5 P0/P1 findings)', async () => {
    const ws = makeTempDir('krusch-l3-r04-');
    const db = makeDb();
    try {
      const harness = createHarnessEngine({ db, workspaceRoot: ws });

      // --- R04 #1 [P0]: External file preserved when recorded temp_name still exists (Phase 2->3 crash) ---
      const extNewPath = path.join(ws, 'r04_ext_new.txt');
      const extNewContent = 'externally-created-matching-staged\n';
      const extNewHash = crypto.createHash('sha256').update(Buffer.from(extNewContent)).digest('hex');
      const extNewTmp = path.join(ws, '.r04_ext_new.txt.krusch-tmp-55555-0123456789ab');
      fs.writeFileSync(extNewPath, extNewContent, 'utf8');
      fs.writeFileSync(extNewTmp, extNewContent, 'utf8');
      harness.run({
        goal: 'Phase 2->3 single-file collision',
        task_id: 'r04-p23-single',
        edits: [{ file_path: 'r04_ext_new.txt', content: extNewContent }]
      });
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('r04-p23-single', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'r04_ext_new.txt',
            has_content: true,
            phase: 'APPLYING',
            rename_capable: true,
            existed_before: false,
            base_content: null,
            base_content_base64: null,
            base_sha256: null,
            staged_sha256: extNewHash,
            temp_name: path.basename(extNewTmp)
          }
        ])
      );
      const singleRec = harness.recoverInFlight();
      assert.equal(singleRec.ok, true);
      assert.equal(singleRec.data.outcomes[0].outcome, 'DRIFT_REJECTED');
      assert.equal(fs.existsSync(extNewPath), true, 'externally created file must NOT be deleted');
      assert.equal(fs.readFileSync(extNewPath, 'utf8'), extNewContent);
      assert.equal(fs.existsSync(extNewTmp), false, 'recorded temp cleaned after terminal drift outcome');

      // Partial-rename case: entry 1 has tempStillExists=true with matching external bytes,
      // entry 2 was genuinely renamed. Must restore entry 2, preserve entry 1 AND its temp file across retries.
      const p1Path = path.join(ws, 'r04_p1.txt');
      const p2Path = path.join(ws, 'r04_p2.txt');
      const p1Content = 'p1-external-staged\n';
      const p1Hash = crypto.createHash('sha256').update(Buffer.from(p1Content)).digest('hex');
      const p1Tmp = path.join(ws, '.r04_p1.txt.krusch-tmp-55556-abcdefabcdef');
      const p2Base = 'p2-base\n';
      const p2Staged = 'p2-staged\n';
      const p2BaseHash = crypto.createHash('sha256').update(Buffer.from(p2Base)).digest('hex');
      const p2StagedHash = crypto.createHash('sha256').update(Buffer.from(p2Staged)).digest('hex');
      fs.writeFileSync(p1Path, p1Content, 'utf8');
      fs.writeFileSync(p1Tmp, p1Content, 'utf8');
      fs.writeFileSync(p2Path, p2Staged, 'utf8');
      harness.run({
        goal: 'Phase 2->3 partial rename + external collision',
        task_id: 'r04-p23-partial',
        edits: [
          { file_path: 'r04_p1.txt', content: p1Content },
          { file_path: 'r04_p2.txt', content: p2Staged }
        ]
      });
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('r04-p23-partial', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'r04_p1.txt',
            has_content: true,
            phase: 'APPLYING',
            rename_capable: true,
            existed_before: false,
            base_content: null,
            base_content_base64: null,
            base_sha256: null,
            staged_sha256: p1Hash,
            temp_name: path.basename(p1Tmp)
          },
          {
            file_path: 'r04_p2.txt',
            has_content: true,
            phase: 'APPLYING',
            rename_capable: true,
            existed_before: true,
            base_content: p2Base,
            base_content_base64: Buffer.from(p2Base).toString('base64'),
            base_sha256: p2BaseHash,
            staged_sha256: p2StagedHash,
            temp_name: '.r04_p2.txt.krusch-tmp-55556-111122223333'
          }
        ])
      );

      // Simulate EIO on entry 2 during inspection: entry 1's temp file MUST remain intact for retry!
      const eioP2Fs = {
        ...fs,
        readFileSync(p, ...rest) {
          if (path.basename(String(p)) === 'r04_p2.txt') {
            const err = new Error('EIO reading r04_p2.txt');
            err.code = 'EIO';
            throw err;
          }
          return fs.readFileSync(p, ...rest);
        }
      };
      const eioP2Harness = createHarnessEngine({ db, workspaceRoot: ws, fsOps: eioP2Fs });
      const firstTry = eioP2Harness.recoverInFlight();
      assert.equal(firstTry.ok, false);
      assert.equal(fs.existsSync(p1Tmp), true, 'temp file must survive failed inspection before outcome');
      assert.equal(fs.existsSync(p1Path), true);

      const secondTry = harness.recoverInFlight();
      assert.equal(secondTry.ok, false);
      assert.equal(secondTry.data.outcomes[0].outcome, 'PARTIAL_DRIFT_CONFLICT');
      assert.equal(fs.existsSync(p1Path), true, 'external p1 must survive partial drift recovery');
      assert.equal(fs.readFileSync(p1Path, 'utf8'), p1Content);
      assert.equal(fs.readFileSync(p2Path, 'utf8'), p2Base, 'genuinely renamed p2 must be restored');
      assert.equal(fs.existsSync(p1Tmp), true, 'drifted entry temp marker preserved while RECOVERY_PENDING');

      const thirdTry = harness.recoverInFlight();
      assert.equal(thirdTry.ok, false);
      assert.equal(thirdTry.data.outcomes[0].outcome, 'PARTIAL_DRIFT_CONFLICT');
      assert.equal(fs.existsSync(p1Path), true, 'external p1 must survive repeated recovery');
      assert.equal(
        db.prepare("SELECT state FROM harness_apply_journal WHERE task_id = 'r04-p23-partial'").get()
          .state,
        'RECOVERY_PENDING'
      );
      db.prepare("DELETE FROM harness_apply_journal WHERE task_id = 'r04-p23-partial'").run();
      fs.rmSync(p1Tmp, { force: true });

      // Existing file with tempStillExists=true and staged bytes must NOT be overwritten with base_content
      const existPath = path.join(ws, 'r04_exist.txt');
      const existTmp = path.join(ws, '.r04_exist.txt.krusch-tmp-55557-999988887777');
      const existBase = 'exist-base\n';
      const existStaged = 'exist-external-matching-staged\n';
      fs.writeFileSync(existPath, existStaged, 'utf8');
      fs.writeFileSync(existTmp, existStaged, 'utf8');
      harness.run({
        goal: 'Phase 2->3 existing file external edit',
        task_id: 'r04-p23-exist',
        edits: [{ file_path: 'r04_exist.txt', content: existStaged }]
      });
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('r04-p23-exist', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'r04_exist.txt',
            has_content: true,
            phase: 'APPLYING',
            rename_capable: true,
            existed_before: true,
            base_content: existBase,
            base_content_base64: Buffer.from(existBase).toString('base64'),
            base_sha256: crypto.createHash('sha256').update(Buffer.from(existBase)).digest('hex'),
            staged_sha256: crypto.createHash('sha256').update(Buffer.from(existStaged)).digest('hex'),
            temp_name: path.basename(existTmp)
          }
        ])
      );
      const existRec = harness.recoverInFlight();
      assert.equal(existRec.ok, true);
      assert.equal(existRec.data.outcomes[0].outcome, 'DRIFT_REJECTED');
      assert.equal(fs.readFileSync(existPath, 'utf8'), existStaged);
      assert.equal(fs.existsSync(existTmp), false);

      // --- R04 #2 [P1]: Abandoned .harness-apply.lock.reclaim is reclaimed safely ---
      const lockDir = path.join(ws, '.krusch-stack');
      const lockPath = path.join(lockDir, '.harness-apply.lock');
      const reclaimPath = path.join(lockDir, '.harness-apply.lock.reclaim');
      fs.mkdirSync(lockDir, { recursive: true });
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: 999997, token: 'dead-main-lock', createdAt: Date.now() - 60000 })
      );
      fs.writeFileSync(
        reclaimPath,
        JSON.stringify({ pid: 999996, token: 'abandoned-reclaim', createdAt: Date.now() - 60000 })
      );
      const stagedAfterAbandoned = harness.run({
        goal: 'Apply after abandoned reclaim lock',
        edits: [{ file_path: 'r04_reclaim_ok.txt', content: 'unwedged\n' }]
      });
      const applyAfterAbandoned = harness.applyDiff({ task_id: stagedAfterAbandoned.data.task_id });
      assert.equal(applyAfterAbandoned.ok, true, 'abandoned .reclaim must not wedge apply');
      assert.equal(fs.readFileSync(path.join(ws, 'r04_reclaim_ok.txt'), 'utf8'), 'unwedged\n');
      assert.equal(fs.existsSync(lockPath), false);
      assert.equal(fs.existsSync(reclaimPath), false);
      const leftoverDead = fs
        .readdirSync(lockDir)
        .filter((f) => f.includes('.reclaim.dead-'));
      assert.deepEqual(leftoverDead, [], 'dead reclaim rename artifacts must be unlinked in finally');

      // Malformed/expired .reclaim file also reclaimed
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: 999995, token: 'dead-main-2', createdAt: Date.now() - 60000 })
      );
      fs.writeFileSync(reclaimPath, '{corrupt', 'utf8');
      const oldDate = new Date(Date.now() - 60_000);
      fs.utimesSync(reclaimPath, oldDate, oldDate);
      const recAfterCorruptReclaim = harness.recoverInFlight();
      assert.equal(recAfterCorruptReclaim.ok, true);
      assert.equal(Boolean(recAfterCorruptReclaim.data.skipped_active_lock), false);
      assert.equal(fs.existsSync(lockPath), false);
      assert.equal(fs.existsSync(reclaimPath), false);

      // Live .reclaim guard is STILL respected
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: 999994, token: 'dead-main-3', createdAt: Date.now() - 60000 })
      );
      fs.writeFileSync(
        reclaimPath,
        JSON.stringify({ pid: process.pid, token: 'live-reclaimer', createdAt: Date.now() })
      );
      const blockedByLiveReclaim = harness.recoverInFlight();
      assert.equal(blockedByLiveReclaim.ok, true);
      assert.equal(blockedByLiveReclaim.data.skipped_active_lock, true);
      assert.equal(fs.existsSync(lockPath), true);
      assert.equal(fs.existsSync(reclaimPath), true);
      fs.unlinkSync(reclaimPath);
      fs.unlinkSync(lockPath);

      // --- R04 #3 [P1]: Lock read EIO / EACCES returns ERROR (never STALE) ---
      const origReadFileSync = fs.readFileSync;
      try {
        fs.writeFileSync(
          lockPath,
          JSON.stringify({ pid: 999993, token: 'eio-lock', createdAt: Date.now() - 60000 })
        );
        fs.utimesSync(lockPath, oldDate, oldDate);
        fs.readFileSync = (p, ...rest) => {
          if (path.resolve(String(p)) === path.resolve(lockPath)) {
            const err = new Error('EIO reading lockfile');
            err.code = 'EIO';
            throw err;
          }
          return origReadFileSync.call(fs, p, ...rest);
        };
        const eioLockRec = harness.recoverInFlight();
        assert.equal(eioLockRec.ok, true);
        assert.equal(eioLockRec.data.skipped_active_lock, true, 'EIO lock read must not reclaim as STALE');
        assert.equal(fs.existsSync(lockPath), true, 'lockfile must survive EIO read');

        // EACCES on .reclaim guard also fails closed
        fs.readFileSync = (p, ...rest) => {
          if (path.resolve(String(p)) === path.resolve(reclaimPath)) {
            const err = new Error('EACCES reading reclaim lock');
            err.code = 'EACCES';
            throw err;
          }
          return origReadFileSync.call(fs, p, ...rest);
        };
        fs.writeFileSync(
          reclaimPath,
          JSON.stringify({ pid: 999992, token: 'eacces-reclaim', createdAt: Date.now() - 60000 })
        );
        fs.utimesSync(reclaimPath, oldDate, oldDate);
        const eaccesReclaimRec = harness.recoverInFlight();
        assert.equal(eaccesReclaimRec.ok, true);
        assert.equal(eaccesReclaimRec.data.skipped_active_lock, true);
        assert.equal(fs.existsSync(reclaimPath), true, 'reclaim guard must survive EACCES read');
      } finally {
        fs.readFileSync = origReadFileSync;
        fs.rmSync(reclaimPath, { force: true });
        fs.rmSync(lockPath, { force: true });
      }

      // --- R04 #4 [P1]: SQL prose collision, PG #>/#>> preservation, and --note1 no-space comments ---
      const gh = createGroundedHarnessEngine({ db, workspaceRoot: ws });
      gh.startSession({ session_id: 'r04-sql-prose', goal: 'Search tickets', model: 'gemini-4-argon' });
      for (const noun of ['ticket', 'issue', 'item', 'order', 'case', 'bug', 'pr']) {
        const a1 = gh.interceptToolCall({
          session_id: 'r04-sql-prose',
          step: 1,
          tool_name: 'search_records',
          args: { query: `Select account, email from ${noun} #1` }
        });
        gh.recordToolOutcome({ session_id: 'r04-sql-prose', event_id: a1.data.event_id, ok: true });
        const a2 = gh.interceptToolCall({
          session_id: 'r04-sql-prose',
          step: 2,
          tool_name: 'search_records',
          args: { query: `Select account, email from ${noun} #2` }
        });
        assert.equal(a2.data.decision, 'ALLOW', `prose collision for noun=${noun}`);
      }

      // PostgreSQL #> / #>> operators preserved (not stripped as comments)
      assert.notEqual(
        normalizeCodeSnippetForHash("SELECT payload #> '{a,b}' FROM docs", 'sql'),
        normalizeCodeSnippetForHash("SELECT payload #>> '{a,b}' FROM docs", 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash('Select account, email from ticket #1', 'sql'),
        normalizeCodeSnippetForHash('Select account, email from ticket #2', 'sql')
      );
      const pg1 = gh.interceptToolCall({
        session_id: 'r04-sql-prose',
        step: 3,
        tool_name: 'run_sql',
        args: { query: "SELECT payload #> '{a,b}' FROM docs" }
      });
      gh.recordToolOutcome({ session_id: 'r04-sql-prose', event_id: pg1.data.event_id, ok: true });
      const pg2 = gh.interceptToolCall({
        session_id: 'r04-sql-prose',
        step: 4,
        tool_name: 'run_sql',
        args: { query: "SELECT payload #>> '{a,b}' FROM docs" }
      });
      assert.equal(pg2.data.decision, 'ALLOW');

      // No-space --note1 vs --note2 and /*...*/ block comments normalize identically
      assert.equal(
        normalizeCodeSnippetForHash('SELECT id FROM users --note1'),
        normalizeCodeSnippetForHash('SELECT id FROM users --note2')
      );
      assert.equal(
        normalizeCodeSnippetForHash('SELECT id FROM users /*c1*/ WHERE a = 1', 'sql'),
        normalizeCodeSnippetForHash('SELECT id FROM users /*c2*/ WHERE a = 1', 'sql')
      );
      assert.equal(
        normalizeCodeSnippetForHash('SELECT id FROM users\n/* line 1\n line 2 */\nWHERE a = 1', 'sql'),
        normalizeCodeSnippetForHash('SELECT id FROM users\nWHERE a = 1', 'sql')
      );
      assert.equal(
        normalizeCodeSnippetForHash("SELECT id, email FROM users WHERE note = 'ticket #1' --note1", 'sql'),
        normalizeCodeSnippetForHash("SELECT id, email FROM users WHERE note = 'ticket #1' --note2", 'sql')
      );

      // --- R04 #5 [P1]: Short-circuit ||, bare __ASSERT_MODULE__, and non-executing test flags ---
      const shouldBeFalse = [
        'node -e \'console.log("hi")\' || npm test',
        'echo hi || node -e \'require("node:assert")(true)\'',
        'node -e \'require("node:assert")(false)\' || true',
        'node -e \'console.log("hi")\' && npm test || true',
        'node -e \'typeof require("node:assert")\'',
        'node -e \'require("node:assert")\'',
        'node -e \'require("node:assert").toString()\'',
        'node -e \'typeof require("node:assert").strictEqual\'',
        'node -e \'console.log("ready")\' && npm test --help',
        'node -e \'console.log("ready")\' && npm test -h',
        'node -e \'console.log("ready")\' && npm test --version',
        'node -e \'console.log("ready")\' && npm test -v',
        'node -e \'console.log("ready")\' && npm test -V',
        'node -e \'console.log("ready")\' && node --test --list-tests',
        'node -e \'console.log("ready")\' && npm test -- --help'
      ];
      for (const cmd of shouldBeFalse) {
        assert.equal(
          hasInlineVerifyAssertionEvidence(cmd),
          false,
          `expected false for non-verifying command: ${cmd}`
        );
      }

      const shouldBeTrue = [
        'node -e \'require("node:assert")(true)\'',
        'node -e \'require("node:assert").strictEqual(1, 1)\'',
        'node -e \'require("node:assert").strict.strictEqual(1, 1)\'',
        'node -e \'require("node:assert").ok(true)\'',
        'node -e \'assert(true)\'',
        'node -e \'expect(1).toBe(1)\'',
        'node -e \'console.log("ready")\' && npm test'
      ];
      for (const cmd of shouldBeTrue) {
        assert.equal(
          hasInlineVerifyAssertionEvidence(cmd),
          true,
          `expected true for verifying command: ${cmd}`
        );
      }

      // End-to-end grounded harness check for R04 #5
      gh.startSession({ session_id: 'r04-verify-bypass', goal: 'Verify fix', model: 'gemini-4-argon' });
      const dirtyEv = gh.interceptToolCall({
        session_id: 'r04-verify-bypass',
        step: 1,
        tool_name: 'write_file',
        is_mutating: true,
        args: { path: 'src/x.js', content: 'export const x = 1;\n' }
      });
      gh.recordToolOutcome({
        session_id: 'r04-verify-bypass',
        event_id: dirtyEv.data.event_id,
        ok: true,
        pending_diffs_delta: 1
      });
      for (const cmd of [
        'node -e \'console.log("hi")\' || npm test',
        'node -e \'require("node:assert")(false)\' || true',
        'node -e \'typeof require("node:assert")\'',
        'node -e \'console.log("ready")\' && npm test --help'
      ]) {
        const ev = gh.interceptToolCall({
          session_id: 'r04-verify-bypass',
          step: 2,
          tool_name: 'run_command',
          args: { command: cmd }
        });
        const out = gh.recordToolOutcome({
          session_id: 'r04-verify-bypass',
          event_id: ev.data.event_id,
          ok: true
        });
        assert.equal(out.data.latest_verification_passed, 0, `false verification credit for: ${cmd}`);
        assert.equal(out.data.pending_diffs_count, 1);
      }
    } finally {
      db.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R05 Lens 3 Remediation (Astra #1-#9, Carbon #1-#3)', async () => {
    const ws = makeTempDir('krusch-l3-r05-');
    const db = makeDb();
    try {
      const harness = createHarnessEngine({ db, workspaceRoot: ws });

      // --- Astra #1 [P0]: PARTIAL_DRIFT_CONFLICT preserves ALL temp files (drifted AND non-drifted) ---
      const a1Path = path.join(ws, 'r05_p1.txt');
      const a2Path = path.join(ws, 'r05_p2.txt');
      const a1Tmp = path.join(ws, '.r05_p1.txt.krusch-tmp-66661-aaaabbbbcccc');
      const a2Tmp = path.join(ws, '.r05_p2.txt.krusch-tmp-66661-ddddeeeeffff');
      const a1Base = 'a1-base\n';
      const a1Staged = 'a1-staged\n';
      const a2Base = 'a2-base\n';
      const a2Staged = 'a2-staged\n';
      fs.writeFileSync(a1Path, a1Staged, 'utf8');
      fs.writeFileSync(a1Tmp, a1Staged, 'utf8');
      fs.writeFileSync(a2Path, a2Staged, 'utf8');
      fs.writeFileSync(a2Tmp, a2Staged, 'utf8');
      harness.run({
        goal: 'R05 partial drift preserves all temp files',
        task_id: 'r05-pd-keep-temps',
        edits: [
          { file_path: 'r05_p1.txt', content: a1Staged },
          { file_path: 'r05_p2.txt', content: a2Staged }
        ]
      });
      // Make p1 drifted (tempStillExists=true with staged bytes) and p2 genuinely renamed
      // (using legacy tx_pid matching a2Tmp so old cleanupTempFilesForItems(!isDrift) WOULD have deleted a2Tmp).
      db.prepare(`
        INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
        VALUES ('r05-pd-keep-temps', 'APPLYING', ?)
      `).run(
        JSON.stringify([
          {
            file_path: 'r05_p1.txt',
            has_content: true,
            phase: 'APPLYING',
            rename_capable: true,
            existed_before: true,
            base_content: a1Base,
            base_content_base64: Buffer.from(a1Base).toString('base64'),
            base_sha256: crypto.createHash('sha256').update(Buffer.from(a1Base)).digest('hex'),
            staged_sha256: crypto.createHash('sha256').update(Buffer.from(a1Staged)).digest('hex'),
            temp_name: path.basename(a1Tmp)
          },
          {
            file_path: 'r05_p2.txt',
            has_content: true,
            phase: 'APPLYING',
            rename_capable: true,
            existed_before: true,
            base_content: a2Base,
            base_content_base64: Buffer.from(a2Base).toString('base64'),
            base_sha256: crypto.createHash('sha256').update(Buffer.from(a2Base)).digest('hex'),
            staged_sha256: crypto.createHash('sha256').update(Buffer.from(a2Staged)).digest('hex'),
            tx_pid: 66661
          }
        ])
      );
      const pdKeepRec = harness.recoverInFlight();
      assert.equal(pdKeepRec.ok, false);
      assert.equal(pdKeepRec.data.outcomes[0].outcome, 'PARTIAL_DRIFT_CONFLICT');
      assert.equal(fs.readFileSync(a2Path, 'utf8'), a2Base, 'renamed non-drifted file restored');
      assert.equal(fs.readFileSync(a1Path, 'utf8'), a1Staged, 'drifted file preserved');
      assert.equal(fs.existsSync(a1Tmp), true, 'drifted item temp file preserved while RECOVERY_PENDING');
      assert.equal(fs.existsSync(a2Tmp), true, 'non-drifted item temp file MUST ALSO be preserved while RECOVERY_PENDING');
      assert.equal(
        db.prepare("SELECT state FROM harness_apply_journal WHERE task_id = 'r05-pd-keep-temps'").get().state,
        'RECOVERY_PENDING'
      );
      db.prepare("DELETE FROM harness_apply_journal WHERE task_id = 'r05-pd-keep-temps'").run();
      fs.rmSync(a1Tmp, { force: true });
      fs.rmSync(a2Tmp, { force: true });

      // --- Astra #2 [P0] & Carbon #3 [P1]: Post-commit temp cleanup EIO never reopens terminal journal ---
      const mkUnlinkFailFs = (failPattern) => ({
        ...fs,
        unlinkSync(p) {
          if (String(p).includes(failPattern)) {
            const err = new Error(`EIO unlinking ${path.basename(String(p))}`);
            err.code = 'EIO';
            throw err;
          }
          return fs.unlinkSync(p);
        }
      });

      const terminalCases = [
        {
          taskId: 'r05-term-drift',
          outcome: 'DRIFT_REJECTED',
          expectedJournal: 'ROLLED_BACK',
          setup: () => {
            const fp = path.join(ws, 'r05_t_drift.txt');
            const tmp = path.join(ws, '.r05_t_drift.txt.krusch-tmp-70001-111122223333');
            fs.writeFileSync(fp, 'external-drift\n', 'utf8');
            fs.writeFileSync(tmp, 'staged\n', 'utf8');
            harness.run({
              goal: 'drift cleanup eio',
              task_id: 'r05-term-drift',
              edits: [{ file_path: 'r05_t_drift.txt', content: 'staged\n' }]
            });
            return {
              tmp,
              entries: [
                {
                  file_path: 'r05_t_drift.txt',
                  has_content: true,
                  phase: 'APPLYING',
                  rename_capable: true,
                  existed_before: true,
                  base_content: 'base\n',
                  base_content_base64: Buffer.from('base\n').toString('base64'),
                  base_sha256: crypto.createHash('sha256').update(Buffer.from('base\n')).digest('hex'),
                  staged_sha256: crypto.createHash('sha256').update(Buffer.from('staged\n')).digest('hex'),
                  temp_name: path.basename(tmp)
                }
              ]
            };
          }
        },
        {
          taskId: 'r05-term-promoted',
          outcome: 'PROMOTED_APPLIED',
          expectedJournal: 'APPLIED',
          setup: () => {
            const fp = path.join(ws, 'r05_t_promoted.txt');
            const tmp = path.join(ws, '.r05_t_promoted.txt.krusch-tmp-70002-111122223333');
            const staged = 'promoted-staged\n';
            fs.writeFileSync(fp, staged, 'utf8');
            fs.writeFileSync(tmp, staged, 'utf8');
            harness.run({
              goal: 'promoted cleanup eio',
              task_id: 'r05-term-promoted',
              edits: [{ file_path: 'r05_t_promoted.txt', content: staged }]
            });
            return {
              tmp,
              entries: [
                {
                  file_path: 'r05_t_promoted.txt',
                  has_content: true,
                  phase: 'APPLYING',
                  rename_capable: true,
                  existed_before: true,
                  base_content: 'base\n',
                  base_content_base64: Buffer.from('base\n').toString('base64'),
                  base_sha256: crypto.createHash('sha256').update(Buffer.from('base\n')).digest('hex'),
                  staged_sha256: crypto.createHash('sha256').update(Buffer.from(staged)).digest('hex'),
                  tx_pid: 70002
                }
              ]
            };
          }
        },
        {
          taskId: 'r05-term-reverted',
          outcome: 'REVERTED_STAGED',
          expectedJournal: 'ROLLED_BACK',
          setup: () => {
            const fp = path.join(ws, 'r05_t_reverted.txt');
            const tmp = path.join(ws, '.r05_t_reverted.txt.krusch-tmp-70003-111122223333');
            const base = 'reverted-base\n';
            fs.writeFileSync(fp, base, 'utf8');
            fs.writeFileSync(tmp, 'staged\n', 'utf8');
            harness.run({
              goal: 'reverted cleanup eio',
              task_id: 'r05-term-reverted',
              edits: [{ file_path: 'r05_t_reverted.txt', content: 'staged\n' }]
            });
            return {
              tmp,
              entries: [
                {
                  file_path: 'r05_t_reverted.txt',
                  has_content: true,
                  phase: 'APPLYING',
                  rename_capable: true,
                  existed_before: true,
                  base_content: base,
                  base_content_base64: Buffer.from(base).toString('base64'),
                  base_sha256: crypto.createHash('sha256').update(Buffer.from(base)).digest('hex'),
                  staged_sha256: crypto.createHash('sha256').update(Buffer.from('staged\n')).digest('hex'),
                  temp_name: path.basename(tmp)
                }
              ]
            };
          }
        },
        {
          taskId: 'r05-term-rolledback',
          outcome: 'ROLLED_BACK_TO_STAGED',
          expectedJournal: 'ROLLED_BACK',
          setup: () => {
            const f1 = path.join(ws, 'r05_t_rb1.txt');
            const f2 = path.join(ws, 'r05_t_rb2.txt');
            const tmp = path.join(ws, '.r05_t_rb1.txt.krusch-tmp-70004-111122223333');
            const base1 = 'rb1-base\n';
            const staged1 = 'rb1-staged\n';
            const base2 = 'rb2-base\n';
            fs.writeFileSync(f1, staged1, 'utf8');
            fs.writeFileSync(f2, base2, 'utf8');
            fs.writeFileSync(tmp, staged1, 'utf8');
            harness.run({
              goal: 'rolled back cleanup eio',
              task_id: 'r05-term-rolledback',
              edits: [
                { file_path: 'r05_t_rb1.txt', content: staged1 },
                { file_path: 'r05_t_rb2.txt', content: 'rb2-staged\n' }
              ]
            });
            return {
              tmp,
              entries: [
                {
                  file_path: 'r05_t_rb1.txt',
                  has_content: true,
                  phase: 'APPLYING',
                  rename_capable: true,
                  existed_before: true,
                  base_content: base1,
                  base_content_base64: Buffer.from(base1).toString('base64'),
                  base_sha256: crypto.createHash('sha256').update(Buffer.from(base1)).digest('hex'),
                  staged_sha256: crypto.createHash('sha256').update(Buffer.from(staged1)).digest('hex'),
                  tx_pid: 70004
                },
                {
                  file_path: 'r05_t_rb2.txt',
                  has_content: true,
                  phase: 'APPLYING',
                  rename_capable: true,
                  existed_before: true,
                  base_content: base2,
                  base_content_base64: Buffer.from(base2).toString('base64'),
                  base_sha256: crypto.createHash('sha256').update(Buffer.from(base2)).digest('hex'),
                  staged_sha256: crypto.createHash('sha256').update(Buffer.from('rb2-staged\n')).digest('hex'),
                  temp_name: '.r05_t_rb2.txt.krusch-tmp-70004-888877776666'
                }
              ]
            };
          }
        }
      ];

      for (const tc of terminalCases) {
        const { tmp, entries } = tc.setup();
        db.prepare(`
          INSERT OR REPLACE INTO harness_apply_journal (task_id, state, entries_json)
          VALUES (?, 'APPLYING', ?)
        `).run(tc.taskId, JSON.stringify(entries));
        const failHarness = createHarnessEngine({
          db,
          workspaceRoot: ws,
          fsOps: mkUnlinkFailFs(path.basename(tmp))
        });
        const rec = failHarness.recoverInFlight();
        assert.equal(rec.ok, true, `${tc.outcome} must stay ok:true on post-commit cleanup EIO`);
        assert.equal(rec.data.pending_errors.length, 0, `${tc.outcome} must not record pending_errors`);
        assert.equal(rec.data.outcomes[0].outcome, tc.outcome);
        assert.equal(
          rec.data.outcomes[0].cleanup_warnings?.length > 0,
          true,
          `${tc.outcome} must report cleanup_warnings`
        );
        assert.equal(
          rec.data.cleanup_warnings?.length > 0,
          true,
          `${tc.outcome} must report top-level cleanup_warnings`
        );
        const stateRow = db
          .prepare('SELECT state FROM harness_apply_journal WHERE task_id = ?')
          .get(tc.taskId);
        assert.equal(
          stateRow.state,
          tc.expectedJournal,
          `${tc.outcome} journal must remain ${tc.expectedJournal} (never reopened to RECOVERY_PENDING)`
        );
        db.prepare('DELETE FROM harness_apply_journal WHERE task_id = ?').run(tc.taskId);
        fs.rmSync(tmp, { force: true });
      }

      // --- Astra #3 [P1] & Carbon #2 [P1]: Kernel SQLite BEGIN EXCLUSIVE mutex race & SIGKILL recovery ---
      const mutexRaceWs = makeTempDir('krusch-l3-r05-mutex-');
      try {
        const lockDir = path.join(mutexRaceWs, '.krusch-stack');
        const lockPath = path.join(lockDir, '.harness-apply.lock');
        const mutexPath = path.join(lockDir, '.harness-apply-reclaim.sqlite');
        fs.mkdirSync(lockDir, { recursive: true });
        fs.writeFileSync(
          lockPath,
          JSON.stringify({ pid: 999991, token: 'stale-race-r05', createdAt: Date.now() - 60000 })
        );
        const engineUrl = new URL('../src/engines/harness-engine.js', import.meta.url).href;
        const dbUrl = new URL('../src/db/sqlite.js', import.meta.url).href;
        const raceWorker = `
          import fs from 'node:fs';
          import path from 'node:path';
          import { DatabaseSync } from 'node:sqlite';
          import { STACK_SCHEMA_SQL, ensureStackSchemaMigrations } from ${JSON.stringify(dbUrl)};
          import { createHarnessEngine } from ${JSON.stringify(engineUrl)};
          const ws = process.argv[1];
          const workerIdx = process.argv[2];
          const db = new DatabaseSync(':memory:');
          db.exec(STACK_SCHEMA_SQL);
          ensureStackSchemaMigrations(db);
          const slowFs = {
            ...fs,
            renameSync(o, n) {
              Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 400);
              fs.renameSync(o, n);
            }
          };
          const h = createHarnessEngine({ db, workspaceRoot: ws, fsOps: slowFs });
          const st = h.run({ goal: 'mutex race', edits: [{ file_path: 'm_' + process.pid + '.txt', content: 'ok\\n' }] });
          const lockDirPath = path.join(ws, '.krusch-stack');
          fs.writeFileSync(path.join(lockDirPath, 'ready_' + workerIdx), '1');
          const waitBuf = new Int32Array(new SharedArrayBuffer(4));
          const deadline = Date.now() + 5000;
          while (Date.now() < deadline && !(fs.existsSync(path.join(lockDirPath, 'ready_0')) && fs.existsSync(path.join(lockDirPath, 'ready_1')))) {
            Atomics.wait(waitBuf, 0, 0, 5);
          }
          const res = h.applyDiff({ task_id: st.data.task_id });
          console.log(JSON.stringify({ ok: res.ok, error: res.data?.error || null }));
          db.close();
        `;
        const runMutexWorker = (workerIdx) =>
          new Promise((resolve, reject) => {
            const c = spawn(process.execPath, ['--input-type=module', '-e', raceWorker, mutexRaceWs, String(workerIdx)], {
              stdio: ['ignore', 'pipe', 'pipe']
            });
            let out = '';
            let err = '';
            c.stdout.on('data', (d) => (out += d));
            c.stderr.on('data', (d) => (err += d));
            c.on('error', reject);
            c.on('close', (code) => {
              if (code !== 0) reject(new Error(`race worker exit ${code}: ${err}`));
              else resolve(JSON.parse(out.trim()));
            });
          });
        const raceResults = await Promise.all([runMutexWorker(0), runMutexWorker(1)]);
        assert.equal(raceResults.filter((r) => r.ok).length, 1, `expected 1 winner: ${JSON.stringify(raceResults)}`);
        assert.equal(
          raceResults.filter((r) => !r.ok && r.error === 'WORKSPACE_APPLY_LOCKED').length,
          1
        );
        assert.equal(fs.existsSync(mutexPath), true, 'kernel SQLite mutex file should exist');

        // SIGKILL of a process holding BEGIN EXCLUSIVE on the reclaim mutex MUST NOT wedge workspace
        fs.writeFileSync(
          lockPath,
          JSON.stringify({ pid: 999990, token: 'stale-after-kill', createdAt: Date.now() - 60000 })
        );
        const holder = spawn(
          process.execPath,
          [
            '--input-type=module',
            '-e',
            `
              import { DatabaseSync } from 'node:sqlite';
              const db = new DatabaseSync(process.argv[1], { timeout: 0 });
              db.exec('BEGIN EXCLUSIVE');
              process.stdout.write('LOCKED\\n');
              setTimeout(() => {}, 30000);
            `,
            mutexPath
          ],
          { stdio: ['ignore', 'pipe', 'pipe'] }
        );
        await new Promise((resolve, reject) => {
          let buf = '';
          holder.stdout.on('data', (d) => {
            buf += d.toString();
            if (buf.includes('LOCKED')) resolve();
          });
          holder.on('error', reject);
          holder.on('exit', (code) => {
            if (!buf.includes('LOCKED')) reject(new Error(`holder exited early: ${code}`));
          });
        });
        const blockedWhileHeld = createHarnessEngine({ db, workspaceRoot: mutexRaceWs }).recoverInFlight();
        assert.equal(blockedWhileHeld.ok, true);
        assert.equal(blockedWhileHeld.data.skipped_active_lock, true, 'must fail closed while mutex is held');

        holder.kill('SIGKILL');
        await new Promise((resolve) => holder.on('close', resolve));

        const afterKillHarness = createHarnessEngine({ db, workspaceRoot: mutexRaceWs });
        const afterKillTask = afterKillHarness.run({
          goal: 'apply after SIGKILL of reclaimer',
          edits: [{ file_path: 'after_kill.txt', content: 'recovered\n' }]
        });
        const afterKillApply = afterKillHarness.applyDiff({ task_id: afterKillTask.data.task_id });
        assert.equal(afterKillApply.ok, true, 'SIGKILL of mutex holder must never wedge workspace');
        assert.equal(fs.readFileSync(path.join(mutexRaceWs, 'after_kill.txt'), 'utf8'), 'recovered\n');
      } finally {
        fs.rmSync(mutexRaceWs, { recursive: true, force: true });
      }

      // --- Astra #4 [P1]: Multiline SQL strings, '' escapes, and PG dollar-quoting ---
      assert.notEqual(
        normalizeCodeSnippetForHash("SELECT 'a\n/*1*/' FROM docs", 'sql'),
        normalizeCodeSnippetForHash("SELECT 'a\n/*2*/' FROM docs", 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash("SELECT 'it''s /*1*/' FROM docs", 'sql'),
        normalizeCodeSnippetForHash("SELECT 'it''s /*2*/' FROM docs", 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash('SELECT $$/*1*/$$ FROM docs', 'sql'),
        normalizeCodeSnippetForHash('SELECT $$/*2*/$$ FROM docs', 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash('SELECT $body$\n/*1*/\n$body$ FROM docs', 'sql'),
        normalizeCodeSnippetForHash('SELECT $body$\n/*2*/\n$body$ FROM docs', 'sql')
      );
      assert.equal(
        normalizeCodeSnippetForHash('SELECT $1 /*c1*/ FROM docs', 'sql'),
        normalizeCodeSnippetForHash('SELECT $1 /*c2*/ FROM docs', 'sql')
      );

      // --- Astra #5 [P1]: SQL comments/literals containing "ticket #1" do not break SQL classification ---
      const gh = createGroundedHarnessEngine({ db, workspaceRoot: ws });
      gh.startSession({ session_id: 'r05-sql-comments', goal: 'SQL comment hash parity', model: 'gemini-4-argon' });
      const sqlComment1 = gh.interceptToolCall({
        session_id: 'r05-sql-comments',
        step: 1,
        tool_name: 'run_sql',
        args: { query: 'SELECT * FROM docs -- ticket #1' }
      });
      gh.recordToolOutcome({ session_id: 'r05-sql-comments', event_id: sqlComment1.data.event_id, ok: true });
      const sqlComment2 = gh.interceptToolCall({
        session_id: 'r05-sql-comments',
        step: 2,
        tool_name: 'run_sql',
        args: { query: 'SELECT * FROM docs -- ticket #2' }
      });
      assert.equal(sqlComment2.data.decision, 'BLOCK');
      assert.equal(sqlComment2.data.reason, 'BLOCK_DUPLICATE_WRITE');
      const sigRow1 = db.prepare('SELECT call_signature FROM grounded_events WHERE event_id = ?').get(sqlComment1.data.event_id);
      const sigRow2 = db.prepare('SELECT call_signature FROM grounded_events WHERE event_id = ?').get(sqlComment2.data.event_id);
      assert.equal(sigRow2.call_signature, sigRow1.call_signature);

      const sqlBlock1 = gh.interceptToolCall({
        session_id: 'r05-sql-comments',
        step: 3,
        tool_name: 'run_sql',
        args: { query: 'SELECT id FROM docs /* ticket #1 */' }
      });
      gh.recordToolOutcome({ session_id: 'r05-sql-comments', event_id: sqlBlock1.data.event_id, ok: true });
      const sqlBlock2 = gh.interceptToolCall({
        session_id: 'r05-sql-comments',
        step: 4,
        tool_name: 'run_sql',
        args: { query: 'SELECT id FROM docs /* ticket #2 */' }
      });
      assert.equal(sqlBlock2.data.decision, 'BLOCK');
      assert.equal(sqlBlock2.data.reason, 'BLOCK_DUPLICATE_WRITE');
      assert.equal(
        normalizeCodeSnippetForHash('SELECT id FROM docs /* ticket #1 */'),
        normalizeCodeSnippetForHash('SELECT id FROM docs /* ticket #2 */')
      );
      assert.equal(
        normalizeCodeSnippetForHash("SELECT id FROM docs WHERE note = 'ticket #1' -- ticket #1"),
        normalizeCodeSnippetForHash("SELECT id FROM docs WHERE note = 'ticket #1' -- ticket #2")
      );
      assert.equal(
        normalizeCodeSnippetForHash('SELECT payload FROM docs $$ticket #1$$ -- ticket #1'),
        normalizeCodeSnippetForHash('SELECT payload FROM docs $$ticket #1$$ -- ticket #2')
      );

      // --- Astra #6-#9 [P1] & Carbon #1 [P1]: standalone fallback, AND-OR/pipeline, -v per runner, aliased assert ---
      const r05False = [
        // Astra #6: standalone commands without node -e
        'npm test --help',
        'npm test || true',
        'true || npm test',
        'echo hi || npm test',
        'pytest || true',
        'node --test --list-tests',
        'pytest --help',
        'pytest --collect-only',
        'pytest --dry-run',
        'pytest --version',
        'pytest -V',
        'go test --help',
        'cargo test --dry-run',
        'npm test -- --help',
        // Astra #9: complete AND-OR lists & pipelines without pipefail
        'node -e \'require("node:assert")(false)\' && echo done || true',
        'npm test && echo ok || true',
        'npm test | cat',
        'npm test | tee out.log',
        'set -o pipefail; npm test | cat || true',
        'set -o pipefail; set +o pipefail; npm test | cat',
        'node -e \'require("node:assert")(true)\' && true || false',
        'npm test\n',
        // Wait: single npm test followed by newline is valid; test below puts it in r05True!
        // Astra #7 / Carbon #1: -v rejected on version-flag runners
        'npm test -v',
        'node --test -v',
        'jest -v',
        'vitest -v',
        'mocha -v',
        'bun test -v',
        'pnpm test -v',
        'yarn test -v',
        'deno test -v',
        'npx jest -v',
        'rspec -v',
        'npx rspec -v',
        'bunx rspec -v',
        // Astra #8: bare/uninvoked/non-assert bindings rejected
        'import a from \'node:assert\';',
        'import { ok } from \'node:assert\';',
        'const a = require("node:assert");',
        'const { ok } = require("node:assert");',
        'node -e \'const a = require("node:assert"); typeof a;\'',
        'node -e \'const a = require("node:assert"); a.toString();\'',
        'node -e \'typeof require("node:assert")\'',
        'node -e \'const { toString: ts } = require("node:assert"); ts();\'',
        'node -e \'const { ok } = require("node:assert"); foo.ok(1);\''
      ].filter((c) => c !== 'npm test\n');
      for (const cmd of r05False) {
        assert.equal(
          hasInlineVerifyAssertionEvidence(cmd),
          false,
          `R05 expected false for: ${cmd}`
        );
      }

      const r05True = [
        // Valid standalone & AND-OR / newline / background separation
        'npm test',
        'false || true; npm test',
        'npm test; echo hi || true',
        'false || true\nnpm test',
        'echo bg & npm test',
        'set -o pipefail && npm test | cat',
        'set -euo pipefail; npm test | tee out.log',
        'echo hi | pytest',
        // Astra #7 / Carbon #1: verbose -v allowed on verbose-flag runners
        'pytest -v',
        'py.test -v',
        'python -m pytest -v',
        'python3 -m pytest -v',
        'python3 -m unittest -v',
        'go test -v',
        'go test -v ./...',
        'cargo test -v',
        'npx pytest -v',
        // Astra #8: aliased node:assert / assert bindings invoked
        'node -e \'const { ok, strictEqual: eq } = require("node:assert"); ok(true);\'',
        'node -e \'const { ok, strictEqual: eq } = require("node:assert"); eq(1, 1);\'',
        'node -e \'const a = require("node:assert"); a(true);\'',
        'node -e \'const a = require("node:assert"); a.ok(true);\'',
        'node -e \'const a = require("node:assert"); a.strict.equal(1, 1);\'',
        'node -e \'const eq = require("node:assert").strictEqual; eq(1, 1);\'',
        'node -e "import a from \'node:assert\'; a.ok(1);"',
        'node -e "import * as a from \'node:assert\'; a.strictEqual(1, 1);"',
        'node -e "import { ok } from \'node:assert\'; ok(true);"',
        'node -e "import { strictEqual as eq } from \'node:assert\'; eq(1, 1);"'
      ];
      for (const cmd of r05True) {
        assert.equal(
          hasInlineVerifyAssertionEvidence(cmd),
          true,
          `R05 expected true for: ${cmd}`
        );
      }
    } finally {
      db.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('R06 P1 Remediation (Astra #1-#9 & Carbon #1-#4): unified lock mutex + inode-verified writeErr cleanup, PG E-strings/dollar boundary/blank lines, rspec -v, shell continuations/background/pipefail/inline flags/method defs', () => {
    const ws = makeTempDir('krusch-r06-p1-');
    const db = makeDb();
    try {
      const harness = createHarnessEngine({ db, workspaceRoot: ws });
      const lockDir = path.join(ws, '.krusch-stack');
      const lockPath = path.join(lockDir, '.harness-apply.lock');
      const mutexPath = path.join(lockDir, '.harness-apply-reclaim.sqlite');
      fs.mkdirSync(lockDir, { recursive: true });

      // --- Astra #1 [P1]: Initial lock creation serialized under BEGIN EXCLUSIVE + inode-checked writeErr cleanup ---
      const task1 = harness.run({
        goal: 'Initial lock serialized by kernel mutex',
        edits: [{ file_path: 'r06_mutex.txt', content: 'ok\n' }]
      });
      const holderDb = new DatabaseSync(mutexPath);
      try {
        holderDb.exec('BEGIN EXCLUSIVE');
        const blockedInit = harness.applyDiff({ task_id: task1.data.task_id });
        assert.equal(blockedInit.ok, false);
        assert.equal(blockedInit.data.lock_reason, 'LOCK_HELD');
        assert.equal(
          fs.existsSync(lockPath),
          false,
          'initial .harness-apply.lock must not be created while BEGIN EXCLUSIVE mutex is held'
        );
      } finally {
        try {
          holderDb.exec('ROLLBACK');
        } catch {
          /* ignore */
        }
        holderDb.close();
      }

      // writeErr cleanup MUST NOT unlink a successor lock whose ino/dev no longer matches fd
      const origWriteSync = fs.writeSync;
      let swapped = false;
      fs.writeSync = function patchedWriteSync(fd, ...args) {
        if (!swapped) {
          try {
            const fdStat = fs.fstatSync(fd);
            const pathStat = fs.statSync(lockPath);
            if (fdStat.ino === pathStat.ino && fdStat.dev === pathStat.dev) {
              swapped = true;
              const tmpSuccessor = `${lockPath}.successor`;
              fs.writeFileSync(
                tmpSuccessor,
                JSON.stringify({ pid: process.pid, token: 'successor', createdAt: Date.now() }) + '\n',
                'utf8'
              );
              fs.renameSync(tmpSuccessor, lockPath);
              const err = new Error('simulated EIO during lock metadata write');
              err.code = 'EIO';
              throw err;
            }
          } catch (innerErr) {
            if (innerErr?.code === 'EIO') throw innerErr;
          }
        }
        return origWriteSync.call(this, fd, ...args);
      };
      let failedInit;
      try {
        failedInit = harness.applyDiff({ task_id: task1.data.task_id });
      } finally {
        fs.writeSync = origWriteSync;
      }
      assert.equal(swapped, true);
      assert.equal(failedInit.ok, false);
      assert.equal(failedInit.data.lock_reason, 'LOCK_IO_ERROR');
      assert.equal(
        fs.existsSync(lockPath),
        true,
        'failed initializer must not unlink successor lock with different inode'
      );
      assert.equal(JSON.parse(fs.readFileSync(lockPath, 'utf8')).token, 'successor');
      fs.unlinkSync(lockPath);

      // writeErr cleanup DOES unlink lockPath when ino/dev matches fd
      const origWriteSync2 = fs.writeSync;
      let failedOwn = false;
      fs.writeSync = function patchedWriteSyncOwn(fd, ...args) {
        if (!failedOwn) {
          try {
            const fdStat = fs.fstatSync(fd);
            const pathStat = fs.statSync(lockPath);
            if (fdStat.ino === pathStat.ino && fdStat.dev === pathStat.dev) {
              failedOwn = true;
              const err = new Error('simulated EIO on owned lock');
              err.code = 'EIO';
              throw err;
            }
          } catch (innerErr) {
            if (innerErr?.code === 'EIO') throw innerErr;
          }
        }
        return origWriteSync2.call(this, fd, ...args);
      };
      let failedOwnInit;
      try {
        failedOwnInit = harness.applyDiff({ task_id: task1.data.task_id });
      } finally {
        fs.writeSync = origWriteSync2;
      }
      assert.equal(failedOwn, true);
      assert.equal(failedOwnInit.ok, false);
      assert.equal(
        fs.existsSync(lockPath),
        false,
        'failed initializer must unlink its own lock when inode/dev match'
      );

      // --- Astra #2 / Carbon #4 [P1]: PG E'...' escape strings remain distinct ---
      assert.notEqual(
        normalizeCodeSnippetForHash("UPDATE docs SET note = E'it\\'s -- red'", 'sql'),
        normalizeCodeSnippetForHash("UPDATE docs SET note = E'it\\'s -- blue'", 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash("SELECT E'it\\'s /*1*/' FROM docs", 'sql'),
        normalizeCodeSnippetForHash("SELECT E'it\\'s /*2*/' FROM docs", 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash("SELECT e'it\\'s -- red' FROM docs", 'sql'),
        normalizeCodeSnippetForHash("SELECT e'it\\'s -- blue' FROM docs", 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash("SELECT E'it''s -- red' FROM docs", 'sql'),
        normalizeCodeSnippetForHash("SELECT E'it''s -- blue' FROM docs", 'sql')
      );
      assert.equal(
        normalizeCodeSnippetForHash("SELECT E'slash\\\\' -- ticket #1", 'sql'),
        normalizeCodeSnippetForHash("SELECT E'slash\\\\' -- ticket #2", 'sql')
      );

      // Verify end-to-end grounded intercept does NOT falsely duplicate-block distinct E'...' queries
      const grounded = createGroundedHarnessEngine({ db, workspaceRoot: ws });
      grounded.startSession({
        session_id: 'r06-sql-sess',
        goal: 'test SQL E-string normalization',
        model: 'gemini-4-argon'
      });
      const eRed = grounded.interceptToolCall({
        session_id: 'r06-sql-sess',
        step: 1,
        tool_name: 'run_sql',
        args: { query: "UPDATE docs SET note = E'it\\'s -- red'" }
      });
      assert.equal(eRed.data.decision, 'ALLOW');
      grounded.recordToolOutcome({ session_id: 'r06-sql-sess', event_id: eRed.data.event_id, ok: true });
      const eBlue = grounded.interceptToolCall({
        session_id: 'r06-sql-sess',
        step: 2,
        tool_name: 'run_sql',
        args: { query: "UPDATE docs SET note = E'it\\'s -- blue'" }
      });
      assert.equal(eBlue.data.decision, 'ALLOW');
      grounded.recordToolOutcome({ session_id: 'r06-sql-sess', event_id: eBlue.data.event_id, ok: true });

      // --- Astra #3 [P1]: Dollar-quote tag requires PG token boundary ---
      assert.equal(
        normalizeCodeSnippetForHash('UPDATE docs SET n=n+1 WHERE price$usd$ > 0 -- ticket #1', 'sql'),
        normalizeCodeSnippetForHash('UPDATE docs SET n=n+1 WHERE price$usd$ > 0 -- ticket #2', 'sql')
      );
      assert.equal(
        normalizeCodeSnippetForHash('SELECT col$tag$ FROM docs WHERE x = 1 /* ticket #1 */', 'sql'),
        normalizeCodeSnippetForHash('SELECT col$tag$ FROM docs WHERE x = 1 /* ticket #2 */', 'sql')
      );
      const dq1 = grounded.interceptToolCall({
        session_id: 'r06-sql-sess',
        step: 3,
        tool_name: 'run_sql',
        args: { query: 'UPDATE docs SET n=n+1 WHERE price$usd$ > 0 -- ticket #1' }
      });
      assert.equal(dq1.data.decision, 'ALLOW');
      grounded.recordToolOutcome({ session_id: 'r06-sql-sess', event_id: dq1.data.event_id, ok: true });
      const dq2 = grounded.interceptToolCall({
        session_id: 'r06-sql-sess',
        step: 4,
        tool_name: 'run_sql',
        args: { query: 'UPDATE docs SET n=n+1 WHERE price$usd$ > 0 -- ticket #2' }
      });
      assert.equal(dq2.data.decision, 'BLOCK');
      assert.equal(dq2.data.reason, 'BLOCK_DUPLICATE_WRITE');

      // --- Astra #4 [P1]: Preserve blank lines and trailing whitespace inside active SQL literals ---
      assert.notEqual(
        normalizeCodeSnippetForHash("SELECT 'ticket #1\n\nx' AS note FROM docs", 'sql'),
        normalizeCodeSnippetForHash("SELECT 'ticket #1\nx' AS note FROM docs", 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash("SELECT 'ticket #1   \nx' AS note FROM docs", 'sql'),
        normalizeCodeSnippetForHash("SELECT 'ticket #1\nx' AS note FROM docs", 'sql')
      );
      assert.notEqual(
        normalizeCodeSnippetForHash('SELECT $$ticket #1\n\nx$$ AS note FROM docs', 'sql'),
        normalizeCodeSnippetForHash('SELECT $$ticket #1\nx$$ AS note FROM docs', 'sql')
      );
      assert.equal(
        normalizeCodeSnippetForHash('SELECT 1   \n\n  FROM docs -- ticket #1', 'sql'),
        normalizeCodeSnippetForHash('SELECT 1\n  FROM docs -- ticket #2', 'sql')
      );

      // --- Astra #5-#9 & Carbon #1-#3 [P1]: Shell verification credit edge cases ---
      const r06False = [
        // Carbon #1: rspec -v prints version
        'rspec -v',
        'npx rspec -v',
        'bunx rspec -v',
        // Astra #5: newline after || / | and || propagated across whole pipeline
        "node -e '0' ||\npytest",
        "node -e '0' ||\r\npytest",
        "node -e '0' || printf x | pytest -v",
        "node -e '0' || printf x | cat | pytest -v",
        'printf x | pytest -v || true',
        // Astra #6 / Carbon #2: backgrounded lists excluded from pipefail and credit
        'npm test & echo done',
        'pytest &',
        "node -e '0' & npm test & true",
        'a && npm test &',
        'set -o pipefail & npm test | cat',
        'node -e \'require("node:assert")(false)\' & true',
        // Astra #7 / Carbon #3: conditional/pipelined set -o pipefail cannot enable; +o disables
        "node -e '0'; false && set -o pipefail; pytest -v | cat",
        'false && set -o pipefail; npm test | cat',
        'test -f /nonexistent && set -o pipefail; npm test | cat',
        'false || set -o pipefail; npm test | cat',
        'set -o pipefail | cat; npm test | cat',
        'set -o pipefail && set +o pipefail && npm test | cat',
        // Astra #8: non-exec flags applied to inline scripts before --
        'node -e \'const a = require("node:assert"); a(false)\' -v',
        'node -e \'const a = require("node:assert"); a(false)\' --version',
        'node -e \'const a = require("node:assert"); a(false)\' --help',
        "python3 -c 'assert True' -V",
        // Astra #9: method/function declarations and unrelated property accesses rejected
        'node -e \'const {ok} = require("node:assert"); const o = {ok(){}}\'',
        'node -e \'const {ok} = require("node:assert"); function ok() {}\'',
        'node -e \'const {ok} = require("node:assert"); class C { async ok() {} }\'',
        'node -e \'const {ok} = require("node:assert"); class C { get ok() { return 1; } }\'',
        'node -e \'const {ok} = require("node:assert"); class C { set ok(v) {} }\'',
        'node -e \'const {ok} = require("node:assert"); new ok()\'',
        'node -e \'const a = require("node:assert"); obj.a.ok(1)\''
      ];
      for (const cmd of r06False) {
        assert.equal(
          hasInlineVerifyAssertionEvidence(cmd),
          false,
          `R06 expected false for: ${cmd}`
        );
      }

      const r06True = [
        // Astra #6: foreground segment after & still credited
        'echo bg & npm test',
        // Astra #7: unconditional set -o pipefail && pipeline still credited
        'set -o pipefail && npm test | cat',
        // Astra #8: flags inside payload or after -- for inline scripts still credited
        'node -e \'assert("-v")\'',
        "node -e 'assert(1)' -- -v",
        'python3 -c \'assert "-V"\'',
        "python3 -c 'assert True' -- -V",
        // Astra #9: real call after method declaration still credited
        'node -e \'const {ok} = require("node:assert"); const o = {ok(){}}; ok(1);\''
      ];
      for (const cmd of r06True) {
        assert.equal(
          hasInlineVerifyAssertionEvidence(cmd),
          true,
          `R06 expected true for: ${cmd}`
        );
      }
    } finally {
      db.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });
});

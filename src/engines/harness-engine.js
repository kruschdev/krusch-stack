/**
 * @module engines/harness-engine
 * Tier 3: 2PC Staged Execution Harness (krusch-harness) for KruschStack.
 * Enforces INV-STACK-02 (okEnvelope), INV-STACK-04 (sanitized public defaults),
 * and INV-STACK-06 (stage unified diffs in SQLite and verify invariants before touching disk).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { okEnvelope } from '../db/sqlite.js';

/**
 * Compute a deterministic unified diff between two text blobs for a relative file path.
 * @param {string} relPath
 * @param {string} beforeText
 * @param {string} afterText
 * @param {boolean} existedBefore
 * @returns {string}
 */
function buildUnifiedDiff(relPath, beforeText, afterText, existedBefore) {
  const normalizedRel = relPath.replace(/\\/g, '/');
  const beforeLines = existedBefore ? beforeText.split('\n') : [];
  const afterLines = afterText.split('\n');

  if (existedBefore && beforeText === afterText) {
    return '';
  }

  const headerA = existedBefore ? `a/${normalizedRel}` : '/dev/null';
  const headerB = `b/${normalizedRel}`;

  let prefixLen = 0;
  const minLen = Math.min(beforeLines.length, afterLines.length);
  while (prefixLen < minLen && beforeLines[prefixLen] === afterLines[prefixLen]) {
    prefixLen++;
  }

  let suffixLen = 0;
  while (
    suffixLen < beforeLines.length - prefixLen &&
    suffixLen < afterLines.length - prefixLen &&
    beforeLines[beforeLines.length - 1 - suffixLen] === afterLines[afterLines.length - 1 - suffixLen]
  ) {
    suffixLen++;
  }

  const contextStart = Math.max(0, prefixLen - 2);
  const beforeEnd = Math.min(beforeLines.length, beforeLines.length - suffixLen + 2);
  const afterEnd = Math.min(afterLines.length, afterLines.length - suffixLen + 2);

  const oldStart = existedBefore ? contextStart + 1 : 0;
  const oldCount = existedBefore ? beforeEnd - contextStart : 0;
  const newStart = contextStart + 1;
  const newCount = afterEnd - contextStart;

  const hunkLines = [];
  for (let i = contextStart; i < prefixLen; i++) {
    hunkLines.push(` ${beforeLines[i]}`);
  }
  for (let i = prefixLen; i < beforeLines.length - suffixLen; i++) {
    hunkLines.push(`-${beforeLines[i]}`);
  }
  for (let i = prefixLen; i < afterLines.length - suffixLen; i++) {
    hunkLines.push(`+${afterLines[i]}`);
  }
  const trailingStart = afterLines.length - suffixLen;
  for (let i = trailingStart; i < afterEnd; i++) {
    hunkLines.push(` ${afterLines[i]}`);
  }

  return [
    `--- ${headerA}`,
    `+++ ${headerB}`,
    `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`,
    ...hunkLines
  ].join('\n');
}

/**
 * Resolve a relative file path safely within workspaceRoot, blocking lexical traversal,
 * symlink escapes outside workspaceRoot, and intermediate/target symlinks.
 * @param {string} workspaceRoot
 * @param {string} candidatePath
 * @param {typeof fs} [fsOps=fs]
 * @returns {{ absPath: string, relPath: string }}
 */
export function resolveSafeWorkspacePath(workspaceRoot, candidatePath, fsOps = fs) {
  const root = path.resolve(workspaceRoot);
  const raw = String(candidatePath || '').trim();
  if (!raw) {
    throw new Error('File path cannot be empty');
  }
  const absPath = path.resolve(root, raw);
  const relPath = path.relative(root, absPath);
  if (!relPath || relPath === '.' || relPath.startsWith('..') || path.isAbsolute(relPath)) {
    throw new Error(`Path traversal outside workspaceRoot is forbidden: ${raw}`);
  }

  const existsFn = typeof fsOps?.existsSync === 'function' ? fsOps.existsSync : fs.existsSync;
  const realpathFn = typeof fsOps?.realpathSync === 'function' ? fsOps.realpathSync : fs.realpathSync;
  const lstatFn = typeof fsOps?.lstatSync === 'function' ? fsOps.lstatSync : fs.lstatSync;
  const readlinkFn = typeof fsOps?.readlinkSync === 'function' ? fsOps.readlinkSync : fs.readlinkSync;

  if (existsFn(root)) {
    const realRoot = realpathFn(root);

    let ancestor = absPath;
    while (ancestor !== root && !existsFn(ancestor)) {
      const parent = path.dirname(ancestor);
      if (parent === ancestor) break;
      ancestor = parent;
    }
    if (existsFn(ancestor)) {
      const realAncestor = realpathFn(ancestor);
      if (realAncestor !== realRoot && !realAncestor.startsWith(realRoot + path.sep)) {
        throw new Error(`Path escapes workspaceRoot via symlink: ${raw}`);
      }
    }

    const relSegments = relPath.split(path.sep).filter(Boolean);
    let cur = root;
    for (const seg of relSegments) {
      cur = path.join(cur, seg);
      let st;
      try {
        st = lstatFn(cur);
      } catch (err) {
        if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
          break;
        }
        throw err;
      }
      if (st.isSymbolicLink()) {
        try {
          const linkTarget = readlinkFn(cur);
          const resolvedLink = path.resolve(path.dirname(cur), linkTarget);
          if (
            resolvedLink !== root &&
            !resolvedLink.startsWith(root + path.sep) &&
            resolvedLink !== realRoot &&
            !resolvedLink.startsWith(realRoot + path.sep)
          ) {
            throw new Error(`Path escapes workspaceRoot via symlink: ${raw}`);
          }
        } catch (linkErr) {
          if (String(linkErr?.message || '').startsWith('Path escapes workspaceRoot via symlink')) {
            throw linkErr;
          }
        }
        throw new Error(`Symbolic links are forbidden in workspace mutations: ${raw}`);
      }
    }
  }

  return { absPath, relPath: relPath.replace(/\\/g, '/') };
}

/**
 * Normalize proposed edits and files into a canonical list of { file_path, content } objects.
 * @param {Array} edits
 * @param {Array} files
 * @returns {Array<{ file_path: string, content: string, hasContent: boolean }>}
 */
function normalizeStagedEdits(edits = [], files = []) {
  const combined = [];
  const sourceList = Array.isArray(edits) && edits.length > 0 ? edits : [];
  for (const item of sourceList) {
    if (item && typeof item === 'object') {
      const filePath = item.file_path || item.path || '';
      const hasContent = typeof item.content === 'string';
      combined.push({
        file_path: String(filePath).trim(),
        content: hasContent ? item.content : '',
        hasContent
      });
    }
  }

  if (Array.isArray(files)) {
    const existingKeys = new Set(combined.map((e) => e.file_path));
    for (const item of files) {
      if (typeof item === 'string') {
        const trimmed = item.trim();
        if (trimmed && !existingKeys.has(trimmed)) {
          existingKeys.add(trimmed);
          combined.push({ file_path: trimmed, content: '', hasContent: false });
        }
      } else if (item && typeof item === 'object') {
        const filePath = String(item.file_path || item.path || '').trim();
        const hasContent = typeof item.content === 'string';
        if (filePath && (hasContent || !existingKeys.has(filePath))) {
          existingKeys.add(filePath);
          combined.push({
            file_path: filePath,
            content: hasContent ? item.content : '',
            hasContent
          });
        }
      }
    }
  }

  return combined;
}

const IGNORED_DIR_FSYNC_CODES = new Set(['EINVAL', 'EBADF', 'EISDIR', 'ENOTSUP', 'EPERM']);

/**
 * Compute SHA-256 hex digest of a raw Buffer.
 * @param {Buffer} buf
 * @returns {string}
 */
function sha256Bytes(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * Check whether a string round-trips losslessly through UTF-8 from a Buffer.
 * @param {Buffer} buf
 * @returns {string | null}
 */
function bufferToLosslessUtf8(buf) {
  const decoded = buf.toString('utf8');
  return Buffer.from(decoded, 'utf8').equals(buf) ? decoded : null;
}

const APPLY_LOCK_STALE_MS = 10 * 60 * 1000;
const APPLY_LOCK_INIT_GRACE_MS = 5 * 1000;
const inProcessApplyLocks = new Set();

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    if (err?.code === 'EPERM') return true;
    return false;
  }
}

function getWorkspaceLockKey(rootDir) {
  try {
    return fs.realpathSync(rootDir);
  } catch {
    return path.resolve(rootDir);
  }
}

function evaluateLockFile(lockPath) {
  let stat;
  try {
    stat = fs.statSync(lockPath);
  } catch (statErr) {
    if (statErr?.code === 'ENOENT') {
      return { state: 'MISSING', ownerPid: null, stat: null };
    }
    return { state: 'ERROR', ownerPid: null, stat: null, error: statErr };
  }
  let raw;
  try {
    raw = fs.readFileSync(lockPath, 'utf8');
  } catch (readErr) {
    if (readErr?.code === 'ENOENT') {
      return { state: 'MISSING', ownerPid: null, stat: null };
    }
    return { state: 'ERROR', ownerPid: null, stat, error: readErr };
  }
  let owner = null;
  try {
    owner = raw ? JSON.parse(raw) : null;
  } catch {
    owner = null;
  }
  const ownerPid = Number(owner?.pid);
  const alive = ownerPid > 0 && isPidAlive(ownerPid);
  if (alive) {
    return { state: 'LIVE', ownerPid, stat };
  }
  if (!owner || !Number.isInteger(ownerPid) || ownerPid <= 0) {
    if (Date.now() - stat.mtimeMs < APPLY_LOCK_INIT_GRACE_MS) {
      return { state: 'INITIALIZING', ownerPid: null, stat };
    }
    return { state: 'STALE', ownerPid: null, stat };
  }
  return { state: 'STALE', ownerPid, stat };
}

/**
 * Acquire an exclusive workspace apply lock backed by both an in-process Set (same-PID safety)
 * and an O_CREAT|O_EXCL lockfile (cross-process safety) with serialized dead-PID stale reclamation.
 * @param {string} rootDir
 */
function acquireWorkspaceApplyLock(rootDir) {
  const lockKey = getWorkspaceLockKey(rootDir);
  if (inProcessApplyLocks.has(lockKey)) {
    return { acquired: false, reason: 'LOCK_HELD_IN_PROCESS', ownerPid: process.pid, release: () => {} };
  }

  const lockDir = path.join(rootDir, '.krusch-stack');
  const lockPath = path.join(lockDir, '.harness-apply.lock');
  const reclaimLockPath = path.join(lockDir, '.harness-apply.lock.reclaim');
  const token = crypto.randomBytes(12).toString('hex');

  try {
    fs.mkdirSync(lockDir, { recursive: true });
  } catch {
    /* ignore if directory exists or cannot be created; openSync below reports real fault */
  }

  let acquiredFd = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      acquiredFd = fs.openSync(lockPath, 'wx', 0o600);
      break;
    } catch (err) {
      if (err?.code !== 'EEXIST') {
        return {
          acquired: false,
          reason: 'LOCK_IO_ERROR',
          error: err.message,
          release: () => {}
        };
      }
      const check = evaluateLockFile(lockPath);
      if (check.state === 'MISSING' && attempt === 0) {
        continue;
      }
      if (check.state === 'LIVE') {
        // Never displace a live lock owner regardless of lockfile age.
        return { acquired: false, reason: 'LOCK_HELD', ownerPid: check.ownerPid, release: () => {} };
      }
      if (check.state !== 'STALE') {
        // Freshly-created empty/unparseable lockfile within grace window or stat error.
        return { acquired: false, reason: 'LOCK_HELD', ownerPid: null, release: () => {} };
      }
      // Lock appears stale (dead PID or expired uninitialized lockfile).
      // Serialize stale-lock reclamation via exclusive .reclaim guard and re-verify PID/age/inode inside.
      if (attempt === 0) {
        let reclaimFd = null;
        let deadReclaimPath = null;
        let wroteReclaimMetadata = false;
        try {
          for (let reclaimAttempt = 0; reclaimAttempt < 2; reclaimAttempt += 1) {
            try {
              reclaimFd = fs.openSync(reclaimLockPath, 'wx', 0o600);
              break;
            } catch (reclaimErr) {
              if (reclaimErr?.code !== 'EEXIST') {
                return {
                  acquired: false,
                  reason: 'LOCK_IO_ERROR',
                  error: reclaimErr.message,
                  release: () => {}
                };
              }
              if (reclaimAttempt > 0) {
                return {
                  acquired: false,
                  reason: 'LOCK_HELD',
                  ownerPid: check.ownerPid || null,
                  release: () => {}
                };
              }
              const reclaimCheck = evaluateLockFile(reclaimLockPath);
              if (reclaimCheck.state === 'MISSING') {
                continue;
              }
              if (reclaimCheck.state !== 'STALE' || !reclaimCheck.stat) {
                return {
                  acquired: false,
                  reason: 'LOCK_HELD',
                  ownerPid: reclaimCheck.ownerPid || check.ownerPid || null,
                  release: () => {}
                };
              }
              let currentReclaimStat;
              try {
                currentReclaimStat = fs.statSync(reclaimLockPath);
              } catch (reStatErr) {
                if (reStatErr?.code === 'ENOENT') {
                  continue;
                }
                return {
                  acquired: false,
                  reason: 'LOCK_HELD',
                  ownerPid: check.ownerPid || null,
                  release: () => {}
                };
              }
              if (
                currentReclaimStat.ino !== reclaimCheck.stat.ino ||
                currentReclaimStat.dev !== reclaimCheck.stat.dev
              ) {
                return {
                  acquired: false,
                  reason: 'LOCK_HELD',
                  ownerPid: check.ownerPid || null,
                  release: () => {}
                };
              }
              const candidateDeadPath = path.join(
                lockDir,
                `.harness-apply.lock.reclaim.dead-${crypto.randomBytes(8).toString('hex')}`
              );
              try {
                fs.renameSync(reclaimLockPath, candidateDeadPath);
                deadReclaimPath = candidateDeadPath;
              } catch (renameErr) {
                if (renameErr?.code === 'ENOENT') {
                  continue;
                }
                return {
                  acquired: false,
                  reason: 'LOCK_IO_ERROR',
                  error: renameErr.message,
                  release: () => {}
                };
              }
              let movedStat = null;
              try {
                movedStat = fs.statSync(candidateDeadPath);
              } catch {
                movedStat = null;
              }
              if (
                movedStat &&
                (movedStat.ino !== reclaimCheck.stat.ino ||
                  movedStat.dev !== reclaimCheck.stat.dev)
              ) {
                try {
                  fs.linkSync(candidateDeadPath, reclaimLockPath);
                  fs.unlinkSync(candidateDeadPath);
                  deadReclaimPath = null;
                } catch {
                  /* restore best effort; do not treat as acquired */
                }
                return {
                  acquired: false,
                  reason: 'LOCK_HELD',
                  ownerPid: check.ownerPid || null,
                  release: () => {}
                };
              }
            }
          }
          if (reclaimFd === null) {
            return {
              acquired: false,
              reason: 'LOCK_HELD',
              ownerPid: check.ownerPid || null,
              release: () => {}
            };
          }
          try {
            writeAllSync(
              reclaimFd,
              Buffer.from(
                JSON.stringify({ pid: process.pid, token, createdAt: Date.now() }) + '\n',
                'utf8'
              ),
              fs
            );
            wroteReclaimMetadata = true;
          } catch {
            /* best-effort diagnostic metadata inside reclaim guard */
          }
          const recheck = evaluateLockFile(lockPath);
          if (
            recheck.state === 'LIVE' ||
            recheck.state === 'INITIALIZING' ||
            recheck.state === 'ERROR'
          ) {
            return {
              acquired: false,
              reason: 'LOCK_HELD',
              ownerPid: recheck.ownerPid || null,
              release: () => {}
            };
          }
          if (recheck.state === 'STALE') {
            if (
              recheck.stat.ino !== check.stat.ino ||
              recheck.stat.dev !== check.stat.dev
            ) {
              // Lockfile was already replaced between outer check and guard acquisition.
              return {
                acquired: false,
                reason: 'LOCK_HELD',
                ownerPid: recheck.ownerPid || null,
                release: () => {}
              };
            }
            try {
              fs.unlinkSync(lockPath);
            } catch (unlinkErr) {
              if (unlinkErr?.code !== 'ENOENT') {
                return {
                  acquired: false,
                  reason: 'LOCK_HELD',
                  ownerPid: check.ownerPid || null,
                  release: () => {}
                };
              }
            }
          }
        } finally {
          if (reclaimFd !== null) {
            try {
              fs.closeSync(reclaimFd);
            } catch {
              /* ignore reclaim guard close error */
            }
            try {
              if (!wroteReclaimMetadata) {
                fs.unlinkSync(reclaimLockPath);
              } else {
                const currentReclaim = JSON.parse(fs.readFileSync(reclaimLockPath, 'utf8'));
                if (currentReclaim?.token === token) {
                  fs.unlinkSync(reclaimLockPath);
                }
              }
            } catch {
              /* ignore reclaim guard unlink error */
            }
          }
          if (deadReclaimPath) {
            try {
              fs.unlinkSync(deadReclaimPath);
            } catch {
              /* ignore dead reclaim guard unlink error */
            }
          }
        }
        continue;
      }
      return { acquired: false, reason: 'LOCK_HELD', ownerPid: check.ownerPid || null, release: () => {} };
    }
  }

  if (acquiredFd === null) {
    return { acquired: false, reason: 'LOCK_HELD', ownerPid: null, release: () => {} };
  }

  try {
    const payload = Buffer.from(
      JSON.stringify({ pid: process.pid, token, createdAt: Date.now() }) + '\n',
      'utf8'
    );
    writeAllSync(acquiredFd, payload, fs);
    fsyncDirectory(lockDir, fs);
  } finally {
    try {
      fs.closeSync(acquiredFd);
    } catch {
      /* ignore lock close error */
    }
  }

  inProcessApplyLocks.add(lockKey);
  let released = false;
  return {
    acquired: true,
    reason: null,
    ownerPid: process.pid,
    release: () => {
      if (released) return;
      released = true;
      inProcessApplyLocks.delete(lockKey);
      try {
        const current = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
        if (current?.token === token) {
          fs.unlinkSync(lockPath);
        }
      } catch {
        /* lock already cleaned or replaced */
      }
    }
  };
}

/**
 * Inspect existing file mode bits (masked to 0o7777), returning null if absent or unsupported.
 * @param {string} absPath
 * @param {typeof fs} [fsImpl=fs]
 * @returns {number | null}
 */
function statModeIfExists(absPath, fsImpl = fs) {
  const statFn =
    typeof fsImpl?.statSync === 'function'
      ? fsImpl.statSync.bind(fsImpl)
      : typeof fsImpl?.lstatSync === 'function'
        ? fsImpl.lstatSync.bind(fsImpl)
        : null;
  if (!statFn) return null;
  try {
    const st = statFn(absPath);
    if (st && typeof st.mode === 'number') {
      return st.mode & 0o7777;
    }
    return null;
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
      return null;
    }
    return null;
  }
}

function escapeRegexLiteral(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Flush parent directory metadata after renameSync or unlinkSync (INV-REC-03).
 * Tolerates filesystems/platforms that disallow directory fsync while propagating I/O faults.
 * @param {string} dirPath
 * @param {typeof fs} [fsImpl=fs]
 */
export function fsyncDirectory(dirPath, fsImpl = fs) {
  let fd = null;
  try {
    fd = fsImpl.openSync(dirPath, 'r');
    fsImpl.fsyncSync(fd);
  } catch (err) {
    if (!IGNORED_DIR_FSYNC_CODES.has(err?.code)) {
      throw err;
    }
  } finally {
    if (fd !== null) {
      try {
        fsImpl.closeSync(fd);
      } catch (closeErr) {
        /* ignore directory fd close error */
      }
    }
  }
}

/**
 * Write full UTF-8 buffer to an open file descriptor, handling partial writes.
 * @param {number} fd
 * @param {string|Buffer} content
 * @param {string|typeof fs} [pathOrFsImpl]
 * @param {typeof fs} [maybeFsImpl]
 */
function writeAllSync(fd, content, pathOrFsImpl, maybeFsImpl) {
  const fsImpl =
    typeof maybeFsImpl?.writeSync === 'function'
      ? maybeFsImpl
      : typeof pathOrFsImpl?.writeSync === 'function'
        ? pathOrFsImpl
        : fs;
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content ?? ''), 'utf8');
  if (buf.length === 0) {
    fsImpl.writeSync(fd, buf, 0, 0);
    return;
  }
  let offset = 0;
  while (offset < buf.length) {
    const written = fsImpl.writeSync(fd, buf, offset, buf.length - offset);
    if (typeof written !== 'number' || written <= 0) {
      const shortErr = new Error('Short or zero-byte writeSync while staging temporary file');
      shortErr.code = 'EIO';
      throw shortErr;
    }
    offset += written;
  }
}

/**
 * Atomically stage and fsync a sibling temporary file before renameSync (INV-REC-03).
 * Closes fd in finally, preserves optional permission mode, and unlinks partial temp file on failure.
 * @param {string} absPath
 * @param {string|Buffer} content
 * @param {typeof fs} [fsImpl=fs]
 * @param {number|null} [mode=null]
 * @returns {string}
 */
function atomicWriteTempFile(absPath, content, fsImpl = fs, mode = null) {
  const dirPath = path.dirname(absPath);
  const baseName = path.basename(absPath);
  fsImpl.mkdirSync(dirPath, { recursive: true });
  const rand = crypto.randomBytes(6).toString('hex');
  const tempPath = path.join(dirPath, `.${baseName}.krusch-tmp-${process.pid}-${rand}`);
  const effectiveMode =
    typeof mode === 'number' && Number.isInteger(mode) && mode >= 0 && mode <= 0o7777
      ? mode
      : 0o600;

  let fd = null;
  let succeeded = false;
  try {
    fd = fsImpl.openSync(tempPath, 'w', effectiveMode);
    writeAllSync(fd, content, fsImpl);
    if (typeof mode === 'number' && Number.isInteger(mode) && mode >= 0 && mode <= 0o7777) {
      if (typeof fsImpl?.fchmodSync === 'function') {
        try {
          fsImpl.fchmodSync(fd, effectiveMode);
        } catch {
          /* ignore fchmod errors on virtual/mock filesystems */
        }
      } else if (typeof fsImpl?.chmodSync === 'function') {
        try {
          fsImpl.chmodSync(tempPath, effectiveMode);
        } catch {
          /* ignore chmod errors on virtual/mock filesystems */
        }
      }
    }
    fsImpl.fsyncSync(fd);
    succeeded = true;
    return tempPath;
  } finally {
    let closeErr = null;
    if (fd !== null) {
      try {
        fsImpl.closeSync(fd);
      } catch (err) {
        closeErr = err;
      }
    }
    if (!succeeded || closeErr) {
      unlinkBestEffort(tempPath, fsImpl);
    }
    if (succeeded && closeErr) {
      throw closeErr;
    }
  }
}

/**
 * Read a file as raw Buffer without `fs.existsSync` so non-ENOENT OS faults (EIO, EACCES, ENOMEM, EMFILE)
 * propagate to compound-recovery handlers and non-UTF-8 bytes remain lossless.
 * @param {string} absPath
 * @param {typeof fs} [fsImpl=fs]
 * @returns {{ exists: boolean, buffer: Buffer | null }}
 */
function readBufferIfExists(absPath, fsImpl = fs) {
  try {
    const raw = fsImpl.readFileSync(absPath);
    const buffer = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw ?? ''), 'utf8');
    return { exists: true, buffer };
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return { exists: false, buffer: null };
    }
    throw err;
  }
}

/**
 * Best-effort unlink for unrenamed sibling temporary files without `existsSync`.
 * @param {string} filePath
 * @param {typeof fs} [fsImpl=fs]
 */
function unlinkBestEffort(filePath, fsImpl = fs) {
  try {
    fsImpl.unlinkSync(filePath);
  } catch (unlinkErr) {
    /* best-effort cleanup of unrenamed temporary file */
  }
}

/**
 * Crash-atomically restore a file's preimage via temp write + fsync + rename + directory fsync.
 * @param {string} absPath
 * @param {string|Buffer} baseContent
 * @param {typeof fs} [fsImpl=fs]
 * @param {number|null} [mode=null]
 */
function atomicRestoreFile(absPath, baseContent, fsImpl = fs, mode = null) {
  const dirPath = path.dirname(absPath);
  const tempPath = atomicWriteTempFile(absPath, baseContent, fsImpl, mode);
  try {
    fsImpl.renameSync(tempPath, absPath);
  } catch (renameErr) {
    unlinkBestEffort(tempPath, fsImpl);
    throw renameErr;
  }
  fsyncDirectory(dirPath, fsImpl);
}

/**
 * Remove ONLY the exact harness-generated sibling temp file recorded for a specific transaction entry.
 * Never performs broad prefix deletion against unrelated files.
 * @param {string} absPath
 * @param {object} [entry]
 * @param {typeof fs} [fsImpl=fs]
 */
function cleanTransactionTempFiles(absPath, entry, fsImpl = fs) {
  const dirPath = path.dirname(absPath);
  const baseName = path.basename(absPath);
  const recordedName = typeof entry?.temp_name === 'string' ? entry.temp_name.trim() : '';
  const strictRe = new RegExp(`^\\.${escapeRegexLiteral(baseName)}\\.krusch-tmp-\\d+-[0-9a-f]{12}$`);

  if (recordedName && strictRe.test(recordedName)) {
    try {
      fsImpl.unlinkSync(path.join(dirPath, recordedName));
    } catch (unlinkErr) {
      if (unlinkErr?.code !== 'ENOENT') {
        throw unlinkErr;
      }
    }
    return;
  }

  // Fallback ONLY for legacy journals carrying an explicit transaction PID (never broad prefix match)
  const txPid = Number(entry?.tx_pid);
  if (Number.isInteger(txPid) && txPid > 0) {
    const pidRe = new RegExp(`^\\.${escapeRegexLiteral(baseName)}\\.krusch-tmp-${txPid}-[0-9a-f]{12}$`);
    let entries = [];
    try {
      entries = fsImpl.readdirSync(dirPath);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        return;
      }
      throw err;
    }
    for (const dirEntry of entries) {
      const entryName = typeof dirEntry === 'string' ? dirEntry : dirEntry?.name;
      if (entryName && pidRe.test(entryName)) {
        try {
          fsImpl.unlinkSync(path.join(dirPath, entryName));
        } catch (unlinkErr) {
          if (unlinkErr?.code !== 'ENOENT') {
            throw unlinkErr;
          }
        }
      }
    }
  }
}

/**
 * Decode a journal entry's original preimage bytes losslessly (preferring base64 over legacy UTF-8).
 * @param {object} entry
 * @returns {Buffer | null}
 */
function decodeJournalPreimage(entry) {
  if (typeof entry?.base_content_base64 === 'string') {
    return Buffer.from(entry.base_content_base64, 'base64');
  }
  if (typeof entry?.base_content === 'string') {
    return Buffer.from(entry.base_content, 'utf8');
  }
  return null;
}

/**
 * Extract the transaction revision nonce from a task row's `files_json`, if present.
 * @param {object} taskRow
 * @returns {string | null}
 */
function getTaskRevision(taskRow) {
  if (!taskRow?.files_json) return null;
  try {
    const records = JSON.parse(taskRow.files_json);
    if (Array.isArray(records) && records.length > 0 && typeof records[0]?.tx_revision === 'string') {
      return records[0].tx_revision;
    }
  } catch {
    /* ignore malformed JSON */
  }
  return null;
}

/**
 * Execute a synchronous callback inside an atomic SQLite `BEGIN IMMEDIATE ... COMMIT` block.
 * Safely issues `ROLLBACK` if body or `COMMIT` throws so the connection is never left wedged.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {() => any} fn
 */
function runInTransaction(db, fn) {
  let began = false;
  db.exec('BEGIN IMMEDIATE;');
  began = true;
  try {
    const result = fn();
    db.exec('COMMIT;');
    began = false;
    return result;
  } catch (err) {
    if (began) {
      try {
        db.exec('ROLLBACK;');
      } catch (rollbackErr) {
        const rbMsg = String(rollbackErr?.message || '');
        if (!/no transaction is active/i.test(rbMsg) && err && typeof err === 'object') {
          err.rollbackError = rollbackErr;
        }
      }
    }
    throw err;
  }
}

/**
 * Create the Tier 3 2PC Staged Execution Harness engine.
 * @param {object} options
 * @param {import('node:sqlite').DatabaseSync} options.db
 * @param {string} [options.workspaceRoot]
 * @param {object} [options.contextEngine]
 * @param {typeof fs} [options.fsOps]
 */
export function createHarnessEngine({
  db,
  workspaceRoot = process.cwd(),
  contextEngine,
  fsOps = fs
} = {}) {
  if (!db) {
    throw new Error('createHarnessEngine requires a SQLite db instance');
  }
  const fsImpl = fsOps || fs;
  const rootDir = path.resolve(workspaceRoot);

  db.exec(`
    CREATE TABLE IF NOT EXISTS harness_apply_journal (
      task_id TEXT PRIMARY KEY,
      state TEXT NOT NULL CHECK(state IN ('APPLYING', 'APPLIED', 'ROLLED_BACK', 'RECOVERY_PENDING')),
      entries_json TEXT NOT NULL DEFAULT '[]',
      last_error TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  /**
   * Stage a task in the 2PC harness without modifying the working tree (INV-STACK-06).
   * @param {object} params
   * @param {string} params.goal
   * @param {Array<{file_path: string, content: string}>} [params.edits]
   * @param {Array<string|{file_path: string, content?: string}>} [params.files]
   * @param {string} [params.test_command]
   * @param {string} [params.task_id]
   */
  function run({ goal = '', edits = [], files = [], test_command, task_id } = {}) {
    const cleanGoal = String(goal || '').trim();
    if (!cleanGoal) {
      return okEnvelope('krusch_run', 'Goal is required to stage a harness task', { error: 'Missing goal' }, false);
    }

    let normalizedEdits;
    const diffChunks = [];
    const stagedRecords = [];
    const txRevision = crypto.randomBytes(12).toString('hex');
    const seenRelPaths = new Set();

    try {
      normalizedEdits = normalizeStagedEdits(edits, files);
      for (const edit of normalizedEdits) {
        const { absPath, relPath } = resolveSafeWorkspacePath(rootDir, edit.file_path, fsImpl);
        if (seenRelPaths.has(relPath)) {
          return okEnvelope(
            'krusch_run',
            `Duplicate or aliased edit target rejected: ${relPath}`,
            { error: 'DUPLICATE_EDIT_TARGET', duplicate_file: relPath },
            false
          );
        }
        seenRelPaths.add(relPath);

        const { exists: existed, buffer: beforeBuf } = readBufferIfExists(absPath, fsImpl);
        const beforeText = existed ? beforeBuf.toString('utf8') : '';
        const baseMode = existed ? statModeIfExists(absPath, fsImpl) : null;
        const afterText = edit.hasContent ? edit.content : beforeText;
        const afterBuf = Buffer.from(afterText, 'utf8');

        const fileDiff = edit.hasContent
          ? buildUnifiedDiff(relPath, beforeText, afterText, existed)
          : `--- a/${relPath}\n+++ b/${relPath}\n@@ -1,0 +1,0 @@\n # staged file reference: ${relPath}`;

        if (fileDiff) {
          diffChunks.push(fileDiff);
        }
        stagedRecords.push({
          file_path: relPath,
          content: afterText,
          has_content: edit.hasContent,
          existed_before: existed,
          base_mode: baseMode,
          base_sha256: existed ? sha256Bytes(beforeBuf) : null,
          staged_sha256: edit.hasContent ? sha256Bytes(afterBuf) : null,
          tx_revision: txRevision
        });
      }
    } catch (err) {
      return okEnvelope('krusch_run', `Failed to stage edits: ${err.message}`, { error: err.message }, false);
    }

    const unifiedDiff = diffChunks.join('\n\n');
    const hashInput = JSON.stringify({
      goal: cleanGoal,
      staged: stagedRecords.map((r) => ({ file_path: r.file_path, content: r.content }))
    });
    const taskId =
      typeof task_id === 'string' && task_id.trim()
        ? task_id.trim()
        : `task-${crypto.createHash('sha256').update(hashInput).digest('hex').slice(0, 12)}`;

    let findings = [];
    if (contextEngine && typeof contextEngine.nudge === 'function') {
      const nudgeRes = contextEngine.nudge({
        trigger: 'pre_commit',
        code: unifiedDiff || cleanGoal
      });
      const extracted =
        nudgeRes?.data?.findings ||
        nudgeRes?.data?.violations ||
        nudgeRes?.findings ||
        [];
      if (Array.isArray(extracted)) {
        findings = extracted;
      }
    } else {
      // Fallback invariant check against context_memories if contextEngine is not wired
      const activeInvariants = db
        .prepare("SELECT id, content FROM context_memories WHERE status = 'active' AND category = 'invariant'")
        .all();
      const addedLines = unifiedDiff
        .split('\n')
        .filter((line) => line.startsWith('+') && !line.startsWith('+++'))
        .join('\n');

      const rfc1918Pattern = new RegExp(
        ['192', '168', '\\d+', '\\d+'].join('\\.') +
          '|' +
          ['10', '10', '10', '\\d+'].join('\\.')
      );
      for (const inv of activeInvariants) {
        if (
          rfc1918Pattern.test(addedLines) &&
          /IP|sanitize|INV-STACK-04|hostname/i.test(inv.content)
        ) {
          findings.push({
            invariant_id: inv.id,
            severity: 'error',
            message: `Staged diff violates invariant #${inv.id}: ${inv.content}`
          });
        }
      }
    }

    const status = findings.length > 0 ? 'BLOCKED_INVARIANT' : 'STAGED';
    const explanation =
      status === 'BLOCKED_INVARIANT'
        ? `Task blocked by ${findings.length} invariant violation(s) during pre-commit gate.`
        : `Task staged cleanly with ${stagedRecords.length} file(s) ready for atomic apply.`;

    const stageOutcome = runInTransaction(db, () => {
      const existingJournal = db
        .prepare('SELECT state FROM harness_apply_journal WHERE task_id = ?')
        .get(taskId);
      if (
        existingJournal &&
        (existingJournal.state === 'APPLYING' || existingJournal.state === 'RECOVERY_PENDING')
      ) {
        return { ok: false, state: existingJournal.state };
      }

      db.prepare(`
        INSERT INTO harness_tasks (
          task_id, goal, status, unified_diff, files_json, invariant_findings_json, explanation, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
        ON CONFLICT(task_id) DO UPDATE SET
          goal = excluded.goal,
          status = excluded.status,
          unified_diff = excluded.unified_diff,
          files_json = excluded.files_json,
          invariant_findings_json = excluded.invariant_findings_json,
          explanation = excluded.explanation,
          updated_at = datetime('now')
      `).run(
        taskId,
        cleanGoal,
        status,
        unifiedDiff,
        JSON.stringify(stagedRecords),
        JSON.stringify(findings),
        explanation
      );
      return { ok: true };
    });

    if (!stageOutcome.ok) {
      return okEnvelope(
        'krusch_run',
        `Cannot restage task ${taskId} while its apply journal is ${stageOutcome.state}.`,
        {
          task_id: taskId,
          status: stageOutcome.state,
          error: 'TASK_JOURNAL_IN_FLIGHT'
        },
        false
      );
    }

    return okEnvelope(
      'krusch_run',
      explanation,
      {
        task_id: taskId,
        goal: cleanGoal,
        status,
        unified_diff: unifiedDiff,
        findings,
        files: stagedRecords.map((r) => r.file_path),
        test_command: test_command || null
      },
      true
    );
  }

  /**
   * Inspect current status of a harness task.
   * @param {object} params
   * @param {string} params.task_id
   */
  function taskStatus({ task_id } = {}) {
    const row = db.prepare('SELECT * FROM harness_tasks WHERE task_id = ?').get(String(task_id || ''));
    if (!row) {
      return okEnvelope('krusch_task_status', `Task ${task_id} not found`, { task_id, found: false }, false);
    }
    const files = JSON.parse(row.files_json || '[]');
    const findings = JSON.parse(row.invariant_findings_json || '[]');
    return okEnvelope('krusch_task_status', `Task ${row.task_id} is ${row.status}`, {
      task_id: row.task_id,
      goal: row.goal,
      status: row.status,
      files: files.map((f) => (typeof f === 'string' ? f : f.file_path)),
      findings,
      explanation: row.explanation,
      created_at: row.created_at,
      updated_at: row.updated_at
    });
  }

  /**
   * Retrieve the staged unified diff for a task.
   * @param {object} params
   * @param {string} params.task_id
   */
  function diff({ task_id } = {}) {
    const row = db.prepare('SELECT * FROM harness_tasks WHERE task_id = ?').get(String(task_id || ''));
    if (!row) {
      return okEnvelope('krusch_diff', `Task ${task_id} not found`, { task_id, found: false }, false);
    }
    const files = JSON.parse(row.files_json || '[]');
    return okEnvelope('krusch_diff', `Unified diff for ${row.task_id} (${row.status})`, {
      task_id: row.task_id,
      status: row.status,
      unified_diff: row.unified_diff,
      files: files.map((f) => (typeof f === 'string' ? f : f.file_path))
    });
  }

  /**
   * Recover in-flight or compound-faulted multi-file applies from `harness_apply_journal`
   * (INV-REC-02 & INV-REC-03). Preserves strict all-or-nothing atomicity even if recovery
   * itself encounters ENOSPC, EIO, EACCES, SQLITE_FULL, SQLITE_BUSY, or SQLITE_NOMEM.
   */
  function recoverInFlight({ lockAlreadyHeld = false } = {}) {
    let lock = null;
    if (!lockAlreadyHeld) {
      lock = acquireWorkspaceApplyLock(rootDir);
      if (!lock.acquired) {
        if (lock.reason === 'LOCK_HELD' || lock.reason === 'LOCK_HELD_IN_PROCESS') {
          return okEnvelope(
            'krusch_recover_harness',
            `Skipped crash recovery because workspace apply lock is held by active PID ${lock.ownerPid ?? 'unknown'}.`,
            {
              recovered_count: 0,
              skipped_active_lock: true,
              owner_pid: lock.ownerPid ?? null,
              outcomes: [],
              pending_errors: []
            },
            true
          );
        }
        return okEnvelope(
          'krusch_recover_harness',
          `Failed to acquire workspace apply lock for recovery: ${lock.error || lock.reason}`,
          {
            recovered_count: 0,
            outcomes: [],
            pending_errors: [{ task_id: '*', error: String(lock.error || lock.reason) }]
          },
          false
        );
      }
    }

    try {
      let journalRows;
      try {
        journalRows = db
          .prepare(
            "SELECT * FROM harness_apply_journal WHERE state IN ('APPLYING', 'RECOVERY_PENDING') ORDER BY created_at ASC"
          )
          .all();
      } catch (queryErr) {
        return okEnvelope(
          'krusch_recover_harness',
          `Failed to query apply journal during recovery: ${queryErr.message}`,
          {
            recovered_count: 0,
            outcomes: [],
            pending_errors: [{ task_id: '*', error: String(queryErr?.message || queryErr) }]
          },
          false
        );
      }

      const outcomes = [];
      const pendingErrors = [];

      for (const journalRow of journalRows) {
        try {
          const rawEntries = JSON.parse(journalRow.entries_json || '[]');
          const allFiles = rawEntries.map((e) => e.file_path || e.rel_path).filter(Boolean);
          const contentEntries = rawEntries.filter((e) => e && e.has_content !== false);
          const journalTxRevision =
            rawEntries.find((e) => typeof e?.tx_revision === 'string')?.tx_revision || null;

          const taskRow = db
            .prepare('SELECT task_id, status, files_json FROM harness_tasks WHERE task_id = ?')
            .get(journalRow.task_id);
          const taskTxRevision = getTaskRevision(taskRow);
          const revisionMismatch = Boolean(
            journalTxRevision && taskTxRevision && journalTxRevision !== taskTxRevision
          );

          const priorConflict =
            typeof journalRow.last_error === 'string' &&
            journalRow.last_error.startsWith('WORKING_TREE_DRIFT_CONFLICT:');
          const isPreparingOnlyEntry = (entry) =>
            entry?.phase === 'PREPARING' ||
            entry?.rename_capable === false ||
            (entry?.phase !== 'APPLYING' &&
              entry?.rename_capable !== true &&
              Object.prototype.hasOwnProperty.call(entry || {}, 'temp_name') &&
              !entry.temp_name);
          const isPreparingOnly =
            !priorConflict &&
            contentEntries.length > 0 &&
            contentEntries.every((entry) => isPreparingOnlyEntry(entry));

          if (isPreparingOnly) {
            // Preparation-only crash (Phase 0/1 before Phase 3 renames began):
            // NEVER restore or unlink target files; clean only recorded temp files and roll back journal.
            for (const entry of contentEntries) {
              const targetRel = entry.file_path || entry.rel_path;
              const { absPath } = resolveSafeWorkspacePath(rootDir, targetRel, fsImpl);
              cleanTransactionTempFiles(absPath, entry, fsImpl);
            }
            db.prepare(`
              UPDATE harness_apply_journal
              SET state = 'ROLLED_BACK',
                  last_error = 'PRE_STAGING_PREPARATION_ABORTED',
                  updated_at = datetime('now')
              WHERE task_id = ?
            `).run(journalRow.task_id);
            outcomes.push({
              task_id: journalRow.task_id,
              outcome: 'REVERTED_STAGED',
              phase: 'PREPARING',
              files: allFiles
            });
            continue;
          }

          const lstatFn =
            typeof fsImpl?.lstatSync === 'function' ? fsImpl.lstatSync.bind(fsImpl) : fs.lstatSync;
          const inspected = [];
          for (const entry of contentEntries) {
            const targetRel = entry.file_path || entry.rel_path;
            const { absPath, relPath } = resolveSafeWorkspacePath(rootDir, targetRel, fsImpl);
            const recordedTempName =
              typeof entry?.temp_name === 'string' ? entry.temp_name.trim() : '';
            const baseName = path.basename(absPath);
            const strictTempRe = new RegExp(
              `^\\.${escapeRegexLiteral(baseName)}\\.krusch-tmp-\\d+-[0-9a-f]{12}$`
            );
            let tempStillExists = false;
            if (recordedTempName && strictTempRe.test(recordedTempName)) {
              const recordedTempPath = path.join(path.dirname(absPath), recordedTempName);
              try {
                lstatFn(recordedTempPath);
                tempStillExists = true;
              } catch (tempStatErr) {
                if (tempStatErr?.code !== 'ENOENT') {
                  throw tempStatErr;
                }
              }
            }

            const { exists: diskExists, buffer: diskBuf } = readBufferIfExists(absPath, fsImpl);
            const diskHash = diskExists ? sha256Bytes(diskBuf) : null;

            const isRenamed = Boolean(
              !tempStillExists && diskExists && diskHash === entry.staged_sha256
            );
            const isUntouched = Boolean(
              (!diskExists && !entry.existed_before) ||
                (diskExists && entry.existed_before && diskHash === entry.base_sha256)
            );
            const isDrift = !isRenamed && !isUntouched;

            inspected.push({
              ...entry,
              absPath,
              relPath,
              tempStillExists,
              diskExists,
              diskHash,
              isRenamed,
              isUntouched,
              isDrift
            });
          }

          const cleanupTempFilesForItems = (items) => {
            for (const item of items) {
              cleanTransactionTempFiles(item.absPath, item, fsImpl);
            }
          };

          const anyDrift = inspected.some((item) => item.isDrift);
          const anyRenamed = inspected.some((item) => item.isRenamed);
          const allRenamed = inspected.every((item) => item.isRenamed);
          const allUntouched = inspected.every((item) => item.isUntouched);

          if (anyDrift && anyRenamed) {
            // Partial rename + external drift: restore safely identifiable renamed files,
            // preserve drifted files untouched, and keep journal RECOVERY_PENDING (never ROLLED_BACK).
            const restoredFiles = [];
            const driftedFiles = inspected.filter((i) => i.isDrift).map((i) => i.relPath);
            for (let i = inspected.length - 1; i >= 0; i -= 1) {
              const item = inspected[i];
              if (!item.isRenamed || item.isUntouched) continue;
              if (item.existed_before) {
                const preimageBuf = decodeJournalPreimage(item);
                if (!preimageBuf || sha256Bytes(preimageBuf) !== item.base_sha256) {
                  const corruptPreimageErr = new Error(
                    `Corrupt base preimage in apply journal for ${item.relPath} (task ${journalRow.task_id})`
                  );
                  corruptPreimageErr.code = 'CORRUPT_BASE_PREIMAGE';
                  throw corruptPreimageErr;
                }
                atomicRestoreFile(item.absPath, preimageBuf, fsImpl, item.base_mode ?? null);
              } else {
                try {
                  fsImpl.unlinkSync(item.absPath);
                } catch (unlinkErr) {
                  if (unlinkErr?.code !== 'ENOENT') {
                    throw unlinkErr;
                  }
                }
                fsyncDirectory(path.dirname(item.absPath), fsImpl);
              }
              restoredFiles.push(item.relPath);
            }

            const conflictMsg = `WORKING_TREE_DRIFT_CONFLICT: preserved drifted [${driftedFiles.join(', ')}], restored renamed [${restoredFiles.join(', ')}]`;
            db.prepare(`
              UPDATE harness_apply_journal
              SET state = 'RECOVERY_PENDING',
                  last_error = ?,
                  updated_at = datetime('now')
              WHERE task_id = ?
            `).run(conflictMsg, journalRow.task_id);
            cleanupTempFilesForItems(inspected.filter((item) => !item.isDrift));
            pendingErrors.push({
              task_id: journalRow.task_id,
              error: conflictMsg,
              drifted_files: driftedFiles,
              restored_files: restoredFiles
            });
            outcomes.push({
              task_id: journalRow.task_id,
              outcome: 'PARTIAL_DRIFT_CONFLICT',
              files: allFiles,
              drifted_files: driftedFiles,
              restored_files: restoredFiles
            });
          } else if (anyDrift) {
            if (priorConflict) {
              // Preserve persistent partial-drift conflict; never clear RECOVERY_PENDING on subsequent calls.
              const driftedFiles = inspected.filter((i) => i.isDrift).map((i) => i.relPath);
              pendingErrors.push({
                task_id: journalRow.task_id,
                error: journalRow.last_error,
                drifted_files: driftedFiles,
                restored_files: []
              });
              outcomes.push({
                task_id: journalRow.task_id,
                outcome: 'PARTIAL_DRIFT_CONFLICT',
                files: allFiles,
                drifted_files: driftedFiles,
                restored_files: []
              });
            } else {
              // Case C: External working-tree drift with zero renamed files — never clobber drifted files on disk
              runInTransaction(db, () => {
                if (!revisionMismatch) {
                  db.prepare(`
                    UPDATE harness_tasks
                    SET status = 'REJECTED',
                        explanation = 'Working tree drift detected during crash recovery',
                        updated_at = datetime('now')
                    WHERE task_id = ? AND status = 'STAGED'
                  `).run(journalRow.task_id);
                }

                db.prepare(`
                  UPDATE harness_apply_journal
                  SET state = 'ROLLED_BACK',
                      last_error = 'WORKING_TREE_DRIFT_DETECTED',
                      updated_at = datetime('now')
                  WHERE task_id = ?
                `).run(journalRow.task_id);
              });
              cleanupTempFilesForItems(inspected);
              outcomes.push({
                task_id: journalRow.task_id,
                outcome: 'DRIFT_REJECTED',
                files: allFiles
              });
            }
          } else if (allRenamed && !revisionMismatch) {
            // Case A: All content files match staged_sha256 on disk — promote DB state to APPLIED iff revision matches
            const promoted = runInTransaction(db, () => {
              const freshTask = db
                .prepare('SELECT task_id, status, files_json FROM harness_tasks WHERE task_id = ?')
                .get(journalRow.task_id);
              const freshRev = getTaskRevision(freshTask);
              if (
                !freshTask ||
                freshTask.status !== 'STAGED' ||
                (journalTxRevision && freshRev && journalTxRevision !== freshRev)
              ) {
                db.prepare(`
                  UPDATE harness_apply_journal
                  SET state = 'ROLLED_BACK',
                      last_error = 'TASK_REVISION_MISMATCH_ON_PROMOTE',
                      updated_at = datetime('now')
                  WHERE task_id = ?
                `).run(journalRow.task_id);
                return false;
              }
              const updTask = db.prepare(`
                UPDATE harness_tasks
                SET status = 'APPLIED',
                    explanation = ?,
                    updated_at = datetime('now')
                WHERE task_id = ? AND status = 'STAGED'
              `).run(
                `Recovered and finalized ${allFiles.length} applied file(s) atomically to workspace.`,
                journalRow.task_id
              );
              if (!updTask || Number(updTask.changes || 0) !== 1) {
                return false;
              }

              db.prepare(`
                UPDATE harness_apply_journal
                SET state = 'APPLIED',
                    last_error = NULL,
                    updated_at = datetime('now')
                WHERE task_id = ?
              `).run(journalRow.task_id);
              return true;
            });
            cleanupTempFilesForItems(inspected);
            outcomes.push({
              task_id: journalRow.task_id,
              outcome: promoted ? 'PROMOTED_APPLIED' : 'REVISION_MISMATCH_SKIPPED',
              files: allFiles,
              tx_revision: journalTxRevision
            });
          } else if (allUntouched) {
            // Case B: Zero files modified on disk — mark journal ROLLED_BACK while keeping task STAGED
            db.prepare(`
              UPDATE harness_apply_journal
              SET state = 'ROLLED_BACK',
                  last_error = NULL,
                  updated_at = datetime('now')
              WHERE task_id = ?
            `).run(journalRow.task_id);
            cleanupTempFilesForItems(inspected);
            outcomes.push({
              task_id: journalRow.task_id,
              outcome: 'REVERTED_STAGED',
              files: allFiles
            });
          } else {
            // Case D: Partial multi-file crash (or revision mismatch) — roll back every renamed file to verified base preimage
            for (let i = inspected.length - 1; i >= 0; i--) {
              const item = inspected[i];
              if (!item.isRenamed || item.isUntouched) {
                continue;
              }
              if (item.existed_before) {
                const preimageBuf = decodeJournalPreimage(item);
                if (!preimageBuf || sha256Bytes(preimageBuf) !== item.base_sha256) {
                  const corruptPreimageErr = new Error(
                    `Corrupt base preimage in apply journal for ${item.relPath} (task ${journalRow.task_id})`
                  );
                  corruptPreimageErr.code = 'CORRUPT_BASE_PREIMAGE';
                  throw corruptPreimageErr;
                }
                atomicRestoreFile(item.absPath, preimageBuf, fsImpl, item.base_mode ?? null);
              } else {
                try {
                  fsImpl.unlinkSync(item.absPath);
                } catch (unlinkErr) {
                  if (unlinkErr?.code !== 'ENOENT') {
                    throw unlinkErr;
                  }
                }
                fsyncDirectory(path.dirname(item.absPath), fsImpl);
              }
            }

            db.prepare(`
              UPDATE harness_apply_journal
              SET state = 'ROLLED_BACK',
                  last_error = ?,
                  updated_at = datetime('now')
              WHERE task_id = ?
            `).run(revisionMismatch ? 'TASK_REVISION_MISMATCH_ROLLED_BACK' : null, journalRow.task_id);
            cleanupTempFilesForItems(inspected);
            outcomes.push({
              task_id: journalRow.task_id,
              outcome: 'ROLLED_BACK_TO_STAGED',
              files: allFiles
            });
          }
        } catch (err) {
          // Compound-Recovery Guard (INV-REC-02): keep journal in active recovery state!
          const errMsg = String(err?.message || err);
          const priorLastError =
            typeof journalRow.last_error === 'string' ? journalRow.last_error : '';
          const baseConflict = priorLastError.startsWith('WORKING_TREE_DRIFT_CONFLICT:')
            ? priorLastError.split('; retry_error:')[0]
            : null;
          const persistedError = baseConflict
            ? `${baseConflict}; retry_error: ${errMsg}`
            : errMsg;
          try {
            db.prepare(`
              UPDATE harness_apply_journal
              SET state = 'RECOVERY_PENDING',
                  last_error = ?,
                  updated_at = datetime('now')
              WHERE task_id = ?
            `).run(persistedError, journalRow.task_id);
          } catch (journalUpdateErr) {
            /* SQLite may be SQLITE_FULL / SQLITE_NOMEM; row stays in APPLYING / RECOVERY_PENDING */
          }
          pendingErrors.push({
            task_id: journalRow.task_id,
            error: persistedError
          });
        }
      }

      const ok = pendingErrors.length === 0;
      const summary = ok
        ? `Recovered ${outcomes.length} in-flight harness task(s) cleanly.`
        : `Recovery deferred for ${pendingErrors.length} task(s) due to compound I/O or storage fault.`;

      return okEnvelope(
        'krusch_recover_harness',
        summary,
        {
          recovered_count: outcomes.length,
          outcomes,
          pending_errors: pendingErrors
        },
        ok
      );
    } finally {
      if (lock) {
        lock.release();
      }
    }
  }

  /**
   * Atomically apply a STAGED task's edits to workspaceRoot (INV-STACK-06, INV-REC-02, INV-REC-03).
   * @param {object} params
   * @param {string} params.task_id
   */
  function applyDiff({ task_id } = {}) {
    const targetTaskId = String(task_id || '');
    const lock = acquireWorkspaceApplyLock(rootDir);
    if (!lock.acquired) {
      return okEnvelope(
        'krusch_apply_diff',
        `Cannot apply ${targetTaskId} because workspace apply lock is held (${lock.reason}${lock.ownerPid ? `, pid=${lock.ownerPid}` : ''}).`,
        {
          task_id: targetTaskId,
          error: 'WORKSPACE_APPLY_LOCKED',
          lock_reason: lock.reason,
          owner_pid: lock.ownerPid ?? null,
          applied_files: []
        },
        false
      );
    }

    try {
      // Pre-flight check: resolve any prior in-flight or compound-faulted journal entries under lock
      let hasPendingJournal = false;
      try {
        hasPendingJournal = Boolean(
          db
            .prepare(
              "SELECT 1 AS pending FROM harness_apply_journal WHERE state IN ('APPLYING', 'RECOVERY_PENDING') LIMIT 1"
            )
            .get()
        );
      } catch (preflightErr) {
        return okEnvelope(
          'krusch_apply_diff',
          `Failed to inspect apply journal before applying ${targetTaskId}: ${preflightErr.message}`,
          {
            task_id: targetTaskId,
            error: preflightErr.message,
            recovery_pending: true
          },
          false
        );
      }

      if (hasPendingJournal) {
        const rec = recoverInFlight({ lockAlreadyHeld: true });
        if (!rec.ok) {
          return okEnvelope(
            'krusch_apply_diff',
            'Cannot apply diff while prior compound recovery is still pending I/O resolution',
            {
              task_id: targetTaskId,
              recovery_pending: true,
              pending_errors: rec.data.pending_errors
            },
            false
          );
        }

        const preCheckRow = db
          .prepare('SELECT task_id, status, files_json FROM harness_tasks WHERE task_id = ?')
          .get(targetTaskId);
        const currentTaskRevision = getTaskRevision(preCheckRow);
        const promotedThisTask = rec.data.outcomes.some(
          (o) =>
            o.task_id === targetTaskId &&
            o.outcome === 'PROMOTED_APPLIED' &&
            (!o.tx_revision || !currentTaskRevision || o.tx_revision === currentTaskRevision)
        );
        if (promotedThisTask) {
          const promotedRecords = JSON.parse(preCheckRow?.files_json || '[]');
          const promotedFiles = promotedRecords.map((item) =>
            typeof item === 'string' ? item : item.file_path
          );
          return okEnvelope(
            'krusch_apply_diff',
            `Recovered and finalized applied task ${targetTaskId}`,
            {
              task_id: targetTaskId,
              status: 'APPLIED',
              applied_files: promotedFiles,
              recovered: true
            },
            true
          );
        }
      }

      let row;
      try {
        row = db.prepare('SELECT * FROM harness_tasks WHERE task_id = ?').get(targetTaskId);
      } catch (lookupErr) {
        return okEnvelope(
          'krusch_apply_diff',
          `Failed to load task ${targetTaskId}: ${lookupErr.message}`,
          { task_id: targetTaskId, error: lookupErr.message },
          false
        );
      }

      if (!row) {
        return okEnvelope('krusch_apply_diff', `Task ${task_id} not found`, { task_id, found: false }, false);
      }
      if (row.status !== 'STAGED') {
        return okEnvelope(
          'krusch_apply_diff',
          `Cannot apply task ${row.task_id} because status is ${row.status} (expected STAGED)`,
          {
            task_id: row.task_id,
            status: row.status,
            applied_files: []
          },
          false
        );
      }

      const stagedRecords = JSON.parse(row.files_json || '[]');
      const taskRevision = getTaskRevision(row);
      const resolvedTargets = [];
      const seenRelPaths = new Set();

      // Pre-commit working-tree SHA-256 verification under exclusive apply lock (INV-REC-03.1)
      try {
        for (const item of stagedRecords) {
          const filePath = typeof item === 'string' ? item : item.file_path;
          const hasContent =
            typeof item === 'object' &&
            item !== null &&
            item.has_content !== false &&
            typeof item.content === 'string';
          const { absPath, relPath } = resolveSafeWorkspacePath(rootDir, filePath, fsImpl);
          if (seenRelPaths.has(relPath)) {
            return okEnvelope(
              'krusch_apply_diff',
              `Duplicate or aliased edit target rejected before apply: ${relPath}`,
              {
                task_id: row.task_id,
                status: row.status,
                error: 'DUPLICATE_EDIT_TARGET',
                duplicate_file: relPath,
                applied_files: []
              },
              false
            );
          }
          seenRelPaths.add(relPath);

          const { exists: diskExists, buffer: baseBuf } = readBufferIfExists(absPath, fsImpl);
          const diskHash = diskExists ? sha256Bytes(baseBuf) : null;
          const diskMode = diskExists
            ? (statModeIfExists(absPath, fsImpl) ?? (typeof item?.base_mode === 'number' ? item.base_mode : null))
            : null;

          if (
            typeof item === 'object' &&
            item !== null &&
            item.base_sha256 !== undefined &&
            diskHash !== item.base_sha256
          ) {
            return okEnvelope(
              'krusch_apply_diff',
              `Working tree drift detected for ${relPath} before applying ${row.task_id}`,
              {
                task_id: row.task_id,
                status: row.status,
                error: 'WORKING_TREE_DRIFT_DETECTED',
                drifted_file: relPath,
                applied_files: []
              },
              false
            );
          }

          const stagedBuf = hasContent ? Buffer.from(item.content, 'utf8') : null;
          resolvedTargets.push({
            absPath,
            relPath,
            has_content: hasContent,
            content: hasContent ? item.content : null,
            existed_before: diskExists,
            base_buffer: baseBuf,
            base_mode: diskMode,
            base_sha256: diskHash,
            staged_sha256: hasContent
              ? typeof item.staged_sha256 === 'string'
                ? item.staged_sha256
                : sha256Bytes(stagedBuf)
              : null,
            tempPath: null
          });
        }
      } catch (inspectErr) {
        return okEnvelope(
          'krusch_apply_diff',
          `Failed to inspect workspace for ${row.task_id}: ${inspectErr.message}`,
          { task_id: row.task_id, status: row.status, error: inspectErr.message, applied_files: [] },
          false
        );
      }

      const contentTargets = resolvedTargets.filter((t) => t.has_content);
      const createdTempPaths = [];

      const buildJournalEntries = (phase = 'PREPARING') =>
        resolvedTargets.map((t) => ({
          file_path: t.relPath,
          has_content: t.has_content,
          phase,
          rename_capable: phase === 'APPLYING' && Boolean(t.tempPath),
          existed_before: t.existed_before,
          base_mode: t.base_mode,
          base_content: t.base_buffer ? bufferToLosslessUtf8(t.base_buffer) : null,
          base_content_base64: t.base_buffer ? t.base_buffer.toString('base64') : null,
          base_sha256: t.base_sha256,
          staged_sha256: t.staged_sha256,
          temp_name: t.tempPath ? path.basename(t.tempPath) : null,
          tx_pid: process.pid,
          tx_revision: taskRevision
        }));

      // Phase 0: Atomically claim staged (task_id, tx_revision) in BEGIN IMMEDIATE BEFORE preparing temp files
      let claimResult;
      try {
        claimResult = runInTransaction(db, () => {
          const freshTask = db
            .prepare('SELECT task_id, status, files_json FROM harness_tasks WHERE task_id = ?')
            .get(row.task_id);
          if (!freshTask || freshTask.status !== 'STAGED') {
            return {
              ok: false,
              error: 'TASK_STATE_CONFLICT',
              message: `Cannot apply task ${row.task_id} because status changed to ${freshTask?.status || 'MISSING'}`,
              status: freshTask?.status || null
            };
          }
          const freshRevision = getTaskRevision(freshTask);
          if (taskRevision !== freshRevision) {
            return {
              ok: false,
              error: 'TASK_REVISION_MISMATCH',
              message: `Cannot apply task ${row.task_id} because its staged revision changed concurrently`,
              status: freshTask.status
            };
          }
          const freshJournal = db
            .prepare('SELECT state FROM harness_apply_journal WHERE task_id = ?')
            .get(row.task_id);
          if (
            freshJournal &&
            (freshJournal.state === 'APPLYING' || freshJournal.state === 'RECOVERY_PENDING')
          ) {
            return {
              ok: false,
              error: 'TASK_JOURNAL_IN_FLIGHT',
              message: `Cannot apply task ${row.task_id} while apply journal is ${freshJournal.state}`,
              status: freshJournal.state
            };
          }
          db.prepare(`
            INSERT INTO harness_apply_journal (
              task_id, state, entries_json, last_error, created_at, updated_at
            ) VALUES (?, 'APPLYING', ?, NULL, datetime('now'), datetime('now'))
            ON CONFLICT(task_id) DO UPDATE SET
              state = 'APPLYING',
              entries_json = excluded.entries_json,
              last_error = NULL,
              updated_at = datetime('now')
          `).run(row.task_id, JSON.stringify(buildJournalEntries('PREPARING')));
          return { ok: true };
        });
      } catch (claimErr) {
        return okEnvelope(
          'krusch_apply_diff',
          `Failed to claim apply journal for ${row.task_id}: ${claimErr.message}`,
          { task_id: row.task_id, status: row.status, error: claimErr.message, applied_files: [] },
          false
        );
      }

      if (!claimResult.ok) {
        return okEnvelope(
          'krusch_apply_diff',
          claimResult.message,
          {
            task_id: row.task_id,
            status: claimResult.status,
            error: claimResult.error,
            applied_files: []
          },
          false
        );
      }

      // Phase 1: Stage & fsync all sibling temporary files before any renameSync (INV-REC-03.2)
      try {
        for (const target of contentTargets) {
          target.tempPath = atomicWriteTempFile(
            target.absPath,
            target.content,
            fsImpl,
            target.base_mode
          );
          createdTempPaths.push(target.tempPath);
        }
      } catch (tempErr) {
        for (const tmp of createdTempPaths) {
          unlinkBestEffort(tmp, fsImpl);
        }
        try {
          db.prepare(`
            UPDATE harness_apply_journal
            SET state = 'ROLLED_BACK',
                last_error = ?,
                updated_at = datetime('now')
            WHERE task_id = ? AND state = 'APPLYING'
          `).run(String(tempErr?.message || tempErr), row.task_id);
        } catch {
          /* recoverInFlight will cleanly revert APPLYING with zero renamed files */
        }
        return okEnvelope(
          'krusch_apply_diff',
          `Failed to stage temporary files for ${row.task_id}: ${tempErr.message}`,
          { task_id: row.task_id, status: row.status, error: tempErr.message, applied_files: [] },
          false
        );
      }

      // Phase 2: Record exact staged temp filenames in the durable APPLYING journal before mutating target paths (INV-REC-03.3)
      try {
        const updateJournalRes = db.prepare(`
          UPDATE harness_apply_journal
          SET entries_json = ?,
              last_error = NULL,
              updated_at = datetime('now')
          WHERE task_id = ? AND state = 'APPLYING'
        `).run(JSON.stringify(buildJournalEntries('APPLYING')), row.task_id);
        if (!updateJournalRes || Number(updateJournalRes.changes || 0) !== 1) {
          throw new Error(`Apply journal claim lost before rename for task ${row.task_id}`);
        }
      } catch (journalErr) {
        for (const tmp of createdTempPaths) {
          unlinkBestEffort(tmp, fsImpl);
        }
        try {
          db.prepare(`
            UPDATE harness_apply_journal
            SET state = 'ROLLED_BACK',
                last_error = ?,
                updated_at = datetime('now')
            WHERE task_id = ? AND state = 'APPLYING'
          `).run(String(journalErr?.message || journalErr), row.task_id);
        } catch {
          /* leave for recoverInFlight */
        }
        return okEnvelope(
          'krusch_apply_diff',
          `Failed to persist apply journal for ${row.task_id}: ${journalErr.message}`,
          { task_id: row.task_id, status: row.status, error: journalErr.message, applied_files: [] },
          false
        );
      }

      // Phase 3: Atomic rename + parent-directory fsync across batch with immediate preimage revalidation and drift-safe rollback
      const allowHooks =
        process.env.NODE_ENV === 'test' ||
        process.env.KRUSCH_ENABLE_TEST_HOOKS === '1' ||
        process.env.KRUSCH_ENABLE_TEST_HOOKS === 'true' ||
        process.env.npm_lifecycle_event === 'test';
      const renamedSoFar = [];
      try {
        for (const target of contentTargets) {
          const { absPath: verifiedTargetAbs } = resolveSafeWorkspacePath(
            rootDir,
            target.relPath,
            fsImpl
          );
          const { exists: preRenameExists, buffer: preRenameBuf } = readBufferIfExists(
            verifiedTargetAbs,
            fsImpl
          );
          const preRenameHash = preRenameExists ? sha256Bytes(preRenameBuf) : null;
          if (preRenameHash !== target.base_sha256) {
            const driftErr = new Error(
              `WORKING_TREE_DRIFT_DETECTED: intervening edit on ${target.relPath} before rename`
            );
            driftErr.code = 'WORKING_TREE_DRIFT_DETECTED';
            driftErr.driftedFile = target.relPath;
            throw driftErr;
          }
          fsImpl.renameSync(target.tempPath, verifiedTargetAbs);
          target.tempPath = null;
          renamedSoFar.push(target);
          fsyncDirectory(path.dirname(verifiedTargetAbs), fsImpl);

          if (
            allowHooks &&
            process.env.KRUSCH_TEST_HOOK_PAUSE_AFTER_FIRST_RENAME === '1' &&
            renamedSoFar.length === 1
          ) {
            const markerPath = process.env.KRUSCH_TEST_HOOK_MARKER_FILE;
            if (markerPath) {
              let fd = null;
              try {
                fd = fsImpl.openSync(markerPath, 'w', 0o600);
                writeAllSync(fd, Buffer.from(String(process.pid) + '\n', 'utf8'), markerPath, fsImpl);
                fsImpl.fsyncSync(fd);
              } finally {
                if (fd !== null) {
                  fsImpl.closeSync(fd);
                }
              }
            }
            if (process.env.KRUSCH_TEST_HOOK_SELF_SIGKILL === '1') {
              process.kill(process.pid, 'SIGKILL');
            }
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15000);
          }
        }
      } catch (renameOrFsyncErr) {
        for (const target of contentTargets) {
          if (target.tempPath) {
            unlinkBestEffort(target.tempPath, fsImpl);
            target.tempPath = null;
          }
        }

        const rollbackErrors = [];
        for (let r = renamedSoFar.length - 1; r >= 0; r--) {
          const appliedTarget = renamedSoFar[r];
          try {
            const { exists: diskExists, buffer: currentBuf } = readBufferIfExists(
              appliedTarget.absPath,
              fsImpl
            );
            const currentHash = diskExists ? sha256Bytes(currentBuf) : null;
            if (!diskExists) {
              if (appliedTarget.existed_before) {
                rollbackErrors.push({
                  file_path: appliedTarget.relPath,
                  drifted: true,
                  error: 'WORKING_TREE_DRIFT_DURING_ROLLBACK: file was removed externally'
                });
                continue;
              }
              fsyncDirectory(path.dirname(appliedTarget.absPath), fsImpl);
              continue;
            }
            if (appliedTarget.staged_sha256 && currentHash !== appliedTarget.staged_sha256) {
              rollbackErrors.push({
                file_path: appliedTarget.relPath,
                drifted: true,
                error: 'WORKING_TREE_DRIFT_DURING_ROLLBACK: preserved intervening manual edit'
              });
              continue;
            }

            if (appliedTarget.existed_before) {
              atomicRestoreFile(
                appliedTarget.absPath,
                appliedTarget.base_buffer,
                fsImpl,
                appliedTarget.base_mode
              );
            } else {
              try {
                fsImpl.unlinkSync(appliedTarget.absPath);
              } catch (unlinkErr) {
                if (unlinkErr?.code !== 'ENOENT') {
                  throw unlinkErr;
                }
              }
              fsyncDirectory(path.dirname(appliedTarget.absPath), fsImpl);
            }
          } catch (rbErr) {
            rollbackErrors.push({
              file_path: appliedTarget.relPath,
              error: String(rbErr?.message || rbErr)
            });
          }
        }

        if (rollbackErrors.length === 0) {
          let journalUpdateError = null;
          try {
            db.prepare(`
              UPDATE harness_apply_journal
              SET state = 'ROLLED_BACK',
                  last_error = ?,
                  updated_at = datetime('now')
              WHERE task_id = ?
            `).run(String(renameOrFsyncErr?.message || renameOrFsyncErr), row.task_id);
          } catch (dbErr) {
            journalUpdateError = String(dbErr?.message || dbErr);
          }

          if (journalUpdateError) {
            return okEnvelope(
              'krusch_apply_diff',
              `Rolled back disk files for ${row.task_id}, but journal update failed: ${journalUpdateError}`,
              {
                task_id: row.task_id,
                status: row.status,
                error: renameOrFsyncErr.message,
                journal_error: journalUpdateError,
                rolled_back: true,
                recovery_pending: true
              },
              false
            );
          }

          return okEnvelope(
            'krusch_apply_diff',
            `Failed to apply diff for ${row.task_id} (rolled back ${renamedSoFar.length} file(s)): ${renameOrFsyncErr.message}`,
            {
              task_id: row.task_id,
              status: row.status,
              error:
                renameOrFsyncErr?.code === 'WORKING_TREE_DRIFT_DETECTED'
                  ? 'WORKING_TREE_DRIFT_DETECTED'
                  : renameOrFsyncErr.message,
              ...(renameOrFsyncErr?.driftedFile ? { drifted_file: renameOrFsyncErr.driftedFile } : {}),
              rolled_back: true
            },
            false
          );
        }

        const compoundSummary = `Primary error: ${renameOrFsyncErr.message}; Rollback errors: ${rollbackErrors
          .map((e) => `${e.file_path}: ${e.error}`)
          .join('; ')}`;
        try {
          db.prepare(`
            UPDATE harness_apply_journal
            SET state = 'RECOVERY_PENDING',
                last_error = ?,
                updated_at = datetime('now')
            WHERE task_id = ?
          `).run(compoundSummary, row.task_id);
        } catch (dbErr) {
          /* Journal remains in 'APPLYING', which recoverInFlight() also processes */
        }

        return okEnvelope(
          'krusch_apply_diff',
          `Compound failure while rolling back ${row.task_id}; recovery pending`,
          {
            task_id: row.task_id,
            status: row.status,
            error: renameOrFsyncErr.message,
            compound_error: true,
            recovery_pending: true,
            rollback_errors: rollbackErrors
          },
          false
        );
      }

      // Phase 4: Commit APPLIED state atomically in SQLite strictly matching tx_revision (INV-REC-03.5)
      const appliedFiles = resolvedTargets.map((t) => t.relPath);
      try {
        runInTransaction(db, () => {
          const currentTask = db
            .prepare('SELECT task_id, status, files_json FROM harness_tasks WHERE task_id = ?')
            .get(row.task_id);
          const currentRev = getTaskRevision(currentTask);
          if (
            !currentTask ||
            currentTask.status !== 'STAGED' ||
            currentRev !== taskRevision
          ) {
            throw new Error(
              `TASK_REVISION_MISMATCH: expected staged revision ${taskRevision || 'null'}, found status=${currentTask?.status || 'MISSING'} revision=${currentRev || 'null'}`
            );
          }

          const currentJournal = db
            .prepare('SELECT state, entries_json FROM harness_apply_journal WHERE task_id = ?')
            .get(row.task_id);
          let journalRev = null;
          try {
            const jEntries = JSON.parse(currentJournal?.entries_json || '[]');
            journalRev = jEntries.find((e) => typeof e?.tx_revision === 'string')?.tx_revision || null;
          } catch {
            journalRev = null;
          }
          if (
            !currentJournal ||
            currentJournal.state !== 'APPLYING' ||
            (taskRevision && journalRev !== taskRevision)
          ) {
            throw new Error(
              `TASK_JOURNAL_REVISION_MISMATCH: journal state=${currentJournal?.state || 'MISSING'} revision=${journalRev || 'null'}`
            );
          }

          const taskUpd = db.prepare(`
            UPDATE harness_tasks
            SET status = 'APPLIED',
                explanation = ?,
                updated_at = datetime('now')
            WHERE task_id = ? AND status = 'STAGED'
          `).run(`Applied ${appliedFiles.length} file(s) atomically to workspace.`, row.task_id);
          if (!taskUpd || Number(taskUpd.changes || 0) !== 1) {
            throw new Error(`TASK_STATE_CONFLICT: could not promote task ${row.task_id} to APPLIED`);
          }

          const journalUpd = db.prepare(`
            UPDATE harness_apply_journal
            SET state = 'APPLIED',
                last_error = NULL,
                updated_at = datetime('now')
            WHERE task_id = ? AND state = 'APPLYING'
          `).run(row.task_id);
          if (!journalUpd || Number(journalUpd.changes || 0) !== 1) {
            throw new Error(`TASK_JOURNAL_CONFLICT: could not promote journal ${row.task_id} to APPLIED`);
          }
        });
      } catch (dbErr) {
        try {
          db.prepare(`
            UPDATE harness_apply_journal
            SET state = 'RECOVERY_PENDING',
                last_error = ?,
                updated_at = datetime('now')
            WHERE task_id = ?
          `).run(String(dbErr?.message || dbErr), row.task_id);
        } catch (secondaryDbErr) {
          /* Journal remains in 'APPLYING' with staged_sha256 entries intact */
        }

        return okEnvelope(
          'krusch_apply_diff',
          `Files renamed on disk for ${row.task_id}, but SQLite commit failed (${dbErr.message}); recovery pending`,
          {
            task_id: row.task_id,
            status: row.status,
            error: dbErr.message,
            recovery_pending: true
          },
          false
        );
      }

      return okEnvelope('krusch_apply_diff', `Applied ${appliedFiles.length} file(s) for ${row.task_id}`, {
        task_id: row.task_id,
        status: 'APPLIED',
        applied_files: appliedFiles
      });
    } finally {
      lock.release();
    }
  }

  /**
   * Explain why a task was staged, blocked, or rejected.
   * @param {object} params
   * @param {string} params.task_id
   */
  function explain({ task_id } = {}) {
    const row = db.prepare('SELECT * FROM harness_tasks WHERE task_id = ?').get(String(task_id || ''));
    if (!row) {
      return okEnvelope('krusch_explain', `Task ${task_id} not found`, { task_id, found: false }, false);
    }
    const findings = JSON.parse(row.invariant_findings_json || '[]');
    return okEnvelope('krusch_explain', row.explanation || `Task ${row.task_id} is ${row.status}`, {
      task_id: row.task_id,
      goal: row.goal,
      status: row.status,
      explanation: row.explanation,
      findings,
      unified_diff: row.unified_diff
    });
  }

  /**
   * Reject a staged task with an audit reason.
   * @param {object} params
   * @param {string} params.task_id
   * @param {string} [params.reason]
   */
  function reject({ task_id, reason = 'Rejected by operator' } = {}) {
    const cleanTaskId = String(task_id || '');
    const cleanReason = String(reason || 'Rejected by operator').trim();
    const txRes = runInTransaction(db, () => {
      const row = db.prepare('SELECT * FROM harness_tasks WHERE task_id = ?').get(cleanTaskId);
      if (!row) {
        return { outcome: 'NOT_FOUND' };
      }
      if (row.status === 'APPLIED') {
        return { outcome: 'ALREADY_APPLIED', task_id: row.task_id, status: row.status };
      }
      if (row.status === 'REJECTED' || row.status === 'ABORTED') {
        return { outcome: 'ALREADY_TERMINAL', task_id: row.task_id, status: row.status };
      }
      const journalRow = db
        .prepare('SELECT state FROM harness_apply_journal WHERE task_id = ?')
        .get(row.task_id);
      if (
        journalRow &&
        (journalRow.state === 'APPLYING' || journalRow.state === 'RECOVERY_PENDING')
      ) {
        return { outcome: 'IN_FLIGHT', task_id: row.task_id, status: journalRow.state };
      }
      const res = db
        .prepare(`
          UPDATE harness_tasks
          SET status = 'REJECTED',
              explanation = ?,
              updated_at = datetime('now')
          WHERE task_id = ?
            AND status NOT IN ('APPLIED', 'REJECTED', 'ABORTED')
            AND NOT EXISTS (
              SELECT 1 FROM harness_apply_journal
              WHERE task_id = ? AND state IN ('APPLYING', 'RECOVERY_PENDING')
            )
        `)
        .run(cleanReason, row.task_id, row.task_id);
      if (!res || Number(res.changes || 0) !== 1) {
        return { outcome: 'CONFLICT', task_id: row.task_id };
      }
      return { outcome: 'OK', task_id: row.task_id };
    });

    if (txRes.outcome === 'NOT_FOUND') {
      return okEnvelope('krusch_reject', `Task ${task_id} not found`, { task_id, found: false }, false);
    }
    if (txRes.outcome === 'ALREADY_APPLIED') {
      return okEnvelope(
        'krusch_reject',
        `Cannot reject task ${txRes.task_id} because it is already APPLIED`,
        { task_id: txRes.task_id, status: txRes.status, error: 'TASK_ALREADY_APPLIED' },
        false
      );
    }
    if (txRes.outcome === 'ALREADY_TERMINAL') {
      return okEnvelope(
        'krusch_reject',
        `Cannot reject task ${txRes.task_id} because it is already ${txRes.status}`,
        { task_id: txRes.task_id, status: txRes.status, error: 'TASK_STATE_CONFLICT' },
        false
      );
    }
    if (txRes.outcome === 'IN_FLIGHT') {
      return okEnvelope(
        'krusch_reject',
        `Cannot reject task ${txRes.task_id} while apply journal is ${txRes.status}`,
        { task_id: txRes.task_id, status: txRes.status, error: 'TASK_IN_FLIGHT_RECOVERY' },
        false
      );
    }
    if (txRes.outcome === 'CONFLICT') {
      return okEnvelope(
        'krusch_reject',
        `Cannot reject task ${txRes.task_id} because its state changed concurrently`,
        { task_id: txRes.task_id, error: 'TASK_STATE_CONFLICT' },
        false
      );
    }

    return okEnvelope('krusch_reject', `Rejected task ${txRes.task_id}: ${cleanReason}`, {
      task_id: txRes.task_id,
      status: 'REJECTED',
      reason: cleanReason
    });
  }

  /**
   * Abort a pending or staged task.
   * @param {object} params
   * @param {string} params.task_id
   */
  function abort({ task_id } = {}) {
    const cleanTaskId = String(task_id || '');
    const txRes = runInTransaction(db, () => {
      const row = db.prepare('SELECT * FROM harness_tasks WHERE task_id = ?').get(cleanTaskId);
      if (!row) {
        return { outcome: 'NOT_FOUND' };
      }
      if (row.status === 'APPLIED') {
        return { outcome: 'ALREADY_APPLIED', task_id: row.task_id, status: row.status };
      }
      if (row.status === 'REJECTED' || row.status === 'ABORTED') {
        return { outcome: 'ALREADY_TERMINAL', task_id: row.task_id, status: row.status };
      }
      const journalRow = db
        .prepare('SELECT state FROM harness_apply_journal WHERE task_id = ?')
        .get(row.task_id);
      if (
        journalRow &&
        (journalRow.state === 'APPLYING' || journalRow.state === 'RECOVERY_PENDING')
      ) {
        return { outcome: 'IN_FLIGHT', task_id: row.task_id, status: journalRow.state };
      }
      const res = db
        .prepare(`
          UPDATE harness_tasks
          SET status = 'ABORTED',
              explanation = 'Aborted by operator',
              updated_at = datetime('now')
          WHERE task_id = ?
            AND status NOT IN ('APPLIED', 'REJECTED', 'ABORTED')
            AND NOT EXISTS (
              SELECT 1 FROM harness_apply_journal
              WHERE task_id = ? AND state IN ('APPLYING', 'RECOVERY_PENDING')
            )
        `)
        .run(row.task_id, row.task_id);
      if (!res || Number(res.changes || 0) !== 1) {
        return { outcome: 'CONFLICT', task_id: row.task_id };
      }
      return { outcome: 'OK', task_id: row.task_id };
    });

    if (txRes.outcome === 'NOT_FOUND') {
      return okEnvelope('krusch_abort', `Task ${task_id} not found`, { task_id, found: false }, false);
    }
    if (txRes.outcome === 'ALREADY_APPLIED') {
      return okEnvelope(
        'krusch_abort',
        `Cannot abort task ${txRes.task_id} because it is already APPLIED`,
        { task_id: txRes.task_id, status: txRes.status, error: 'TASK_ALREADY_APPLIED' },
        false
      );
    }
    if (txRes.outcome === 'ALREADY_TERMINAL') {
      return okEnvelope(
        'krusch_abort',
        `Cannot abort task ${txRes.task_id} because it is already ${txRes.status}`,
        { task_id: txRes.task_id, status: txRes.status, error: 'TASK_STATE_CONFLICT' },
        false
      );
    }
    if (txRes.outcome === 'IN_FLIGHT') {
      return okEnvelope(
        'krusch_abort',
        `Cannot abort task ${txRes.task_id} while apply journal is ${txRes.status}`,
        { task_id: txRes.task_id, status: txRes.status, error: 'TASK_IN_FLIGHT_RECOVERY' },
        false
      );
    }
    if (txRes.outcome === 'CONFLICT') {
      return okEnvelope(
        'krusch_abort',
        `Cannot abort task ${txRes.task_id} because its state changed concurrently`,
        { task_id: txRes.task_id, error: 'TASK_STATE_CONFLICT' },
        false
      );
    }

    return okEnvelope('krusch_abort', `Aborted task ${txRes.task_id}`, {
      task_id: txRes.task_id,
      status: 'ABORTED'
    });
  }

  return {
    run,
    taskStatus,
    diff,
    applyDiff,
    explain,
    reject,
    abort,
    recoverInFlight
  };
}

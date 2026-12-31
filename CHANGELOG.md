# Changelog

All notable changes to `krusch-stack` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.3] - 2026-12-31

### Added
- Dynamic pack-aware MCP tool registry (`--packs none|<csv>|all`, `KRUSCH_STACK_PACKS`, `krusch-stack init --packs`, and `krusch_enable_pack` with `notifications/tools/list_changed`) in `src/mcp/pack-registry.js`, keeping `src/mcp/deferred-bridge.js` SHA-256 untouched (`INV-STACK-03`).
- System-1 pillar gating (`routeTaskSystemOne`, `classifyTaskAndPillarsSystemOne`) and updated 3-Chair model catalog in `src/engines/router-engine.js`.
- Additive `pre_outcome_signature TEXT` column on `action_harness_events` with 3-way parity across `src/db/sqlite.js`, `db/init.sql`, `src/engines/action-harness-engine.js`, and `tests/postgres-schema-parity.test.js`.
- Deterministic Ratchet governance rules and fixture checks (`.ratchet/checks.yaml`).
- Comprehensive dual-family audit regression suites (`tests/dual-audit-lens1.test.js` through `tests/dual-audit-lens4.test.js`), expanding the automated test suite from `104` to `195` passing tests across Node 22 and Node 26.

### Fixed
- **Transport, CLI, Persistence & Installer**:
  - Added preflight snapshot validation (`IDE_CONFIG_PREFLIGHT_STALE`) in `src/installer/ide-config.js`, enforced `if (!ideRes.ok)` fail-closed exit handling in `bin/krusch-stack.js`, and switched `.agent/AGENTS.md` creation to exclusive `{ encoding: 'utf8', flag: 'wx' }` to preserve concurrently written user files.
  - Hardened managed MCP server entry detection for valid `npx`/`node`/`bun` launcher options and trailing `-h`/`--help`/`-v`/`--version` flags.
  - Switched `failureTaxonomy` to a null-prototype object and sanitized MCP error responses.
- **Tier 3 Harnesses, Crash Recovery & Locking**:
  - Serialized initial `.harness-apply.lock` creation, metadata writes, and stale reclamation under an OS-kernel-backed `node:sqlite` `DatabaseSync` `BEGIN EXCLUSIVE` mutex (`.harness-apply-reclaim.sqlite`, `timeout: 150`) paired with an in-process `Set` and FD-inode verified `unlinkLockIfOwnedByFd`, eliminating POSIX lockfile TOCTOU, vacancy, live-owner resurrection, and zero-timeout livelock races.
  - Preserved transaction temp files while `PARTIAL_DRIFT_CONFLICT` stays `RECOVERY_PENDING` and isolated post-commit temp cleanup errors (`safeCleanupTempFilesAfterTerminalCommit`) so cleanup `EIO` faults cannot reopen committed terminal journals.
  - Hardened SQL canonicalization (multiline single-quoted literals, PostgreSQL `E'...'` escape strings, dollar-quote boundaries, and ticket-reference prose separation) and shell verification evidence analysis (complete AND-OR/pipeline lists, background `&` exclusion, unconditional-only `set -o pipefail`, runner-specific `-v` semantics, and aliased `node:assert` invocation checks).
- **Tier 1 Memory, Tier 2A/2B Git/FS, Tier 2C/2D HydraScope & Brick Exchange**:
  - Hardened `brick-ontology-engine.js` across runtime, generated JS/TS, and generated Python (guarded series promotion maps, canonical matrix column preservation, top-level array `points.items` enforcement, and open-root / container-alias strict adaptation).
  - Eliminated quadratic rescanning in `extractExportedDeclaratorNames` and ternary lookahead (`2,000` semicolon-free and ternary exports run in linear time), unified ECMAScript line terminators (`LF`, `CR`, `U+2028`, `U+2029`), and hardened class-body/static-block lexing, structural import/export clauses, Java lexical shadowing, JSX/TS concise arrow scanning, and epistemic metric separator normalization.
- **CI Portability**:
  - Removed hardcoded `/usr/bin/node` invocation from `tests/dual-audit-lens2.test.js` and added post-boot ready barriers to multi-process lock-race tests in `tests/dual-audit-lens3.test.js`.

## [1.3.2] - 2026-11-27

### Changed
- Bumped package, MCP registry manifest (`server.json`), specification (`spec.md`), and runtime `VERSION` exports to `1.3.2`.
- Added AddonAudit badge alignment and workspace branding cleanup.

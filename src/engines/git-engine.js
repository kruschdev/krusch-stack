/**
 * @module engines/git-engine
 * Tier 2A: Codebase Structure, AST Symbols & Call Graph (krusch-git).
 * Enforces INV-GIT-01 (comment/string-masked AST brace matching),
 * INV-GIT-02 (atomic per-file symbol/edge replacement on re-index),
 * INV-STACK-07 (external-content Porter FTS5 + lazy Top-K snippet hydration), and
 * INV-STACK-09 (gated 2-hop git_edges call-graph bridging, limit_tokens & unattested_query_identifiers).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { okEnvelope } from '../db/sqlite.js';
import {
  stemToken,
  estimateTokens,
  splitIdentifierSubtokens,
  extractCodeShapeIdentifiers,
  buildFts5MatchQuery,
  STOP_WORDS
} from './context-lexical.js';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  '.krusch-stack',
  'dist',
  'build',
  'coverage',
  '.next',
  '.cache',
  '__pycache__'
]);

const CODE_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.java', '.md']);

const CALL_STOPWORDS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'function',
  'return',
  'typeof',
  'instanceof',
  'await',
  'new',
  'super',
  'import',
  'export',
  'from',
  'delete',
  'void',
  'throw',
  'case',
  'Number',
  'String',
  'Boolean',
  'Object',
  'Array',
  'Set',
  'Map',
  'Promise',
  'Error',
  'RegExp',
  'Math',
  'JSON',
  'Date',
  'parseInt',
  'parseFloat',
  'isNaN',
  'isFinite'
]);

const SHORT_QUERY_FILLERS = new Set([
  'a', 'an', 'as', 'at', 'be', 'by', 'do', 'if', 'in',
  'is', 'it', 'no', 'of', 'on', 'or', 'so', 'to', 'up'
]);

function isQueryStopword(tok) {
  return STOP_WORDS.has(tok) || SHORT_QUERY_FILLERS.has(tok);
}

/**
 * Expand a lowercase token into its primary morphological stem plus safe derivational roots (>= 5 chars)
 * so inflections like `validators` <-> `validate`/`validation` and `rollups` <-> `rollup` align cleanly.
 * @param {string} token
 * @returns {string[]}
 */
function expandTokenStems(token) {
  const w = String(token ?? '').toLowerCase();
  if (!w) return [];
  const primary = stemToken(w);
  const out = new Set([w, primary]);

  if (w.includes('_')) {
    const collapsed = w.replace(/_/g, '');
    if (collapsed.length >= 2) {
      out.add(collapsed);
      out.add(stemToken(collapsed));
    }
  }

  if (primary.endsWith('ation') && primary.length - 5 >= 5) {
    out.add(primary.slice(0, -5));
  }
  if (primary.endsWith('ion') && primary.length - 3 >= 5) {
    out.add(primary.slice(0, -3));
  }
  if (primary.endsWith('ator') && primary.length - 4 >= 5) {
    out.add(primary.slice(0, -4));
    out.add(primary.slice(0, -2));
  } else if ((primary.endsWith('or') || primary.endsWith('er')) && primary.length - 2 >= 5) {
    out.add(primary.slice(0, -2));
  }

  return [...out];
}

/**
 * Collect deduplicated lowercase identifier sub-tokens across any text or identifier string.
 * @param {string} text
 * @returns {string[]}
 */
function collectSubtokens(text) {
  const raw = String(text ?? '');
  if (!raw) return [];
  const seen = new Set();
  const out = [];

  for (const chunk of raw.split(/[^A-Za-z0-9_$]+/)) {
    if (!chunk) continue;
    const subtokens = splitIdentifierSubtokens(chunk);
    if (Array.isArray(subtokens)) {
      for (const sub of subtokens) {
        const lower = String(sub ?? '').toLowerCase();
        if (lower && !seen.has(lower)) {
          seen.add(lower);
          out.push(lower);
        }
      }
    }
  }

  return out;
}

/**
 * Build a Set of sub-tokens and morphological stems for fast O(1) lexical matching.
 * @param {string} text
 * @returns {Set<string>}
 */
function buildStemSet(text) {
  const stems = new Set();
  for (const sub of collectSubtokens(text)) {
    for (const s of expandTokenStems(sub)) {
      stems.add(s);
    }
  }
  return stems;
}

/**
 * Estimate token usage for a hydrated symbol search result row.
 * @param {object} row
 * @returns {number}
 */
function estimateSymbolRowTokens(row) {
  const header = `${row.file_path || ''}:${row.symbol_name || ''} ${row.signature || ''}`;
  const full = row.snippet ? `${header}\n${row.snippet}` : header;
  return Math.max(1, estimateTokens(full));
}

/**
 * Format a winning symbol candidate into the canonical semanticSearch row shape.
 * @param {object} row
 * @param {string} snippet
 * @returns {object}
 */
function formatSymbolResultRow(row, snippet) {
  const formatted = {
    repo_name: row.repo_name,
    file_path: row.file_path,
    symbol_name: row.symbol_name,
    symbol_type: row.symbol_type,
    signature: row.signature,
    start_line: row.start_line,
    end_line: row.end_line,
    symbol_hash: row.symbol_hash,
    snippet: String(snippet ?? ''),
    score: row.score
  };
  if (row.bridge_hop) {
    formatted.bridge_hop = true;
    formatted.bridge_via = row.bridge_via;
  }
  return formatted;
}

/**
 * Compute SHA-256 hex digest.
 * @param {string} text
 * @returns {string}
 */
function sha256(text) {
  return crypto.createHash('sha256').update(String(text ?? ''), 'utf8').digest('hex');
}

/**
 * INV-GIT-01: Mask comments, regex literals, and string/template literals with spaces
 * while preserving every newline and exact character offset.
 * @param {string} source
 * @param {{ maskStrings?: boolean, allowHashComment?: boolean, filePath?: string, isJsxFile?: boolean }} [options]
 * @returns {string}
 */
export function maskCodePreservingNewlines(source, options = {}) {
  const { maskStrings = true, allowHashComment = false, filePath = '', isJsxFile } = options || {};
  const fpLower = String(filePath || '').toLowerCase();
  const resolvedIsJsx =
    typeof isJsxFile === 'boolean' ? isJsxFile : /\.(?:jsx|tsx)$/i.test(fpLower);
  const isPlainJsTs = !resolvedIsJsx && /\.(?:js|mjs|cjs|ts|mts|cts)$/i.test(fpLower);
  const input = String(source ?? '');
  const out = new Array(input.length);
  let i = 0;
  const len = input.length;
  let prevNonSpace = '';

  while (i < len) {
    const ch = input[i];
    const next = i + 1 < len ? input[i + 1] : '';

    // Single-line hash comment # (Python / Shell)
    if (allowHashComment && ch === '#') {
      out[i] = ' ';
      i += 1;
      while (i < len && input[i] !== '\n') {
        out[i] = input[i] === '\r' ? '\r' : ' ';
        i += 1;
      }
      continue;
    }

    // Single-line comment //
    if (ch === '/' && next === '/') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len && input[i] !== '\n') {
        out[i] = input[i] === '\r' ? '\r' : ' ';
        i += 1;
      }
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len) {
        if (input[i] === '*' && i + 1 < len && input[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          break;
        }
        out[i] = input[i] === '\n' || input[i] === '\r' ? input[i] : ' ';
        i += 1;
      }
      continue;
    }

    // Single-line regex literal /.../ (never treat JSX/markup closing tags `</Tag>` or JSX `</>` as regex starts)
    const afterSlash =
      ch === '/' && i > 0 && input[i - 1] === '<' ? input.slice(i + 1, Math.min(len, i + 128)) : '';
    const isClosingTagSlash =
      ch === '/' &&
      i > 0 &&
      input[i - 1] === '<' &&
      ((!isPlainJsTs && /^[A-Za-z_$][A-Za-z0-9_.:-]*\s*>/.test(afterSlash)) ||
        (resolvedIsJsx && /^\s*>/.test(afterSlash)));
    if (
      !isClosingTagSlash &&
      ch === '/' &&
      next !== '/' &&
      next !== '*' &&
      next !== ' ' &&
      next !== '\n' &&
      (!prevNonSpace || '=(,:;!&|?{}[~+-*%<>^'.includes(prevNonSpace))
    ) {
      let j = i + 1;
      let inCharClass = false;
      let foundClose = false;
      while (j < len && input[j] !== '\n' && input[j] !== '\r') {
        if (input[j] === '\\') {
          j += 2;
          continue;
        }
        if (input[j] === '[') inCharClass = true;
        else if (input[j] === ']') inCharClass = false;
        else if (input[j] === '/' && !inCharClass) {
          foundClose = true;
          break;
        }
        j += 1;
      }
      if (foundClose) {
        while (i <= j) {
          out[i] = maskStrings ? ' ' : input[i];
          i += 1;
        }
        prevNonSpace = '/';
        continue;
      }
    }

    // String or template literal: ', ", `
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out[i] = maskStrings ? ' ' : ch;
      i += 1;
      while (i < len) {
        const c = input[i];
        if (c === '\\') {
          out[i] = maskStrings ? ' ' : c;
          if (i + 1 < len) {
            out[i + 1] = maskStrings
              ? (input[i + 1] === '\n' || input[i + 1] === '\r' ? input[i + 1] : ' ')
              : input[i + 1];
            i += 2;
          } else {
            i += 1;
          }
          continue;
        }
        if (c === quote) {
          out[i] = maskStrings ? ' ' : c;
          i += 1;
          break;
        }
        out[i] = maskStrings ? (c === '\n' || c === '\r' ? c : ' ') : c;
        i += 1;
      }
      prevNonSpace = quote;
      continue;
    }

    out[i] = ch;
    if (ch !== ' ' && ch !== '\t' && ch !== '\n' && ch !== '\r') {
      prevNonSpace = ch;
    }
    i += 1;
  }

  return out.join('');
}

/**
 * Find the matching closing brace index in a masked source string starting at openBraceIndex.
 * @param {string} maskedSource
 * @param {number} openBraceIndex
 * @returns {number}
 */
function findMatchingBrace(maskedSource, openBraceIndex) {
  let depth = 0;
  for (let i = openBraceIndex; i < maskedSource.length; i += 1) {
    const ch = maskedSource[i];
    if (ch === '{') {
      depth += 1;
    } else if (ch === '}') {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  return Math.max(openBraceIndex, maskedSource.length - 1);
}

/**
 * Find the matching closing parenthesis index in a masked source string starting at openParenIndex.
 * @param {string} maskedSource
 * @param {number} openParenIndex
 * @returns {number}
 */
function findMatchingParen(maskedSource, openParenIndex) {
  let depth = 0;
  for (let i = openParenIndex; i < maskedSource.length; i += 1) {
    const ch = maskedSource[i];
    if (ch === '(') {
      depth += 1;
    } else if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}

/**
 * Build an array of 0-based character offsets for each line start.
 * @param {string} source
 * @returns {number[]}
 */
function buildLineOffsets(source) {
  const offsets = [0];
  for (let i = 0; i < source.length; i += 1) {
    if (source[i] === '\n') {
      offsets.push(i + 1);
    }
  }
  return offsets;
}

/**
 * Convert a 0-based character offset to a 1-based line number using binary search.
 * @param {number[]} lineOffsets
 * @param {number} offset
 * @returns {number}
 */
function offsetToLine(lineOffsets, offset) {
  let low = 0;
  let high = lineOffsets.length - 1;
  while (low <= high) {
    const mid = (low + high) >>> 1;
    if (lineOffsets[mid] <= offset) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return Math.max(1, high + 1);
}

const CLASS_NON_METHOD_KEYWORDS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'with',
  'function',
  'class',
  'return',
  'typeof',
  'instanceof',
  'await',
  'new',
  'super',
  'import',
  'export',
  'void',
  'throw',
  'case',
  'yield'
]);

/**
 * Check whether the quote at quoteIndex in a Python source string has an f-string prefix.
 * @param {string} input
 * @param {number} quoteIndex
 * @returns {boolean}
 */
function isPythonFStringPrefix(input, quoteIndex) {
  let k = quoteIndex - 1;
  let hasF = false;
  let prefixLen = 0;
  while (k >= 0 && prefixLen < 2 && /[fFrRbBuU]/.test(input[k])) {
    if (input[k] === 'f' || input[k] === 'F') hasF = true;
    k -= 1;
    prefixLen += 1;
  }
  if (!hasF) return false;
  if (k >= 0 && /[A-Za-z0-9_]/.test(input[k])) return false;
  return true;
}

/**
 * Mask Python comments (#...) and single/double/triple-quoted strings while preserving newlines
 * and keeping executable expressions inside f-string `{...}` interpolations visible.
 * @param {string} source
 * @returns {string}
 */
function maskPythonPreservingNewlines(source) {
  const input = String(source ?? '');
  const len = input.length;
  const out = new Array(len);
  let i = 0;

  while (i < len) {
    const ch = input[i];
    if (ch === '#') {
      while (i < len && input[i] !== '\n' && input[i] !== '\r') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      const isFString = isPythonFStringPrefix(input, i);
      if (isFString) {
        let p = i - 1;
        let plen = 0;
        while (p >= 0 && plen < 2 && /[fFrRbBuU]/.test(input[p])) {
          out[p] = ' ';
          p -= 1;
          plen += 1;
        }
      }
      const triple = input[i + 1] === ch && input[i + 2] === ch;
      const quote = triple ? ch + ch + ch : ch;
      const qLen = quote.length;
      for (let k = 0; k < qLen && i < len; k += 1) {
        out[i] = ' ';
        i += 1;
      }
      const fStack = [];
      while (i < len) {
        if (isFString && fStack.length > 0) {
          const frame = fStack[fStack.length - 1];
          const cur = input[i];
          if (frame.inFormatSpec) {
            if (cur === '{') {
              fStack.push({ isField: true, inFormatSpec: false, paren: 0, bracket: 0 });
              out[i] = ' ';
              i += 1;
              continue;
            }
            if (cur === '}') {
              const popped = fStack.pop();
              out[i] = popped?.isField ? ';' : ' ';
              i += 1;
              continue;
            }
            out[i] = cur === '\n' || cur === '\r' ? cur : ' ';
            i += 1;
            continue;
          }
          if (cur === '#') {
            while (i < len && input[i] !== '\n' && input[i] !== '\r') {
              out[i] = ' ';
              i += 1;
            }
            continue;
          }
          if (cur === "'" || cur === '"') {
            const innerTriple = input[i + 1] === cur && input[i + 2] === cur;
            const innerQuote = innerTriple ? cur + cur + cur : cur;
            const innerLen = innerQuote.length;
            for (let k = 0; k < innerLen && i < len; k += 1) {
              out[i] = ' ';
              i += 1;
            }
            while (i < len) {
              if (input[i] === '\\' && i + 1 < len) {
                out[i] = ' ';
                out[i + 1] = input[i + 1] === '\n' || input[i + 1] === '\r' ? input[i + 1] : ' ';
                i += 2;
                continue;
              }
              if (innerTriple ? input.slice(i, i + 3) === innerQuote : input[i] === cur) {
                for (let k = 0; k < innerLen && i < len; k += 1) {
                  out[i] = ' ';
                  i += 1;
                }
                break;
              }
              out[i] = input[i] === '\n' || input[i] === '\r' ? input[i] : ' ';
              i += 1;
            }
            continue;
          }
          if (cur === '(') {
            frame.paren += 1;
            out[i] = cur;
            i += 1;
            continue;
          }
          if (cur === ')') {
            frame.paren = Math.max(0, frame.paren - 1);
            out[i] = cur;
            i += 1;
            continue;
          }
          if (cur === '[') {
            frame.bracket += 1;
            out[i] = cur;
            i += 1;
            continue;
          }
          if (cur === ']') {
            frame.bracket = Math.max(0, frame.bracket - 1);
            out[i] = cur;
            i += 1;
            continue;
          }
          if (
            cur === ':' &&
            frame.isField &&
            frame.paren === 0 &&
            frame.bracket === 0
          ) {
            frame.inFormatSpec = true;
            out[i] = ' ';
            i += 1;
            continue;
          }
          if (cur === '{') {
            fStack.push({ isField: false, inFormatSpec: false, paren: 0, bracket: 0 });
            out[i] = '{';
            i += 1;
            continue;
          }
          if (cur === '}') {
            const popped = fStack.pop();
            out[i] = popped?.isField ? ';' : (fStack.length === 0 ? ' ' : '}');
            i += 1;
            continue;
          }
          out[i] = cur;
          i += 1;
          continue;
        }

        if (input[i] === '\\' && i + 1 < len) {
          out[i] = ' ';
          out[i + 1] = input[i + 1] === '\n' || input[i + 1] === '\r' ? input[i + 1] : ' ';
          i += 2;
          continue;
        }
        if (isFString) {
          if ((input[i] === '{' && input[i + 1] === '{') || (input[i] === '}' && input[i + 1] === '}')) {
            out[i] = ' ';
            out[i + 1] = ' ';
            i += 2;
            continue;
          }
          if (input[i] === '{') {
            fStack.push({ isField: true, inFormatSpec: false, paren: 0, bracket: 0 });
            out[i] = ' ';
            i += 1;
            continue;
          }
        }
        if (triple ? input.slice(i, i + 3) === quote : input[i] === ch) {
          for (let k = 0; k < qLen && i < len; k += 1) {
            out[i] = ' ';
            i += 1;
          }
          break;
        }
        out[i] = input[i] === '\n' || input[i] === '\r' ? input[i] : ' ';
        i += 1;
      }
      continue;
    }
    out[i] = ch;
    i += 1;
  }
  return out.join('');
}

/**
 * Skip a TypeScript return-type annotation starting right after `:` up to a top-level `{` or `=>`.
 * Handles balanced `{}`, `()`, `[]`, and `<>` so object return types never truncate function bodies.
 * @param {string} masked
 * @param {number} startIndex
 * @param {{ stopAtArrow?: boolean, maxScan?: number }} [options]
 * @returns {{ openBraceIndex: number, arrowIndex: number, endTypeIndex: number }}
 */
function scanJsTsAfterParams(masked, startIndex, { stopAtArrow = false, maxScan = 1024 } = {}) {
  const len = masked.length;
  const limit = Math.min(len, startIndex + maxScan);
  let i = startIndex;
  while (i < limit && /\s/.test(masked[i])) i += 1;

  if (masked[i] === ':') {
    i += 1;
    let curly = 0;
    let paren = 0;
    let bracket = 0;
    let angle = 0;
    let prevNonSpace = ':';
    while (i < limit) {
      const ch = masked[i];
      const next = masked[i + 1];
      if (/\s/.test(ch)) {
        i += 1;
        continue;
      }
      if (curly === 0 && paren === 0 && bracket === 0 && angle === 0) {
        if (stopAtArrow && ch === '=' && next === '>') {
          return { openBraceIndex: -1, arrowIndex: i, endTypeIndex: i };
        }
        if (
          !stopAtArrow &&
          ch === '{' &&
          prevNonSpace !== ':' &&
          prevNonSpace !== '|' &&
          prevNonSpace !== '&' &&
          prevNonSpace !== '=' &&
          prevNonSpace !== '⇒' &&
          prevNonSpace !== '<' &&
          prevNonSpace !== ',' &&
          prevNonSpace !== '(' &&
          prevNonSpace !== '[' &&
          prevNonSpace !== '?'
        ) {
          return { openBraceIndex: i, arrowIndex: -1, endTypeIndex: i };
        }
        if (ch === ';') {
          return { openBraceIndex: -1, arrowIndex: -1, endTypeIndex: i };
        }
        if (ch === '=' && next !== '=' && next !== '>') {
          return { openBraceIndex: -1, arrowIndex: -1, endTypeIndex: i };
        }
      }
      if (ch === '{') curly += 1;
      else if (ch === '}') curly = Math.max(0, curly - 1);
      else if (ch === '(') paren += 1;
      else if (ch === ')') paren = Math.max(0, paren - 1);
      else if (ch === '[') bracket += 1;
      else if (ch === ']') bracket = Math.max(0, bracket - 1);
      else if (ch === '=' && next === '>') {
        prevNonSpace = '⇒';
        i += 2;
        continue;
      } else if (ch === '<') {
        angle += 1;
      } else if (ch === '>') {
        angle = Math.max(0, angle - 1);
      }
      prevNonSpace = ch;
      i += 1;
    }
    return { openBraceIndex: -1, arrowIndex: -1, endTypeIndex: i };
  }

  if (stopAtArrow) {
    if (masked[i] === '=' && masked[i + 1] === '>') {
      return { openBraceIndex: -1, arrowIndex: i, endTypeIndex: i };
    }
    if (masked[i] === '{') {
      return { openBraceIndex: i, arrowIndex: -1, endTypeIndex: i };
    }
    return { openBraceIndex: -1, arrowIndex: -1, endTypeIndex: i };
  }

  return masked[i] === '{'
    ? { openBraceIndex: i, arrowIndex: -1, endTypeIndex: i }
    : { openBraceIndex: -1, arrowIndex: -1, endTypeIndex: i };
}

/**
 * Advance past genuine whitespace and JS/TS comments after `=>` without skipping
 * masked string, template, or regex literal placeholders.
 * @param {string} source
 * @param {string} masked
 * @param {number} startIndex
 * @returns {number}
 */
function skipArrowTrivia(source, masked, startIndex) {
  let i = startIndex;
  const len = Math.min(source.length, masked.length);
  while (i < len) {
    if (/\s/.test(source[i])) {
      i += 1;
      continue;
    }
    if (source[i] === '/' && source[i + 1] === '/') {
      while (i < len && source[i] !== '\n' && source[i] !== '\r') i += 1;
      continue;
    }
    if (source[i] === '/' && source[i + 1] === '*') {
      i += 2;
      while (i < len && !(source[i] === '*' && source[i + 1] === '/')) i += 1;
      i = Math.min(len, i + 2);
      continue;
    }
    break;
  }
  return i;
}

const UNARY_PREFIX_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'else',
  'default',
  'do',
  'typeof',
  'void',
  'delete',
  'in',
  'instanceof',
  'await',
  'yield',
  'new'
]);

/**
 * Determine whether the expression ending before `lineEndIdx` (skipping blank and comment-only
 * lines back to `minIdx`) finishes with a syntactically incomplete continuation operator.
 * @param {string} commentsOnly
 * @param {string} masked
 * @param {number} lineEndIdx
 * @param {number} [minIdx=0]
 * @returns {boolean}
 */
function isIncompleteExpressionLineEnd(commentsOnly, masked, lineEndIdx, minIdx = 0) {
  let idx = lineEndIdx - 1;
  while (idx >= minIdx) {
    const c = commentsOnly[idx];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      idx -= 1;
      continue;
    }
    break;
  }
  if (idx < minIdx) {
    return false;
  }
  const ch = commentsOnly[idx];
  const prev = idx > 0 ? commentsOnly[idx - 1] : '';
  if (masked[idx] !== ch) {
    return false;
  }
  if (ch === '!') {
    // Walk backward past all consecutive `!` characters (and horizontal whitespace)
    // to distinguish prefix logical negation (`!`, `!!`) from postfix TS non-null assertions (`val!`, `val!!`, `fn()!!`).
    let beforeIdx = idx - 1;
    while (beforeIdx >= minIdx) {
      const bc = commentsOnly[beforeIdx];
      if (bc === ' ' || bc === '\t' || (bc === '!' && masked[beforeIdx] === '!')) {
        beforeIdx -= 1;
        continue;
      }
      break;
    }
    if (beforeIdx < minIdx || commentsOnly[beforeIdx] === '\n' || commentsOnly[beforeIdx] === '\r') {
      return true;
    }
    const bch = commentsOnly[beforeIdx];
    if (
      bch === ')' ||
      bch === ']' ||
      bch === '}' ||
      bch === "'" ||
      bch === '"' ||
      bch === '`' ||
      (bch === '/' && masked[beforeIdx] !== '/')
    ) {
      return false;
    }
    if (/[A-Za-z0-9_$]/.test(bch)) {
      let wStart = beforeIdx;
      while (wStart > minIdx && /[A-Za-z0-9_$]/.test(commentsOnly[wStart - 1])) {
        wStart -= 1;
      }
      const word = commentsOnly.slice(wStart, beforeIdx + 1);
      const beforeWord = wStart - 1 >= minIdx ? commentsOnly[wStart - 1] : '';
      if (beforeWord !== '.' && UNARY_PREFIX_KEYWORDS.has(word)) {
        return true;
      }
      return false;
    }
    return true;
  }
  if (ch === '(' || ch === '[' || ch === '?' || ch === ':' || ch === '=') {
    return true;
  }
  if (ch === '>') {
    if (prev === '/') return false;
    const prefix = commentsOnly.slice(Math.max(0, idx - 64), idx + 1);
    if (/<\/(?:[A-Za-z0-9_.:-]*\s*)?>$/.test(prefix)) return false;
    return true;
  }
  if (ch === '.') {
    return prev !== '.';
  }
  if (ch === '+') {
    return prev !== '+';
  }
  if (ch === '-') {
    return prev !== '-';
  }
  return '*/%&|^<'.includes(ch);
}

/**
 * Determine whether the next non-trivia token at or after `fromIdx` (skipping blank and
 * comment-only lines) starts with a leading continuation operator (`?`, `:`, `&&`, `||`, `??`,
 * or single `.` — not `..`/`...`).
 * @param {string} commentsOnly
 * @param {string} masked
 * @param {number} fromIdx
 * @returns {boolean}
 */
function startsWithContinuationOperator(commentsOnly, masked, fromIdx) {
  let idx = fromIdx;
  const len = Math.min(commentsOnly.length, masked.length);
  while (idx < len) {
    const ch = commentsOnly[idx];
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      idx += 1;
      continue;
    }
    break;
  }
  if (idx >= len) return false;
  const ch = commentsOnly[idx];
  if (masked[idx] !== ch) return false;
  const next = idx + 1 < len ? commentsOnly[idx + 1] : '';
  if (ch === '?' || ch === ':') return true;
  if (ch === '&' && next === '&') return true;
  if (ch === '|' && next === '|') return true;
  if (ch === '.' && next !== '.' && !/[0-9]/.test(next)) return true;
  return false;
}

/**
 * If `masked[ltIdx]` starts a balanced TypeScript type-argument list immediately after an
 * identifier and followed by `(`, return the index of the closing `>`; otherwise -1.
 * @param {string} masked
 * @param {number} ltIdx
 * @param {number} minIdx
 * @returns {number}
 */
function findTsTypeArgsEnd(masked, ltIdx, minIdx) {
  if (masked[ltIdx] !== '<') return -1;
  let prev = ltIdx - 1;
  while (prev >= minIdx && (masked[prev] === ' ' || masked[prev] === '\t')) prev -= 1;
  if (prev < minIdx || !/[A-Za-z0-9_$]/.test(masked[prev])) return -1;
  let wStart = prev;
  while (wStart > minIdx && /[A-Za-z0-9_$]/.test(masked[wStart - 1])) wStart -= 1;
  const word = masked.slice(wStart, prev + 1);
  const beforeWord = wStart - 1 >= minIdx ? masked[wStart - 1] : '';
  if (beforeWord !== '.' && UNARY_PREFIX_KEYWORDS.has(word)) return -1;

  let angle = 1;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let sawTopLevelExtends = false;
  let j = ltIdx + 1;
  const len = masked.length;
  while (j < len && angle > 0) {
    const c = masked[j];
    const next = j + 1 < len ? masked[j + 1] : '';
    if (c === '(') {
      paren += 1;
    } else if (c === ')') {
      if (paren === 0) return -1;
      paren -= 1;
    } else if (c === '[') {
      bracket += 1;
    } else if (c === ']') {
      if (bracket === 0) return -1;
      bracket -= 1;
    } else if (c === '{') {
      brace += 1;
    } else if (c === '}') {
      if (brace === 0) return -1;
      brace -= 1;
    } else if (c === '<') {
      angle += 1;
    } else if (c === '>') {
      angle -= 1;
      if (angle === 0) break;
    } else if (c === '=' && next === '>') {
      j += 2;
      continue;
    } else if (c === '?') {
      if (angle === 1 && paren === 0 && bracket === 0 && brace === 0 && !sawTopLevelExtends) {
        return -1;
      }
    } else if (angle === 1 && paren === 0 && bracket === 0 && brace === 0 && /[A-Za-z_$]/.test(c)) {
      let kwEnd = j + 1;
      while (kwEnd < len && /[A-Za-z0-9_$]/.test(masked[kwEnd])) kwEnd += 1;
      if (masked[j - 1] !== '.' && masked.slice(j, kwEnd) === 'extends') {
        sawTopLevelExtends = true;
      }
      j = kwEnd;
      continue;
    } else if (
      (c === ';' && brace === 0) ||
      c === '\n' ||
      c === '\r' ||
      c === '=' ||
      (c === '&' && next === '&') ||
      (c === '|' && next === '|')
    ) {
      return -1;
    }
    j += 1;
  }
  if (angle !== 0 || paren !== 0 || bracket !== 0 || brace !== 0 || j >= len) return -1;
  let after = j + 1;
  while (after < len && (masked[after] === ' ' || masked[after] === '\t')) after += 1;
  if (after >= len || masked[after] !== '(') return -1;
  return j;
}

/**
 * If `masked[ltIdx]` in a JS/TS expression-start context opens a generic arrow parameter list
 * such as `<T extends Item>(x: T) => ...` or `<T, U>(x: T, y: U) => ...`, return the index of
 * the closing `>`; otherwise -1.
 * @param {string} masked
 * @param {number} ltIdx
 * @param {number} minIdx
 * @returns {number}
 */
function findTsGenericArrowParamsEnd(masked, ltIdx, minIdx) {
  if (masked[ltIdx] !== '<') return -1;
  if (!isJsxStartContext(masked, ltIdx, minIdx)) return -1;
  const len = masked.length;
  let angle = 1;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let j = ltIdx + 1;
  while (j < len && angle > 0) {
    const c = masked[j];
    const next = j + 1 < len ? masked[j + 1] : '';
    if (c === '(') paren += 1;
    else if (c === ')') {
      if (paren === 0) return -1;
      paren -= 1;
    } else if (c === '[') bracket += 1;
    else if (c === ']') {
      if (bracket === 0) return -1;
      bracket -= 1;
    } else if (c === '{') brace += 1;
    else if (c === '}') {
      if (brace === 0) return -1;
      brace -= 1;
    } else if (c === '<') angle += 1;
    else if (c === '>') {
      angle -= 1;
      if (angle === 0) break;
    } else if (c === '=' && next === '>') {
      j += 2;
      continue;
    } else if (
      (c === ';' && brace === 0) ||
      c === '\n' ||
      c === '\r' ||
      (c === '&' && next === '&') ||
      (c === '|' && next === '|')
    ) {
      return -1;
    }
    j += 1;
  }
  if (angle !== 0 || paren !== 0 || bracket !== 0 || brace !== 0 || j >= len) return -1;
  let after = j + 1;
  while (after < len && (masked[after] === ' ' || masked[after] === '\t')) after += 1;
  if (after >= len || masked[after] !== '(') return -1;
  const closeParen = findMatchingParen(masked, after);
  if (closeParen < 0) return -1;
  const scan = scanJsTsAfterParams(masked, closeParen + 1, { stopAtArrow: true });
  return scan.arrowIndex >= 0 ? j : -1;
}

/**
 * Check whether the position immediately preceding `ltIdx` can start a JSX element expression
 * (as opposed to a binary `<` comparison).
 * @param {string} masked
 * @param {number} ltIdx
 * @param {number} minIdx
 * @returns {boolean}
 */
function isJsxStartContext(masked, ltIdx, minIdx) {
  let prev = ltIdx - 1;
  while (
    prev >= minIdx &&
    (masked[prev] === ' ' || masked[prev] === '\t' || masked[prev] === '\n' || masked[prev] === '\r')
  ) {
    prev -= 1;
  }
  if (prev < minIdx) return true;
  const p = masked[prev];
  if (p === '>' && prev > minIdx && masked[prev - 1] === '=') return true;
  if ('([{?,:=&|!+-%^~;'.includes(p)) return true;
  if (/[A-Za-z0-9_$]/.test(p)) {
    let wStart = prev;
    while (wStart > minIdx && /[A-Za-z0-9_$]/.test(masked[wStart - 1])) wStart -= 1;
    const word = masked.slice(wStart, prev + 1);
    const beforeWord = wStart - 1 >= minIdx ? masked[wStart - 1] : '';
    if (beforeWord !== '.' && UNARY_PREFIX_KEYWORDS.has(word)) return true;
  }
  return false;
}

/**
 * Match a JSX closing tag (`</Tag>` or `</>`) at `ltIdx` in masked source.
 * @param {string} masked
 * @param {number} ltIdx
 * @returns {{ endIdx: number } | null}
 */
function matchJsxClosingTag(masked, ltIdx) {
  if (masked[ltIdx] !== '<' || masked[ltIdx + 1] !== '/') return null;
  const m = masked
    .slice(ltIdx, Math.min(masked.length, ltIdx + 128))
    .match(/^<\/(?:[A-Za-z_$][A-Za-z0-9_.:-]*\s*)?>/);
  return m ? { endIdx: ltIdx + m[0].length } : null;
}

/**
 * Match a JSX opening tag (`<Tag ...>`, `<>`) or self-closing tag (`<Icon />`) at `ltIdx` in masked source.
 * @param {string} masked
 * @param {number} ltIdx
 * @returns {{ selfClosing: boolean, endIdx: number } | null}
 */
function matchJsxOpeningTag(masked, ltIdx) {
  if (masked[ltIdx] !== '<') return null;
  if (masked[ltIdx + 1] === '>') {
    return { selfClosing: false, endIdx: ltIdx + 2 };
  }
  const head = masked
    .slice(ltIdx, Math.min(masked.length, ltIdx + 128))
    .match(/^<([A-Za-z_$][A-Za-z0-9_.:-]*)(?=[\s/>])/);
  if (!head) return null;
  let j = ltIdx + head[0].length;
  // Reject TypeScript generic arrow headers like `<T extends Item>(x: T) => ...`
  // or `<T,>(x: T) => ...` / `<T, U>(x: T) => ...` even in .tsx files.
  const afterTag = masked.slice(j, Math.min(masked.length, j + 160));
  const looksLikeTsGenericParams =
    /^\s*,\s*(?:[A-Za-z_$>]|$)/.test(afterTag) ||
    /^\s+extends\b(?!\s*=)/.test(afterTag);
  let bDepth = 0;
  let pDepth = 0;
  let kDepth = 0;
  while (j < masked.length) {
    const c = masked[j];
    if (c === '{') bDepth += 1;
    else if (c === '}') bDepth = Math.max(0, bDepth - 1);
    else if (c === '(') pDepth += 1;
    else if (c === ')') pDepth = Math.max(0, pDepth - 1);
    else if (c === '[') kDepth += 1;
    else if (c === ']') kDepth = Math.max(0, kDepth - 1);
    else if (bDepth === 0 && pDepth === 0 && kDepth === 0) {
      if (c === '/' && masked[j + 1] === '>') {
        return { selfClosing: true, endIdx: j + 2 };
      }
      if (c === '>') {
        if (looksLikeTsGenericParams) {
          return null;
        }
        return { selfClosing: false, endIdx: j + 1 };
      }
      if (c === ';' || c === '<') {
        return null;
      }
    }
    j += 1;
  }
  return null;
}

/**
 * Replace specified absolute `[start, end)` ranges within `slice` (starting at `sliceStartOffset`)
 * with spaces while preserving newlines and exact character offsets.
 * @param {string} slice
 * @param {number} sliceStartOffset
 * @param {Array<[number, number]>} ranges
 * @returns {string}
 */
function blankRangesInSlice(slice, sliceStartOffset, ranges) {
  if (!ranges || ranges.length === 0 || !slice) return slice;
  const chars = slice.split('');
  const sliceLen = chars.length;
  for (const [absStart, absEnd] of ranges) {
    const relStart = Math.max(0, absStart - sliceStartOffset);
    const relEnd = Math.min(sliceLen, absEnd - sliceStartOffset);
    for (let k = relStart; k < relEnd; k += 1) {
      if (chars[k] !== '\n' && chars[k] !== '\r') {
        chars[k] = ' ';
      }
    }
  }
  return chars.join('');
}

/**
 * Find the end index (exclusive) of a concise arrow expression body inside masked JS/TS source.
 * @param {string} masked
 * @param {number} startIndex
 * @param {string} [commentsOnly]
 * @param {{ isJsxFile?: boolean, nonExecSpans?: Array<[number, number]> | null }} [options]
 * @returns {number}
 */
function findConciseExpressionEnd(
  masked,
  startIndex,
  commentsOnly = '',
  { isJsxFile = false, nonExecSpans = null } = {}
) {
  const pushNonExecSpan = (start, end) => {
    if (!nonExecSpans || end <= start) return;
    const last = nonExecSpans[nonExecSpans.length - 1];
    if (last && last[1] >= start) {
      last[1] = Math.max(last[1], end);
    } else {
      nonExecSpans.push([start, end]);
    }
  };
  let paren = 0;
  let bracket = 0;
  let curly = 0;
  /** @type {Array<{ kind: 'jsx' } | { kind: 'expr', paren: number, bracket: number, curly: number }>} */
  const jsxStack = [];
  let maskedLiteralKind = null;
  let inRegexClass = false;
  let i = startIndex;
  while (i < masked.length) {
    const ch = masked[i];
    if (commentsOnly) {
      const origCh = commentsOnly[i];
      if (maskedLiteralKind !== null) {
        if (maskedLiteralKind === '/') {
          if (origCh === '\n' || origCh === '\r') {
            maskedLiteralKind = null;
            inRegexClass = false;
          } else if (origCh === '\\') {
            i += 2;
            continue;
          } else if (origCh === '[') {
            inRegexClass = true;
            i += 1;
            continue;
          } else if (origCh === ']') {
            inRegexClass = false;
            i += 1;
            continue;
          } else if (origCh === '/' && !inRegexClass) {
            maskedLiteralKind = null;
            i += 1;
            continue;
          } else {
            i += 1;
            continue;
          }
        } else {
          if (origCh === '\\') {
            if (commentsOnly[i + 1] === '\r' && commentsOnly[i + 2] === '\n') {
              i += 3;
            } else {
              i += 2;
            }
            continue;
          }
          if (origCh === maskedLiteralKind) {
            maskedLiteralKind = null;
          }
          i += 1;
          continue;
        }
      } else if (ch === ' ' && (origCh === "'" || origCh === '"' || origCh === '`' || origCh === '/')) {
        maskedLiteralKind = origCh;
        inRegexClass = false;
        i += 1;
        continue;
      }
    }

    const top = jsxStack.length > 0 ? jsxStack[jsxStack.length - 1] : null;
    const inJsxText = top !== null && top.kind === 'jsx';

    if (ch === '<') {
      if (inJsxText) {
        const closeTag = matchJsxClosingTag(masked, i);
        if (closeTag) {
          jsxStack.pop();
          i = closeTag.endIdx;
          continue;
        }
        const openTag = matchJsxOpeningTag(masked, i);
        if (openTag) {
          if (!openTag.selfClosing) {
            jsxStack.push({ kind: 'jsx' });
          }
          i = openTag.endIdx;
          continue;
        }
      } else {
        const typeArgsEnd = findTsTypeArgsEnd(masked, i, startIndex);
        if (typeArgsEnd >= 0) {
          // Blank the interior of `<...>` so type-level signatures never emit phantom call edges,
          // while keeping `<` and `>` delimiters intact.
          pushNonExecSpan(i + 1, typeArgsEnd);
          i = typeArgsEnd + 1;
          continue;
        }
        const genericArrowParamsEnd = findTsGenericArrowParamsEnd(masked, i, startIndex);
        if (genericArrowParamsEnd >= 0) {
          pushNonExecSpan(i + 1, genericArrowParamsEnd);
          i = genericArrowParamsEnd + 1;
          continue;
        }
        if (isJsxFile && isJsxStartContext(masked, i, startIndex)) {
          const openTag = matchJsxOpeningTag(masked, i);
          if (openTag) {
            if (!openTag.selfClosing) {
              jsxStack.push({ kind: 'jsx' });
            }
            i = openTag.endIdx;
            continue;
          }
        }
      }
    }

    if (inJsxText) {
      if (ch === '{') {
        jsxStack.push({ kind: 'expr', paren: 0, bracket: 0, curly: 0 });
      } else {
        pushNonExecSpan(i, i + 1);
      }
      i += 1;
      continue;
    }

    if (top !== null && top.kind === 'expr') {
      if (ch === '(') top.paren += 1;
      else if (ch === ')') top.paren = Math.max(0, top.paren - 1);
      else if (ch === '[') top.bracket += 1;
      else if (ch === ']') top.bracket = Math.max(0, top.bracket - 1);
      else if (ch === '{') top.curly += 1;
      else if (ch === '}') {
        if (top.curly > 0) top.curly -= 1;
        else jsxStack.pop();
      }
      i += 1;
      continue;
    }

    if (ch === '(') paren += 1;
    else if (ch === ')') {
      if (paren === 0) break;
      paren -= 1;
    } else if (ch === '[') bracket += 1;
    else if (ch === ']') {
      if (bracket === 0) break;
      bracket -= 1;
    } else if (ch === '{') curly += 1;
    else if (ch === '}') {
      if (curly === 0) break;
      curly -= 1;
    } else if (paren === 0 && bracket === 0 && curly === 0) {
      if (ch === ';' || ch === ',') {
        break;
      }
      if (ch === '\n' || ch === '\r') {
        const nextIdx = i + (ch === '\r' && masked[i + 1] === '\n' ? 2 : 1);
        if (
          commentsOnly &&
          (isIncompleteExpressionLineEnd(commentsOnly, masked, i, startIndex) ||
            startsWithContinuationOperator(commentsOnly, masked, nextIdx))
        ) {
          i = nextIdx;
          continue;
        }
        break;
      }
    }
    i += 1;
  }
  return i;
}

/**
 * Extract outbound function call identifiers from a masked symbol body.
 * @param {string} maskedBody
 * @param {string} selfSymbolName
 * @returns {string[]}
 */
function extractCalledSymbols(maskedBody, selfSymbolName) {
  const called = new Set();
  const callRegex = /\b([A-Za-z_$][\w$]*)\s*\(/g;
  for (const match of maskedBody.matchAll(callRegex)) {
    const name = match[1];
    if (!name || name === selfSymbolName || CALL_STOPWORDS.has(name)) {
      continue;
    }
    called.add(name);
  }
  return [...called];
}

/**
 * Extract symbols and outbound call edges from JS/TS source code using INV-GIT-01.
 * @param {string} source
 * @param {string} [filePath='']
 * @returns {{ symbols: Array<object>, edges: Array<object> }}
 */
function parseJsTsSymbols(source, filePath = '') {
  const isJsxFile = /\.(?:jsx|tsx)$/i.test(String(filePath || ''));
  const commentsOnly = maskCodePreservingNewlines(source, {
    maskStrings: false,
    filePath,
    isJsxFile
  });
  const masked = maskCodePreservingNewlines(source, { filePath, isJsxFile });
  const lineOffsets = buildLineOffsets(source);
  const lines = source.split(/\r?\n/);
  const symbols = [];
  const edges = [];
  const seenKeys = new Set();

  function recordSymbol(symbolName, type, declStartIndex, openBraceIndex, { emitEdges = true } = {}) {
    const closeBraceIndex = findMatchingBrace(masked, openBraceIndex);
    const startLine = offsetToLine(lineOffsets, declStartIndex);
    const endLine = offsetToLine(lineOffsets, closeBraceIndex);
    const key = `${symbolName}:${startLine}`;
    if (seenKeys.has(key)) return { closeBraceIndex };
    seenKeys.add(key);

    const rawSignature = source
      .slice(declStartIndex, openBraceIndex)
      .replace(/\s+/g, ' ')
      .trim();
    const snippet = lines.slice(startLine - 1, Math.min(endLine, startLine + 24)).join('\n');
    const fullBody = source.slice(declStartIndex, closeBraceIndex + 1);
    const maskedBody = masked.slice(openBraceIndex + 1, closeBraceIndex);

    symbols.push({
      symbol_name: symbolName,
      symbol_type: type,
      signature: rawSignature,
      start_line: startLine,
      end_line: endLine,
      symbol_hash: sha256(fullBody),
      snippet
    });

    if (emitEdges) {
      const bareName = symbolName.includes('.') ? symbolName.split('.').pop() : symbolName;
      const callees = extractCalledSymbols(maskedBody, bareName);
      for (const callee of callees) {
        edges.push({
          from_symbol: symbolName,
          to_symbol: callee,
          edge_type: 'calls'
        });
      }
    }

    return { closeBraceIndex };
  }

  function recordConciseArrow(symbolName, declStartIndex, arrowIndex) {
    const exprStart = skipArrowTrivia(source, masked, arrowIndex + 2);
    const nonExecSpans = [];
    const exprEnd = findConciseExpressionEnd(masked, exprStart, commentsOnly, {
      isJsxFile,
      nonExecSpans
    });
    const startLine = offsetToLine(lineOffsets, declStartIndex);
    const endLine = offsetToLine(lineOffsets, Math.max(declStartIndex, exprEnd - 1));
    const key = `${symbolName}:${startLine}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);

    const rawSignature = source
      .slice(declStartIndex, arrowIndex + 2)
      .replace(/\s+/g, ' ')
      .trim();
    const fullBody = source.slice(declStartIndex, exprEnd);
    const maskedBody = masked.slice(exprStart, exprEnd);
    const callBody = blankRangesInSlice(maskedBody, exprStart, nonExecSpans);
    const snippet = lines.slice(startLine - 1, Math.min(endLine, startLine + 24)).join('\n');

    symbols.push({
      symbol_name: symbolName,
      symbol_type: 'function',
      signature: rawSignature,
      start_line: startLine,
      end_line: endLine,
      symbol_hash: sha256(fullBody),
      snippet
    });

    const callees = extractCalledSymbols(callBody, symbolName);
    for (const callee of callees) {
      edges.push({
        from_symbol: symbolName,
        to_symbol: callee,
        edge_type: 'calls'
      });
    }
  }

  // 1. Function declarations (supports nested parens/destructuring & TS object return annotations)
  const fnHeadRegex = /(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/g;
  for (const match of masked.matchAll(fnHeadRegex)) {
    const symbolName = match[1];
    const openParenIndex = match.index + match[0].length - 1;
    const closeParenIndex = findMatchingParen(masked, openParenIndex);
    if (closeParenIndex < 0) continue;
    const { openBraceIndex } = scanJsTsAfterParams(masked, closeParenIndex + 1, { stopAtArrow: false });
    if (openBraceIndex < 0) continue;
    recordSymbol(symbolName, 'function', match.index, openBraceIndex);
  }

  // 2. Class declarations + per-method extraction with isolated call scopes
  const classRegex = /(?:export\s+(?:default\s+)?)?class\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+[A-Za-z0-9_$.]+)?(?:\s+implements\s+[A-Za-z0-9_$.<>, ]+)?\s*\{/g;
  for (const match of masked.matchAll(classRegex)) {
    const className = match[1];
    const openBraceIndex = match.index + match[0].length - 1;
    const { closeBraceIndex } = recordSymbol(className, 'class', match.index, openBraceIndex, { emitEdges: false });
    const classInnerStart = openBraceIndex + 1;
    const methodHeadAtPos = /^(?:(?:public|private|protected|static|async|override|readonly|get|set)\s+)*\*?([A-Za-z_$][\w$]*)\s*(?:<[^>{;]+>)?\s*\(/;
    let pos = classInnerStart;
    while (pos < closeBraceIndex) {
      while (pos < closeBraceIndex && (/\s/.test(masked[pos]) || masked[pos] === ';')) {
        pos += 1;
      }
      if (pos >= closeBraceIndex) break;

      const slice = masked.slice(pos, closeBraceIndex);
      const mMatch = methodHeadAtPos.exec(slice);
      if (mMatch) {
        const mName = mMatch[1];
        const mOpenParen = pos + mMatch[0].length - 1;
        const mCloseParen = findMatchingParen(masked, mOpenParen);
        if (mCloseParen >= 0 && mCloseParen < closeBraceIndex) {
          const { openBraceIndex: mOpenBrace } = scanJsTsAfterParams(masked, mCloseParen + 1, { stopAtArrow: false });
          if (mOpenBrace >= 0 && mOpenBrace < closeBraceIndex) {
            if (mName && !CLASS_NON_METHOD_KEYWORDS.has(mName)) {
              const { closeBraceIndex: mCloseBrace } = recordSymbol(`${className}.${mName}`, 'method', pos, mOpenBrace);
              pos = mCloseBrace + 1;
            } else {
              pos = findMatchingBrace(masked, mOpenBrace) + 1;
            }
            continue;
          }
        }
      }

      // Skip non-method class members (fields, decorators, static blocks) at brace depth 0
      let bDepth = 0;
      let pDepth = 0;
      let brDepth = 0;
      while (pos < closeBraceIndex) {
        const c = masked[pos];
        if (c === '{') {
          bDepth += 1;
        } else if (c === '}') {
          if (bDepth > 0) bDepth -= 1;
          if (bDepth === 0 && pDepth === 0 && brDepth === 0) {
            pos += 1;
            break;
          }
        } else if (c === '(') {
          pDepth += 1;
        } else if (c === ')') {
          if (pDepth > 0) pDepth -= 1;
        } else if (c === '[') {
          brDepth += 1;
        } else if (c === ']') {
          if (brDepth > 0) brDepth -= 1;
        } else if (bDepth === 0 && pDepth === 0 && brDepth === 0) {
          if (c === ';' || c === '\n' || c === '\r') {
            pos += 1;
            break;
          }
        }
        pos += 1;
      }
    }
  }

  // 3. Const/let/var assigned arrow (parenthesized or concise single-param) or function expressions
  const varFnHeadRegex = /(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\s*\*?\s*\(|\(|([A-Za-z_$][\w$]*)\s*=>)/g;
  for (const match of masked.matchAll(varFnHeadRegex)) {
    const symbolName = match[1];
    const singleParam = match[2];
    if (singleParam) {
      const arrowIdx = masked.indexOf('=>', match.index + match[0].length - 2);
      if (arrowIdx < 0) continue;
      const afterArrow = skipArrowTrivia(source, masked, arrowIdx + 2);
      if (masked[afterArrow] === '{') {
        recordSymbol(symbolName, 'function', match.index, afterArrow);
      } else {
        recordConciseArrow(symbolName, match.index, arrowIdx);
      }
      continue;
    }

    const openParenIndex = match.index + match[0].length - 1;
    const closeParenIndex = findMatchingParen(masked, openParenIndex);
    if (closeParenIndex < 0) continue;
    const isFuncExpr = /function\s*\*?\s*\($/.test(match[0]);
    const scanRes = scanJsTsAfterParams(masked, closeParenIndex + 1, { stopAtArrow: !isFuncExpr });
    if (scanRes.openBraceIndex >= 0) {
      recordSymbol(symbolName, 'function', match.index, scanRes.openBraceIndex);
    } else if (scanRes.arrowIndex >= 0) {
      const afterArrow = skipArrowTrivia(source, masked, scanRes.arrowIndex + 2);
      if (masked[afterArrow] === '{') {
        recordSymbol(symbolName, 'function', match.index, afterArrow);
      } else {
        recordConciseArrow(symbolName, match.index, scanRes.arrowIndex);
      }
    }
  }

  symbols.sort((a, b) => a.start_line - b.start_line);
  return { symbols, edges };
}

/**
 * Extract symbols and call edges from Python source code.
 * @param {string} source
 * @returns {{ symbols: Array<object>, edges: Array<object> }}
 */
function parsePythonSymbols(source) {
  const lines = source.split(/\r?\n/);
  const maskedLines = maskPythonPreservingNewlines(source).split(/\r?\n/);
  const symbols = [];
  const edges = [];
  const declRegex = /^(\s*)(?:async\s+)?(def|class)\s+([A-Za-z_]\w*)\s*(?:\(([^)]*)\))?(?:\s*->\s*[^:]+)?\s*:/;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const match = maskedLines[idx].match(declRegex);
    if (!match) continue;

    const indent = match[1].length;
    const kind = match[2] === 'class' ? 'class' : 'function';
    const symbolName = match[3];
    const startLine = idx + 1;
    let endLine = startLine;

    for (let j = idx + 1; j < lines.length; j += 1) {
      const line = lines[j];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) {
        continue;
      }
      const currentIndent = line.match(/^(\s*)/)[1].length;
      if (currentIndent <= indent) {
        break;
      }
      endLine = j + 1;
    }

    const bodyLines = lines.slice(startLine - 1, endLine);
    const maskedBodyLines = maskedLines.slice(startLine - 1, endLine);
    const bodyText = bodyLines.join('\n');
    const snippet = bodyLines.slice(0, 25).join('\n');

    symbols.push({
      symbol_name: symbolName,
      symbol_type: kind,
      signature: lines[idx].trim().replace(/:$/, ''),
      start_line: startLine,
      end_line: endLine,
      symbol_hash: sha256(bodyText),
      snippet
    });

    const callees = extractCalledSymbols(maskedBodyLines.slice(1).join('\n'), symbolName);
    for (const callee of callees) {
      edges.push({
        from_symbol: symbolName,
        to_symbol: callee,
        edge_type: 'calls'
      });
    }
  }

  return { symbols, edges };
}

/**
 * Extract Markdown heading sections as structural symbols.
 * @param {string} source
 * @returns {{ symbols: Array<object>, edges: Array<object> }}
 */
function parseMarkdownSymbols(source) {
  const lines = source.split(/\r?\n/);
  const headings = [];
  let inFence = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const fenceMatch = line.match(/^ {0,3}(`{3,}|~{3,})(.*)$/);
    if (fenceMatch) {
      const fenceChar = fenceMatch[1][0];
      const fenceLen = fenceMatch[1].length;
      const rest = fenceMatch[2] || '';
      if (!inFence) {
        inFence = { char: fenceChar, len: fenceLen };
      } else if (fenceChar === inFence.char && fenceLen >= inFence.len && rest.trim() === '') {
        inFence = null;
      }
      continue;
    }
    if (inFence) continue;

    const match = line.match(/^(#{1,6})\s+(.+?)\s*$/);
    if (match) {
      headings.push({
        level: match[1].length,
        title: match[2].trim(),
        line: idx + 1,
        raw: line.trim()
      });
    }
  }

  const symbols = headings.map((h, i) => {
    let endLine = lines.length;
    for (let j = i + 1; j < headings.length; j += 1) {
      if (headings[j].level <= h.level) {
        endLine = headings[j].line - 1;
        break;
      }
    }
    const sectionLines = lines.slice(h.line - 1, endLine);
    return {
      symbol_name: h.title,
      symbol_type: 'section',
      signature: h.raw,
      start_line: h.line,
      end_line: Math.max(h.line, endLine),
      symbol_hash: sha256(sectionLines.join('\n')),
      snippet: sectionLines.slice(0, 20).join('\n')
    };
  });

  return { symbols, edges: [] };
}

const JAVA_KEYWORDS = new Set([
  'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'try', 'catch', 'finally',
  'synchronized', 'return', 'new', 'throw', 'throws', 'super', 'this', 'assert'
]);

const JAVA_NON_TYPE_KEYWORDS = new Set([
  'return',
  'throw',
  'new',
  'case',
  'else',
  'do',
  'assert',
  'yield',
  'package',
  'import',
  'break',
  'continue',
  'if',
  'while',
  'for',
  'switch',
  'try',
  'catch',
  'finally',
  'synchronized',
  'true',
  'false',
  'null',
  'this',
  'super',
  'extends',
  'implements',
  'throws',
  'instanceof',
  'class',
  'interface',
  'enum',
  'record'
]);

function splitTopLevelCommas(text) {
  let angle = 0;
  let paren = 0;
  let bracket = 0;
  let curly = 0;
  let start = 0;
  const parts = [];
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === '<') angle += 1;
    else if (c === '>') angle = Math.max(0, angle - 1);
    else if (c === '(') paren += 1;
    else if (c === ')') paren = Math.max(0, paren - 1);
    else if (c === '[') bracket += 1;
    else if (c === ']') bracket = Math.max(0, bracket - 1);
    else if (c === '{') curly += 1;
    else if (c === '}') curly = Math.max(0, curly - 1);
    else if (c === ',' && angle === 0 && paren === 0 && bracket === 0 && curly === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

function splitTopLevelChar(text, sep) {
  let paren = 0;
  let bracket = 0;
  let curly = 0;
  let start = 0;
  const parts = [];
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === '(') paren += 1;
    else if (c === ')') paren = Math.max(0, paren - 1);
    else if (c === '[') bracket += 1;
    else if (c === ']') bracket = Math.max(0, bracket - 1);
    else if (c === '{') curly += 1;
    else if (c === '}') curly = Math.max(0, curly - 1);
    else if (c === sep && paren === 0 && bracket === 0 && curly === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

function findJavaStmtEnd(body, fromIdx) {
  let paren = 0;
  let bracket = 0;
  let curly = 0;
  for (let i = fromIdx; i < body.length; i += 1) {
    const c = body[i];
    if (c === '(') paren += 1;
    else if (c === ')') paren = Math.max(0, paren - 1);
    else if (c === '[') bracket += 1;
    else if (c === ']') bracket = Math.max(0, bracket - 1);
    else if (c === '{') curly += 1;
    else if (c === '}') {
      if (curly === 0 && paren === 0 && bracket === 0) return i;
      curly = Math.max(0, curly - 1);
    } else if (c === ';' && paren === 0 && bracket === 0 && curly === 0) {
      return i;
    }
  }
  return body.length;
}

function isJavaNameShadowedAt(shadowedScopes, name, callOffset) {
  if (!name) return false;
  const list = shadowedScopes.get(name);
  if (!list) return false;
  for (const rec of list) {
    if (callOffset >= rec.fromOffset && callOffset < rec.scopeEnd) {
      return true;
    }
  }
  return false;
}

function collectJavaShadowedScopes(maskedSignature, maskedBody) {
  /** @type {Map<string, Array<{ fromOffset: number, scopeEnd: number }>>} */
  const scopes = new Map();
  const addScope = (name, fromOffset, scopeEnd) => {
    if (!name || JAVA_KEYWORDS.has(name) || scopeEnd <= fromOffset) return;
    let list = scopes.get(name);
    if (!list) {
      list = [];
      scopes.set(name, list);
    }
    list.push({ fromOffset, scopeEnd });
  };

  // Preserve exact character offsets when blanking annotations
  const body = maskedBody.replace(/@[A-Za-z_$][\w$]*(?:\([^)]*\))?/g, (m) =>
    m.replace(/[^\r\n]/g, ' ')
  );

  // Build `{ ... }` block scope ranges across the masked method body
  const blocks = [{ start: 0, end: body.length }];
  const braceStack = [];
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i];
    if (c === '{') {
      braceStack.push(i);
    } else if (c === '}' && braceStack.length > 0) {
      const openIdx = braceStack.pop();
      blocks.push({ start: openIdx, end: i + 1 });
    }
  }
  while (braceStack.length > 0) {
    const openIdx = braceStack.pop();
    blocks.push({ start: openIdx, end: body.length });
  }

  const getEnclosingBlockEnd = (offset) => {
    let bestEnd = body.length;
    let bestSpan = Infinity;
    for (const b of blocks) {
      if (offset >= b.start && offset < b.end) {
        const span = b.end - b.start;
        if (span < bestSpan) {
          bestSpan = span;
          bestEnd = b.end;
        }
      }
    }
    return bestEnd;
  };

  const getAttachedStatementEnd = (afterHeaderIdx) => {
    let j = afterHeaderIdx;
    while (j < body.length && /\s/.test(body[j])) j += 1;
    if (j >= body.length) return body.length;
    if (body[j] === '{') {
      const closeIdx = findMatchingBrace(body, j);
      return closeIdx >= 0 ? closeIdx + 1 : body.length;
    }
    const semiIdx = findJavaStmtEnd(body, j);
    return semiIdx < body.length ? semiIdx + 1 : body.length;
  };

  // 1. Method parameters apply across [0, body.length]
  const sigNoThrows = maskedSignature.replace(/\bthrows\s+[A-Za-z0-9_.,\s$]+$/, '').trimEnd();
  if (sigNoThrows.endsWith(')')) {
    let depth = 0;
    let paramOpen = -1;
    for (let i = sigNoThrows.length - 1; i >= 0; i -= 1) {
      const c = sigNoThrows[i];
      if (c === ')') depth += 1;
      else if (c === '(') {
        depth -= 1;
        if (depth === 0) {
          paramOpen = i;
          break;
        }
      }
    }
    if (paramOpen >= 0) {
      const paramText = sigNoThrows.slice(paramOpen + 1, sigNoThrows.length - 1);
      for (const rawPart of splitTopLevelCommas(paramText)) {
        const cleaned = rawPart
          .replace(/@[A-Za-z_$][\w$]*(?:\([^)]*\))?/g, ' ')
          .replace(/(\[\s*\])+$/g, '')
          .trim();
        if (!cleaned) continue;
        const m = cleaned.match(/([A-Za-z_$][\w$]*)$/);
        if (m) {
          addScope(m[1], 0, body.length);
        }
      }
    }
  }

  // 2. Local variable declarations (capture full declaration tail up to `;`, avoiding indexOf collisions)
  const localDeclRe =
    /(?:^|[;{}])\s*(?:final\s+)?([A-Za-z_$][\w$.]*(?:\s*<[^;{}]*>)?(?:\s*\[\s*\])*)\s+([A-Za-z_$][\w$]*)\s*(?:\[\s*\])*\s*(?=[=;,])/g;
  for (const m of body.matchAll(localDeclRe)) {
    const typeLead = m[1].trim().split(/[\s<[.,]/)[0];
    if (JAVA_NON_TYPE_KEYWORDS.has(typeLead)) continue;
    const firstVar = m[2];
    const firstVarEnd = m.index + m[0].length;
    const semiIdx = findJavaStmtEnd(body, firstVarEnd);
    const scopeEnd = getEnclosingBlockEnd(firstVarEnd);
    const fromOffset = semiIdx;
    addScope(firstVar, fromOffset, scopeEnd);
    const tail = body.slice(firstVarEnd, semiIdx);
    const commaParts = splitTopLevelCommas(tail);
    for (let k = 1; k < commaParts.length; k += 1) {
      const nm = commaParts[k].trim().match(/^([A-Za-z_$][\w$]*)\s*(?:\[\s*\])*\s*(?:=|$)/);
      if (nm) {
        addScope(nm[1], fromOffset, scopeEnd);
      }
    }
  }

  // 3. Balanced-paren header variables for `for (...)`, `try (...)`, and `catch (...)`
  const headerKwRe = /\b(for|catch|try)\s*\(/g;
  for (const m of body.matchAll(headerKwRe)) {
    const kw = m[1];
    const openParen = m.index + m[0].length - 1;
    const closeParen = findMatchingParen(body, openParen);
    if (closeParen < 0) continue;
    const inner = body.slice(openParen + 1, closeParen);
    const attachedEnd = getAttachedStatementEnd(closeParen + 1);
    const innerTrim = inner.trim();
    if (!innerTrim) continue;

    if (kw === 'catch') {
      const catchMatch = innerTrim.match(
        /^(?:final\s+)?[A-Za-z_$][\w$.]*(?:\s*\|\s*[A-Za-z_$][\w$.]*)*\s+([A-Za-z_$][\w$]*)$/
      );
      if (catchMatch) {
        addScope(catchMatch[1], closeParen + 1, attachedEnd);
      }
      continue;
    }

    const clauses = splitTopLevelChar(inner, ';');
    if (kw === 'try') {
      for (const clause of clauses) {
        const cTrim = clause.trim();
        if (!cTrim) continue;
        const declMatch = cTrim.match(
          /^(?:final\s+)?([A-Za-z_$][\w$.]*(?:\s*<[^=;{}]*>)?(?:\s*\[\s*\])*)\s+([A-Za-z_$][\w$]*)\s*(?:\[\s*\])*\s*=/
        );
        if (declMatch) {
          const typeLead = declMatch[1].trim().split(/[\s<[.,]/)[0];
          if (!JAVA_NON_TYPE_KEYWORDS.has(typeLead)) {
            addScope(declMatch[2], closeParen + 1, attachedEnd);
          }
        }
      }
      continue;
    }

    // `for (...)`
    const initClause = (clauses[0] || '').trim();
    if (!initClause) continue;
    const forEach = initClause.match(
      /^(?:final\s+)?([A-Za-z_$][\w$.]*(?:\s*<[^:=;{}]*>)?(?:\s*\[\s*\])*)\s+([A-Za-z_$][\w$]*)\s*(?:\[\s*\])*\s*:/
    );
    if (forEach) {
      const typeLead = forEach[1].trim().split(/[\s<[.,]/)[0];
      if (!JAVA_NON_TYPE_KEYWORDS.has(typeLead)) {
        addScope(forEach[2], closeParen + 1, attachedEnd);
      }
      continue;
    }
    const initHead = initClause.match(
      /^(?:final\s+)?([A-Za-z_$][\w$.]*(?:\s*<[^=;{}]*>)?(?:\s*\[\s*\])*)\s+([A-Za-z_$][\w$]*)\s*(?:\[\s*\])*\s*(?=[=,]|$)/
    );
    if (initHead) {
      const typeLead = initHead[1].trim().split(/[\s<[.,]/)[0];
      if (!JAVA_NON_TYPE_KEYWORDS.has(typeLead)) {
        const initEndOffset =
          clauses.length > 1 ? openParen + 1 + clauses[0].length + 1 : closeParen + 1;
        addScope(initHead[2], initEndOffset, attachedEnd);
        const tail = initClause.slice(initHead[0].length);
        const commaParts = splitTopLevelCommas(tail);
        for (let k = 1; k < commaParts.length; k += 1) {
          const nm = commaParts[k].trim().match(/^([A-Za-z_$][\w$]*)\s*(?:\[\s*\])*\s*(?:=|$)/);
          if (nm) {
            addScope(nm[1], initEndOffset, attachedEnd);
          }
        }
      }
    }
  }

  // 4. `instanceof` pattern variables scoped to the enclosing block from after the pattern declaration
  const instanceofRe =
    /\binstanceof\s+(?:final\s+)?[A-Za-z_$][\w$.]*(?:\s*<[^>]*>)?(?:\s*\[\s*\])*\s+([A-Za-z_$][\w$]*)/g;
  for (const m of body.matchAll(instanceofRe)) {
    const declEnd = m.index + m[0].length;
    addScope(m[1], declEnd, getEnclosingBlockEnd(m.index));
  }

  return scopes;
}

/**
 * Extract Java classes, interfaces, annotations (@interface), enums, records, methods,
 * constructors, static/standard import edges, and outbound call edges (krusch-git v1.2.3 parity).
 * @param {string} source
 * @returns {{ symbols: Array<object>, edges: Array<object> }}
 */
export function parseJavaSymbols(source) {
  const noComments = maskCodePreservingNewlines(source, { maskStrings: false, isJsxFile: false });
  const masked = maskCodePreservingNewlines(source, { maskStrings: true, isJsxFile: false });
  const lineOffsets = buildLineOffsets(source);
  const lines = source.split(/\r?\n/);
  const symbols = [];
  const edges = [];
  const seenSymbolKeys = new Set();
  const seenEdgeKeys = new Set();

  function addEdge(fromSymbol, toSymbol, edgeType) {
    if (!fromSymbol || !toSymbol || fromSymbol === toSymbol) return;
    const key = `${fromSymbol}->${toSymbol}:${edgeType}`;
    if (seenEdgeKeys.has(key)) return;
    seenEdgeKeys.add(key);
    edges.push({
      from_symbol: fromSymbol,
      to_symbol: toSymbol,
      edge_type: edgeType
    });
  }

  // 1. Java imports: import a.b.Foo; or import static a.b.Owner.member;
  const importedSymbols = [];
  const importedOwners = new Set();
  const importRegex = /(?:^|\n)[ \t]*import\s+(static\s+)?([a-zA-Z0-9_.*$]+)\s*;/g;
  for (const match of noComments.matchAll(importRegex)) {
    const isStatic = Boolean(match[1]);
    const targetPath = match[2].trim();
    const isWildcard = targetPath.endsWith('.*');
    const segments = targetPath.split('.').filter((s) => s && s !== '*');
    if (segments.length > 0) {
      const leaf = segments[segments.length - 1];
      importedSymbols.push(leaf);
      if (isStatic) {
        if (isWildcard) {
          if (/^[A-Z]/.test(leaf)) {
            importedOwners.add(leaf);
          }
        } else if (segments.length >= 2) {
          const ownerType = segments[segments.length - 2];
          if (/^[A-Z]/.test(ownerType)) {
            importedOwners.add(ownerType);
            importedSymbols.push(ownerType);
            importedSymbols.push(`${ownerType}.${leaf}`);
          }
        }
      } else if (!isWildcard) {
        importedOwners.add(leaf);
      }
    }
  }

  // 2. Java Classes, Interfaces, Annotations (@interface), Enums, and Records
  const typeScopes = [];
  const typeRegex = /(?:^|\n)[ \t]*(?:@[a-zA-Z0-9_.]+(?:\([^)]*\))?\s+)*(?:(?:public|protected|private|abstract|final|static|sealed|non-sealed|strictfp)\s+)*(@\s*interface|class|interface|enum|record)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)[^{;]*\{/g;
  for (const match of masked.matchAll(typeRegex)) {
    const kind = match[1].replace(/\s+/g, '');
    const typeName = match[2];
    const declStartIdx = match.index + (match[0].startsWith('\n') ? 1 : 0);
    const openBraceIdx = match.index + match[0].length - 1;
    const closeBraceIdx = findMatchingBrace(masked, openBraceIdx);
    const startLine = offsetToLine(lineOffsets, declStartIdx);
    const endLine = offsetToLine(lineOffsets, closeBraceIdx);
    const symKey = `${typeName}:${startLine}`;
    if (seenSymbolKeys.has(symKey)) continue;
    seenSymbolKeys.add(symKey);

    const symType = kind === 'class' ? 'class' : 'type';
    const signature = source.slice(declStartIdx, openBraceIdx).replace(/\s+/g, ' ').trim();
    const fullBody = source.slice(declStartIdx, closeBraceIdx + 1);
    const snippet = lines.slice(startLine - 1, Math.min(endLine, startLine + 24)).join('\n');

    typeScopes.push({ name: typeName, kind, startIdx: openBraceIdx, endIdx: closeBraceIdx });
    symbols.push({
      symbol_name: typeName,
      symbol_type: symType,
      signature,
      start_line: startLine,
      end_line: endLine,
      symbol_hash: sha256(fullBody),
      snippet
    });
  }

  // Record cross-file import edges from declared top-level types
  const topLevelTypes = typeScopes.filter(
    (outer) => !typeScopes.some((other) => other !== outer && outer.startIdx > other.startIdx && outer.endIdx < other.endIdx)
  );
  for (const t of topLevelTypes) {
    for (const impSym of importedSymbols) {
      addEdge(t.name, impSym, 'imports');
    }
  }

  function resolveEnclosingJavaType(idx) {
    let best = null;
    for (const scope of typeScopes) {
      if (idx > scope.startIdx && idx < scope.endIdx) {
        if (!best || (scope.endIdx - scope.startIdx) < (best.endIdx - best.startIdx)) {
          best = scope;
        }
      }
    }
    return best;
  }

  // 3. Java Concrete Methods & Constructors ({-bodied)
  const methodScopes = [];
  const pendingMethodCalls = [];
  const declaredMethodsByOwner = new Map();
  const methodRegex = /(?:^|\n)[ \t]*(?:@[a-zA-Z0-9_.]+(?:\([^)]*\))?\s+)*(?:(?:public|protected|private|static|final|synchronized|abstract|default|native|strictfp)\s+)+(?:<[^>]+>\s+)?(?:[a-zA-Z0-9_$<>[\],.? ]+\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\([^;{}]*?\)\s*(?:throws\s+[a-zA-Z0-9_.,\s$]+)?\{/g;
  for (const match of masked.matchAll(methodRegex)) {
    const methodName = match[1];
    if (JAVA_KEYWORDS.has(methodName)) continue;

    const declStartIdx = match.index + (match[0].startsWith('\n') ? 1 : 0);
    const openBraceIdx = match.index + match[0].length - 1;
    const closeBraceIdx = findMatchingBrace(masked, openBraceIdx);
    const startLine = offsetToLine(lineOffsets, declStartIdx);
    const endLine = offsetToLine(lineOffsets, closeBraceIdx);
    const owner = resolveEnclosingJavaType(declStartIdx);
    const qualifiedName = owner ? `${owner.name}.${methodName}` : methodName;
    const symKey = `${qualifiedName}:${startLine}`;
    if (seenSymbolKeys.has(symKey)) continue;
    seenSymbolKeys.add(symKey);

    if (owner) {
      let mSet = declaredMethodsByOwner.get(owner.name);
      if (!mSet) {
        mSet = new Set();
        declaredMethodsByOwner.set(owner.name, mSet);
      }
      mSet.add(methodName);
    }

    methodScopes.push({ startIdx: openBraceIdx, endIdx: closeBraceIdx });

    const signature = source.slice(declStartIdx, openBraceIdx).replace(/\s+/g, ' ').trim();
    const maskedSignature = masked.slice(declStartIdx, openBraceIdx);
    const fullBody = source.slice(declStartIdx, closeBraceIdx + 1);
    const maskedBody = masked.slice(openBraceIdx + 1, closeBraceIdx);
    const snippet = lines.slice(startLine - 1, Math.min(endLine, startLine + 24)).join('\n');

    symbols.push({
      symbol_name: qualifiedName,
      symbol_type: 'method',
      signature,
      start_line: startLine,
      end_line: endLine,
      symbol_hash: sha256(fullBody),
      snippet
    });

    pendingMethodCalls.push({
      owner,
      methodName,
      qualifiedName,
      maskedBody,
      shadowedScopes: collectJavaShadowedScopes(maskedSignature, maskedBody)
    });
  }

  for (const { owner, methodName, qualifiedName, maskedBody, shadowedScopes } of pendingMethodCalls) {
    const sameClassMethods = owner ? declaredMethodsByOwner.get(owner.name) : null;
    const callRegex = /(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(/g;
    for (const cMatch of maskedBody.matchAll(callRegex)) {
      const qualifier = cMatch[1] || '';
      const callee = cMatch[2];
      if (!callee) continue;
      const beforeQual = cMatch.index > 0 ? maskedBody[cMatch.index - 1] : '';
      const isSelfCall =
        callee === methodName &&
        ((!qualifier && beforeQual !== '.') ||
          qualifier === 'this' ||
          (owner && qualifier === owner.name && beforeQual !== '.'));
      if (isSelfCall) continue;

      let resolvedCallee = callee;
      let isDeclaredOwnerCall = false;
      const isImportedOwnerCall =
        !isJavaNameShadowedAt(shadowedScopes, qualifier, cMatch.index) &&
        importedOwners.has(qualifier);
      if (qualifier === 'this' && beforeQual !== '.' && owner && sameClassMethods && sameClassMethods.has(callee)) {
        resolvedCallee = `${owner.name}.${callee}`;
        isDeclaredOwnerCall = true;
      } else if (
        qualifier &&
        beforeQual !== '.' &&
        (declaredMethodsByOwner.get(qualifier)?.has(callee) || isImportedOwnerCall)
      ) {
        resolvedCallee = `${qualifier}.${callee}`;
        isDeclaredOwnerCall = true;
      } else if (!qualifier && beforeQual !== '.' && owner && sameClassMethods && sameClassMethods.has(callee)) {
        resolvedCallee = `${owner.name}.${callee}`;
        isDeclaredOwnerCall = true;
      }
      if (!isDeclaredOwnerCall && CALL_STOPWORDS.has(callee)) continue;
      addEdge(qualifiedName, resolvedCallee, 'calls');
      if (owner) {
        addEdge(owner.name, resolvedCallee, 'calls');
      }
    }
  }

  // 4. Java Interface / Abstract Method Signatures (;-terminated outside concrete method bodies)
  const ifaceMethodRegex = /(?:^|\n)[ \t]*(?:@[a-zA-Z0-9_.]+(?:\([^)]*\))?\s+)*(?:(?:public|protected|abstract)\s+)*(?:<[^>]+>\s+)?[a-zA-Z_$][a-zA-Z0-9_$<>[\],.?]*(?:\s*<[^>]+>)?(?:\[\])*\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\([^;{}]*?\)\s*(?:throws\s+[a-zA-Z0-9_.,\s$]+)?;/g;
  for (const match of masked.matchAll(ifaceMethodRegex)) {
    const methodName = match[1];
    if (JAVA_KEYWORDS.has(methodName)) continue;
    const declStartIdx = match.index + (match[0].startsWith('\n') ? 1 : 0);
    if (methodScopes.some((ms) => declStartIdx > ms.startIdx && declStartIdx < ms.endIdx)) continue;
    const owner = resolveEnclosingJavaType(declStartIdx);
    if (!owner) continue;

    const sigText = source.slice(declStartIdx, match.index + match[0].length).replace(/\s+/g, ' ').trim();
    if (/^(?:return|throw|new)\b/.test(sigText)) continue;
    if (owner.kind !== 'interface' && owner.kind !== '@interface' && !/\babstract\b/.test(sigText)) continue;

    const startLine = offsetToLine(lineOffsets, declStartIdx);
    const qualifiedName = `${owner.name}.${methodName}`;
    const symKey = `${qualifiedName}:${startLine}`;
    if (seenSymbolKeys.has(symKey)) continue;
    seenSymbolKeys.add(symKey);

    const cleanSig = sigText.replace(/;$/, '').trim();
    symbols.push({
      symbol_name: qualifiedName,
      symbol_type: 'method',
      signature: cleanSig,
      start_line: startLine,
      end_line: startLine,
      symbol_hash: sha256(sigText),
      snippet: cleanSig
    });
  }

  symbols.sort((a, b) => a.start_line - b.start_line);
  return { symbols, edges };
}

function escapeIdentifierForWordBoundary(ident) {
  return String(ident || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function hasWholeIdentifierInText(text, ident) {
  if (!text || !ident) return false;
  const escaped = escapeIdentifierForWordBoundary(ident);
  const re = new RegExp(`(?<![A-Za-z0-9_$])${escaped}(?![A-Za-z0-9_$])`);
  return re.test(text);
}

const RECEIVER_STOPWORDS = new Set([
  'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'try', 'catch', 'finally',
  'return', 'new', 'throw', 'throws', 'super', 'this', 'self', 'cls', 'true', 'false',
  'null', 'none', 'var', 'val', 'let', 'const', 'def', 'class', 'import', 'from'
]);

/**
 * Extract 1-hop local/field/parameter variable names typed as or constructed from `localSymbolName`
 * so `analyzeImportSymbolActivity` recognizes active cursor usage via `receiver.method(...)`.
 */
function extractBoundReceiverNames(maskedPrefix, localSymbolName, isPyLike, isJava) {
  if (!maskedPrefix || !localSymbolName || localSymbolName.length < 2) return [];
  const esc = escapeIdentifierForWordBoundary(localSymbolName);
  const receivers = new Set();
  let m;

  if (isPyLike) {
    const assignRe = new RegExp(`(?:\\bself\\.)?([A-Za-z_][A-Za-z0-9_]*)\\s*(?::[^=\\n]{1,64})?=\\s*(?:await\\s+)?${esc}\\s*\\(`, 'g');
    while ((m = assignRe.exec(maskedPrefix)) !== null) {
      const name = m[1];
      if (name && name.length >= 2 && !RECEIVER_STOPWORDS.has(name.toLowerCase())) {
        receivers.add(name);
      }
    }
    const annotRe = new RegExp(`\\b([A-Za-z_][A-Za-z0-9_]*)\\s*:\\s*(?:Optional\\[|List\\[|Sequence\\[)?${esc}\\b`, 'g');
    while ((m = annotRe.exec(maskedPrefix)) !== null) {
      const name = m[1];
      if (name && name.length >= 2 && !RECEIVER_STOPWORDS.has(name.toLowerCase())) {
        receivers.add(name);
      }
    }
  } else if (isJava) {
    const typedDeclRe = new RegExp(`\\b${esc}(?:\\s*<[^>\\n]{1,80}>)?(?:\\[\\])*\\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\\b`, 'g');
    while ((m = typedDeclRe.exec(maskedPrefix)) !== null) {
      const name = m[1];
      if (name && name.length >= 2 && !RECEIVER_STOPWORDS.has(name.toLowerCase())) {
        receivers.add(name);
      }
    }
    const newAssignRe = new RegExp(`(?:\\bthis\\.)?([a-zA-Z_$][a-zA-Z0-9_$]*)\\s*=\\s*new\\s+${esc}\\b`, 'g');
    while ((m = newAssignRe.exec(maskedPrefix)) !== null) {
      const name = m[1];
      if (name && name.length >= 2 && !RECEIVER_STOPWORDS.has(name.toLowerCase())) {
        receivers.add(name);
      }
    }
  } else {
    const jsNewRe = new RegExp(`(?:\\bthis\\.|\\b(?:const|let|var)\\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\\s*=\\s*(?:await\\s+)?(?:new\\s+)?${esc}\\s*\\(`, 'g');
    while ((m = jsNewRe.exec(maskedPrefix)) !== null) {
      const name = m[1];
      if (name && name.length >= 2 && !RECEIVER_STOPWORDS.has(name.toLowerCase())) {
        receivers.add(name);
      }
    }
  }

  return [...receivers];
}

/**
 * Parse structured import bindings (`{ localName, exportedName, moduleStem, targetPath, isStatic }`)
 * across Python, Java, JS/TS, Go, and Rust, and classify each imported binding against `codePrefix`
 * into `immediate_cursor`, `unused_staged`, or `earlier_only` (krusch-git v1.2.3 parity).
 *
 * @param {string} codePrefix
 * @param {string} [importStatement='']
 * @param {string} [filePath='']
 * @param {{ immediateLineWindow?: number }} [options={}]
 */
export function analyzeImportSymbolActivity(codePrefix, importStatement = '', filePath = '', options = {}) {
  const ext = path.extname(filePath || '').toLowerCase();
  const immediateLineWindow = Math.max(1, Number(options.immediateLineWindow ?? 5));
  const combinedImportsSource = String(importStatement || '').trim()
    ? String(importStatement)
    : String(codePrefix || '');

  const bindings = [];
  const seenBindingKey = new Set();
  const pushBinding = (localName, exportedName, moduleStem, targetPath, isStatic = false) => {
    const loc = String(localName || '').trim();
    const exp = String(exportedName || loc).trim();
    if (!loc || loc === '*' || !/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(loc)) return;
    const key = `${loc}::${exp}::${moduleStem || ''}`;
    if (seenBindingKey.has(key)) return;
    seenBindingKey.add(key);
    bindings.push({
      localName: loc,
      exportedName: exp,
      moduleStem: String(moduleStem || '').trim(),
      targetPath: String(targetPath || '').trim(),
      isStatic: Boolean(isStatic),
      receiverNames: [],
      matchedViaReceiver: false,
      status: 'unused_staged'
    });
  };

  if (ext === '.java') {
    const cleanImp = maskCodePreservingNewlines(combinedImportsSource, { maskStrings: false });
    const javaImpRe = /(?:^|\n)[ \t]*import\s+(static\s+)?([A-Za-z0-9_.*$]+)\s*;/g;
    for (const m of cleanImp.matchAll(javaImpRe)) {
      const isStatic = Boolean(m[1]);
      const fullPath = m[2].trim();
      if (fullPath.endsWith('.*')) continue;
      const segs = fullPath.split('.').filter(Boolean);
      if (segs.length === 0) continue;
      const leaf = segs[segs.length - 1];
      const ownerStem = isStatic && segs.length >= 2 ? segs[segs.length - 2] : leaf;
      pushBinding(leaf, leaf, ownerStem, fullPath, isStatic);
    }
  } else if (ext === '.py' || (!ext && /\b(?:from\s+\S+\s+import|def\s+\w+)/.test(`${combinedImportsSource}\n${codePrefix}`))) {
    const commentStripped = String(combinedImportsSource)
      .split(/\r?\n/)
      .map((l) => l.replace(/#.*$/, ''))
      .join('\n');
    const joined = commentStripped
      .replace(/\\\r?\n/g, ' ')
      .replace(/(from\s+[A-Za-z0-9_.]+\s+import\s*)\(\s*([\s\S]*?)\s*\)/g, (_all, prefix, inner) => `${prefix}(${inner.replace(/\r?\n/g, ' ')})`);
    for (const rawLine of joined.split(/\r?\n/)) {
      const cleaned = rawLine.trim();
      if (!cleaned) continue;

      const fromMatch = cleaned.match(/^from\s+([A-Za-z0-9_.]+)\s+import\s+\(?([^)]+)\)?$/);
      if (fromMatch) {
        const modPath = fromMatch[1];
        const modParts = modPath.replace(/^\.+/, '').split('.').filter(Boolean);
        const moduleStem = modParts.length > 0 ? modParts[modParts.length - 1] : '';
        for (const item of fromMatch[2].split(',')) {
          const trimmed = item.trim();
          if (!trimmed || trimmed === '*') continue;
          const asParts = trimmed.split(/\s+as\s+/i).map((s) => s.trim()).filter(Boolean);
          if (asParts.length >= 2) {
            pushBinding(asParts[1], asParts[0], moduleStem, modPath, false);
          } else if (asParts.length === 1) {
            pushBinding(asParts[0], asParts[0], moduleStem, modPath, false);
          }
        }
        continue;
      }

      const impMatch = cleaned.match(/^import\s+(.+)$/);
      if (impMatch) {
        for (const item of impMatch[1].split(',')) {
          const trimmed = item.trim();
          if (!trimmed) continue;
          const asParts = trimmed.split(/\s+as\s+/i).map((s) => s.trim()).filter(Boolean);
          const modPath = asParts[0] || '';
          const modSegments = modPath.split('.').filter(Boolean);
          const moduleStem = modSegments.length > 0 ? modSegments[modSegments.length - 1] : '';
          if (!moduleStem) continue;
          const localAlias = asParts.length >= 2 ? asParts[1] : modSegments[0];
          pushBinding(localAlias, moduleStem, moduleStem, modPath, false);
        }
      }
    }
  } else if (ext === '.rs') {
    const cleanRs = maskCodePreservingNewlines(combinedImportsSource, { maskStrings: false });
    const rsUseRe = /(?:^|\n)[ \t]*(?:pub\s+)?use\s+([A-Za-z0-9_:{}*,\s]+)\s*;/g;
    for (const m of cleanRs.matchAll(rsUseRe)) {
      const spec = m[1].trim();
      const braceMatch = spec.match(/^([A-Za-z0-9_:]+)::\{([^}]+)\}$/);
      if (braceMatch) {
        const basePath = braceMatch[1];
        const baseSegs = basePath.split('::').filter(Boolean);
        const modStem = baseSegs[baseSegs.length - 1] || '';
        for (const item of braceMatch[2].split(',')) {
          const t = item.trim();
          if (!t || t === 'self' || t === '*') continue;
          const asParts = t.split(/\s+as\s+/).map((s) => s.trim());
          pushBinding(asParts[1] || asParts[0], asParts[0], modStem, `${basePath}::${asParts[0]}`, false);
        }
      } else {
        const asParts = spec.split(/\s+as\s+/).map((s) => s.trim());
        const segs = (asParts[0] || '').split('::').filter(Boolean);
        const leaf = segs[segs.length - 1] || '';
        const modStem = segs.length >= 2 ? segs[segs.length - 2] : leaf;
        if (leaf && leaf !== '*') {
          pushBinding(asParts[1] || leaf, leaf, modStem, asParts[0], false);
        }
      }
    }
  } else if (ext === '.go') {
    const cleanGo = maskCodePreservingNewlines(combinedImportsSource, { maskStrings: false });
    const goImpRe = /(?:([A-Za-z_][A-Za-z0-9_]*)\s+)?"([^"\n]+)"/g;
    for (const m of cleanGo.matchAll(goImpRe)) {
      const alias = m[1] || '';
      const pkgPath = m[2].trim();
      const segs = pkgPath.split('/').filter(Boolean);
      const pkgStem = segs[segs.length - 1] || '';
      if (pkgStem && alias !== '_') {
        pushBinding(alias || pkgStem, pkgStem, pkgStem, pkgPath, false);
      }
    }
  } else {
    const cleanJs = maskCodePreservingNewlines(combinedImportsSource, { maskStrings: false });
    const esmRe = /(?:^|\n)[ \t]*import\s+(?:type\s+)?([\s\S]*?)\s+from\s+['"]([^'"]+)['"]/g;
    for (const m of cleanJs.matchAll(esmRe)) {
      const clause = m[1].trim();
      const modSpec = m[2].trim();
      const modStem = path.basename(modSpec, path.extname(modSpec));
      const namedMatch = clause.match(/\{([\s\S]*?)\}/);
      if (namedMatch) {
        for (const item of namedMatch[1].split(',')) {
          const cleaned = item.replace(/^type\s+/, '').trim();
          if (!cleaned) continue;
          const asParts = cleaned.split(/\s+as\s+/).map((s) => s.trim()).filter(Boolean);
          pushBinding(asParts[1] || asParts[0], asParts[0], modStem, modSpec, false);
        }
      }
      const beforeBrace = clause.replace(/\{[\s\S]*?\}/, '').replace(/,/g, '').trim();
      if (beforeBrace) {
        const nsMatch = beforeBrace.match(/^\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)$/);
        if (nsMatch) {
          pushBinding(nsMatch[1], modStem, modStem, modSpec, false);
        } else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(beforeBrace)) {
          pushBinding(beforeBrace, beforeBrace, modStem, modSpec, false);
        }
      }
    }
  }

  let sanitizedPrefix = String(codePrefix || '');
  const isPyLike = ext === '.py' || (!ext && /\bdef\s+\w+/.test(sanitizedPrefix));
  const isJava = ext === '.java';
  if (isPyLike) {
    sanitizedPrefix = sanitizedPrefix
      .replace(/"""[\s\S]*?"""/g, (m) => m.replace(/[^\n]/g, ' '))
      .replace(/'''[\s\S]*?'''/g, (m) => m.replace(/[^\n]/g, ' '));
  }
  const maskedPrefix = maskCodePreservingNewlines(sanitizedPrefix, {
    maskStrings: true,
    allowHashComment: isPyLike || ext === '.sh',
    filePath
  });

  const bodyLines = maskedPrefix
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !/^(?:import\s+|from\s+[A-Za-z0-9_.]+\s+import\s+|package\s+|use\s+)/.test(l));

  const fullBodyText = bodyLines.join('\n');
  const splitIdx = Math.max(0, bodyLines.length - immediateLineWindow);
  const earlierText = bodyLines.slice(0, splitIdx).join('\n');
  const immediateText = bodyLines.slice(splitIdx).join('\n');

  const immediateCursorBindings = [];
  const unusedStagedBindings = [];
  const earlierOnlyBindings = [];

  for (const b of bindings) {
    const directImmediate = hasWholeIdentifierInText(immediateText, b.localName);
    const directEarlier = hasWholeIdentifierInText(earlierText, b.localName);
    let viaReceiverImmediate = false;

    if (!directImmediate && directEarlier) {
      const receivers = extractBoundReceiverNames(fullBodyText, b.localName, isPyLike, isJava);
      b.receiverNames = receivers;
      for (const recv of receivers) {
        if (hasWholeIdentifierInText(immediateText, recv)) {
          viaReceiverImmediate = true;
          break;
        }
      }
    }

    if (directImmediate || viaReceiverImmediate) {
      b.status = 'immediate_cursor';
      b.matchedViaReceiver = viaReceiverImmediate && !directImmediate;
      immediateCursorBindings.push(b);
    } else if (!directEarlier) {
      b.status = 'unused_staged';
      unusedStagedBindings.push(b);
    } else {
      b.status = 'earlier_only';
      earlierOnlyBindings.push(b);
    }
  }

  const uniqueNames = (arr) => [...new Set(arr.flatMap((b) => [b.exportedName, b.localName]).filter(Boolean))];

  return {
    bindings,
    immediateCursorBindings,
    unusedStagedBindings,
    earlierOnlyBindings,
    immediateCursorSymbols: uniqueNames(immediateCursorBindings),
    unusedStagedSymbols: uniqueNames(unusedStagedBindings),
    earlierOnlySymbols: uniqueNames(earlierOnlyBindings),
    hasActiveCursorImport: immediateCursorBindings.length > 0,
    unusedImportRatio: bindings.length > 0 ? unusedStagedBindings.length / bindings.length : 0
  };
}

/**
 * Walk a repository directory and return relative file paths for supported code/doc files.
 * @param {string} rootDir
 * @returns {string[]}
 */
function walkIndexableFiles(rootDir) {
  const results = [];

  function walk(currentDir) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      if (entry.name.startsWith('.') && entry.name !== '.agent') continue;
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (CODE_EXTENSIONS.has(ext)) {
          const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
          results.push(relPath);
        }
      }
    }
  }

  walk(rootDir);
  return results.sort();
}

function escapeLikePattern(val) {
  return String(val ?? '').replace(/[\\%_]/g, '\\$&');
}

/**
 * Attempt to read HEAD commit hash from .git directory without spawning a subprocess.
 * Validates symlink/path containment inside .git/ and hex SHA format.
 * @param {string} repoRoot
 * @returns {string}
 */
function readGitHeadCommit(repoRoot) {
  try {
    const gitDir = path.resolve(repoRoot, '.git');
    if (!fs.existsSync(gitDir) || !fs.statSync(gitDir).isDirectory()) return 'working-tree';
    const realGitDir = fs.realpathSync(gitDir);
    const headFile = path.join(realGitDir, 'HEAD');
    if (!fs.existsSync(headFile)) return 'working-tree';
    const realHeadFile = fs.realpathSync(headFile);
    if (!realHeadFile.startsWith(realGitDir + path.sep)) return 'working-tree';

    const headContent = fs.readFileSync(realHeadFile, 'utf8').trim();
    if (headContent.startsWith('ref:')) {
      const refRel = headContent.slice(4).trim();
      if (!refRel || path.isAbsolute(refRel) || refRel.includes('\\') || refRel.split('/').includes('..')) {
        return 'working-tree';
      }
      const refFile = path.resolve(realGitDir, refRel);
      if (!refFile.startsWith(realGitDir + path.sep)) return 'working-tree';
      if (!fs.existsSync(refFile)) return 'working-tree';
      const realRefFile = fs.realpathSync(refFile);
      if (!realRefFile.startsWith(realGitDir + path.sep)) return 'working-tree';
      const sha = fs.readFileSync(realRefFile, 'utf8').trim();
      return /^[0-9a-f]{7,40}$/i.test(sha) ? sha : 'working-tree';
    }
    return /^[0-9a-f]{7,40}$/i.test(headContent) ? headContent : 'working-tree';
  } catch {
    return 'working-tree';
  }
}

/**
 * Create a Tier 2A Git & AST Engine instance.
 * @param {object} options
 * @param {import('node:sqlite').DatabaseSync} options.db
 * @param {string} [options.workspaceRoot]
 */
export function createGitEngine({ db, workspaceRoot = process.cwd() }) {
  const root = path.resolve(workspaceRoot);
  const defaultRepoName = path.basename(root) || 'workspace';

  const upsertRepoStmt = db.prepare(`
    INSERT INTO git_repositories (name, root_path, head_commit, indexed_at)
    VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(name) DO UPDATE SET
      root_path = excluded.root_path,
      head_commit = excluded.head_commit,
      indexed_at = datetime('now')
  `);

  const deleteFileSymbolsStmt = db.prepare(`
    DELETE FROM git_symbols WHERE repo_name = ? AND file_path = ?
  `);

  const deleteFileEdgesStmt = db.prepare(`
    DELETE FROM git_edges WHERE repo_name = ? AND from_file = ?
  `);

  const insertSymbolStmt = db.prepare(`
    INSERT OR REPLACE INTO git_symbols (
      repo_name,
      file_path,
      symbol_name,
      symbol_type,
      signature,
      start_line,
      end_line,
      symbol_hash,
      snippet
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertEdgeStmt = db.prepare(`
    INSERT INTO git_edges (
      repo_name,
      from_file,
      from_symbol,
      to_symbol,
      edge_type
    ) VALUES (?, ?, ?, ?, ?)
  `);

  /**
   * Index a repository into git_repositories, git_symbols, and git_edges.
   * Enforces INV-GIT-01 and INV-GIT-02.
   * @param {object|string} [options]
   */
  function indexRepo(options = {}) {
    const rawPath = typeof options === 'string'
      ? options
      : (options?.repoPath || options?.path || root);
    const repoRoot = path.resolve(rawPath);
    const explicitRepoName = (typeof options === 'object' && options?.repoName)
      ? String(options.repoName).trim()
      : '';

    if (!fs.existsSync(repoRoot) || !fs.statSync(repoRoot).isDirectory()) {
      return okEnvelope(
        'krusch_git_index_repo',
        `Repository directory not found: ${repoRoot}`,
        { error: 'directory_not_found', repo_path: repoRoot },
        false
      );
    }

    let realRepoRoot = repoRoot;
    try {
      realRepoRoot = fs.realpathSync(repoRoot);
    } catch {
      realRepoRoot = repoRoot;
    }

    const sameRoot = (existingRoot) => {
      if (!existingRoot) return false;
      const resA = path.resolve(existingRoot);
      if (resA === repoRoot || resA === realRepoRoot) return true;
      try {
        return fs.realpathSync(resA) === realRepoRoot;
      } catch {
        return false;
      }
    };

    const baseRepoName = explicitRepoName || path.basename(repoRoot) || defaultRepoName;
    let repoName = baseRepoName;
    if (explicitRepoName) {
      const existing = db.prepare('SELECT name, root_path FROM git_repositories WHERE name = ?').get(explicitRepoName);
      if (existing && !sameRoot(existing.root_path)) {
        return okEnvelope(
          'krusch_git_index_repo',
          `Repository name collision: "${explicitRepoName}" is already registered for a different root path.`,
          {
            error: 'repo_name_collision',
            repo: explicitRepoName,
            existing_root: existing.root_path,
            repo_path: repoRoot
          },
          false
        );
      }
    }

    const selectRepoByNameStmt = db.prepare('SELECT name, root_path FROM git_repositories WHERE name = ?');
    const resolveUniqueRepoName = () => {
      if (explicitRepoName) {
        const existing = selectRepoByNameStmt.get(explicitRepoName);
        if (existing && !sameRoot(existing.root_path)) {
          return { collision: existing.root_path, name: null };
        }
        return { collision: null, name: explicitRepoName };
      }
      const existingBase = selectRepoByNameStmt.get(baseRepoName);
      if (!existingBase || sameRoot(existingBase.root_path)) {
        return { collision: null, name: baseRepoName };
      }
      const fullHash = sha256(realRepoRoot);
      for (const prefixLen of [8, 12, 16, 24, 32, 64]) {
        const candidate = `${baseRepoName}-${fullHash.slice(0, prefixLen)}`;
        const existing = selectRepoByNameStmt.get(candidate);
        if (!existing || sameRoot(existing.root_path)) {
          return { collision: null, name: candidate };
        }
      }
      for (let suffix = 2; suffix <= 1000; suffix += 1) {
        const candidate = `${baseRepoName}-${fullHash.slice(0, 12)}-${suffix}`;
        const existing = selectRepoByNameStmt.get(candidate);
        if (!existing || sameRoot(existing.root_path)) {
          return { collision: null, name: candidate };
        }
      }
      return { collision: 'exhausted', name: null };
    };

    const headCommit = readGitHeadCommit(repoRoot);
    const relFiles = walkIndexableFiles(repoRoot);
    const relFileSet = new Set(relFiles);
    let symbolsIndexed = 0;
    let edgesIndexed = 0;

    // Pre-read and parse files outside transaction before committing atomically
    const parsedFiles = [];
    for (const relFile of relFiles) {
      const absFile = path.join(repoRoot, relFile);
      let content = '';
      try {
        content = fs.readFileSync(absFile, 'utf8');
      } catch {
        continue;
      }
      const ext = path.extname(relFile).toLowerCase();
      let parsed;
      if (ext === '.py') {
        parsed = parsePythonSymbols(content);
      } else if (ext === '.java') {
        parsed = parseJavaSymbols(content);
      } else if (ext === '.md') {
        parsed = parseMarkdownSymbols(content);
      } else {
        parsed = parseJsTsSymbols(content, relFile);
      }
      parsedFiles.push({ relFile, parsed });
    }

    db.exec('BEGIN IMMEDIATE');
    try {
      const resolvedRepo = resolveUniqueRepoName();
      if (resolvedRepo.collision) {
        db.exec('ROLLBACK');
        return okEnvelope(
          'krusch_git_index_repo',
          `Repository name collision: "${baseRepoName}" is already registered for a different root path.`,
          {
            error: 'repo_name_collision',
            repo: baseRepoName,
            existing_root: resolvedRepo.collision,
            repo_path: repoRoot
          },
          false
        );
      }
      repoName = resolvedRepo.name;
      upsertRepoStmt.run(repoName, repoRoot, headCommit);

      // Remove symbols and edges belonging to files deleted since last index
      const staleSymFiles = db
        .prepare('SELECT DISTINCT file_path FROM git_symbols WHERE repo_name = ?')
        .all(repoName);
      for (const row of staleSymFiles) {
        if (!relFileSet.has(row.file_path)) {
          deleteFileSymbolsStmt.run(repoName, row.file_path);
        }
      }
      const staleEdgeFiles = db
        .prepare('SELECT DISTINCT from_file FROM git_edges WHERE repo_name = ?')
        .all(repoName);
      for (const row of staleEdgeFiles) {
        if (!relFileSet.has(row.from_file)) {
          deleteFileEdgesStmt.run(repoName, row.from_file);
        }
      }

      for (const { relFile, parsed } of parsedFiles) {
        // INV-GIT-02: Delete stale rows for (repo_name, file_path) before inserting
        deleteFileSymbolsStmt.run(repoName, relFile);
        deleteFileEdgesStmt.run(repoName, relFile);

        for (const sym of parsed.symbols) {
          insertSymbolStmt.run(
            repoName,
            relFile,
            sym.symbol_name,
            sym.symbol_type,
            sym.signature,
            sym.start_line,
            sym.end_line,
            sym.symbol_hash,
            sym.snippet
          );
          symbolsIndexed += 1;
        }

        for (const edge of parsed.edges) {
          insertEdgeStmt.run(
            repoName,
            relFile,
            edge.from_symbol,
            edge.to_symbol,
            edge.edge_type
          );
          edgesIndexed += 1;
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {}
      throw err;
    }

    return okEnvelope(
      'krusch_git_index_repo',
      `Indexed ${relFiles.length} file(s), ${symbolsIndexed} symbol(s), and ${edgesIndexed} call edge(s) in ${repoName}.`,
      {
        repo: repoName,
        root_path: repoRoot,
        head_commit: headCommit,
        files_indexed: relFiles.length,
        symbols_indexed: symbolsIndexed,
        edges_indexed: edgesIndexed
      },
      true
    );
  }

  /**
   * Automatically index workspaceRoot if git_repositories is empty.
   */
  function ensureIndexed() {
    const row = db.prepare('SELECT COUNT(*) AS cnt FROM git_repositories').get();
    if (!row || Number(row.cnt) === 0) {
      indexRepo({ repoPath: root, repoName: defaultRepoName });
    }
  }

  /**
   * Resolve a repository record by name or fallback to the default workspace repository.
   * @param {string} [repo]
   * @returns {{ name: string, root_path: string, head_commit: string }}
   */
  function resolveRepoRecord(repo) {
    ensureIndexed();
    const requested = repo !== undefined && repo !== null ? String(repo).trim() : '';
    if (requested && requested !== '*') {
      const exact = db.prepare('SELECT * FROM git_repositories WHERE name = ?').get(requested);
      if (exact) return exact;
      if (requested !== 'default') {
        return null;
      }
    }
    const first = db.prepare('SELECT * FROM git_repositories ORDER BY id ASC LIMIT 1').get();
    return first || { name: defaultRepoName, root_path: root, head_commit: 'working-tree' };
  }

  /**
   * List all indexed Git repositories and symbol statistics.
   */
  function listRepos() {
    ensureIndexed();
    const repos = db.prepare(`
      SELECT
        r.name,
        r.root_path,
        r.head_commit,
        r.indexed_at,
        COUNT(s.id) AS symbol_count
      FROM git_repositories r
      LEFT JOIN git_symbols s ON s.repo_name = r.name
      GROUP BY r.name, r.root_path, r.head_commit, r.indexed_at
      ORDER BY r.name ASC
    `).all().map((r) => ({
      name: r.name,
      root_path: r.root_path,
      head_commit: r.head_commit,
      indexed_at: r.indexed_at,
      symbol_count: Number(r.symbol_count)
    }));

    return okEnvelope(
      'krusch_git_list_repos',
      `Found ${repos.length} indexed repository(ies).`,
      { repos },
      true
    );
  }

  /**
   * Read directory tree entries within an indexed repository.
   * @param {object} [params]
   * @param {string} [params.repo]
   * @param {string} [params.path='']
   */
  function isContainedInRepoRoot(targetAbs, repoRoot) {
    const resolvedRoot = path.resolve(repoRoot);
    if (targetAbs !== resolvedRoot && !targetAbs.startsWith(resolvedRoot + path.sep)) {
      return false;
    }
    if (!fs.existsSync(resolvedRoot)) {
      return true;
    }
    const realRoot = fs.realpathSync(resolvedRoot);
    const rel = path.relative(resolvedRoot, targetAbs);
    const segments = rel.split(path.sep).filter(Boolean);
    let cur = resolvedRoot;
    for (const seg of segments) {
      cur = path.join(cur, seg);
      let st;
      try {
        st = fs.lstatSync(cur);
      } catch (err) {
        if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') break;
        return false;
      }
      if (st.isSymbolicLink()) {
        try {
          const realTarget = fs.realpathSync(cur);
          if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
            return false;
          }
        } catch {
          return false;
        }
      }
    }
    if (fs.existsSync(targetAbs)) {
      try {
        const realLeaf = fs.realpathSync(targetAbs);
        if (realLeaf !== realRoot && !realLeaf.startsWith(realRoot + path.sep)) {
          return false;
        }
      } catch {
        return false;
      }
    }
    return true;
  }

  function readTree({ repo, path: relPath = '' } = {}) {
    const repoRecord = resolveRepoRecord(repo);
    if (!repoRecord) {
      return okEnvelope(
        'krusch_git_read_tree',
        `Repository not found: ${repo}`,
        { repo: String(repo), error: 'repo_not_found', entries: [] },
        false
      );
    }
    const cleanRel = String(relPath ?? '').replace(/^\/+/, '');
    const targetDir = path.resolve(repoRecord.root_path, cleanRel);

    if (!isContainedInRepoRoot(targetDir, repoRecord.root_path)) {
      return okEnvelope(
        'krusch_git_read_tree',
        'Path traversal outside repository root is not permitted.',
        { error: 'path_traversal_denied' },
        false
      );
    }

    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      return okEnvelope(
        'krusch_git_read_tree',
        `Directory not found: ${cleanRel || '.'}`,
        { repo: repoRecord.name, path: cleanRel, error: 'not_found' },
        false
      );
    }

    const dirEntries = [];
    for (const entry of fs.readdirSync(targetDir, { withFileTypes: true })) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const entryAbs = path.join(targetDir, entry.name);
      const entryRel = path.relative(repoRecord.root_path, entryAbs).replace(/\\/g, '/');
      let lstat;
      try {
        lstat = fs.lstatSync(entryAbs);
      } catch {
        continue;
      }
      if (lstat.isSymbolicLink()) {
        if (!isContainedInRepoRoot(entryAbs, repoRecord.root_path)) {
          continue;
        }
        let targetStat;
        try {
          targetStat = fs.statSync(entryAbs);
        } catch {
          // Broken symlink
          continue;
        }
        const isDir = targetStat.isDirectory();
        dirEntries.push({
          name: entry.name,
          path: entryRel,
          type: isDir ? 'directory' : 'file',
          size: isDir ? 0 : targetStat.size
        });
        continue;
      }
      const isDir = lstat.isDirectory();
      dirEntries.push({
        name: entry.name,
        path: entryRel,
        type: isDir ? 'directory' : 'file',
        size: isDir ? 0 : lstat.size
      });
    }
    dirEntries.sort((a, b) => {
      if (a.type !== b.type) return a.type === 'directory' ? -1 : 1;
      return a.name.localeCompare(b.name);
    });

    return okEnvelope(
      'krusch_git_read_tree',
      `Listed ${dirEntries.length} entry(ies) in ${repoRecord.name}:${cleanRel || '.'}.`,
      {
        repo: repoRecord.name,
        path: cleanRel,
        entries: dirEntries
      },
      true
    );
  }

  /**
   * Read file blob contents with optional 1-indexed line slicing.
   * @param {object} [params]
   * @param {string} [params.repo]
   * @param {string} params.path
   * @param {number} [params.start_line]
   * @param {number} [params.end_line]
   */
  function readBlob({ repo, path: relPath, start_line, end_line } = {}) {
    const repoRecord = resolveRepoRecord(repo);
    if (!repoRecord) {
      return okEnvelope(
        'krusch_git_read_blob',
        `Repository not found: ${repo}`,
        { repo: String(repo), error: 'repo_not_found' },
        false
      );
    }
    const rawRel = String(relPath ?? '').trim();
    if (!rawRel) {
      return okEnvelope(
        'krusch_git_read_blob',
        'File path is required.',
        { error: 'path_required' },
        false
      );
    }

    const targetFile = path.isAbsolute(rawRel)
      ? path.resolve(rawRel)
      : path.resolve(repoRecord.root_path, rawRel);

    if (!isContainedInRepoRoot(targetFile, repoRecord.root_path)) {
      return okEnvelope(
        'krusch_git_read_blob',
        'Path traversal outside repository root is not permitted.',
        { error: 'path_traversal_denied' },
        false
      );
    }

    if (!fs.existsSync(targetFile) || !fs.statSync(targetFile).isFile()) {
      return okEnvelope(
        'krusch_git_read_blob',
        `File not found: ${rawRel}`,
        { repo: repoRecord.name, path: rawRel, error: 'not_found' },
        false
      );
    }

    const fullContent = fs.readFileSync(targetFile, 'utf8');
    const lines = fullContent.split(/\r?\n/);
    const startLine = Number.isInteger(Number(start_line)) && Number(start_line) >= 1
      ? Number(start_line)
      : 1;
    const endLine = Number.isInteger(Number(end_line)) && Number(end_line) >= startLine
      ? Math.min(lines.length, Number(end_line))
      : lines.length;

    const content = lines.slice(startLine - 1, endLine).join('\n');
    const normalizedRel = path.relative(repoRecord.root_path, targetFile).replace(/\\/g, '/');

    return okEnvelope(
      'krusch_git_read_blob',
      `Read ${normalizedRel} (L${startLine}-L${endLine} of ${lines.length}).`,
      {
        repo: repoRecord.name,
        path: normalizedRel,
        start_line: startLine,
        end_line: endLine,
        total_lines: lines.length,
        content
      },
      true
    );
  }

  /**
   * Search AST symbols across a repository by name, signature, or symbol type.
   * @param {object} [params]
   * @param {string} [params.repo]
   * @param {string} [params.query='']
   * @param {string} [params.symbol_type]
   */
  function searchSymbols({ repo, query = '', symbol_type } = {}) {
    const repoRecord = resolveRepoRecord(repo);
    if (!repoRecord) {
      return okEnvelope(
        'krusch_git_search_symbols',
        `Repository not found: ${repo}`,
        { repo: String(repo), query: String(query ?? '').trim(), error: 'repo_not_found', symbols: [] },
        false
      );
    }
    const trimmedQuery = String(query ?? '').trim();
    const likePattern = !trimmedQuery || trimmedQuery === '*' ? '%' : `%${escapeLikePattern(trimmedQuery)}%`;

    let rows;
    if (symbol_type) {
      rows = db.prepare(`
        SELECT
          repo_name,
          file_path,
          symbol_name,
          symbol_type,
          signature,
          start_line,
          end_line,
          symbol_hash,
          snippet
        FROM git_symbols
        WHERE repo_name = ?
          AND symbol_type = ?
          AND (symbol_name LIKE ? ESCAPE '\\' OR signature LIKE ? ESCAPE '\\')
        ORDER BY file_path ASC, start_line ASC
        LIMIT 100
      `).all(repoRecord.name, String(symbol_type), likePattern, likePattern);
    } else {
      rows = db.prepare(`
        SELECT
          repo_name,
          file_path,
          symbol_name,
          symbol_type,
          signature,
          start_line,
          end_line,
          symbol_hash,
          snippet
        FROM git_symbols
        WHERE repo_name = ?
          AND (symbol_name LIKE ? ESCAPE '\\' OR signature LIKE ? ESCAPE '\\')
        ORDER BY file_path ASC, start_line ASC
        LIMIT 100
      `).all(repoRecord.name, likePattern, likePattern);
    }

    return okEnvelope(
      'krusch_git_search_symbols',
      `Found ${rows.length} symbol(s) matching "${trimmedQuery || '*'}" in ${repoRecord.name}.`,
      {
        repo: repoRecord.name,
        query: trimmedQuery,
        symbols: rows
      },
      true
    );
  }

  /**
   * List all symbols declared in a specific file.
   * @param {object} [params]
   * @param {string} [params.repo]
   * @param {string} params.file_path
   */
  function fileSymbols({ repo, file_path, path: altPath } = {}) {
    const repoRecord = resolveRepoRecord(repo);
    if (!repoRecord) {
      return okEnvelope(
        'krusch_git_file_symbols',
        `Repository not found: ${repo}`,
        { repo: String(repo), error: 'repo_not_found', symbols: [] },
        false
      );
    }
    const rawFile = String(file_path || altPath || '').trim();
    if (!rawFile) {
      return okEnvelope(
        'krusch_git_file_symbols',
        'file_path is required.',
        { error: 'file_path_required', symbols: [] },
        false
      );
    }

    const absCandidate = path.isAbsolute(rawFile)
      ? path.resolve(rawFile)
      : path.resolve(repoRecord.root_path, rawFile);
    if (!isContainedInRepoRoot(absCandidate, repoRecord.root_path)) {
      return okEnvelope(
        'krusch_git_file_symbols',
        'Path traversal outside repository root is not permitted.',
        { error: 'path_traversal_denied', symbols: [] },
        false
      );
    }
    const normalizedFile = path.relative(repoRecord.root_path, absCandidate).replace(/\\/g, '/');
    if (fs.existsSync(absCandidate) && fs.statSync(absCandidate).isFile()) {
      const existingCount = db.prepare(`
        SELECT COUNT(*) AS cnt FROM git_symbols WHERE repo_name = ? AND file_path = ?
      `).get(repoRecord.name, normalizedFile);
      if (!existingCount || Number(existingCount.cnt) === 0) {
        indexRepo({ repoPath: repoRecord.root_path, repoName: repoRecord.name });
      }
    }

    const rows = db.prepare(`
      SELECT
        repo_name,
        file_path,
        symbol_name,
        symbol_type,
        signature,
        start_line,
        end_line,
        symbol_hash,
        snippet
      FROM git_symbols
      WHERE repo_name = ? AND file_path = ?
      ORDER BY start_line ASC
    `).all(repoRecord.name, normalizedFile);

    return okEnvelope(
      'krusch_git_file_symbols',
      `Found ${rows.length} symbol(s) in ${normalizedFile}.`,
      {
        repo: repoRecord.name,
        file_path: normalizedFile,
        symbols: rows
      },
      true
    );
  }

  /**
   * Trace inbound callers and outbound callees for a target symbol before changing signatures.
   * @param {object} [params]
   * @param {string} [params.repo]
   * @param {string} params.symbol
   */
  function dependencyGraph({ repo, symbol } = {}) {
    const repoRecord = resolveRepoRecord(repo);
    if (!repoRecord) {
      return okEnvelope(
        'krusch_git_dependency_graph',
        `Repository not found: ${repo}`,
        { repo: String(repo), error: 'repo_not_found', definitions: [], inbound: [], outbound: [] },
        false
      );
    }
    const symbolName = String(symbol ?? '').trim();
    if (!symbolName) {
      return okEnvelope(
        'krusch_git_dependency_graph',
        'symbol is required.',
        { error: 'symbol_required' },
        false
      );
    }

    const definitions = db.prepare(`
      SELECT
        repo_name,
        file_path,
        symbol_name,
        symbol_type,
        signature,
        start_line,
        end_line,
        symbol_hash
      FROM git_symbols
      WHERE repo_name = ? AND symbol_name = ?
      ORDER BY file_path ASC, start_line ASC
    `).all(repoRecord.name, symbolName);

    const inbound = db.prepare(`
      SELECT
        repo_name,
        from_file,
        from_symbol,
        to_symbol,
        edge_type
      FROM git_edges
      WHERE repo_name = ? AND to_symbol = ?
      ORDER BY from_file ASC, from_symbol ASC
    `).all(repoRecord.name, symbolName);

    const outbound = db.prepare(`
      SELECT
        repo_name,
        from_file,
        from_symbol,
        to_symbol,
        edge_type
      FROM git_edges
      WHERE repo_name = ? AND from_symbol = ?
      ORDER BY to_symbol ASC
    `).all(repoRecord.name, symbolName);

    return okEnvelope(
      'krusch_git_dependency_graph',
      `Symbol "${symbolName}" has ${definitions.length} definition(s), ${inbound.length} inbound caller(s), and ${outbound.length} outbound callee(s).`,
      {
        repo: repoRecord.name,
        symbol: symbolName,
        definitions,
        inbound,
        outbound,
        inbound_callers: inbound,
        outbound_callees: outbound
      },
      true
    );
  }

  /**
   * Hybrid lexical/BM25-weighted code search across indexed symbols and snippets,
   * with Porter FTS5, sub-token/stemmed matching, gated 2-hop call-graph bridging,
   * lazy Top-K snippet hydration, token budgeting, and unattested identifier telemetry.
   * @param {object} [params]
   * @param {string} [params.repo]
   * @param {string} [params.query='']
   * @param {number} [params.limit=10]
   * @param {number} [params.limit_tokens]
   */
  function semanticSearch({ repo, query = '', limit = 10, limit_tokens } = {}) {
    const repoRecord = resolveRepoRecord(repo);
    if (!repoRecord) {
      return okEnvelope(
        'krusch_git_semantic_search',
        `Repository not found: ${repo}`,
        {
          repo: String(repo),
          query: String(query ?? '').trim(),
          error: 'repo_not_found',
          results: [],
          unattested_query_identifiers: [],
          tokens_used: 0
        },
        false
      );
    }
    const trimmedQuery = String(query ?? '').trim();
    const maxResults = Number.isFinite(Number(limit)) && Number(limit) > 0
      ? Math.max(1, Math.min(50, Math.floor(Number(limit))))
      : 10;
    const hasTokenLimit = Number.isFinite(Number(limit_tokens)) && Number(limit_tokens) > 0;
    const tokenBudget = hasTokenLimit ? Math.max(1, Math.floor(Number(limit_tokens))) : null;

    // INV-STACK-07: Metadata-only candidate scan (do NOT select snippet for full table)
    const allSymbols = db.prepare(`
      SELECT
        id,
        repo_name,
        file_path,
        symbol_name,
        symbol_type,
        signature,
        start_line,
        end_line,
        symbol_hash
      FROM git_symbols
      WHERE repo_name = ?
    `).all(repoRecord.name);

    const symbolById = new Map(allSymbols.map((s) => [Number(s.id), s]));

    /**
     * Lazily hydrate `snippet` ONLY for winning rows and enforce optional `limit_tokens`.
     * @param {Array<object>} winningRows
     * @returns {{ results: Array<object>, tokens_used: number }}
     */
    function hydrateAndBudgetWinners(winningRows) {
      const selectSnippetStmt = db.prepare('SELECT snippet FROM git_symbols WHERE id = ?');
      const results = [];
      let tokensUsed = 0;

      for (const row of winningRows) {
        const rawSnippet = selectSnippetStmt.get(row.id)?.snippet || '';
        const candidate = formatSymbolResultRow(row, rawSnippet);
        const candidateTokens = estimateSymbolRowTokens(candidate);

        if (!hasTokenLimit) {
          results.push(candidate);
          tokensUsed += candidateTokens;
          continue;
        }

        if (tokensUsed + candidateTokens <= tokenBudget) {
          results.push(candidate);
          tokensUsed += candidateTokens;
          continue;
        }

        const remainingTokens = tokenBudget - tokensUsed;
        const header = `${candidate.file_path || ''}:${candidate.symbol_name || ''} ${candidate.signature || ''}`;
        const prefixLen = header.length + 1;
        const maxSnippetChars = Math.max(0, remainingTokens * 4 - prefixLen);

        if (results.length === 0) {
          const truncatedSnippet = maxSnippetChars === 0
            ? ''
            : rawSnippet.length <= maxSnippetChars
              ? rawSnippet
              : maxSnippetChars > 3
                ? `${rawSnippet.slice(0, maxSnippetChars - 3).trimEnd()}...`
                : rawSnippet.slice(0, maxSnippetChars);
          const firstBounded = formatSymbolResultRow(row, truncatedSnippet);
          const actualFirstTokens = estimateSymbolRowTokens(firstBounded);
          if (actualFirstTokens <= tokenBudget) {
            results.push(firstBounded);
            tokensUsed += actualFirstTokens;
          }
          break;
        }

        if (maxSnippetChars >= 32 && rawSnippet.length > 0) {
          const truncatedSnippet = rawSnippet.length <= maxSnippetChars
            ? rawSnippet
            : `${rawSnippet.slice(0, maxSnippetChars - 3).trimEnd()}...`;
          const bounded = formatSymbolResultRow(row, truncatedSnippet);
          const boundedTokens = estimateSymbolRowTokens(bounded);
          if (tokensUsed + boundedTokens <= tokenBudget) {
            results.push(bounded);
            tokensUsed += boundedTokens;
          }
        }
        break;
      }

      return { results, tokens_used: tokensUsed };
    }

    if (!trimmedQuery || trimmedQuery === '*') {
      const wildcardRows = allSymbols
        .map((row) => ({ ...row, score: 1.0 }))
        .sort((a, b) => a.file_path.localeCompare(b.file_path) || a.start_line - b.start_line)
        .slice(0, maxResults);

      const { results, tokens_used } = hydrateAndBudgetWinners(wildcardRows);
      return okEnvelope(
        'krusch_git_semantic_search',
        `Semantic search for "${trimmedQuery}" returned ${results.length} result(s).`,
        {
          repo: repoRecord.name,
          query: trimmedQuery,
          results,
          unattested_query_identifiers: [],
          tokens_used
        },
        true
      );
    }

    // INV-STACK-07: Query external-content Porter FTS5 virtual table
    const ftsMap = new Map();
    let ftsAvailable = true;
    const ftsQuery = buildFts5MatchQuery(trimmedQuery);
    if (ftsQuery && typeof ftsQuery === 'string' && ftsQuery.trim().length > 0) {
      try {
        const ftsRows = db.prepare(`
          SELECT rowid, bm25(git_symbols_fts, 10.0, 5.0, 4.0, 2.0) AS rank
          FROM git_symbols_fts
          WHERE git_symbols_fts MATCH ?
          ORDER BY rank ASC
        `).all(ftsQuery);
        for (let idx = 0; idx < ftsRows.length; idx += 1) {
          const ftsRow = ftsRows[idx];
          const id = Number(ftsRow.rowid);
          if (symbolById.has(id) && !ftsMap.has(id)) {
            const absRank = Math.abs(Number(ftsRow.rank) || 0);
            const normRank = absRank > 0
              ? 0.7 * (absRank / (1 + absRank)) + 0.3 * (1 / (1 + idx))
              : 1 / (1 + idx);
            const boost = 4 + 6 * normRank;
            ftsMap.set(id, boost);
          }
        }
      } catch {
        ftsAvailable = false;
      }
    }

    const allRawTerms = [...new Set(trimmedQuery.toLowerCase().split(/[^a-z0-9_$]+/).filter(Boolean))];
    const nonStopRawTerms = allRawTerms.filter((t) => !isQueryStopword(t));
    const rawTerms = nonStopRawTerms.length > 0 ? nonStopRawTerms : allRawTerms;

    const subTerms = collectSubtokens(trimmedQuery);
    const effectiveSubTerms = subTerms.length > 0
      ? subTerms
      : rawTerms.filter((t) => t.length >= 2);
    const filteredDistinctive = effectiveSubTerms.filter((t) => !isQueryStopword(t));
    const distinctiveTokens = filteredDistinctive.length > 0 ? filteredDistinctive : effectiveSubTerms;
    const distinctiveTokenStems = distinctiveTokens.map((tok) => ({
      tok,
      stems: expandTokenStems(tok)
    }));

    const symbolMetaCache = new Map();
    function getSymbolMeta(row) {
      const id = Number(row.id);
      let cached = symbolMetaCache.get(id);
      if (cached) return cached;
      const nameLower = row.symbol_name.toLowerCase();
      const sigLower = (row.signature || '').toLowerCase();
      const pathLower = row.file_path.toLowerCase();
      const nameStems = buildStemSet(row.symbol_name);
      const sigStems = buildStemSet(row.signature || '');
      const pathStems = buildStemSet(row.file_path);
      const allStems = new Set([...nameStems, ...sigStems, ...pathStems]);
      const collapsedJoined = `${nameLower.replace(/[^a-z0-9]/g, '')} ${pathLower.replace(/[^a-z0-9]/g, '')}`;
      cached = {
        nameLower,
        sigLower,
        pathLower,
        nameStems,
        sigStems,
        pathStems,
        allStems,
        collapsedJoined
      };
      symbolMetaCache.set(id, cached);
      return cached;
    }

    const scored = [];
    for (const row of allSymbols) {
      const meta = getSymbolMeta(row);
      let score = 0;

      for (const term of rawTerms) {
        if (meta.nameLower === term) {
          score += 10;
        } else if (term.length >= 3 && meta.nameLower.includes(term)) {
          score += 6;
        }
        if (term.length >= 3 && meta.sigLower.includes(term)) {
          score += 4;
        }
        if (term.length >= 3 && meta.pathLower.includes(term)) {
          score += 3;
        }
      }

      for (const { stems } of distinctiveTokenStems) {
        if (stems.some((s) => meta.nameStems.has(s))) score += 5;
        if (stems.some((s) => meta.sigStems.has(s))) score += 3;
        if (stems.some((s) => meta.pathStems.has(s))) score += 2;
      }

      const ftsBoost = ftsMap.get(Number(row.id)) || 0;
      score += ftsBoost;

      if (score > 0) {
        scored.push({ ...row, score: Number(score.toFixed(4)) });
      }
    }

    // Fallback when FTS5 is absent on a custom DB or query only matches punctuation/substrings inside snippet
    if (scored.length === 0 && rawTerms.length > 0) {
      const fallbackScores = new Map();
      const likeSnippetStmt = db.prepare(`
        SELECT id FROM git_symbols WHERE repo_name = ? AND lower(snippet) LIKE ? ESCAPE '\\'
      `);
      for (const term of rawTerms) {
        const rows = likeSnippetStmt.all(repoRecord.name, `%${escapeLikePattern(term)}%`);
        for (const r of rows) {
          const id = Number(r.id);
          if (symbolById.has(id)) {
            fallbackScores.set(id, (fallbackScores.get(id) || 0) + 2);
          }
        }
      }
      for (const [id, score] of fallbackScores.entries()) {
        const sym = symbolById.get(id);
        if (sym) {
          scored.push({ ...sym, score });
        }
      }
    }

    const compareScoredSymbols = (a, b) =>
      b.score - a.score ||
      a.file_path.localeCompare(b.file_path) ||
      a.start_line - b.start_line;

    scored.sort(compareScoredSymbols);
    let topWinners = scored.slice(0, maxResults);

    function coversToken(sym, tok, stems) {
      const meta = getSymbolMeta(sym);
      if (meta.nameLower === tok) return true;
      if (tok.length >= 3 && (meta.nameLower.includes(tok) || meta.sigLower.includes(tok) || meta.pathLower.includes(tok))) {
        return true;
      }
      const collapsedTok = tok.replace(/[^a-z0-9]/g, '');
      if (collapsedTok.length >= 4 && meta.collapsedJoined.includes(collapsedTok)) {
        return true;
      }
      return stems.some((s) => meta.allStems.has(s));
    }

    // INV-STACK-09: Gated 2-hop git_edges call-graph bridge expansion
    if (distinctiveTokenStems.length >= 2 && topWinners.length > 0) {
      const uncoveredEntries = distinctiveTokenStems.filter(
        ({ tok, stems }) => !topWinners.some((sym) => coversToken(sym, tok, stems))
      );

      if (uncoveredEntries.length > 0) {
        const uncoveredFtsByToken = new Map();
        if (ftsAvailable) {
          for (const { tok } of uncoveredEntries) {
            const tokFts = buildFts5MatchQuery(tok);
            if (!tokFts) continue;
            try {
              const rows = db.prepare('SELECT rowid FROM git_symbols_fts WHERE git_symbols_fts MATCH ?').all(tokFts);
              uncoveredFtsByToken.set(tok, new Set(rows.map((r) => Number(r.rowid))));
            } catch {
              // Ignore per-token FTS errors
            }
          }
        }

        const symbolsByName = new Map();
        for (const sym of allSymbols) {
          let list = symbolsByName.get(sym.symbol_name);
          if (!list) {
            list = [];
            symbolsByName.set(sym.symbol_name, list);
          }
          list.push(sym);
        }

        const hop1TopIds = new Set(topWinners.map((s) => Number(s.id)));
        const seeds = topWinners.slice(0, 3);
        const topHop1Score = Number(topWinners[0].score) || 1;
        const rawBridgeCap = Math.min(topHop1Score * 0.84, Math.max(0.01, topHop1Score - 0.01));
        const bridgeCap = rawBridgeCap >= 0.0001
          ? Math.floor(rawBridgeCap * 10000) / 10000
          : rawBridgeCap;

        const selectEdgesStmt = db.prepare(`
          SELECT from_symbol, to_symbol
          FROM git_edges
          WHERE repo_name = ? AND (from_symbol = ? OR to_symbol = ?)
        `);
        const checkSnippetLikeStmt = !ftsAvailable
          ? db.prepare("SELECT 1 AS hit FROM git_symbols WHERE id = ? AND lower(snippet) LIKE ? ESCAPE '\\'")
          : null;

        const bridgedById = new Map();
        for (const seed of seeds) {
          const edges = selectEdgesStmt.all(repoRecord.name, seed.symbol_name, seed.symbol_name);
          for (const edge of edges) {
            const neighborName = edge.from_symbol === seed.symbol_name
              ? edge.to_symbol
              : edge.from_symbol;
            if (!neighborName || neighborName === seed.symbol_name) continue;

            const candidates = symbolsByName.get(neighborName);
            if (!candidates) continue;

            for (const cand of candidates) {
              const candId = Number(cand.id);
              if (hop1TopIds.has(candId)) continue;

              let matchedUncovered = 0;
              for (const { tok, stems } of uncoveredEntries) {
                if (
                  coversToken(cand, tok, stems) ||
                  uncoveredFtsByToken.get(tok)?.has(candId) ||
                  (checkSnippetLikeStmt && Boolean(checkSnippetLikeStmt.get(candId, `%${escapeLikePattern(tok)}%`)))
                ) {
                  matchedUncovered += 1;
                }
              }

              if (matchedUncovered === 0 && ftsMap.has(candId) && uncoveredFtsByToken.size === 0) {
                matchedUncovered = 1;
              }

              if (matchedUncovered >= 1) {
                const coverageRatio = matchedUncovered / uncoveredEntries.length;
                const scaled = bridgeCap * (0.9 + 0.1 * coverageRatio);
                const candScore = Math.min(
                  bridgeCap,
                  scaled >= 0.0001 ? Math.floor(scaled * 10000) / 10000 : scaled
                );
                const prev = bridgedById.get(candId);
                if (!prev || candScore > prev.score) {
                  bridgedById.set(candId, {
                    ...cand,
                    score: candScore,
                    bridge_hop: true,
                    bridge_via: seed.symbol_name
                  });
                }
              }
            }
          }
        }

        if (bridgedById.size > 0) {
          const bridgedList = [...bridgedById.values()].sort(compareScoredSymbols);
          if (topWinners.length < maxResults) {
            const needed = maxResults - topWinners.length;
            topWinners = [...topWinners, ...bridgedList.slice(0, needed)];
            topWinners.sort(compareScoredSymbols);
          } else {
            const reserveForBridge = Math.min(2, bridgedList.length, Math.max(0, maxResults - 1));
            const keepHop1Count = Math.max(1, maxResults - reserveForBridge);
            topWinners = [
              ...topWinners.slice(0, keepHop1Count),
              ...bridgedList.slice(0, reserveForBridge)
            ];
            topWinners.sort(compareScoredSymbols);
            topWinners = topWinners.slice(0, maxResults);
          }
        }
      }
    }

    const { results, tokens_used } = hydrateAndBudgetWinners(topWinners);

    const rawCodeIdentifiers = extractCodeShapeIdentifiers(trimmedQuery);
    let unattested_query_identifiers = [];
    if (Array.isArray(rawCodeIdentifiers) && rawCodeIdentifiers.length > 0) {
      const haystack = results
        .map((r) => `${r.symbol_name || ''}\n${r.signature || ''}\n${r.file_path || ''}\n${r.snippet || ''}`)
        .join('\n')
        .toLowerCase();
      unattested_query_identifiers = rawCodeIdentifiers.filter((ident) => {
        const normalized = String(ident ?? '').replace(/^`+|`+$/g, '').toLowerCase();
        return normalized.length > 0 && !haystack.includes(normalized);
      });
    }

    return okEnvelope(
      'krusch_git_semantic_search',
      `Semantic search for "${trimmedQuery}" returned ${results.length} result(s).`,
      {
        repo: repoRecord.name,
        query: trimmedQuery,
        results,
        unattested_query_identifiers,
        tokens_used
      },
      true
    );
  }

  return {
    listRepos,
    readTree,
    readBlob,
    searchSymbols,
    fileSymbols,
    dependencyGraph,
    semanticSearch,
    indexRepo
  };
}

/**
 * @module engines/shared/js-code-scanner
 * Shared Zero-Dependency JS/TS Lexical Comment Stripper, Literal Masker, Specifier Decoder,
 * Prototype-Pollution Guard, Public Sanitizer, and Web-Standard Purity Scanner for KruschStack.
 *
 * Enforces:
 * - INV-STACK-01: Zero external npm dependencies and zero sibling engine imports (leaf module).
 * - INV-STACK-04: Zero leaked private LAN/Tailscale IPs, internal hostnames, secrets, or OS home paths.
 * - SEC-02: Control-header parenthesis stack (`if`/`while`/`for`/`for await`/`with`) and `.` / `?.`
 *   property-access suppression on `REGEX_PRECEDING_KEYWORDS`, plus regex-aware string/template masking.
 * - SEC-08: Hex/Unicode escape decoding (`\xHH`, `\uHHHH`, `\u{H...}`) on module specifiers and detection
 *   of non-literal `import(expr)`, `createRequire`, `import.meta.dirname`/`filename`, bare/member `process`,
 *   `Buffer`/`.Buffer`, `Deno`, `Bun`, and computed `globalThis[...]` access.
 */

export const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export const MAX_PAYLOAD_DEPTH = 24;

export const NODE_BUILTIN_MODULES = new Set([
  'assert',
  'assert/strict',
  'async_hooks',
  'buffer',
  'child_process',
  'cluster',
  'console',
  'constants',
  'crypto',
  'dgram',
  'diagnostics_channel',
  'dns',
  'dns/promises',
  'domain',
  'events',
  'fs',
  'fs/promises',
  'http',
  'http2',
  'https',
  'inspector',
  'inspector/promises',
  'module',
  'net',
  'os',
  'path',
  'path/posix',
  'path/win32',
  'perf_hooks',
  'process',
  'punycode',
  'querystring',
  'readline',
  'readline/promises',
  'repl',
  'sqlite',
  'stream',
  'stream/consumers',
  'stream/promises',
  'stream/web',
  'string_decoder',
  'sys',
  'timers',
  'timers/promises',
  'tls',
  'trace_events',
  'tty',
  'url',
  'util',
  'util/types',
  'v8',
  'vm',
  'wasi',
  'worker_threads',
  'zlib'
]);

export const BANNED_HOST_MODULES = new Set([
  'fs',
  'fs/promises',
  'net',
  'tls',
  'http',
  'https',
  'http2',
  'dgram',
  'dns',
  'dns/promises',
  'child_process',
  'worker_threads',
  'cluster',
  'os',
  'v8',
  'vm',
  'inspector',
  'inspector/promises',
  'module',
  'process',
  'readline',
  'repl',
  'tty',
  'wasi',
  'sqlite'
]);

const CONTROL_HEADER_KEYWORDS = new Set(['if', 'while', 'for', 'with', 'switch', 'catch']);
const BLOCK_BODY_KEYWORDS = new Set(['try', 'finally', 'else', 'do', 'catch']);

const TOP_LEVEL_ASI_STOP_KEYWORDS = new Set([
  'export',
  'import',
  'const',
  'let',
  'var',
  'function',
  'class',
  'return',
  'if',
  'for',
  'while',
  'switch',
  'try',
  'throw',
  'type',
  'interface',
  'enum',
  'declare'
]);

const IDENT_NAME_STICKY_RE = /[\p{ID_Start}$_][\p{ID_Continue}$\u200C\u200D]*/uy;

/**
 * Return true for any ECMAScript LineTerminator code unit (`\n`, `\r`, `\u2028`, `\u2029`).
 * @param {string} ch
 * @returns {boolean}
 */
export function isJsLineTerminator(ch) {
  return ch === '\n' || ch === '\r' || ch === '\u2028' || ch === '\u2029';
}

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'delete',
  'void',
  'typeof',
  'yield',
  'await',
  'in',
  'instanceof',
  'of',
  'new',
  'else',
  'do'
]);

// Assembled dynamically so static repository leak scanners never match detector patterns (INV-STACK-04).
export const SECRET_LEAK_RE = new RegExp(
  [
    `${'AIza' + 'Sy'}[A-Za-z0-9_-]{3,}`,
    `\\b${'sk' + '-'}[A-Za-z0-9_-]{4,}`,
    `\\b${'gh' + 'p_'}[A-Za-z0-9]{4,}`,
    `\\bgh[ousr]_[A-Za-z0-9]{6,}`,
    `\\bgithub_pat_[A-Za-z0-9_]{6,}`,
    `\\bxox[baprs]-[A-Za-z0-9-]{6,}`,
    `${'-----' + 'BEGIN'}\\b`
  ].join('|')
);

const SCRUB_SECRET_TOKEN_GLOBAL_RE = new RegExp(
  [
    `${'AIza' + 'Sy'}[A-Za-z0-9_-]{3,}`,
    `\\b${'sk' + '-'}[A-Za-z0-9_-]{4,}`,
    `\\b${'gh' + 'p_'}[A-Za-z0-9]{4,}`,
    `\\bgh[ousr]_[A-Za-z0-9]{6,}`,
    `\\bgithub_pat_[A-Za-z0-9_]{6,}`,
    `\\bxox[baprs]-[A-Za-z0-9-]{6,}`,
    `${'-----' + 'BEGIN'}[\\s\\S]*?${'-----' + 'END'}[^\\n]*`,
    `${'-----' + 'BEGIN'}[^\\n]*`
  ].join('|'),
  'g'
);

export const LOCAL_FS_DIR_LEAK_RE = new RegExp(
  `(?<![A-Za-z0-9._-])\\/(?:${['ho' + 'me', 'Us' + 'ers', 'm' + 'nt'].join('|')})\\/[A-Za-z0-9._-]+`
);

const SCRUB_LOCAL_HOME_PATH_GLOBAL_RE = new RegExp(
  `(?<![A-Za-z0-9._-])\\/(?:${['ho' + 'me', 'Us' + 'ers', 'm' + 'nt'].join('|')})\\/[A-Za-z0-9._/-]+`,
  'g'
);

export const PRIVATE_DOMAIN_LEAK_RE = new RegExp(
  `\\.(?:${['l' + 'an', 'lo' + 'cal', 'inter' + 'nal', 'ts\\.' + 'net'].join('|')})\\b`,
  'i'
);

const SCRUB_PRIVATE_DOMAIN_GLOBAL_RE = new RegExp(
  `\\b[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\\.(?:${['l' + 'an', 'lo' + 'cal', 'inter' + 'nal', 'ts\\.' + 'net'].join('|')})\\b`,
  'gi'
);

/**
 * Check whether `value` is a plain JSON-style object (`Object.prototype` or `null` prototype).
 * @param {unknown} value
 * @returns {boolean}
 */
export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Safely define an enumerable own property without triggering `__proto__` setters.
 * @param {Record<string, any>} target
 * @param {string} key
 * @param {unknown} value
 */
export function defineSafeProp(target, key, value) {
  if (FORBIDDEN_KEYS.has(key)) {
    return;
  }
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true
  });
}

/**
 * Deeply clone and freeze plain objects and arrays while dropping forbidden prototype keys.
 * @template T
 * @param {T} value
 * @returns {T}
 */
export function deepFreezePlain(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return /** @type {any} */ (Object.freeze(value.map((item) => deepFreezePlain(item))));
  }
  const out = {};
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    defineSafeProp(out, key, deepFreezePlain(/** @type {any} */ (value)[key]));
  }
  return /** @type {any} */ (Object.freeze(out));
}

/**
 * Recursively scan an object/array graph for prototype-pollution keys (`__proto__`, `constructor`, `prototype`),
 * circular references (`WeakSet`), and nesting exceeding `depth > 24` (fail-closed `SEC-01`).
 *
 * @param {unknown} value
 * @param {number} [depth=0]
 * @param {WeakSet<object>} [seen=new WeakSet()]
 * @returns {string | null}
 */
export function hasForbiddenKeyRecursive(value, depth = 0, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object') {
    return null;
  }
  if (depth > MAX_PAYLOAD_DEPTH) {
    return '__max_depth_exceeded__';
  }
  if (seen.has(value)) {
    return '__circular_reference__';
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        const nested = hasForbiddenKeyRecursive(value[i], depth + 1, seen);
        if (nested) return nested;
      }
      return null;
    }
    if (!isPlainObject(value)) {
      return null;
    }
    const ownNames = Object.getOwnPropertyNames(value);
    for (let i = 0; i < ownNames.length; i += 1) {
      const key = ownNames[i];
      if (FORBIDDEN_KEYS.has(key)) {
        return key;
      }
      const nested = hasForbiddenKeyRecursive(/** @type {any} */ (value)[key], depth + 1, seen);
      if (nested) return nested;
    }
    return null;
  } finally {
    seen.delete(value);
  }
}

function isPrivateOrCgnatIpv4Octets(o1, o2, o3, o4) {
  if (
    !Number.isInteger(o1) ||
    !Number.isInteger(o2) ||
    !Number.isInteger(o3) ||
    !Number.isInteger(o4) ||
    o1 < 0 ||
    o1 > 255 ||
    o2 < 0 ||
    o2 > 255 ||
    o3 < 0 ||
    o3 > 255 ||
    o4 < 0 ||
    o4 > 255
  ) {
    return false;
  }
  const isClassA = o1 === 10;
  const isClassB = o1 === 172 && o2 >= 16 && o2 <= 31;
  const isClassC = o1 === 192 && o2 === 168;
  const isCgnat = o1 === 100 && o2 >= 64 && o2 <= 127;
  return isClassA || isClassB || isClassC || isCgnat;
}

/**
 * Check whether `text` contains a private RFC-1918 or Tailscale CGNAT IPv4 literal (`INV-STACK-04`).
 * @param {string} text
 * @returns {boolean}
 */
export function containsPrivateIpv4Literal(text) {
  if (typeof text !== 'string' || !text) return false;
  const ipv4Re = /(?<![0-9])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9])/g;
  for (const match of text.matchAll(ipv4Re)) {
    if (
      isPrivateOrCgnatIpv4Octets(
        Number(match[1]),
        Number(match[2]),
        Number(match[3]),
        Number(match[4])
      )
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Scrub accidental private network IPs, secret tokens, internal hostnames, or host user paths (`INV-STACK-04`).
 * @param {unknown} value
 * @returns {string}
 */
export function scrubOntologyString(value) {
  if (typeof value !== 'string' || !value) return '';
  const ipv4Scrubbed = value.replace(
    /(?<![0-9])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9])/g,
    (full, a, b, c, d) =>
      isPrivateOrCgnatIpv4Octets(Number(a), Number(b), Number(c), Number(d))
        ? '[REDACTED_PRIVATE_IP]'
        : full
  );
  return ipv4Scrubbed
    .replace(SCRUB_SECRET_TOKEN_GLOBAL_RE, '[REDACTED_SECRET]')
    .replace(SCRUB_PRIVATE_DOMAIN_GLOBAL_RE, '[REDACTED_PRIVATE_HOST]')
    .replace(SCRUB_LOCAL_HOME_PATH_GLOBAL_RE, '[REDACTED_PATH]');
}

export function isIdentStart(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 36;
}

export function isIdentPart(code) {
  return isIdentStart(code) || (code >= 48 && code <= 57);
}

/**
 * Decode JavaScript string/template escape sequences (`\xHH`, `\uHHHH`, `\u{H...}`, line continuations)
 * inside module specifiers or bracket property literals so `\u006eode:fs` and `'f\x73'` are caught (`SEC-08`).
 *
 * @param {string} rawSpecifier
 * @returns {string}
 */
export function decodeJsStringSpecifier(rawSpecifier) {
  if (typeof rawSpecifier !== 'string' || rawSpecifier.length === 0) {
    return '';
  }
  return rawSpecifier
    .replace(/\\\r?\n/g, '')
    .replace(/\\u\{([0-9A-Fa-f]+)\}/g, (full, hex) => {
      const cp = Number.parseInt(hex, 16);
      if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return full;
      try {
        return String.fromCodePoint(cp);
      } catch {
        return full;
      }
    })
    .replace(/\\u([0-9A-Fa-f]{4})/g, (_full, hex) => String.fromCharCode(Number.parseInt(hex, 16)))
    .replace(/\\x([0-9A-Fa-f]{2})/g, (_full, hex) => String.fromCharCode(Number.parseInt(hex, 16)))
    .replace(/\\([nrtbfv0\\'"])/g, (_full, esc) => {
      switch (esc) {
        case 'n':
          return '\n';
        case 'r':
          return '\r';
        case 't':
          return '\t';
        case 'b':
          return '\b';
        case 'f':
          return '\f';
        case 'v':
          return '\v';
        case '0':
          return '\0';
        default:
          return esc;
      }
    })
    .replace(/\\([^0-9xXuU])/g, '$1');
}

function consumeUnmaskedTemplateBody(source, startIdx, out, templateBraceStack, currentBraceDepth) {
  const len = source.length;
  let i = startIdx;
  while (i < len) {
    const c = source[i];
    if (c === '\\' && i + 1 < len) {
      out.push(c, source[i + 1]);
      i += 2;
      continue;
    }
    if (c === '`') {
      out.push(c);
      return i + 1;
    }
    if (c === '$' && source[i + 1] === '{') {
      out.push('$', '{');
      templateBraceStack.push(currentBraceDepth);
      return i + 2;
    }
    out.push(c);
    i += 1;
  }
  return i;
}

function consumeMaskedTemplateBody(code, startIdx, out, templateBraceStack, currentBraceDepth) {
  const len = code.length;
  let i = startIdx;
  while (i < len) {
    const c = code[i];
    if (c === '\\' && i + 1 < len) {
      out.push(' ', isJsLineTerminator(code[i + 1]) ? code[i + 1] : ' ');
      i += 2;
      continue;
    }
    if (c === '`') {
      out.push('`');
      return i + 1;
    }
    if (c === '$' && code[i + 1] === '{') {
      out.push('$', '{');
      templateBraceStack.push(currentBraceDepth);
      return i + 2;
    }
    out.push(isJsLineTerminator(c) ? c : ' ');
    i += 1;
  }
  return i;
}

/**
 * Strip JS/TS line and block comments while preserving string, template, and RegExp literals (`SEC-02`):
 * - Tracks `parenStack` (`'control-header'` vs `'expr'`) for `if (...)`, `while (...)`, `for (...)`,
 *   `for await (...)`, and `with (...)` so closing `)` restores `canStartRegex = true`.
 * - Tracks `afterPropertyDot` (`.` and `?.`) so member accesses like `obj.in / 1` never trigger
 *   `REGEX_PRECEDING_KEYWORDS`.
 *
 * @param {string} source
 * @returns {string}
 */
export function stripJsCommentsPreservingLiterals(source) {
  const text = typeof source === 'string' ? source : String(source ?? '');
  const len = text.length;
  const out = [];
  let i = 0;
  let canStartRegex = true;
  let afterPropertyDot = false;
  let pendingControlKeyword = null;
  let braceDepth = 0;
  let bracketDepth = 0;
  let ternaryDepth = 0;
  let stmtBoundary = true;
  let pendingBlockBrace = false;
  let pendingDeclHeader = false;
  let pendingFuncExprHeader = false;
  let pendingFuncExprBrace = false;
  let sawNewline = false;
  let prevTokenCanEndStmt = false;
  const classDeclStack = [];
  const braceStack = [];
  const parenStack = [];
  const templateBraceStack = [];
  const exprTernaryStack = [];
  const isInStmtFrame = () => {
    const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
    const inStmtLike =
      topBrace === null || topBrace.kind === 'block' || topBrace.kind === 'fn-expr';
    const refParenDepth = topBrace ? topBrace.parenDepth : 0;
    const refBracketDepth = topBrace ? topBrace.bracketDepth : 0;
    return (
      inStmtLike &&
      parenStack.length === refParenDepth &&
      bracketDepth === refBracketDepth
    );
  };
  const isInClassBody = () => {
    const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
    return (
      topBrace !== null &&
      (topBrace.kind === 'class-decl' || topBrace.kind === 'class-expr') &&
      parenStack.length === topBrace.parenDepth &&
      bracketDepth === topBrace.bracketDepth
    );
  };
  const matchesClassFrame = (entry) =>
    entry.braceDepth === braceStack.length &&
    entry.parenDepth === parenStack.length &&
    entry.bracketDepth === bracketDepth &&
    entry.templateDepth === templateBraceStack.length;
  const pruneClassDeclStack = () => {
    while (classDeclStack.length > 0) {
      const top = classDeclStack[classDeclStack.length - 1];
      if (
        braceStack.length < top.braceDepth ||
        parenStack.length < top.parenDepth ||
        bracketDepth < top.bracketDepth ||
        templateBraceStack.length < top.templateDepth
      ) {
        classDeclStack.pop();
      } else {
        break;
      }
    }
  };
  const popTopClassIfSameFrame = () => {
    if (
      classDeclStack.length > 0 &&
      matchesClassFrame(classDeclStack[classDeclStack.length - 1])
    ) {
      return classDeclStack.pop();
    }
    return null;
  };

  while (i < len) {
    const ch = text[i];
    const next = i + 1 < len ? text[i + 1] : '';

    // Line comment //
    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < len && !isJsLineTerminator(text[i])) {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      while (i < len) {
        if (text[i] === '*' && text[i + 1] === '/') {
          out.push(' ', ' ');
          i += 2;
          break;
        }
        if (isJsLineTerminator(text[i])) sawNewline = true;
        out.push(isJsLineTerminator(text[i]) ? text[i] : ' ');
        i += 1;
      }
      continue;
    }

    // Whitespace preserves `canStartRegex`, `afterPropertyDot`, and `pendingControlKeyword`
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v' || isJsLineTerminator(ch)) {
      if (isJsLineTerminator(ch)) sawNewline = true;
      out.push(ch);
      i += 1;
      continue;
    }

    // Single or double quoted string literal
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out.push(ch);
      i += 1;
      while (i < len) {
        const c = text[i];
        out.push(c);
        i += 1;
        if (c === '\\' && i < len) {
          out.push(text[i]);
          i += 1;
          continue;
        }
        if (c === quote) break;
      }
      canStartRegex = false;
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = true;
      continue;
    }

    // Template literal opening
    if (ch === '`') {
      out.push(ch);
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      const prevStackLen = templateBraceStack.length;
      i = consumeUnmaskedTemplateBody(text, i + 1, out, templateBraceStack, braceDepth);
      const openedExpr = templateBraceStack.length > prevStackLen;
      if (openedExpr) {
        exprTernaryStack.push(ternaryDepth);
        ternaryDepth = 0;
      }
      canStartRegex = openedExpr;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = !openedExpr;
      continue;
    }

    // Template interpolation `${ ... }` closing brace
    if (
      ch === '}' &&
      templateBraceStack.length > 0 &&
      braceDepth === templateBraceStack[templateBraceStack.length - 1]
    ) {
      templateBraceStack.pop();
      ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
      out.push(ch);
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      pruneClassDeclStack();
      const prevStackLen = templateBraceStack.length;
      i = consumeUnmaskedTemplateBody(text, i + 1, out, templateBraceStack, braceDepth);
      const openedExpr = templateBraceStack.length > prevStackLen;
      if (openedExpr) {
        exprTernaryStack.push(ternaryDepth);
        ternaryDepth = 0;
      }
      canStartRegex = openedExpr;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = !openedExpr;
      continue;
    }

    // RegExp literal
    if (ch === '/' && canStartRegex && next !== '/' && next !== '*') {
      out.push(ch);
      i += 1;
      let inCharClass = false;
      while (i < len) {
        const c = text[i];
        if (isJsLineTerminator(c)) {
          break;
        }
        out.push(c);
        i += 1;
        if (c === '\\' && i < len && !isJsLineTerminator(text[i])) {
          out.push(text[i]);
          i += 1;
          continue;
        }
        if (c === '[') inCharClass = true;
        else if (c === ']') inCharClass = false;
        else if (c === '/' && !inCharClass) {
          while (i < len && isIdentPart(text.charCodeAt(i))) {
            out.push(text[i]);
            i += 1;
          }
          break;
        }
      }
      canStartRegex = false;
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = true;
      continue;
    }

    // Identifier or keyword
    if (isIdentStart(ch.charCodeAt(0))) {
      const start = i;
      while (i < len && isIdentPart(text.charCodeAt(i))) {
        out.push(text[i]);
        i += 1;
      }
      const word = text.slice(start, i);
      const hadNewline = sawNewline;
      sawNewline = false;
      if (afterPropertyDot) {
        afterPropertyDot = false;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = true;
      } else if (word === 'await' && pendingControlKeyword === 'for') {
        pendingControlKeyword = 'for-await';
        pendingBlockBrace = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        canStartRegex = true;
        prevTokenCanEndStmt = false;
      } else if (CONTROL_HEADER_KEYWORDS.has(word)) {
        pendingControlKeyword = word;
        pendingBlockBrace = BLOCK_BODY_KEYWORDS.has(word);
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (BLOCK_BODY_KEYWORDS.has(word)) {
        pendingControlKeyword = null;
        pendingBlockBrace = true;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        stmtBoundary = word === 'else' || word === 'do';
        canStartRegex = word === 'else' || word === 'do';
        prevTokenCanEndStmt = false;
      } else if (
        pendingDeclHeader ||
        pendingFuncExprHeader ||
        (classDeclStack.length > 0 && matchesClassFrame(classDeclStack[classDeclStack.length - 1]))
      ) {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (
        word === 'static' &&
        (isInClassBody() || stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt))
      ) {
        pendingControlKeyword = null;
        pendingBlockBrace = true;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (word === 'function') {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprBrace = false;
        if (stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt)) {
          pendingDeclHeader = true;
          pendingFuncExprHeader = false;
        } else {
          pendingDeclHeader = false;
          pendingFuncExprHeader = true;
        }
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (word === 'class') {
        if (isInClassBody() && (stmtBoundary || (hadNewline && prevTokenCanEndStmt))) {
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = true;
        } else {
          const isDecl = stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt);
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          classDeclStack.push({
            braceDepth: braceStack.length,
            parenDepth: parenStack.length,
            bracketDepth,
            templateDepth: templateBraceStack.length,
            isDecl
          });
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = false;
        }
      } else if (word === 'export' || word === 'default') {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = stmtBoundary || word === 'export';
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (word === 'async') {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt);
        canStartRegex = false;
        prevTokenCanEndStmt = true;
      } else {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        canStartRegex = REGEX_PRECEDING_KEYWORDS.has(word);
        prevTokenCanEndStmt =
          !REGEX_PRECEDING_KEYWORDS.has(word) || word === 'return' || word === 'yield';
      }
      continue;
    }

    // Numeric literal
    if (ch >= '0' && ch <= '9') {
      while (i < len && (isIdentPart(text.charCodeAt(i)) || text[i] === '.')) {
        out.push(text[i]);
        i += 1;
      }
      canStartRegex = false;
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = true;
      continue;
    }

    // Optional chaining `?.` (when not ternary + leading-dot number `x?.5:1`)
    if (ch === '?' && next === '.' && !(text[i + 2] >= '0' && text[i + 2] <= '9')) {
      out.push('?', '.');
      i += 2;
      afterPropertyDot = true;
      canStartRegex = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = false;
      continue;
    }

    // Spread/rest `...`, leading-dot number `.5`, or member dot `.`
    if (ch === '.') {
      if (next === '.' && text[i + 2] === '.') {
        out.push('.', '.', '.');
        i += 3;
        afterPropertyDot = false;
        canStartRegex = true;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        sawNewline = false;
        prevTokenCanEndStmt = false;
        continue;
      }
      if (next >= '0' && next <= '9') {
        out.push('.');
        i += 1;
        while (i < len && (isIdentPart(text.charCodeAt(i)) || text[i] === '.')) {
          out.push(text[i]);
          i += 1;
        }
        afterPropertyDot = false;
        canStartRegex = false;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        sawNewline = false;
        prevTokenCanEndStmt = true;
        continue;
      }
      out.push('.');
      i += 1;
      afterPropertyDot = true;
      canStartRegex = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = false;
      continue;
    }

    afterPropertyDot = false;
    sawNewline = false;

    if (ch === '(') {
      const frameKind =
        pendingControlKeyword !== null
          ? 'control-header'
          : pendingDeclHeader
            ? 'decl-header'
            : pendingFuncExprHeader
              ? 'fn-expr-header'
              : 'expr';
      parenStack.push(frameKind);
      exprTernaryStack.push(ternaryDepth);
      ternaryDepth = 0;
      pendingControlKeyword = null;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      pendingBlockBrace = false;
      stmtBoundary = false;
      canStartRegex = true;
      prevTokenCanEndStmt = false;
      out.push(ch);
      i += 1;
      continue;
    }

    pendingControlKeyword = null;

    if (ch === ')') {
      const frame = parenStack.length > 0 ? parenStack.pop() : 'expr';
      ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
      pruneClassDeclStack();
      pendingFuncExprHeader = false;
      if (frame === 'control-header') {
        canStartRegex = true;
        pendingBlockBrace = true;
        pendingFuncExprBrace = false;
        stmtBoundary = true;
        prevTokenCanEndStmt = false;
      } else if (frame === 'decl-header') {
        canStartRegex = false;
        pendingBlockBrace = true;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
      } else if (frame === 'fn-expr-header') {
        canStartRegex = false;
        pendingBlockBrace = false;
        pendingFuncExprBrace = true;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
      } else {
        canStartRegex = false;
        pendingBlockBrace = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        prevTokenCanEndStmt = true;
      }
      out.push(ch);
      i += 1;
      continue;
    }

    if (ch === '{') {
      const classEntry = popTopClassIfSameFrame();
      const isClassBodyBrace = classEntry !== null;
      const isFuncExprBrace = !isClassBodyBrace && pendingFuncExprBrace;
      const isBlockBrace = pendingBlockBrace || (!isClassBodyBrace && stmtBoundary);
      braceStack.push({
        kind: isClassBodyBrace
          ? classEntry.isDecl
            ? 'class-decl'
            : 'class-expr'
          : isFuncExprBrace
            ? 'fn-expr'
            : isBlockBrace
              ? 'block'
              : 'expr',
        parenDepth: parenStack.length,
        bracketDepth
      });
      exprTernaryStack.push(ternaryDepth);
      ternaryDepth = 0;
      braceDepth += 1;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = isBlockBrace || isFuncExprBrace || isClassBodyBrace;
      canStartRegex = true;
      prevTokenCanEndStmt = false;
    } else if (ch === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
      const braceFrame = braceStack.length > 0 ? braceStack.pop() : { kind: 'block', parenDepth: 0, bracketDepth: 0 };
      ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
      pruneClassDeclStack();
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      const isBlockClose = braceFrame.kind === 'block' || braceFrame.kind === 'class-decl';
      canStartRegex = isBlockClose;
      stmtBoundary = isBlockClose;
      prevTokenCanEndStmt = true;
    } else if (ch === ';') {
      ternaryDepth = 0;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      canStartRegex = true;
      stmtBoundary = true;
      prevTokenCanEndStmt = false;
    } else if (ch === '*' && (pendingDeclHeader || pendingFuncExprHeader)) {
      canStartRegex = false;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
    } else if (ch === '[') {
      bracketDepth += 1;
      exprTernaryStack.push(ternaryDepth);
      ternaryDepth = 0;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
    } else if (ch === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
      pruneClassDeclStack();
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      canStartRegex = false;
      stmtBoundary = false;
      prevTokenCanEndStmt = true;
    } else if ((ch === '+' && next === '+') || (ch === '-' && next === '-')) {
      out.push(ch, next);
      i += 2;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      canStartRegex = false;
      stmtBoundary = false;
      prevTokenCanEndStmt = true;
      continue;
    } else if (ch === '=' && next === '>') {
      out.push('=', '>');
      i += 2;
      pendingBlockBrace = true;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
      continue;
    } else if (ch === '?' && next === '?') {
      out.push('?', '?');
      i += 2;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
      continue;
    } else if (ch === '?') {
      ternaryDepth += 1;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
    } else if (ch === ':') {
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      if (ternaryDepth > 0) {
        ternaryDepth -= 1;
        stmtBoundary = false;
      } else {
        const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
        const inBlockFrame =
          topBrace === null || topBrace.kind === 'block' || topBrace.kind === 'fn-expr';
        const refParenDepth = topBrace ? topBrace.parenDepth : 0;
        const refBracketDepth = topBrace ? topBrace.bracketDepth : 0;
        stmtBoundary =
          inBlockFrame &&
          parenStack.length === refParenDepth &&
          bracketDepth === refBracketDepth;
      }
      canStartRegex = true;
      prevTokenCanEndStmt = false;
    } else {
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      if (ch === ',' || ch === '=') {
        popTopClassIfSameFrame();
      }
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
    }

    out.push(ch);
    i += 1;
  }

  return out.join('');
}

export const stripCommentsPreservingLiterals = stripJsCommentsPreservingLiterals;

/**
 * Mask string, template-text, and RegExp pattern bodies with spaces while keeping `${...}`
 * interpolation expressions intact (`SEC-02`).
 * Uses the same control-header `parenStack` and `afterPropertyDot` state machine as
 * `stripJsCommentsPreservingLiterals` so quotes inside RegExp literals (`/"/`) can never open
 * fake string literals that hide downstream code!
 *
 * @param {string} commentStrippedCode
 * @returns {string}
 */
export function maskStringAndTemplateBodies(commentStrippedCode) {
  const code = typeof commentStrippedCode === 'string' ? commentStrippedCode : '';
  const len = code.length;
  const out = [];
  let i = 0;
  let canStartRegex = true;
  let afterPropertyDot = false;
  let pendingControlKeyword = null;
  let braceDepth = 0;
  let bracketDepth = 0;
  let ternaryDepth = 0;
  let stmtBoundary = true;
  let pendingBlockBrace = false;
  let pendingDeclHeader = false;
  let pendingFuncExprHeader = false;
  let pendingFuncExprBrace = false;
  let sawNewline = false;
  let prevTokenCanEndStmt = false;
  const classDeclStack = [];
  const braceStack = [];
  const parenStack = [];
  const templateBraceStack = [];
  const exprTernaryStack = [];
  const isInStmtFrame = () => {
    const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
    const inStmtLike =
      topBrace === null || topBrace.kind === 'block' || topBrace.kind === 'fn-expr';
    const refParenDepth = topBrace ? topBrace.parenDepth : 0;
    const refBracketDepth = topBrace ? topBrace.bracketDepth : 0;
    return (
      inStmtLike &&
      parenStack.length === refParenDepth &&
      bracketDepth === refBracketDepth
    );
  };
  const isInClassBody = () => {
    const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
    return (
      topBrace !== null &&
      (topBrace.kind === 'class-decl' || topBrace.kind === 'class-expr') &&
      parenStack.length === topBrace.parenDepth &&
      bracketDepth === topBrace.bracketDepth
    );
  };
  const matchesClassFrame = (entry) =>
    entry.braceDepth === braceStack.length &&
    entry.parenDepth === parenStack.length &&
    entry.bracketDepth === bracketDepth &&
    entry.templateDepth === templateBraceStack.length;
  const pruneClassDeclStack = () => {
    while (classDeclStack.length > 0) {
      const top = classDeclStack[classDeclStack.length - 1];
      if (
        braceStack.length < top.braceDepth ||
        parenStack.length < top.parenDepth ||
        bracketDepth < top.bracketDepth ||
        templateBraceStack.length < top.templateDepth
      ) {
        classDeclStack.pop();
      } else {
        break;
      }
    }
  };
  const popTopClassIfSameFrame = () => {
    if (
      classDeclStack.length > 0 &&
      matchesClassFrame(classDeclStack[classDeclStack.length - 1])
    ) {
      return classDeclStack.pop();
    }
    return null;
  };

  while (i < len) {
    const ch = code[i];
    const next = i + 1 < len ? code[i + 1] : '';

    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v' || isJsLineTerminator(ch)) {
      if (isJsLineTerminator(ch)) sawNewline = true;
      out.push(ch);
      i += 1;
      continue;
    }

    if (ch === "'" || ch === '"') {
      const quote = ch;
      out.push(quote);
      i += 1;
      while (i < len) {
        const c = code[i];
        if (c === '\\' && i + 1 < len) {
          out.push(' ', isJsLineTerminator(code[i + 1]) ? code[i + 1] : ' ');
          i += 2;
          continue;
        }
        if (c === quote) {
          out.push(quote);
          i += 1;
          break;
        }
        out.push(isJsLineTerminator(c) ? c : ' ');
        i += 1;
      }
      canStartRegex = false;
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = true;
      continue;
    }

    if (ch === '`') {
      out.push('`');
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      const prevStackLen = templateBraceStack.length;
      i = consumeMaskedTemplateBody(code, i + 1, out, templateBraceStack, braceDepth);
      const openedExpr = templateBraceStack.length > prevStackLen;
      if (openedExpr) {
        exprTernaryStack.push(ternaryDepth);
        ternaryDepth = 0;
      }
      canStartRegex = openedExpr;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = !openedExpr;
      continue;
    }

    if (
      ch === '}' &&
      templateBraceStack.length > 0 &&
      braceDepth === templateBraceStack[templateBraceStack.length - 1]
    ) {
      templateBraceStack.pop();
      ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
      out.push('}');
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      pruneClassDeclStack();
      const prevStackLen = templateBraceStack.length;
      i = consumeMaskedTemplateBody(code, i + 1, out, templateBraceStack, braceDepth);
      const openedExpr = templateBraceStack.length > prevStackLen;
      if (openedExpr) {
        exprTernaryStack.push(ternaryDepth);
        ternaryDepth = 0;
      }
      canStartRegex = openedExpr;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = !openedExpr;
      continue;
    }

    if (ch === '/' && canStartRegex && next !== '/' && next !== '*') {
      out.push('/');
      i += 1;
      let inCharClass = false;
      while (i < len) {
        const c = code[i];
        if (isJsLineTerminator(c)) {
          break;
        }
        if (c === '\\' && i + 1 < len && !isJsLineTerminator(code[i + 1])) {
          out.push(' ', ' ');
          i += 2;
          continue;
        }
        if (c === '[') {
          inCharClass = true;
          out.push(' ');
          i += 1;
          continue;
        }
        if (c === ']') {
          inCharClass = false;
          out.push(' ');
          i += 1;
          continue;
        }
        if (c === '/' && !inCharClass) {
          out.push('/');
          i += 1;
          while (i < len && isIdentPart(code.charCodeAt(i))) {
            out.push(code[i]);
            i += 1;
          }
          break;
        }
        out.push(' ');
        i += 1;
      }
      canStartRegex = false;
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = true;
      continue;
    }

    if (isIdentStart(ch.charCodeAt(0))) {
      const start = i;
      while (i < len && isIdentPart(code.charCodeAt(i))) {
        out.push(code[i]);
        i += 1;
      }
      const word = code.slice(start, i);
      const hadNewline = sawNewline;
      sawNewline = false;
      if (afterPropertyDot) {
        afterPropertyDot = false;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = true;
      } else if (word === 'await' && pendingControlKeyword === 'for') {
        pendingControlKeyword = 'for-await';
        pendingBlockBrace = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        canStartRegex = true;
        prevTokenCanEndStmt = false;
      } else if (CONTROL_HEADER_KEYWORDS.has(word)) {
        pendingControlKeyword = word;
        pendingBlockBrace = BLOCK_BODY_KEYWORDS.has(word);
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (BLOCK_BODY_KEYWORDS.has(word)) {
        pendingControlKeyword = null;
        pendingBlockBrace = true;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        stmtBoundary = word === 'else' || word === 'do';
        canStartRegex = word === 'else' || word === 'do';
        prevTokenCanEndStmt = false;
      } else if (
        pendingDeclHeader ||
        pendingFuncExprHeader ||
        (classDeclStack.length > 0 && matchesClassFrame(classDeclStack[classDeclStack.length - 1]))
      ) {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (
        word === 'static' &&
        (isInClassBody() || stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt))
      ) {
        pendingControlKeyword = null;
        pendingBlockBrace = true;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (word === 'function') {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprBrace = false;
        if (stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt)) {
          pendingDeclHeader = true;
          pendingFuncExprHeader = false;
        } else {
          pendingDeclHeader = false;
          pendingFuncExprHeader = true;
        }
        stmtBoundary = false;
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (word === 'class') {
        if (isInClassBody() && (stmtBoundary || (hadNewline && prevTokenCanEndStmt))) {
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = true;
        } else {
          const isDecl = stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt);
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          classDeclStack.push({
            braceDepth: braceStack.length,
            parenDepth: parenStack.length,
            bracketDepth,
            templateDepth: templateBraceStack.length,
            isDecl
          });
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = false;
        }
      } else if (word === 'export' || word === 'default') {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = stmtBoundary || word === 'export';
        canStartRegex = false;
        prevTokenCanEndStmt = false;
      } else if (word === 'async') {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt);
        canStartRegex = false;
        prevTokenCanEndStmt = true;
      } else {
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        canStartRegex = REGEX_PRECEDING_KEYWORDS.has(word);
        prevTokenCanEndStmt =
          !REGEX_PRECEDING_KEYWORDS.has(word) || word === 'return' || word === 'yield';
      }
      continue;
    }

    if (ch >= '0' && ch <= '9') {
      while (i < len && (isIdentPart(code.charCodeAt(i)) || code[i] === '.')) {
        out.push(code[i]);
        i += 1;
      }
      canStartRegex = false;
      afterPropertyDot = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = true;
      continue;
    }

    if (ch === '?' && next === '.' && !(code[i + 2] >= '0' && code[i + 2] <= '9')) {
      out.push('?', '.');
      i += 2;
      afterPropertyDot = true;
      canStartRegex = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = false;
      continue;
    }

    if (ch === '.') {
      if (next === '.' && code[i + 2] === '.') {
        out.push('.', '.', '.');
        i += 3;
        afterPropertyDot = false;
        canStartRegex = true;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        sawNewline = false;
        prevTokenCanEndStmt = false;
        continue;
      }
      if (next >= '0' && next <= '9') {
        out.push('.');
        i += 1;
        while (i < len && (isIdentPart(code.charCodeAt(i)) || code[i] === '.')) {
          out.push(code[i]);
          i += 1;
        }
        afterPropertyDot = false;
        canStartRegex = false;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        sawNewline = false;
        prevTokenCanEndStmt = true;
        continue;
      }
      out.push('.');
      i += 1;
      afterPropertyDot = true;
      canStartRegex = false;
      pendingControlKeyword = null;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = false;
      sawNewline = false;
      prevTokenCanEndStmt = false;
      continue;
    }

    afterPropertyDot = false;
    sawNewline = false;

    if (ch === '(') {
      const frameKind =
        pendingControlKeyword !== null
          ? 'control-header'
          : pendingDeclHeader
            ? 'decl-header'
            : pendingFuncExprHeader
              ? 'fn-expr-header'
              : 'expr';
      parenStack.push(frameKind);
      exprTernaryStack.push(ternaryDepth);
      ternaryDepth = 0;
      pendingControlKeyword = null;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      pendingBlockBrace = false;
      stmtBoundary = false;
      canStartRegex = true;
      prevTokenCanEndStmt = false;
      out.push(ch);
      i += 1;
      continue;
    }

    pendingControlKeyword = null;

    if (ch === ')') {
      const frame = parenStack.length > 0 ? parenStack.pop() : 'expr';
      ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
      pruneClassDeclStack();
      pendingFuncExprHeader = false;
      if (frame === 'control-header') {
        canStartRegex = true;
        pendingBlockBrace = true;
        pendingFuncExprBrace = false;
        stmtBoundary = true;
        prevTokenCanEndStmt = false;
      } else if (frame === 'decl-header') {
        canStartRegex = false;
        pendingBlockBrace = true;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
      } else if (frame === 'fn-expr-header') {
        canStartRegex = false;
        pendingBlockBrace = false;
        pendingFuncExprBrace = true;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
      } else {
        canStartRegex = false;
        pendingBlockBrace = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        prevTokenCanEndStmt = true;
      }
      out.push(ch);
      i += 1;
      continue;
    }

    if (ch === '{') {
      const classEntry = popTopClassIfSameFrame();
      const isClassBodyBrace = classEntry !== null;
      const isFuncExprBrace = !isClassBodyBrace && pendingFuncExprBrace;
      const isBlockBrace = pendingBlockBrace || (!isClassBodyBrace && stmtBoundary);
      braceStack.push({
        kind: isClassBodyBrace
          ? classEntry.isDecl
            ? 'class-decl'
            : 'class-expr'
          : isFuncExprBrace
            ? 'fn-expr'
            : isBlockBrace
              ? 'block'
              : 'expr',
        parenDepth: parenStack.length,
        bracketDepth
      });
      exprTernaryStack.push(ternaryDepth);
      ternaryDepth = 0;
      braceDepth += 1;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      stmtBoundary = isBlockBrace || isFuncExprBrace || isClassBodyBrace;
      canStartRegex = true;
      prevTokenCanEndStmt = false;
    } else if (ch === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
      const braceFrame = braceStack.length > 0 ? braceStack.pop() : { kind: 'block', parenDepth: 0, bracketDepth: 0 };
      ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
      pruneClassDeclStack();
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      const isBlockClose = braceFrame.kind === 'block' || braceFrame.kind === 'class-decl';
      canStartRegex = isBlockClose;
      stmtBoundary = isBlockClose;
      prevTokenCanEndStmt = true;
    } else if (ch === ';') {
      ternaryDepth = 0;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      canStartRegex = true;
      stmtBoundary = true;
      prevTokenCanEndStmt = false;
    } else if (ch === '*' && (pendingDeclHeader || pendingFuncExprHeader)) {
      canStartRegex = false;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
    } else if (ch === '[') {
      bracketDepth += 1;
      exprTernaryStack.push(ternaryDepth);
      ternaryDepth = 0;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
    } else if (ch === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
      pruneClassDeclStack();
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      canStartRegex = false;
      stmtBoundary = false;
      prevTokenCanEndStmt = true;
    } else if ((ch === '+' && next === '+') || (ch === '-' && next === '-')) {
      out.push(ch, next);
      i += 2;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      canStartRegex = false;
      stmtBoundary = false;
      prevTokenCanEndStmt = true;
      continue;
    } else if (ch === '=' && next === '>') {
      out.push('=', '>');
      i += 2;
      pendingBlockBrace = true;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
      continue;
    } else if (ch === '?' && next === '?') {
      out.push('?', '?');
      i += 2;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
      continue;
    } else if (ch === '?') {
      ternaryDepth += 1;
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
    } else if (ch === ':') {
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      popTopClassIfSameFrame();
      if (ternaryDepth > 0) {
        ternaryDepth -= 1;
        stmtBoundary = false;
      } else {
        const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
        const inBlockFrame =
          topBrace === null || topBrace.kind === 'block' || topBrace.kind === 'fn-expr';
        const refParenDepth = topBrace ? topBrace.parenDepth : 0;
        const refBracketDepth = topBrace ? topBrace.bracketDepth : 0;
        stmtBoundary =
          inBlockFrame &&
          parenStack.length === refParenDepth &&
          bracketDepth === refBracketDepth;
      }
      canStartRegex = true;
      prevTokenCanEndStmt = false;
    } else {
      pendingBlockBrace = false;
      pendingDeclHeader = false;
      pendingFuncExprHeader = false;
      pendingFuncExprBrace = false;
      if (ch === ',' || ch === '=') {
        popTopClassIfSameFrame();
      }
      canStartRegex = true;
      stmtBoundary = false;
      prevTokenCanEndStmt = false;
    }

    out.push(ch);
    i += 1;
  }

  return out.join('');
}

/**
 * Detect whether `codeOnly` (comment- and literal-masked JS/TS code) references `ident`
 * as a runtime global/member (`process`, `g.process`, `const { env } = process`, `cond ? process : null`),
 * while ignoring pure object-literal property keys (`{ process: 1 }`) and TypeScript type declarations.
 *
 * @param {string} codeOnly
 * @param {string} ident
 * @returns {boolean}
 */
export function hasRuntimeIdentifierReference(codeOnly, ident) {
  const escaped = ident.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`\\b${escaped}\\b`, 'g');
  for (const match of codeOnly.matchAll(re)) {
    const start = match.index ?? 0;
    const end = start + ident.length;

    let beforeIdx = start - 1;
    while (beforeIdx >= 0 && /\s/.test(codeOnly[beforeIdx])) {
      beforeIdx -= 1;
    }
    const prevChar = beforeIdx >= 0 ? codeOnly[beforeIdx] : '';

    // Check preceding declaration keyword (`interface Foo`, `type Foo`)
    if (beforeIdx >= 0 && isIdentPart(codeOnly.charCodeAt(beforeIdx))) {
      let kwStart = beforeIdx;
      while (kwStart > 0 && isIdentPart(codeOnly.charCodeAt(kwStart - 1))) {
        kwStart -= 1;
      }
      const prevWord = codeOnly.slice(kwStart, beforeIdx + 1);
      if (prevWord === 'interface' || prevWord === 'type') {
        continue;
      }
    }

    let afterIdx = end;
    while (afterIdx < codeOnly.length && /\s/.test(codeOnly[afterIdx])) {
      afterIdx += 1;
    }
    if (codeOnly[afterIdx] === '?') {
      let optIdx = afterIdx + 1;
      while (optIdx < codeOnly.length && /\s/.test(codeOnly[optIdx])) {
        optIdx += 1;
      }
      if (codeOnly[optIdx] === ':') {
        afterIdx = optIdx;
      }
    }
    const nextChar = afterIdx < codeOnly.length ? codeOnly[afterIdx] : '';

    // Pure object literal key or TS parameter/type field (`{ process: 1 }`, `(process: string)`),
    // UNLESS inside destructuring (`const { process: p } = globalThis`).
    if (nextChar === ':' && (prevChar === '{' || prevChar === ',' || prevChar === '(' || prevChar === ';')) {
      if (prevChar === '(' || prevChar === ';') {
        continue;
      }
      // Check if enclosing `{ ... }` is a destructuring pattern (`} =`) vs object literal
      let scanBrace = end;
      let depth = 1;
      while (scanBrace < codeOnly.length && depth > 0) {
        if (codeOnly[scanBrace] === '{') depth += 1;
        else if (codeOnly[scanBrace] === '}') depth -= 1;
        scanBrace += 1;
      }
      while (scanBrace < codeOnly.length && /\s/.test(codeOnly[scanBrace])) {
        scanBrace += 1;
      }
      if (codeOnly[scanBrace] !== '=') {
        continue;
      }
    }

    return true;
  }
  return false;
}

/**
 * Strip TypeScript type-only `import type` and `export type` statements without crossing statement boundaries.
 * @param {string} commentStripped
 * @returns {string}
 */
export function stripTypeOnlyImportExport(commentStripped) {
  return commentStripped
    .replace(/\bimport\s+type\s+(?:[^;]*?\s+from\s+)?(['"`])(?:\\.|(?!\1)[\s\S])*?\1\s*;?/g, ' ')
    .replace(/\bexport\s+type\s+\{[^;]*?\}(?:\s+from\s+(['"`])(?:\\.|(?!\1)[\s\S])*?\1)?\s*;?/g, ' ');
}

/**
 * Scan JS/TS source code for Node/Deno/Bun host modules or globals that violate Web-Standard purity (`SEC-02`, `SEC-08`).
 * Returns `{ pure: false, violations: ['EMPTY_SOURCE'] }` on empty/whitespace input.
 *
 * @param {unknown} source
 * @returns {{ pure: boolean, violations: string[] }}
 */
export function scanWebStandardPurity(source) {
  if (typeof source !== 'string' || !source.trim()) {
    return { pure: false, violations: ['EMPTY_SOURCE'] };
  }

  const violations = [];
  const pushViolation = (v) => {
    if (!violations.includes(v)) violations.push(v);
  };

  const commentStripped = stripTypeOnlyImportExport(stripJsCommentsPreservingLiterals(source));
  const codeOnly = maskStringAndTemplateBodies(commentStripped);

  const inspectSpecifier = (rawSpec) => {
    const decoded = decodeJsStringSpecifier(String(rawSpec || '')).trim();
    if (!decoded) return;
    if (decoded.startsWith('node:')) {
      pushViolation(`node-specifier:${decoded}`);
      return;
    }
    if (decoded.startsWith('bun:') || decoded === 'bun') {
      pushViolation(`bun-specifier:${decoded}`);
      return;
    }
    if (decoded.startsWith('deno:')) {
      pushViolation(`deno-specifier:${decoded}`);
      return;
    }
    const baseMod = decoded.split('/')[0];
    if (NODE_BUILTIN_MODULES.has(decoded) || NODE_BUILTIN_MODULES.has(baseMod)) {
      pushViolation(`node-builtin:${decoded}`);
    }
  };

  const extractOriginalGroup = (matchObj, groupIdx) => {
    const span = matchObj?.indices?.[groupIdx];
    return span ? commentStripped.slice(span[0], span[1]) : matchObj[groupIdx];
  };

  let match;
  const staticImportRe = /\bimport\s+(?!type\b)[^;]*?\bfrom\s*(['"`])((?:\\.|(?!\1)[\s\S])*)\1/gd;
  while ((match = staticImportRe.exec(codeOnly)) !== null) {
    inspectSpecifier(extractOriginalGroup(match, 2));
  }

  const sideEffectImportRe = /\bimport\s*(['"`])((?:\\.|(?!\1)[\s\S])*)\1/gd;
  while ((match = sideEffectImportRe.exec(codeOnly)) !== null) {
    inspectSpecifier(extractOriginalGroup(match, 2));
  }

  const reExportRe =
    /\bexport\s+(?!type\b)(?:\*(?:\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)?|\{[^;]*?\})\s*from\s*(['"`])((?:\\.|(?!\1)[\s\S])*)\1/gd;
  while ((match = reExportRe.exec(codeOnly)) !== null) {
    inspectSpecifier(extractOriginalGroup(match, 2));
  }

  const dynImportRe =
    /(?<!(?:\.\s*|\?\.\s*|function\s+))\bimport\s*\(\s*(['"`])((?:\\.|(?!\1)(?!\$\{)[\s\S])*)\1\s*\)/gd;
  while ((match = dynImportRe.exec(codeOnly)) !== null) {
    inspectSpecifier(extractOriginalGroup(match, 2));
  }

  const requireRe =
    /(?<!(?:\.\s*|\?\.\s*|function\s+))\brequire\s*\(\s*(['"`])((?:\\.|(?!\1)[\s\S])*)\1\s*\)/gd;
  while ((match = requireRe.exec(codeOnly)) !== null) {
    inspectSpecifier(extractOriginalGroup(match, 2));
  }

  // Non-literal or interpolated dynamic `import(expr)` (`SEC-08`)
  if (
    /(?<!(?:\.\s*|\?\.\s*|function\s+))\bimport\s*\(\s*(?!(?:'[^']*'|"[^"]*"|`[^`$]*`)\s*\))/.test(
      codeOnly
    )
  ) {
    pushViolation('dynamic-import:non-literal');
  }

  // CommonJS `require(...)` and `createRequire(...)` (`SEC-08`)
  if (/(?<!(?:\.\s*|\?\.\s*|function\s+))\brequire\s*\(/.test(codeOnly)) {
    pushViolation('node-global:require');
  }
  if (/\bcreateRequire\b/.test(codeOnly)) {
    pushViolation('node-global:createRequire');
  }

  // Bare `process`, `.process`, `Buffer`, `.Buffer`, `Deno`, `Bun` (`SEC-08`)
  if (hasRuntimeIdentifierReference(codeOnly, 'process') || /\.\s*process\b/.test(codeOnly)) {
    pushViolation('node-global:process');
  }

  if (
    hasRuntimeIdentifierReference(codeOnly, 'Buffer') ||
    /\.\s*Buffer\b/.test(codeOnly) ||
    /\bnew\s+Buffer\s*\(/.test(codeOnly)
  ) {
    pushViolation('node-global:Buffer');
  }

  if (hasRuntimeIdentifierReference(codeOnly, 'Deno') || /\.\s*Deno\b/.test(codeOnly)) {
    pushViolation('host-global:Deno');
  }

  if (hasRuntimeIdentifierReference(codeOnly, 'Bun') || /\.\s*Bun\b/.test(codeOnly)) {
    pushViolation('host-global:Bun');
  }

  // `__dirname`, `__filename`, `import.meta.dirname`, `import.meta.filename` (`SEC-08`)
  if (
    /(?<![.\w$])(?:__dirname|__filename)\b/.test(codeOnly) ||
    /\bimport\s*\.\s*meta\s*\.\s*(?:dirname|filename)\b/.test(codeOnly)
  ) {
    pushViolation('node-global:__dirname/__filename');
  }

  // Computed bracket access on global objects `globalThis[...]` (`SEC-08`)
  if (/\b(?:globalThis|global|window|self)\s*(?:\?\.\s*)?\[/.test(codeOnly)) {
    pushViolation('global-computed-access:globalThis[...]');
  }

  return {
    pure: violations.length === 0,
    violations
  };
}

/**
 * Check whether a brick's source uses pure Web-Standard ECMAScript / Web APIs
 * with zero `node:*` built-ins, `process`, `Buffer`, `Deno`, `Bun`, `globalThis[...]`,
 * non-literal `import(expr)`, or CommonJS `require` / `createRequire`.
 *
 * @param {string} source
 * @returns {boolean}
 */
export function isWebStandardPureBrickSource(source) {
  return scanWebStandardPurity(source).pure;
}

/**
 * Extract all declared binding identifiers from a JS/TS variable declaration list
 * starting immediately after `const`/`let`/`var` (delimiter-aware across `()`, `{}`, `[]`,
 * strings, template literals, and nested destructuring).
 *
 * @param {string} code
 * @param {number} startIdx
 * @returns {string[]}
 */
/**
 * Structurally extract static `import ... from '...'` (and optionally `export ... from '...'`)
 * clauses from comment- and literal-masked JS/TS code without rejecting valid specifier names
 * such as `{ export as save }` or `{ a, b as $import }` inside `{...}` clauses.
 *
 * @param {string} masked
 * @param {string} [original=masked]
 * @param {{ includeExport?: boolean, skipTypeOnly?: boolean }} [options]
 * @returns {Array<{ kind: 'import'|'export', clause: string, specifier: string, isTypeOnly: boolean, start: number, end: number }>}
 */
export function extractStaticFromClauses(
  masked,
  original = masked,
  { includeExport = false, skipTypeOnly = true } = {}
) {
  const results = [];
  const src = typeof masked === 'string' ? masked : '';
  const orig = typeof original === 'string' ? original : src;
  const len = src.length;
  let i = 0;

  const skipWs = (idx) => {
    let p = idx;
    while (p < len && /\s/.test(src[p])) {
      p += 1;
    }
    return p;
  };
  const readWord = (idx) => {
    if (idx >= len) return null;
    const firstCode = src.charCodeAt(idx);
    if (firstCode < 128) {
      if (!isIdentStart(firstCode)) return null;
      let end = idx + 1;
      while (end < len) {
        const cc = src.charCodeAt(end);
        if (cc < 128) {
          if (!isIdentPart(cc)) break;
          end += 1;
          continue;
        }
        IDENT_NAME_STICKY_RE.lastIndex = idx;
        const m = IDENT_NAME_STICKY_RE.exec(src);
        return m ? { word: m[0], end: idx + m[0].length } : { word: src.slice(idx, end), end };
      }
      return { word: src.slice(idx, end), end };
    }
    IDENT_NAME_STICKY_RE.lastIndex = idx;
    const m = IDENT_NAME_STICKY_RE.exec(src);
    return m ? { word: m[0], end: idx + m[0].length } : null;
  };
  const prevNonWsChar = (idx) => {
    let p = idx - 1;
    while (p >= 0 && /\s/.test(src[p])) p -= 1;
    return p >= 0 ? src[p] : '';
  };

  while (i < len) {
    if (!isIdentStart(src.charCodeAt(i))) {
      i += 1;
      continue;
    }
    const id = readWord(i);
    if (!id) {
      i += 1;
      continue;
    }
    const kw = id.word;
    const isImportKw = kw === 'import';
    const isExportKw = kw === 'export';
    if ((!isImportKw && !isExportKw) || prevNonWsChar(i) === '.') {
      i = id.end;
      continue;
    }
    const emitClause = isImportKw || includeExport;

    const afterKw = skipWs(id.end);
    if (afterKw >= len) break;
    const nextCh = src[afterKw];
    if (nextCh === "'" || nextCh === '"' || nextCh === '(' || nextCh === '.') {
      i = id.end;
      continue;
    }

    let p = afterKw;
    let isTypeOnly = false;
    const maybeType = readWord(p);
    if (maybeType && maybeType.word === 'type') {
      const afterType = skipWs(maybeType.end);
      const afterTypeWord = readWord(afterType);
      const afterTypeCh = src[afterType] || '';
      if (
        afterTypeCh === '{' ||
        afterTypeCh === '*' ||
        (afterTypeWord && afterTypeWord.word !== 'from')
      ) {
        isTypeOnly = true;
        p = afterType;
      }
    }

    if (isExportKw && src[p] !== '{' && src[p] !== '*') {
      i = id.end;
      continue;
    }

    const clauseStart = p;
    let braceDepth = 0;
    let closedNamedBrace = false;
    let expectAliasName = false;
    let afterStar = false;
    let matched = false;
    let restartAt = id.end;

    while (p < len) {
      const c = src[p];
      if (c === '{') {
        afterStar = false;
        expectAliasName = false;
        braceDepth += 1;
        p += 1;
        continue;
      }
      if (c === '}') {
        afterStar = false;
        expectAliasName = false;
        if (braceDepth > 0) {
          braceDepth -= 1;
          if (braceDepth === 0) closedNamedBrace = true;
        }
        p += 1;
        continue;
      }
      if (braceDepth > 0) {
        if (c === "'" || c === '"') {
          const q = c;
          p += 1;
          while (p < len) {
            if (src[p] === '\\' && p + 1 < len) {
              p += 2;
              continue;
            }
            if (src[p] === q) {
              p += 1;
              break;
            }
            p += 1;
          }
          continue;
        }
        if (c === ';') {
          restartAt = p + 1;
          break;
        }
        p += 1;
        continue;
      }

      if (/\s/.test(c)) {
        p += 1;
        continue;
      }
      if (c === ';' || c === "'" || c === '"' || c === '`') {
        afterStar = false;
        expectAliasName = false;
        restartAt = c === ';' ? p + 1 : p;
        break;
      }
      if (c === '*') {
        afterStar = true;
        expectAliasName = false;
        p += 1;
        continue;
      }
      const w = readWord(p);
      if (w) {
        if (expectAliasName) {
          expectAliasName = false;
          afterStar = false;
          p = w.end;
          continue;
        }
        if (afterStar && w.word === 'as') {
          afterStar = false;
          expectAliasName = true;
          p = w.end;
          continue;
        }
        afterStar = false;
        if (w.word === 'from') {
          const qPos = skipWs(w.end);
          const q = src[qPos];
          if (q === "'" || q === '"') {
            let specEnd = qPos + 1;
            while (specEnd < len) {
              if (src[specEnd] === '\\' && specEnd + 1 < len) {
                specEnd += 2;
                continue;
              }
              if (src[specEnd] === q) break;
              specEnd += 1;
            }
            if (specEnd < len && src[specEnd] === q) {
              if (emitClause && !(skipTypeOnly && isTypeOnly)) {
                results.push({
                  kind: kw,
                  clause: orig.slice(clauseStart, p).trim(),
                  specifier: orig.slice(qPos + 1, specEnd),
                  isTypeOnly,
                  start: i,
                  end: specEnd + 1
                });
              }
              restartAt = specEnd + 1;
              matched = true;
              break;
            }
          }
        }
        if (closedNamedBrace) {
          restartAt = p;
          break;
        }
        if (w.word === 'import' || w.word === 'export') {
          restartAt = p;
          break;
        }
        p = w.end;
        continue;
      }
      afterStar = false;
      expectAliasName = false;
      if (closedNamedBrace) {
        restartAt = p;
        break;
      }
      p += 1;
    }

    if (!matched && p >= len) {
      i = id.end;
    } else {
      i = Math.max(id.end, restartAt);
    }
  }

  return results;
}

export function extractExportedDeclaratorNames(rawCode, startIdx = 0, preMasked = undefined) {
  let code;
  let initialIdx;
  if (typeof preMasked === 'string') {
    code = preMasked;
    initialIdx = Math.max(0, Math.min(code.length, Number(startIdx) || 0));
  } else {
    const sourceSlice = String(rawCode ?? '').slice(startIdx);
    code = maskStringAndTemplateBodies(stripJsCommentsPreservingLiterals(sourceSlice));
    initialIdx = 0;
  }
  const names = [];
  const len = code.length;
  const skipWs = (idx) => {
    let p = idx;
    while (p < len && /\s/.test(code[p])) p += 1;
    return p;
  };
  const readId = (idx) => {
    if (idx >= len || !isIdentStart(code.charCodeAt(idx))) return null;
    let end = idx + 1;
    while (end < len && isIdentPart(code.charCodeAt(end))) end += 1;
    return { name: code.slice(idx, end), end };
  };
  const skipStringOrTemplate = (idx) => {
    const quote = code[idx];
    let p = idx + 1;
    if (quote === '`') {
      let depth = 0;
      while (p < len) {
        if (code[p] === '\\') {
          p += 2;
          continue;
        }
        if (code[p] === '`' && depth === 0) return p + 1;
        if (code[p] === '$' && code[p + 1] === '{') {
          depth += 1;
          p += 2;
          continue;
        }
        if (code[p] === '{' && depth > 0) depth += 1;
        else if (code[p] === '}' && depth > 0) depth -= 1;
        p += 1;
      }
      return len;
    }
    while (p < len) {
      if (code[p] === '\\') {
        p += 2;
        continue;
      }
      if (code[p] === quote) return p + 1;
      p += 1;
    }
    return len;
  };
  const skipRegexLiteral = (idx) => {
    let p = idx + 1;
    let inCharClass = false;
    while (p < len) {
      const c = code[p];
      if (isJsLineTerminator(c)) return p;
      if (c === '\\' && p + 1 < len && !isJsLineTerminator(code[p + 1])) {
        p += 2;
        continue;
      }
      if (c === '[') {
        inCharClass = true;
        p += 1;
        continue;
      }
      if (c === ']') {
        inCharClass = false;
        p += 1;
        continue;
      }
      if (c === '/' && !inCharClass) {
        p += 1;
        while (p < len && isIdentPart(code.charCodeAt(p))) p += 1;
        return p;
      }
      p += 1;
    }
    return len;
  };
  const matchGenericArgListEnd = (openIdx, { allowDefaultEquals = false } = {}) => {
    let p = openIdx + 1;
    let angle = 1;
    let paren = 0;
    let brace = 0;
    let bracket = 0;
    while (p < len) {
      const c = code[p];
      const n = p + 1 < len ? code[p + 1] : '';
      if (c === '/' && n === '/') {
        while (p < len && !isJsLineTerminator(code[p])) p += 1;
        continue;
      }
      if (c === '/' && n === '*') {
        p += 2;
        while (p < len && !(code[p] === '*' && code[p + 1] === '/')) p += 1;
        p = Math.min(len, p + 2);
        continue;
      }
      if (c === "'" || c === '"' || c === '`') {
        p = skipStringOrTemplate(p);
        continue;
      }
      if (c === '(') paren += 1;
      else if (c === ')') {
        if (paren === 0) return -1;
        paren -= 1;
      } else if (c === '{') brace += 1;
      else if (c === '}') {
        if (brace === 0) return -1;
        brace -= 1;
      } else if (c === '[') bracket += 1;
      else if (c === ']') {
        if (bracket === 0) return -1;
        bracket -= 1;
      } else if (paren === 0 && brace === 0 && bracket === 0) {
        if (c === ';' || (c === '&' && n === '&') || (c === '|' && n === '|')) {
          return -1;
        }
        if (c === '=' && n === '>') {
          p += 2;
          continue;
        }
        if (
          (c === '=' && n === '=') ||
          (c === '!' && n === '=') ||
          (c === '<' && n === '=') ||
          (c === '>' && n === '=')
        ) {
          return -1;
        }
        if (c === '=') {
          if (!allowDefaultEquals) return -1;
          p += 1;
          continue;
        }
        if (c === '<') {
          angle += 1;
        } else if (c === '>') {
          angle -= 1;
          if (angle === 0) {
            const after = skipWs(p + 1);
            const aft = code[after] || '';
            const aftNext = code[after + 1] || '';
            if (
              after >= len ||
              aft === '(' ||
              aft === '`' ||
              aft === '.' ||
              (aft === '?' && aftNext === '.') ||
              aft === '[' ||
              aft === ',' ||
              aft === ';' ||
              aft === ')' ||
              aft === '}' ||
              aft === ']'
            ) {
              return p + 1;
            }
            return -1;
          }
        }
      }
      p += 1;
    }
    return -1;
  };
  const findMatchingBraceEnd = (openBraceIdx) => {
    let r = openBraceIdx + 1;
    let d = 1;
    while (r < len && d > 0) {
      const ch = code[r];
      if (ch === "'" || ch === '"' || ch === '`') {
        r = skipStringOrTemplate(r);
        continue;
      }
      if (ch === '{') d += 1;
      else if (ch === '}') d -= 1;
      r += 1;
    }
    return d === 0 ? r : -1;
  };
  const findMatchingParenEnd = (openParenIdx) => {
    let q = openParenIdx + 1;
    let d = 1;
    while (q < len && d > 0) {
      const ch = code[q];
      const nx = q + 1 < len ? code[q + 1] : '';
      if (ch === '/' && nx === '/') {
        while (q < len && !isJsLineTerminator(code[q])) q += 1;
        continue;
      }
      if (ch === '/' && nx === '*') {
        q += 2;
        while (q < len && !(code[q] === '*' && code[q + 1] === '/')) q += 1;
        q = Math.min(len, q + 2);
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        q = skipStringOrTemplate(q);
        continue;
      }
      if (ch === '(') d += 1;
      else if (ch === ')') d -= 1;
      q += 1;
    }
    return d === 0 ? q : -1;
  };
  const startsAsyncFunctionOnSameLine = (afterIdx) => {
    let q = afterIdx;
    while (q < len) {
      const ch = code[q];
      if (isJsLineTerminator(ch)) return false;
      if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
        q += 1;
        continue;
      }
      if (ch === '/' && code[q + 1] === '*') {
        q += 2;
        while (q < len && !(code[q] === '*' && code[q + 1] === '/')) {
          if (isJsLineTerminator(code[q])) return false;
          q += 1;
        }
        q = Math.min(len, q + 2);
        continue;
      }
      break;
    }
    const nextId = readId(q);
    return Boolean(nextId && nextId.name === 'function');
  };
  const RT_NON_TERMINATING_KEYWORDS = new Set([
    'is',
    'asserts',
    'extends',
    'infer',
    'keyof',
    'typeof',
    'readonly',
    'unique',
    'in',
    'out',
    'new'
  ]);
  const skipTsReturnTypeAnnotation = (afterParenIdx, { allowBrace = false } = {}) => {
    const colonPos = skipWs(afterParenIdx);
    if (colonPos >= len || code[colonPos] !== ':') return -1;
    let q = colonPos + 1;
    let pDepth = 0;
    let bDepth = 0;
    let kDepth = 0;
    let aDepth = 0;
    let sawNewlineRt = false;
    let prevCanEndRtType = false;
    while (q < len) {
      const ch = code[q];
      const nx = q + 1 < len ? code[q + 1] : '';
      if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v' || isJsLineTerminator(ch)) {
        if (isJsLineTerminator(ch)) sawNewlineRt = true;
        q += 1;
        continue;
      }
      if (ch === '/' && nx === '/') {
        while (q < len && !isJsLineTerminator(code[q])) q += 1;
        continue;
      }
      if (ch === '/' && nx === '*') {
        q += 2;
        while (q < len && !(code[q] === '*' && code[q + 1] === '/')) {
          if (isJsLineTerminator(code[q])) sawNewlineRt = true;
          q += 1;
        }
        q = Math.min(len, q + 2);
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        q = skipStringOrTemplate(q);
        sawNewlineRt = false;
        prevCanEndRtType = true;
        continue;
      }
      if (isIdentStart(ch.charCodeAt(0))) {
        const id = readId(q);
        const word = id ? id.name : ch;
        const hadNewlineRt = sawNewlineRt;
        sawNewlineRt = false;
        if (
          pDepth === 0 &&
          bDepth === 0 &&
          kDepth === 0 &&
          aDepth === 0 &&
          hadNewlineRt &&
          prevCanEndRtType &&
          (TOP_LEVEL_ASI_STOP_KEYWORDS.has(word) ||
            (word === 'async' && startsAsyncFunctionOnSameLine(id ? id.end : q + 1)))
        ) {
          return -1;
        }
        q = id ? id.end : q + 1;
        prevCanEndRtType = !RT_NON_TERMINATING_KEYWORDS.has(word);
        continue;
      }
      if (ch >= '0' && ch <= '9') {
        while (q < len && (isIdentPart(code.charCodeAt(q)) || code[q] === '.')) q += 1;
        sawNewlineRt = false;
        prevCanEndRtType = true;
        continue;
      }
      sawNewlineRt = false;
      if (ch === '=' && nx === '>') {
        if (pDepth === 0 && bDepth === 0 && kDepth === 0 && aDepth === 0) {
          return q;
        }
        q += 2;
        prevCanEndRtType = false;
        continue;
      }
      if (ch === '{') {
        if (allowBrace && pDepth === 0 && bDepth === 0 && kDepth === 0 && aDepth === 0) {
          const closeAfter = findMatchingBraceEnd(q);
          if (closeAfter !== -1) {
            const afterChar = code[skipWs(closeAfter)] || '';
            if (
              afterChar === '{' ||
              afterChar === '|' ||
              afterChar === '&' ||
              afterChar === '['
            ) {
              bDepth += 1;
              q += 1;
              prevCanEndRtType = false;
              continue;
            }
          }
          return q;
        }
        bDepth += 1;
        prevCanEndRtType = false;
      } else if (ch === '}') {
        if (bDepth === 0) return -1;
        bDepth -= 1;
        prevCanEndRtType = true;
      } else if (ch === '(') {
        pDepth += 1;
        prevCanEndRtType = false;
      } else if (ch === ')') {
        if (pDepth === 0) return -1;
        pDepth -= 1;
        prevCanEndRtType = true;
      } else if (ch === '[') {
        kDepth += 1;
        prevCanEndRtType = false;
      } else if (ch === ']') {
        if (kDepth === 0) return -1;
        kDepth -= 1;
        prevCanEndRtType = true;
      } else if (ch === '<') {
        aDepth += 1;
        prevCanEndRtType = false;
      } else if (ch === '>') {
        if (aDepth > 0) aDepth -= 1;
        prevCanEndRtType = true;
      } else if (
        (ch === ',' || ch === ';') &&
        pDepth === 0 &&
        bDepth === 0 &&
        kDepth === 0 &&
        aDepth === 0
      ) {
        return -1;
      } else {
        prevCanEndRtType = false;
      }
      q += 1;
    }
    return -1;
  };
  const isFollowedByArrowAfterParams = (openParenIdx) => {
    if (openParenIdx >= len || code[openParenIdx] !== '(') return false;
    const afterClose = findMatchingParenEnd(openParenIdx);
    if (afterClose === -1) return false;
    const afterWs = skipWs(afterClose);
    if (code[afterWs] === '=' && code[afterWs + 1] === '>') return true;
    if (code[afterWs] === ':') {
      const rtEnd = skipTsReturnTypeAnnotation(afterWs, { allowBrace: false });
      return rtEnd !== -1 && code[rtEnd] === '=' && code[rtEnd + 1] === '>';
    }
    return false;
  };
  const skipInitializer = (startPos, { stopOnBrace = false, stopOnBracket = false, stopOnSemi = false } = {}) => {
    let p = startPos;
    let paren = 0;
    let brace = 0;
    let bracket = 0;
    let ternaryDepth = 0;
    let canStartRegex = true;
    let afterDot = false;
    let stmtBoundary = false;
    let pendingControlKeyword = null;
    let pendingBlockBrace = false;
    let pendingDeclHeader = false;
    let pendingFuncExprHeader = false;
    let pendingFuncExprBrace = false;
    let pendingAsyncArrow = false;
    let pendingGenericArrowParen = false;
    let pendingTypeAssertion = false;
    let sawNewline = false;
    let prevTokenCanEndStmt = false;
    const parenStack = [];
    const parenMetaStack = [];
    const braceStack = [];
    const classDeclStack = [];
    const exprTernaryStack = [];
    const isInStmtFrame = () => {
      const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
      const inStmtLike =
        topBrace === null || topBrace.kind === 'block' || topBrace.kind === 'fn-expr';
      const refParenDepth = topBrace ? topBrace.parenDepth : 0;
      const refBracketDepth = topBrace ? topBrace.bracketDepth : 0;
      return (
        inStmtLike &&
        parenStack.length === refParenDepth &&
        bracket === refBracketDepth
      );
    };
    const isInClassBody = () => {
      const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
      return (
        topBrace !== null &&
        (topBrace.kind === 'class-decl' || topBrace.kind === 'class-expr') &&
        parenStack.length === topBrace.parenDepth &&
        bracket === topBrace.bracketDepth
      );
    };
    const matchesClassFrame = (entry) =>
      entry.braceDepth === braceStack.length &&
      entry.parenDepth === parenStack.length &&
      entry.bracketDepth === bracket;
    const pruneClassDeclStack = () => {
      while (classDeclStack.length > 0) {
        const top = classDeclStack[classDeclStack.length - 1];
        if (
          braceStack.length < top.braceDepth ||
          parenStack.length < top.parenDepth ||
          bracket < top.bracketDepth
        ) {
          classDeclStack.pop();
        } else {
          break;
        }
      }
    };
    const popTopClassIfSameFrame = () => {
      if (classDeclStack.length > 0 && matchesClassFrame(classDeclStack[classDeclStack.length - 1])) {
        return classDeclStack.pop();
      }
      return null;
    };

    while (p < len) {
      const c = code[p];
      const n = p + 1 < len ? code[p + 1] : '';
      if (c === ' ' || c === '\t' || c === '\f' || c === '\v' || isJsLineTerminator(c)) {
        if (isJsLineTerminator(c)) sawNewline = true;
        p += 1;
        continue;
      }
      if (c === '/' && n === '/') {
        while (p < len && !isJsLineTerminator(code[p])) p += 1;
        continue;
      }
      if (c === '/' && n === '*') {
        p += 2;
        while (p < len && !(code[p] === '*' && code[p + 1] === '/')) {
          if (isJsLineTerminator(code[p])) sawNewline = true;
          p += 1;
        }
        p = Math.min(len, p + 2);
        continue;
      }
      if (c === "'" || c === '"' || c === '`') {
        p = skipStringOrTemplate(p);
        canStartRegex = false;
        afterDot = false;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        pendingAsyncArrow = false;
        pendingGenericArrowParen = false;
        pendingTypeAssertion = false;
        stmtBoundary = false;
        sawNewline = false;
        prevTokenCanEndStmt = true;
        continue;
      }
      if (c === '/' && canStartRegex && n !== '/' && n !== '*') {
        p = skipRegexLiteral(p);
        canStartRegex = false;
        afterDot = false;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        pendingAsyncArrow = false;
        pendingGenericArrowParen = false;
        pendingTypeAssertion = false;
        stmtBoundary = false;
        sawNewline = false;
        prevTokenCanEndStmt = true;
        continue;
      }
      if (isIdentStart(c.charCodeAt(0))) {
        const wordStart = p;
        const id = readId(p);
        const word = id ? id.name : c;
        p = id ? id.end : p + 1;
        const hadNewline = sawNewline;
        sawNewline = false;
        if (
          !stopOnBrace &&
          !stopOnBracket &&
          paren === 0 &&
          brace === 0 &&
          bracket === 0 &&
          ternaryDepth === 0 &&
          !pendingTypeAssertion &&
          !afterDot &&
          hadNewline &&
          prevTokenCanEndStmt &&
          (TOP_LEVEL_ASI_STOP_KEYWORDS.has(word) ||
            (word === 'async' && startsAsyncFunctionOnSameLine(p)))
        ) {
          return wordStart;
        }
        const wasAfterDot = afterDot;
        const wasPrevCanEndStmt = prevTokenCanEndStmt;
        pendingTypeAssertion = false;
        pendingAsyncArrow = false;
        pendingGenericArrowParen = false;
        if (wasAfterDot) {
          afterDot = false;
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = true;
        } else if (word === 'await' && pendingControlKeyword === 'for') {
          pendingControlKeyword = 'for-await';
          pendingBlockBrace = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          canStartRegex = true;
          prevTokenCanEndStmt = false;
        } else if (CONTROL_HEADER_KEYWORDS.has(word)) {
          pendingControlKeyword = word;
          pendingBlockBrace = BLOCK_BODY_KEYWORDS.has(word);
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          popTopClassIfSameFrame();
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = false;
        } else if (BLOCK_BODY_KEYWORDS.has(word)) {
          pendingControlKeyword = null;
          pendingBlockBrace = true;
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          popTopClassIfSameFrame();
          stmtBoundary = word === 'else' || word === 'do';
          canStartRegex = word === 'else' || word === 'do';
          prevTokenCanEndStmt = false;
        } else if (
          pendingDeclHeader ||
          pendingFuncExprHeader ||
          (classDeclStack.length > 0 && matchesClassFrame(classDeclStack[classDeclStack.length - 1]))
        ) {
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = false;
        } else if (
          word === 'static' &&
          (isInClassBody() || stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt))
        ) {
          pendingControlKeyword = null;
          pendingBlockBrace = true;
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = false;
        } else if (word === 'function') {
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingFuncExprBrace = false;
          if (stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt)) {
            pendingDeclHeader = true;
            pendingFuncExprHeader = false;
          } else {
            pendingDeclHeader = false;
            pendingFuncExprHeader = true;
          }
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = false;
        } else if (word === 'class') {
          if (isInClassBody() && (stmtBoundary || (hadNewline && prevTokenCanEndStmt))) {
            pendingControlKeyword = null;
            pendingBlockBrace = false;
            pendingDeclHeader = false;
            pendingFuncExprHeader = false;
            pendingFuncExprBrace = false;
            stmtBoundary = false;
            canStartRegex = false;
            prevTokenCanEndStmt = true;
          } else {
            const isDecl = stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt);
            pendingControlKeyword = null;
            pendingBlockBrace = false;
            pendingDeclHeader = false;
            pendingFuncExprHeader = false;
            pendingFuncExprBrace = false;
            classDeclStack.push({
              braceDepth: braceStack.length,
              parenDepth: parenStack.length,
              bracketDepth: bracket,
              isDecl
            });
            stmtBoundary = false;
            canStartRegex = false;
            prevTokenCanEndStmt = false;
          }
        } else if (word === 'export' || word === 'default') {
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          stmtBoundary = stmtBoundary || word === 'export';
          canStartRegex = false;
          prevTokenCanEndStmt = false;
        } else if (word === 'async') {
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          pendingAsyncArrow = true;
          stmtBoundary = stmtBoundary || (hadNewline && isInStmtFrame() && prevTokenCanEndStmt);
          canStartRegex = false;
          prevTokenCanEndStmt = true;
        } else if ((word === 'as' || word === 'satisfies') && wasPrevCanEndStmt) {
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          pendingTypeAssertion = true;
          stmtBoundary = false;
          canStartRegex = false;
          prevTokenCanEndStmt = false;
        } else {
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          canStartRegex = REGEX_PRECEDING_KEYWORDS.has(word);
          prevTokenCanEndStmt =
            !REGEX_PRECEDING_KEYWORDS.has(word) || word === 'return' || word === 'yield';
        }
        continue;
      }
      if (c >= '0' && c <= '9') {
        while (p < len && (isIdentPart(code.charCodeAt(p)) || code[p] === '.')) p += 1;
        canStartRegex = false;
        afterDot = false;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        pendingAsyncArrow = false;
        pendingGenericArrowParen = false;
        pendingTypeAssertion = false;
        stmtBoundary = false;
        sawNewline = false;
        prevTokenCanEndStmt = true;
        continue;
      }
      const wasPendingAsync = pendingAsyncArrow;
      if (c === '<') {
        const isFuncHeaderGeneric = pendingDeclHeader || pendingFuncExprHeader;
        const isAsyncGenericCandidate = pendingAsyncArrow;
        pendingAsyncArrow = false;
        pendingGenericArrowParen = false;
        let genericEnd = -1;
        let isLeadingGenericArrow = false;
        let acceptGeneric = false;
        if (isAsyncGenericCandidate) {
          const arrowCandidateEnd = matchGenericArgListEnd(p, { allowDefaultEquals: true });
          if (arrowCandidateEnd !== -1 && isFollowedByArrowAfterParams(skipWs(arrowCandidateEnd))) {
            genericEnd = arrowCandidateEnd;
            isLeadingGenericArrow = true;
            acceptGeneric = true;
          } else {
            const nonArrowEnd = matchGenericArgListEnd(p, { allowDefaultEquals: false });
            if (nonArrowEnd !== -1) {
              genericEnd = nonArrowEnd;
              acceptGeneric = true;
            }
          }
        } else {
          genericEnd = matchGenericArgListEnd(p, {
            allowDefaultEquals: canStartRegex || isFuncHeaderGeneric
          });
          if (genericEnd !== -1) {
            isLeadingGenericArrow = canStartRegex && code[skipWs(genericEnd)] === '(';
            acceptGeneric = isFuncHeaderGeneric || isLeadingGenericArrow || !canStartRegex;
          }
        }
        if (acceptGeneric && genericEnd !== -1) {
          p = genericEnd;
          canStartRegex = false;
          afterDot = false;
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingFuncExprBrace = false;
          pendingGenericArrowParen = isLeadingGenericArrow;
          pendingTypeAssertion = false;
          stmtBoundary = false;
          sawNewline = false;
          prevTokenCanEndStmt = false;
          continue;
        }
      } else {
        pendingAsyncArrow = false;
      }
      if (c === '.' || (c === '?' && n === '.' && !(code[p + 2] >= '0' && code[p + 2] <= '9'))) {
        pendingGenericArrowParen = false;
        pendingTypeAssertion = false;
        if (c === '.' && n === '.' && code[p + 2] === '.') {
          p += 3;
          canStartRegex = true;
          afterDot = false;
          pendingControlKeyword = null;
          pendingBlockBrace = false;
          pendingDeclHeader = false;
          pendingFuncExprHeader = false;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          sawNewline = false;
          prevTokenCanEndStmt = false;
          continue;
        }
        p += c === '?' ? 2 : 1;
        canStartRegex = false;
        afterDot = true;
        pendingControlKeyword = null;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = false;
        sawNewline = false;
        prevTokenCanEndStmt = false;
        continue;
      }
      afterDot = false;
      sawNewline = false;
      pendingTypeAssertion = false;
      if (c === '(') {
        const frameKind =
          pendingControlKeyword !== null
            ? 'control-header'
            : pendingDeclHeader
              ? 'decl-header'
              : pendingFuncExprHeader
                ? 'fn-expr-header'
                : pendingGenericArrowParen
                  ? 'generic-arrow-header'
                  : 'expr';
        parenStack.push(frameKind);
        parenMetaStack.push({
          braceDepth: braceStack.length,
          bracketDepth: bracket,
          ternaryDepth: 0,
          hasOwnColon: false,
          isArrowCandidate:
            canStartRegex || wasPendingAsync || frameKind === 'generic-arrow-header'
        });
        exprTernaryStack.push(ternaryDepth);
        ternaryDepth = 0;
        paren += 1;
        pendingControlKeyword = null;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        pendingBlockBrace = false;
        pendingGenericArrowParen = false;
        stmtBoundary = false;
        canStartRegex = true;
        prevTokenCanEndStmt = false;
        p += 1;
        continue;
      }
      pendingGenericArrowParen = false;
      pendingControlKeyword = null;
      if (c === ')') {
        paren = Math.max(0, paren - 1);
        const frame = parenStack.length > 0 ? parenStack.pop() : 'expr';
        const parenMeta =
          parenMetaStack.length > 0
            ? parenMetaStack.pop()
            : { braceDepth: 0, bracketDepth: 0, ternaryDepth: 0, hasOwnColon: false, isArrowCandidate: false };
        ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
        pruneClassDeclStack();
        pendingFuncExprHeader = false;
        const isPlausibleTernaryArrowHeader =
          frame === 'decl-header' ||
          frame === 'fn-expr-header' ||
          frame === 'generic-arrow-header' ||
          (parenMeta.isArrowCandidate && parenMeta.hasOwnColon);
        const shouldProbeReturnType =
          frame !== 'control-header' && (ternaryDepth === 0 || isPlausibleTernaryArrowHeader);
        if (shouldProbeReturnType) {
          const allowBrace =
            ternaryDepth === 0 && (frame === 'decl-header' || frame === 'fn-expr-header');
          const rtEnd = skipTsReturnTypeAnnotation(p + 1, { allowBrace });
          if (rtEnd !== -1) {
            const isArrowRt = code[rtEnd] === '=' && code[rtEnd + 1] === '>';
            const acceptRt =
              ternaryDepth === 0 || (isArrowRt && isPlausibleTernaryArrowHeader);
            if (acceptRt) {
              p = rtEnd;
              canStartRegex = false;
              pendingBlockBrace = frame === 'decl-header';
              pendingFuncExprBrace = frame === 'fn-expr-header';
              stmtBoundary = false;
              prevTokenCanEndStmt = false;
              continue;
            }
          }
        }
        if (frame === 'control-header') {
          canStartRegex = true;
          pendingBlockBrace = true;
          pendingFuncExprBrace = false;
          stmtBoundary = true;
          prevTokenCanEndStmt = false;
        } else if (frame === 'decl-header') {
          canStartRegex = false;
          pendingBlockBrace = true;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          prevTokenCanEndStmt = false;
        } else if (frame === 'fn-expr-header') {
          canStartRegex = false;
          pendingBlockBrace = false;
          pendingFuncExprBrace = true;
          stmtBoundary = false;
          prevTokenCanEndStmt = false;
        } else {
          canStartRegex = false;
          pendingBlockBrace = false;
          pendingFuncExprBrace = false;
          stmtBoundary = false;
          prevTokenCanEndStmt = true;
        }
        p += 1;
        continue;
      }
      if (c === '{') {
        const classEntry = popTopClassIfSameFrame();
        const isClassBodyBrace = classEntry !== null;
        const isFuncExprBrace = !isClassBodyBrace && pendingFuncExprBrace;
        const isBlockBrace = pendingBlockBrace || (!isClassBodyBrace && stmtBoundary);
        braceStack.push({
          kind: isClassBodyBrace
            ? classEntry.isDecl
              ? 'class-decl'
              : 'class-expr'
            : isFuncExprBrace
              ? 'fn-expr'
              : isBlockBrace
                ? 'block'
                : 'expr',
          parenDepth: parenStack.length,
          bracketDepth: bracket
        });
        exprTernaryStack.push(ternaryDepth);
        ternaryDepth = 0;
        brace += 1;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        stmtBoundary = isBlockBrace || isFuncExprBrace || isClassBodyBrace;
        canStartRegex = true;
        prevTokenCanEndStmt = false;
      } else if (c === '}') {
        if (stopOnBrace && paren === 0 && brace === 0 && bracket === 0) break;
        brace = Math.max(0, brace - 1);
        const braceFrame = braceStack.length > 0 ? braceStack.pop() : { kind: 'block', parenDepth: 0, bracketDepth: 0 };
        ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
        pruneClassDeclStack();
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        const isBlockClose = braceFrame.kind === 'block' || braceFrame.kind === 'class-decl';
        canStartRegex = isBlockClose;
        stmtBoundary = isBlockClose;
        prevTokenCanEndStmt = true;
      } else if (c === '[') {
        bracket += 1;
        exprTernaryStack.push(ternaryDepth);
        ternaryDepth = 0;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        canStartRegex = true;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
      } else if (c === ']') {
        if (stopOnBracket && paren === 0 && brace === 0 && bracket === 0) break;
        bracket = Math.max(0, bracket - 1);
        ternaryDepth = exprTernaryStack.length > 0 ? exprTernaryStack.pop() : 0;
        pruneClassDeclStack();
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        canStartRegex = false;
        stmtBoundary = false;
        prevTokenCanEndStmt = true;
      } else if ((c === ',' || (stopOnSemi && c === ';')) && paren === 0 && brace === 0 && bracket === 0) {
        break;
      } else if (c === ';') {
        ternaryDepth = 0;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        canStartRegex = true;
        stmtBoundary = true;
        prevTokenCanEndStmt = false;
      } else if (c === '*' && (pendingDeclHeader || pendingFuncExprHeader)) {
        canStartRegex = false;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
      } else if ((c === '+' && n === '+') || (c === '-' && n === '-')) {
        p += 2;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        canStartRegex = false;
        stmtBoundary = false;
        prevTokenCanEndStmt = true;
        continue;
      } else if (c === '=' && n === '>') {
        p += 2;
        pendingBlockBrace = true;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        canStartRegex = true;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
        continue;
      } else if (c === '?' && n === '?') {
        p += 2;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        canStartRegex = true;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
        continue;
      } else if (c === '?') {
        ternaryDepth += 1;
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        canStartRegex = true;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
      } else if (c === ':') {
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        popTopClassIfSameFrame();
        if (ternaryDepth > 0) {
          ternaryDepth -= 1;
          stmtBoundary = false;
        } else {
          if (parenMetaStack.length > 0) {
            const topParen = parenMetaStack[parenMetaStack.length - 1];
            if (
              braceStack.length === topParen.braceDepth &&
              bracket === topParen.bracketDepth &&
              ternaryDepth === topParen.ternaryDepth
            ) {
              topParen.hasOwnColon = true;
            }
          }
          const topBrace = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
          const inBlockFrame =
            topBrace === null || topBrace.kind === 'block' || topBrace.kind === 'fn-expr';
          const refParenDepth = topBrace ? topBrace.parenDepth : 0;
          const refBracketDepth = topBrace ? topBrace.bracketDepth : 0;
          stmtBoundary =
            inBlockFrame &&
            parenStack.length === refParenDepth &&
            bracket === refBracketDepth;
        }
        canStartRegex = true;
        prevTokenCanEndStmt = false;
      } else {
        pendingBlockBrace = false;
        pendingDeclHeader = false;
        pendingFuncExprHeader = false;
        pendingFuncExprBrace = false;
        if (c === ',' || c === '=') popTopClassIfSameFrame();
        canStartRegex = true;
        stmtBoundary = false;
        prevTokenCanEndStmt = false;
      }
      p += 1;
    }
    return p;
  };
  const collectPattern = (idx) => {
    let p = skipWs(idx);
    const ch = code[p];
    if (ch === '{') {
      p += 1;
      while (p < len) {
        p = skipWs(p);
        if (code[p] === '}') return p + 1;
        if (code[p] === ',') {
          p += 1;
          continue;
        }
        if (code.slice(p, p + 3) === '...') {
          p = collectPattern(p + 3);
          continue;
        }
        if (code[p] === '[') {
          let depth = 1;
          p += 1;
          while (p < len && depth > 0) {
            if (code[p] === "'" || code[p] === '"' || code[p] === '`') p = skipStringOrTemplate(p);
            else {
              if (code[p] === '[') depth += 1;
              else if (code[p] === ']') depth -= 1;
              p += 1;
            }
          }
          p = skipWs(p);
          if (code[p] === ':') p = collectPattern(p + 1);
        } else if (code[p] === "'" || code[p] === '"') {
          p = skipStringOrTemplate(p);
          p = skipWs(p);
          if (code[p] === ':') p = collectPattern(p + 1);
        } else {
          const id = readId(p);
          if (!id) {
            p += 1;
            continue;
          }
          p = skipWs(id.end);
          if (code[p] === ':') {
            p = collectPattern(p + 1);
          } else {
            names.push(id.name);
          }
        }
        p = skipWs(p);
        if (code[p] === '=') {
          p = skipInitializer(p + 1, { stopOnBrace: true });
        }
      }
      return p;
    }
    if (ch === '[') {
      p += 1;
      while (p < len) {
        p = skipWs(p);
        if (code[p] === ']') return p + 1;
        if (code[p] === ',') {
          p += 1;
          continue;
        }
        if (code.slice(p, p + 3) === '...') {
          p = collectPattern(p + 3);
          continue;
        }
        p = collectPattern(p);
        p = skipWs(p);
        if (code[p] === '=') {
          p = skipInitializer(p + 1, { stopOnBracket: true });
        }
      }
      return p;
    }
    const id = readId(p);
    if (id) {
      names.push(id.name);
      return id.end;
    }
    return p + 1;
  };

  let i = skipWs(initialIdx);
  while (i < len) {
    i = collectPattern(i);
    i = skipWs(i);
    // Optional TypeScript type annotation `: ...` before `=` / `,` / `;`
    if (code[i] === ':') {
      i += 1;
      let paren = 0;
      let brace = 0;
      let bracket = 0;
      let angle = 0;
      while (i < len) {
        const c = code[i];
        if (c === "'" || c === '"' || c === '`') {
          i = skipStringOrTemplate(i);
          continue;
        }
        if (c === '=' && code[i + 1] === '>') {
          i += 2;
          continue;
        }
        if (c === '(') paren += 1;
        else if (c === ')') paren = Math.max(0, paren - 1);
        else if (c === '{') brace += 1;
        else if (c === '}') brace = Math.max(0, brace - 1);
        else if (c === '[') bracket += 1;
        else if (c === ']') bracket = Math.max(0, bracket - 1);
        else if (c === '<') angle += 1;
        else if (c === '>' && angle > 0) angle -= 1;
        else if ((c === '=' || c === ',' || c === ';') && paren === 0 && brace === 0 && bracket === 0 && angle === 0) {
          break;
        }
        i += 1;
      }
    }
    i = skipWs(i);
    if (code[i] === '=') {
      i = skipInitializer(i + 1, { stopOnSemi: true });
    }
    i = skipWs(i);
    if (code[i] === ',') {
      i = skipWs(i + 1);
      continue;
    }
    break;
  }

  return names;
}

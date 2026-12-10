/**
 * scanner-engine.js
 * Client-side credential detection engine - runs entirely in the browser.
 * No network requests. No file ever leaves the user's device.
 *
 * Ported from the tested Python engine.py, covering:
 * - key-name matching (always redacts, overrides placeholder allow-list)
 * - value-pattern matching (IPs, connection strings, tokens, JWTs, etc.)
 * - entropy detection (tuned to exclude identifier-style strings)
 * - placeholder allow-list (only suppresses value/entropy matches)
 * - multi-line concatenated secrets: Python parenthesized string
 *   concatenation, and Java/JavaScript/C# "+"-operator concatenation
 *   (both leading-+ and trailing-+ styles) - see scanMultilinePython()/
 *   scanMultilinePlus() below. Matches the desktop app's coverage exactly:
 *   Go is not covered (same known limitation as engine.py), and neither
 *   is a multi-line JS/TS template literal.
 * - placeholder mode: an opt-in alternative to the shared MASK where every
 *   finding instead gets a deterministic, typed placeholder like
 *   <PASSWORD_1>/<API_KEY_1> - see PlaceholderRegistry and scanFiles()'s
 *   `options.placeholderMode` below.
 * - ignore-list reconciliation (hashValue()/applyIgnores()): same
 *   hash-verification approach as the desktop app's check_ignore() - a
 *   finding whose value's hash matches a stored ignore is suppressed; one
 *   whose value has since changed reappears, flagged, rather than being
 *   silently suppressed. Persistence itself (IndexedDB) lives in
 *   storage.js, not here - this file only contains the pure, storage-
 *   independent reconciliation logic, so it stays testable under plain
 *   Node with no browser/IndexedDB involved.
 * - config-line shapes beyond bareword "key=value"/"key: value": JSON
 *   quoted keys, XML element text, and XML/.config attribute pairs
 *   (<add key=".." value=".."/>) - see findKeyValue()/KV_PATTERN_CONFIGS
 *   below, ported from engine.py's _KV_JSON_KEY/_KV_XML_ELEMENT/
 *   _KV_XML_ATTR_PAIR. Redaction now reconstructs the line from the exact
 *   text before/after the value's own span (quoteWrap()) instead of a
 *   whole-line substring search, which also fixed a latent bug: a quoted
 *   value's quotes are now preserved in the output (previously stripped
 *   for every format, which silently produced invalid JSON for a redacted
 *   JSON string value).
 *
 * Known limitations (not yet ported - out of scope so far, not fixed by
 * omission):
 * - YAML's "force_quote" nuance (quoteWrap() here has no equivalent) -
 *   engine.py double-quotes an unquoted YAML scalar's mask because a bare
 *   leading "*" is YAML's alias-reference syntax; this file does not yet
 *   apply that same force-quoting.
 * - No parser-backed JSON/XML handling - these are still regex/line-based,
 *   same as engine.py, with the same inherent edge cases that implies.
 */

const MASK = "***REDACTED***";

const CONFIG_EXTENSIONS = new Set([".properties", ".yml", ".yaml", ".json", ".xml", ".ini", ".conf", ".cfg", ".config"]);
const CODE_EXTENSIONS = {
  ".java": "java", ".py": "python",
  ".js": "javascript", ".jsx": "javascript", ".ts": "javascript", ".tsx": "javascript",
  ".go": "go", ".cs": "csharp", ".dart": "dart",
};
const CONFIG_FILENAMES = new Set([".env"]);
const SKIP_DIRS = new Set([".git", "node_modules", "__pycache__", ".venv", "venv", "target", "dist", "build", ".idea", ".vscode"]);

// ---------------------------------------------------------------------
// Shared ruleset loading. `rules-data.js` is generated FROM
// rules_default.yaml by the Python project's export_rules.py - the single
// source of truth for what counts as a key pattern, value pattern, code
// pattern, and placeholder-allowlist entry. When it's available (loaded as
// a <script> before this file in a browser, exposing `window.RULES`; or
// via Node's `require()` when this file is loaded directly, e.g. by the
// test script), every rule category below is built from it, so the two
// engines can never silently drift apart the way a hand-duplicated copy
// could. The FALLBACK_* constants further down exist only for resilience
// if rules-data.js is ever missing or fails to load - they are a snapshot,
// not the intended steady-state source, and won't automatically pick up a
// future rules_default.yaml change the way the live data path does.
// ---------------------------------------------------------------------
const SHARED_RULES = (function () {
  if (typeof window !== "undefined" && window.RULES) return window.RULES;
  if (typeof require === "function") {
    try {
      return require("./rules-data.js");
    } catch (e) {
      return null;
    }
  }
  return null;
})();

// Data-driven pattern sources (from rules_default.yaml via export_rules.py)
// may include a Python-style inline `(?i)` case-insensitive flag, which is
// not valid regex syntax in JavaScript. Every pattern in this engine is
// already matched case-insensitively regardless, so this strips it and
// applies the "i" flag externally instead.
function compileSharedPattern(source) {
  const cleaned = source.startsWith("(?i)") ? source.slice(4) : source;
  return new RegExp(cleaned, "i");
}

// Matches the "\w*(?:kw1|kw2|...)\w*" shape used by most code_patterns to
// let a suspicious keyword appear anywhere inside a larger variable name,
// and the "[^"']*(?:kw1|...)[^"']*" shape used by the getenv-style pattern
// to let a keyword appear anywhere inside a quoted string literal (e.g. an
// env var name) - mirrors engine.py's _CODE_IDENT_WRAP_WORD/_CODE_IDENT_WRAP_QUOTED.
const CODE_IDENT_WRAP_WORD = /\\w\*\(\?:([^)]*)\)\\w\*/;
const CODE_IDENT_WRAP_QUOTED = /\[\^"'\]\*\(\?:([^)]*)\)\[\^"'\]\*/;

// Wraps the suspicious-keyword alternation (and the \w*/[^"']* run around
// it) in named groups "ident"/"kw" - mirrors engine.py's
// _bound_code_pattern(). Doesn't change what the pattern matches, but lets
// passesIdentifierBoundary() below check afterwards that the keyword is a
// real segment of the identifier/env-var name (the whole thing, a
// snake_case piece, or a camelCase piece) and not just a substring of an
// unrelated longer word (e.g. "auth" inside "author", "key" inside
// "monkey"). A pattern whose source doesn't match either wrap shape (e.g.
// a custom code_pattern added through the rules editor with a different
// shape) is returned unchanged - passesIdentifierBoundary() always accepts
// those, exactly as before this existed.
function boundCodePattern(raw) {
  let m = raw.match(CODE_IDENT_WRAP_WORD);
  if (m) {
    return raw.replace(m[0], `(?<ident>\\w*(?<kw>${m[1]})\\w*)`);
  }
  m = raw.match(CODE_IDENT_WRAP_QUOTED);
  if (m) {
    return raw.replace(m[0], `(?<ident>[^"']*(?<kw>${m[1]})[^"']*)`);
  }
  return raw;
}

// One side of a camelCase-aware identifier-boundary check - mirrors
// engine.py's _char_boundary_ok(): `adjacentChar` (the char just outside
// the matched keyword, or null at the edge of the identifier) is a valid
// boundary if there's no adjacent char, if it isn't a letter (digit/
// underscore/etc. all count as separators), or if it's a letter whose
// case differs from `keywordChar` (a camelCase transition, e.g. the "i"/"K"
// join in "apiKey").
function codeCharBoundaryOk(adjacentChar, keywordChar) {
  if (adjacentChar == null) return true;
  if (!/[A-Za-z]/.test(adjacentChar)) return true;
  return (adjacentChar === adjacentChar.toLowerCase()) !== (keywordChar === keywordChar.toLowerCase());
}

// Mirrors engine.py's _passes_identifier_boundary(): rejects a code_pattern
// match whose suspicious keyword ("kw") is merely a substring of an
// unrelated, longer identifier/env-var name ("ident") rather than a genuine
// whole word, snake_case segment, or camelCase segment of it. A match whose
// pattern has no ident/kw groups (see boundCodePattern()) is always
// accepted. Requires the pattern to have been compiled with the "d"
// (hasIndices) flag, so named-group start/end offsets are available.
function passesCodeIdentifierBoundary(match) {
  const groupIndices = match.indices && match.indices.groups;
  if (!groupIndices || groupIndices.ident === undefined || groupIndices.kw === undefined) {
    return true;
  }
  const [identStart, identEnd] = groupIndices.ident;
  const [kwStart, kwEnd] = groupIndices.kw;
  const text = match.input;
  const prevChar = kwStart > identStart ? text[kwStart - 1] : null;
  const nextChar = kwEnd < identEnd ? text[kwEnd] : null;
  return codeCharBoundaryOk(prevChar, text[kwStart]) && codeCharBoundaryOk(nextChar, text[kwEnd - 1]);
}

// Like `text.match(pattern)`, but skips over any match rejected by
// passesCodeIdentifierBoundary() - mirrors engine.py's
// _find_valid_code_match(). `pattern` itself is never mutated/reused with
// a "g" flag - a throwaway global clone drives the iteration so callers
// can keep treating `pattern` as an ordinary single-match pattern.
function findValidCodeMatch(pattern, text) {
  const globalPattern = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : pattern.flags + "g");
  let m;
  while ((m = globalPattern.exec(text)) !== null) {
    if (passesCodeIdentifierBoundary(m)) return m;
    if (m[0].length === 0) globalPattern.lastIndex++;
  }
  return null;
}

// Compiles one code_pattern source string with the identifier-boundary
// wrapper and the flags passesCodeIdentifierBoundary() needs ("i" - every
// code_pattern is matched case-insensitively; "d" - hasIndices, for named-
// group offsets).
function compileCodePattern(source) {
  const cleaned = source.startsWith("(?i)") ? source.slice(4) : source;
  return new RegExp(boundCodePattern(cleaned), "id");
}

// One side of a strict (config-key-style) boundary check - mirrors
// engine.py's _strict_boundary_ok(): only a non-alphanumeric char (or no
// char at all) counts as a separator, no camelCase allowance, since
// config/env keys are conventionally snake_case/dot/kebab-case (e.g.
// "db_port"/"db.port" should match a "port" rule but "support" should not).
function strictBoundaryOk(adjacentChar) {
  return adjacentChar == null || !/[A-Za-z0-9]/.test(adjacentChar);
}

function keyPatternMatchesStrict(source, text) {
  const re = new RegExp(source, "gi");
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) { re.lastIndex++; continue; }
    const start = m.index;
    const end = start + m[0].length;
    const prevChar = start > 0 ? text[start - 1] : null;
    const nextChar = end < text.length ? text[end] : null;
    if (strictBoundaryOk(prevChar) && strictBoundaryOk(nextChar)) return true;
  }
  return false;
}

// Last-known-good snapshot of rules_default.yaml, used only if rules-data.js
// is missing/fails to load. Keep in sync manually if this ever needs to be
// relied on for long; the live path above is what should normally be used.
const FALLBACK_KEY_PATTERN_SOURCES = [
  "password", "passwd", "pwd", "secret", "token", "api[_-]?key", "apikey",
  "access[_-]?key", "private[_-]?key", "client[_-]?secret", "auth",
  "credential", "connection[_-]?string", "conn[_-]?str", "jdbc",
  "datasource\\.url", "db\\.url", "db\\.host", "db\\.password", "db\\.username",
  "host", "hostname", "ip[_-]?address", "endpoint", "url", "uri", "ssn",
  "encryption[_-]?key", "signing[_-]?key", "session[_-]?key", "cert",
  "keystore", "truststore",
];

const FALLBACK_VALUE_PATTERNS = [
  ["ipv4_address", /\b(?:\d{1,3}\.){3}\d{1,3}\b/i],
  ["ipv6_address", /\b([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/i],
  ["url_with_credentials", /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s:/@]+:[^\s:/@]+@[^\s"']+/i],
  ["generic_url", /(https?|ftp|jdbc:[a-z]+|mongodb(\+srv)?|redis|amqp):\/\/[^\s"']+/i],
  ["aws_access_key_id", /\bAKIA[0-9A-Z]{16}\b/],
  ["aws_secret_key_assignment", /aws_secret_access_key["']?\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}/i],
  ["github_token", /\bgh[pousr]_[A-Za-z0-9]{36}\b/],
  ["slack_token", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ["jwt_token", /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/],
  ["bearer_token", /bearer\s+([A-Za-z0-9\-._~+/]{20,}=*)/i],
  ["private_key_block", /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----/],
  ["email_address", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/],
];

const FALLBACK_CODE_PATTERNS = {
  java: [/(?:String|final\s+String)\s+\w*(?:password|secret|token|apikey|api_key|key|credential|auth)\w*\s*=\s*"([^"]*)"/i],
  python: [/\w*(?:password|secret|token|apikey|api_key|key|credential|auth)\w*\s*=\s*["']([^"']*)["']/i],
  javascript: [/(?:const|let|var)\s+\w*(?:password|secret|token|apikey|api_key|key|credential|auth)\w*\s*(?::\s*[\w<>|]+\s*)?=\s*[`"']([^`"']*)[`"']/i],
  go: [/\w*(?:password|secret|token|apikey|api_key|key|credential|auth)\w*\s*:?=\s*"([^"]*)"/i],
  csharp: [/(?:string|var)\s+\w*(?:password|secret|token|apikey|api_key|key|credential|auth)\w*\s*=\s*"([^"]*)"/i],
  dart: [
    /(?<!\w)(?:(?:const|final|var|late|static)\s+)*(?:[A-Za-z_][\w.]*(?:<[^=;\n]*>)?\??\s+)?\w*(?:password|secret|token|apikey|api_key|key|credential|auth)\w*\s*=\s*(?:r["']|["'](?!(?:\$\w+|\$\{[^}\n]*\})+["']))((?:(?<=")[^"\n]+(?=")|(?<=')[^'\n]+(?=')))["']/i,
    /(?:^|[(,])\s*\w*(?:password|secret|token|apikey|api_key|key|credential|auth)\w*\s*:\s*(?:r["']|["'](?!(?:\$\w+|\$\{[^}\n]*\})+["']))((?:(?<=")[^"\n]+(?=")|(?<=')[^'\n]+(?=')))["']/i,
    /["']\w*(?:password|secret|token|apikey|api_key|key|credential|auth)\w*["']\s*:\s*(?:r["']|["'](?!(?:\$\w+|\$\{[^}\n]*\})+["']))((?:(?<=")[^"\n]+(?=")|(?<=')[^'\n]+(?=')))["']/i,
  ],
};

const FALLBACK_PLACEHOLDER_ALLOWLIST = [
  "changeme", "change_me", "your_api_key_here", "your-api-key-here", "yourapikeyhere",
  "example", "dummy", "placeholder", "xxxxxxxx", "test123", "localhost", "127.0.0.1",
  "0.0.0.0", "none", "null", "n/a", "todo", "fixme", "insert_secret_here",
  "your_bearer_token_here",
];

// BASE_* below is the shared ruleset exactly as rules-data.js/window.RULES
// (or the fallback snapshot) provides it - a plain, immutable snapshot,
// never written to by anything in this file. Phase 4's local rule editor
// layers a per-browser override on TOP of this at scan time (see
// computeEffectiveKeyPatterns()/computeEffectivePlaceholderAllowlist() and
// scanFiles()'s `options.ruleOverrides` below) without ever touching these
// constants - editing your own session's rules can never drift the shared
// base rules-data.js was synced from.
const BASE_KEY_PATTERN_SOURCES = (SHARED_RULES && SHARED_RULES.key_patterns) || FALLBACK_KEY_PATTERN_SOURCES;
const BASE_PLACEHOLDER_ALLOWLIST_LIST = (SHARED_RULES && SHARED_RULES.placeholder_allowlist) || FALLBACK_PLACEHOLDER_ALLOWLIST;

const VALUE_PATTERNS = (SHARED_RULES && SHARED_RULES.value_patterns)
  ? SHARED_RULES.value_patterns.map((vp) => [vp.name, compileSharedPattern(vp.regex)])
  : FALLBACK_VALUE_PATTERNS;

const CODE_PATTERNS = (SHARED_RULES && SHARED_RULES.code_patterns)
  ? Object.fromEntries(
      Object.entries(SHARED_RULES.code_patterns).map(([lang, patterns]) => [
        lang, patterns.map(compileCodePattern),
      ])
    )
  : Object.fromEntries(
      Object.entries(FALLBACK_CODE_PATTERNS).map(([lang, patterns]) => [
        lang, patterns.map((re) => compileCodePattern(re.source)),
      ])
    );

// The high-confidence subset of VALUE_PATTERNS applied to a file
// classifyFile() doesn't recognize (see scanFiles()'s classification===null
// branch, and redactValuePatternsOnly()'s allowedNames param) - unrelated
// to the FALLBACK_* constants above (this module's own hardcoded snapshot,
// used only if rules-data.js fails to load). Named differently here to
// avoid that collision; mirrors engine.py's FALLBACK_VALUE_PATTERN_NAMES -
// keep both lists in sync if either changes. Measured against a realistic
// project (lockfiles, docs, READMEs): the broader patterns (ipv4_address,
// ipv6_address, generic_url, email_address, bearer_token) are almost
// entirely false positives on unrecognized file types - version numbers,
// documentation IP ranges, contact emails, and (for bearer_token) ordinary
// prose - so only these seven, specific-enough-to-a-real-secret patterns
// are applied to a file type this tool doesn't otherwise understand.
const UNRECOGNIZED_FILE_VALUE_PATTERN_NAMES = new Set([
  "aws_access_key_id",
  "aws_secret_key_assignment",
  "github_token",
  "slack_token",
  "jwt_token",
  "private_key_block",
  "url_with_credentials",
]);
// Prefixes a fallback-sourced finding's "rule" field (e.g.
// "fallback:aws_access_key_id") so it's distinguishable in the report from
// the same pattern firing on a recognized config/code file, and shared
// verbatim with engine.py's FALLBACK_RULE_PREFIX so the two products report
// identically.
const UNRECOGNIZED_FILE_RULE_PREFIX = "fallback";

// A REAL multi-line private-key block (id_rsa, server.pem, ...) - unlike
// VALUE_PATTERNS' own "private_key_block" entry, which (like every other
// value pattern) is only ever matched one line at a time (see
// redactValuePatternsOnly()), and so only ever catches a key written as a
// single line with literal escaped "\n"s (e.g. a JSON/.env-style value).
// This is the unrecognized-file branch's own, separate detector for the
// common case: a real key file, or a key pasted as-is into some other
// unrecognized file type, spanning many physical lines. Mirrors engine.py's
// _BEGIN_KEY_LINE/_END_KEY_LINE/_mask_multiline_private_key_blocks()
// exactly (see their comments for the full rationale).
//
// Deliberately requires "PRIVATE KEY" in both the BEGIN and (if present)
// END markers - a "-----BEGIN CERTIFICATE-----" block never matches, on
// purpose; a certificate is public material, not a secret.
//
// A BEGIN marker only starts a block when it's the WHOLE (trimmed) line -
// only leading whitespace and one optional quote character may precede
// it, and only an optional closing quote may follow - never in the middle
// of a sentence. Without this, a document that merely *mentions* the
// marker (a README explaining PEM format, a support ticket, ...) would
// have the rest of its paragraph treated as key material.
const BEGIN_KEY_LINE = /^[ \t]*["']?-----BEGIN ([A-Z ]*PRIVATE KEY)-----["']?[ \t]*$/i;
const END_KEY_LINE = /^[ \t]*["']?-----END ([A-Z ]*PRIVATE KEY)-----["']?[ \t]*$/i;

// What a line between BEGIN and (if present) END is allowed to look like
// to still count as part of the key: base64 body text, a PEM encryption
// header (only these two are recognized - deliberately not a generic
// "anything with a colon" match, which would swallow unrelated prose too
// easily), or blank (the conventional separator between encryption
// headers and the base64 body). Only used to decide where to STOP
// consuming lines when no END marker is found - see
// maskMultilinePrivateKeyBlocks()'s comment.
const BASE64_KEY_LINE = /^[A-Za-z0-9+/]+=*$/;
const PEM_ENCRYPTION_HEADER_LINE = /^(Proc-Type|DEK-Info):/i;

const LINE_ENDING = /\r?\n$/;

function isKeyMaterialLine(stripped) {
  if (stripped === "") return true;
  return BASE64_KEY_LINE.test(stripped) || PEM_ENCRYPTION_HEADER_LINE.test(stripped);
}

/**
 * Masks one already-identified block: `blockLines` is
 * [header, ...body, footer] if `hasFooter` (a real END line was found) or
 * [header, ...body] otherwise (consumption stopped at the first
 * non-key-material line, or end of file). Mirrors engine.py's
 * _mask_key_block_lines() - see its docstring for the masking approach
 * (BEGIN/END kept as-is, body collapsed to one marker line + blanks,
 * preserving `blockLines`'s own length).
 *
 * `entry.after` is deliberately the WHOLE masked block (not just the
 * marker), so it spans the same number of lines as `entry.before` - see
 * maskMultilinePrivateKeyBlocks()'s comment on why that symmetry matters
 * for this site's post-scan ignore system.
 */
function maskKeyBlockLines(blockLines, hasFooter, reportEntries, filename, lineNo, registry) {
  const whole = blockLines.join("");
  if (isPlaceholder(whole)) return blockLines;

  const marker = registry ? registry.getOrCreate("PRIVATE_KEY", whole) : MASK;
  const header = blockLines[0];
  const footer = hasFooter ? blockLines[blockLines.length - 1] : null;
  const bodyLines = hasFooter ? blockLines.slice(1, -1) : blockLines.slice(1);

  let maskedBody;
  if (bodyLines.length) {
    const firstEnding = (bodyLines[0].match(LINE_ENDING) || [""])[0];
    const restEndings = bodyLines.slice(1).map((ln) => (ln.match(LINE_ENDING) || [""])[0]);
    maskedBody = marker + firstEnding + restEndings.join("");
  } else {
    maskedBody = "";
  }

  const maskedWhole = header + maskedBody + (hasFooter ? footer : "");
  reportEntries.push({ file: filename, line: lineNo, key: null, rule: `${UNRECOGNIZED_FILE_RULE_PREFIX}:private_key_block`, before: whole, after: maskedWhole });

  const result = [header];
  if (maskedBody) result.push(maskedBody);
  if (hasFooter) result.push(footer);
  return result;
}

/**
 * Finds and masks every real multi-line private-key block in `content`
 * (a whole file's text, not a single line), returning the masked content -
 * same total line count as the input, so splitting the result back into
 * lines keeps every other finding's reported line number correct.
 *
 * A block starts at a line matching `BEGIN_KEY_LINE` (see its comment -
 * excludes a mid-sentence mention of the marker). If a line matching
 * `END_KEY_LINE` follows, everything up to and including it is the block,
 * full stop - a real END marker is unambiguous evidence this is a genuine
 * key, however short its body. Otherwise (no END line, possibly because
 * the key was truncated, or the file simply ends) lines are consumed one
 * at a time only while they still look like key material
 * (`isKeyMaterialLine()`); consumption stops at the first line that
 * doesn't, so a document that merely mentions the marker and then moves
 * on to ordinary prose doesn't lose the rest of its content. In that
 * no-END case, at least one non-blank key-material line must have been
 * consumed for this to count as a real block at all - a bare mention with
 * nothing resembling key material after it is left completely untouched.
 */
function maskMultilinePrivateKeyBlocks(content, reportEntries, filename, registry = null) {
  const lines = content.split(/(?<=\n)/); // splitlines(keepends=True)-equivalent
  const output = [];
  let i = 0;
  const n = lines.length;

  while (i < n) {
    const stripped = lines[i].replace(LINE_ENDING, "");
    if (!BEGIN_KEY_LINE.test(stripped)) {
      output.push(lines[i]);
      i += 1;
      continue;
    }

    const beginIdx = i;
    let j = i + 1;
    let endIdx = null;
    let sawContent = false;
    while (j < n) {
      const s = lines[j].replace(LINE_ENDING, "");
      if (END_KEY_LINE.test(s)) {
        endIdx = j;
        break;
      }
      if (isKeyMaterialLine(s)) {
        if (s !== "") sawContent = true;
        j += 1;
        continue;
      }
      break;
    }

    if (endIdx === null && !sawContent) {
      output.push(lines[i]);
      i += 1;
      continue;
    }

    const blockEnd = endIdx !== null ? endIdx + 1 : j;
    const blockLines = lines.slice(beginIdx, blockEnd);
    const maskedLines = maskKeyBlockLines(blockLines, endIdx !== null, reportEntries, filename, beginIdx + 1, registry);
    output.push(...maskedLines);
    i = blockEnd;
  }

  return output.join("");
}

// The lists detection actually consults. Equal to the base by default;
// temporarily reassigned (never mutated in place - always to a brand-new
// array/Set) to an override-merged view for the duration of a single
// scanFiles() call, then restored - see scanFiles()'s try/finally below.
// This file is single-threaded/synchronous end to end (no `await` appears
// anywhere between the reassignment and its restoration), so there is no
// reentrancy hazard today; if scanFiles() ever became async or callable
// concurrently, this pattern would need to change to explicit parameter
// threading instead.
let KEY_PATTERN_SOURCES = BASE_KEY_PATTERN_SOURCES;
let PLACEHOLDER_ALLOWLIST = new Set(BASE_PLACEHOLDER_ALLOWLIST_LIST);

// ---------------------------------------------------------------------
// Local rule overrides (Phase 4) - a per-browser-session layer on top of
// BASE_KEY_PATTERN_SOURCES/BASE_PLACEHOLDER_ALLOWLIST_LIST, never a
// modification of them. `overrides` is a plain object (exactly what
// storage.js's getRuleOverrides() returns):
//   { keyPatternsAdded, keyPatternsRemoved,
//     placeholderAllowlistAdded, placeholderAllowlistRemoved }
// Both functions always return a BRAND-NEW array - the base array/Set
// itself is only ever read, never spliced/pushed/deleted into.
// ---------------------------------------------------------------------

function computeEffectiveKeyPatterns(overrides) {
  if (!overrides) return BASE_KEY_PATTERN_SOURCES.slice();
  const removed = new Set(overrides.keyPatternsRemoved || []);
  const added = overrides.keyPatternsAdded || [];
  return BASE_KEY_PATTERN_SOURCES.filter((p) => !removed.has(p)).concat(added);
}

function computeEffectivePlaceholderAllowlist(overrides) {
  if (!overrides) return BASE_PLACEHOLDER_ALLOWLIST_LIST.slice();
  const removed = new Set((overrides.placeholderAllowlistRemoved || []).map((v) => v.toLowerCase()));
  const added = (overrides.placeholderAllowlistAdded || []).map((v) => v.toLowerCase());
  return BASE_PLACEHOLDER_ALLOWLIST_LIST.filter((p) => !removed.has(p.toLowerCase())).concat(added);
}

// For tests (and anything else that wants to prove the base was never
// touched): a snapshot of the shared base lists, independent of whatever
// KEY_PATTERN_SOURCES/PLACEHOLDER_ALLOWLIST currently point at. Safe to
// call any time - even mid-scan, this always reads the untouched
// BASE_* constants, never the temporarily-swapped active ones.
function getBaseRuleSnapshot() {
  return {
    keyPatternSources: BASE_KEY_PATTERN_SOURCES.slice(),
    placeholderAllowlist: BASE_PLACEHOLDER_ALLOWLIST_LIST.slice(),
  };
}

// ---------------------------------------------------------------------
// Placeholder mode - ported from engine.py's PlaceholderRegistry /
// category_for_*() / _most_specific_category(). Opt-in alternative to the
// shared MASK: every function below accepts an optional `registry`
// (a PlaceholderRegistry instance) as its last parameter - null/omitted
// means exactly today's MASK behavior, unchanged byte-for-byte.
// ---------------------------------------------------------------------

const DEFAULT_CATEGORY = "GENERIC_SECRET";

// Keyed by the exact raw key_pattern string, mirroring engine.py's
// KEY_PATTERN_CATEGORY. A pattern not listed here (e.g. a future addition
// to rules_default.yaml not yet mapped) falls back to DEFAULT_CATEGORY
// rather than throwing - this table is an aid, not a schema.
const KEY_PATTERN_CATEGORY = {
  "password": "PASSWORD", "passwd": "PASSWORD", "pwd": "PASSWORD",
  "secret": "GENERIC_SECRET", "token": "ACCESS_TOKEN",
  "api[_-]?key": "API_KEY", "apikey": "API_KEY", "access[_-]?key": "API_KEY",
  "private[_-]?key": "PRIVATE_KEY", "client[_-]?secret": "API_KEY",
  "auth": "ACCESS_TOKEN", "credential": "GENERIC_SECRET",
  "connection[_-]?string": "CONNECTION_STRING", "conn[_-]?str": "CONNECTION_STRING",
  "jdbc": "CONNECTION_STRING", "datasource\\.url": "URL", "db\\.url": "URL",
  "db\\.host": "URL", "db\\.password": "PASSWORD", "db\\.username": "GENERIC_SECRET",
  "host": "URL", "hostname": "URL", "ip[_-]?address": "URL", "endpoint": "URL",
  "url": "URL", "uri": "URL", "ssn": "GENERIC_SECRET",
  "encryption[_-]?key": "PRIVATE_KEY", "signing[_-]?key": "PRIVATE_KEY",
  "session[_-]?key": "GENERIC_SECRET", "cert": "GENERIC_SECRET",
  "keystore": "GENERIC_SECRET", "truststore": "GENERIC_SECRET",
};

// Keyed by value_pattern name; "high_entropy" is the synthetic reason
// string used when only the entropy heuristic fired (not a real
// value_pattern), included here for the same lookup.
const VALUE_PATTERN_CATEGORY = {
  "ipv4_address": "URL", "ipv6_address": "URL", "url_with_credentials": "URL",
  "generic_url": "URL", "aws_access_key_id": "API_KEY",
  "aws_secret_key_assignment": "API_KEY", "github_token": "ACCESS_TOKEN",
  "slack_token": "ACCESS_TOKEN", "jwt_token": "ACCESS_TOKEN",
  "bearer_token": "ACCESS_TOKEN", "private_key_block": "PRIVATE_KEY",
  "email_address": "GENERIC_SECRET", "high_entropy": "GENERIC_SECRET",
};

// Keyed by the suspicious keyword found in a code_pattern's matched
// variable/field name - see extractCodeKeyword(). Checked in this specific
// order (most-specific first) so e.g. "apiKey" resolves via "apikey"
// (API_KEY) rather than falling through to the more generic bare "key"
// (GENERIC_SECRET), since "apikey" itself contains "key" as a substring.
const CODE_KEYWORD_ORDER = ["password", "apikey", "api_key", "credential", "auth", "secret", "token", "key"];
const CODE_KEYWORD_CATEGORY = {
  "password": "PASSWORD", "secret": "GENERIC_SECRET", "token": "ACCESS_TOKEN",
  "apikey": "API_KEY", "api_key": "API_KEY", "key": "GENERIC_SECRET",
  "credential": "GENERIC_SECRET", "auth": "ACCESS_TOKEN",
};

function categoryForKeyPattern(source) {
  return KEY_PATTERN_CATEGORY[source] || DEFAULT_CATEGORY;
}
function categoryForValuePattern(name) {
  return VALUE_PATTERN_CATEGORY[name] || DEFAULT_CATEGORY;
}
function extractCodeKeyword(text) {
  const lower = text.toLowerCase();
  for (const kw of CODE_KEYWORD_ORDER) {
    if (lower.includes(kw)) return kw;
  }
  return null;
}
function categoryForCodeKeyword(keyword) {
  if (!keyword) return DEFAULT_CATEGORY;
  return CODE_KEYWORD_CATEGORY[keyword.toLowerCase()] || DEFAULT_CATEGORY;
}

// Some keys match more than one key_pattern (e.g. "client_secret" matches
// both the bare "secret" pattern and the more specific "client[_-]?secret"
// one) - prefer whichever matched pattern maps to a named category over one
// that only falls back to DEFAULT_CATEGORY, so a generic pattern appearing
// earlier in the list doesn't shadow a more specific one appearing later.
function mostSpecificCategory(categories) {
  let fallback = DEFAULT_CATEGORY;
  for (const c of categories) {
    if (c !== DEFAULT_CATEGORY) return c;
    fallback = c;
  }
  return fallback;
}

// Strip one matching pair of surrounding quote characters, if any, so the
// same underlying value is recognized as identical for placeholder
// correlation regardless of which quote style (or none) it happens to be
// written with (e.g. "PF001" and 'PF001' must correlate). Mirrors
// engine.py's _normalize_value_for_identity().
function normalizeValueForIdentity(value) {
  const v = value.replace(/\s+$/, "");
  if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0]) {
    return v.slice(1, -1);
  }
  return v;
}

const PLACEHOLDER_SHAPE = /<[A-Z_]+_\d+>/;

// True if `text` contains a marker a previous pass already inserted - MASK
// always, plus (only when placeholder mode is active) anything shaped like
// a typed placeholder token - so a later pass doesn't try to re-redact text
// an earlier pass on the same line already replaced. Mirrors engine.py's
// _already_redacted().
function alreadyRedactedText(text, registry) {
  if (text.includes(MASK)) return true;
  if (registry && PLACEHOLDER_SHAPE.test(text)) return true;
  return false;
}

/**
 * Deterministic, typed placeholder assignment for exactly one scanFiles()
 * call. Maps (category, exact_value) -> a stable "<CATEGORY_N>" token, with
 * a separate ordinal counter per category. Two different real values in
 * the same category never collide on one placeholder; the same real value
 * under a different key/variable name (or in a different file within the
 * same scan) always gets the same one.
 *
 * Security: this map is exactly as sensitive as the secrets it indexes. It
 * is never persisted, never logged, and exists only in memory for the
 * lifetime of the scanFiles() call that created it, then is discarded with
 * it. The placeholder text itself is built only from a fixed category name
 * and an integer - never from any character of the original value - so it
 * cannot leak the secret's content, length, prefix, suffix, or provider
 * even if the placeholder text itself were ever exposed. Mirrors
 * engine.py's PlaceholderRegistry exactly.
 */
class PlaceholderRegistry {
  constructor() {
    this._map = new Map();
    this._counters = new Map();
  }
  getOrCreate(category, value) {
    const key = `${category}\u0000${value}`;
    let token = this._map.get(key);
    if (token === undefined) {
      const n = (this._counters.get(category) || 0) + 1;
      this._counters.set(category, n);
      token = `<${category}_${n}>`;
      this._map.set(key, token);
    }
    return token;
  }
}

// One replacement string per multiline fragment, in order. MASK mode
// (registry is null - today's exact, unchanged default): every fragment
// individually gets MASK. Placeholder mode: the whole reconstructed value
// is one entity, so it gets exactly one placeholder - assigned to the
// FIRST fragment - with every later fragment's span emptied, rather than
// each fragment getting its own (misleadingly implying separate secrets).
function multilineReplacements(registry, category, joined, fragmentCount) {
  if (registry) {
    const full = registry.getOrCreate(category, joined);
    return [full, ...Array(fragmentCount - 1).fill("")];
  }
  return Array(fragmentCount).fill(MASK);
}

function isPlaceholder(value) {
  const v = value.trim().replace(/^["']|["']$/g, "").toLowerCase();
  return PLACEHOLDER_ALLOWLIST.has(v);
}

// The text an isPlaceholder() check should use for a VALUE_PATTERNS match:
// its first capturing group if the pattern defines one, or the whole match
// otherwise. Currently only bearer_token's regex captures a group -
// isolating the token from its literal "bearer " prefix, so a placeholder
// allow-list entry for the token itself (e.g. "your_bearer_token_here") is
// actually matched instead of being compared against "bearer
// your_bearer_token_here" as a whole, which would never be on the list.
// Mirrors engine.py's _value_pattern_placeholder_check_text(). Every other
// value_pattern has no group, so m[1] is undefined and this is identical to
// m[0] - unaffected.
function valuePatternPlaceholderCheckText(m) {
  return m.length > 1 && m[1] !== undefined ? m[1] : m[0];
}

function shannonEntropy(s) {
  if (!s) return 0;
  const freq = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  const len = s.length;
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function looksHighEntropy(value, minLength = 20, minEntropy = 3.5) {
  const v = value.trim().replace(/^["']|["']$/g, "");
  if (v.length < minLength) return false;
  // Exemption: plain words joined only by underscore/hyphen/slash/colon/dot
  // (snake_case, kebab-case, Docker-style repo/name:tag) - not randomness.
  if (/^[A-Za-z\s_\-/:.]+$/.test(v)) return false;
  return shannonEntropy(v) >= minEntropy;
}

// Config lines come in more shapes than "key: value"/"key=value" - JSON
// quoted keys, XML elements, and .config-style <add key=".." value=".."/>
// pairs all hold a key and a value too, just with different surrounding
// syntax. Ported from engine.py's _KV_XML_ATTR_PAIR/_KV_XML_ELEMENT/
// _KV_JSON_KEY/_KV_BAREWORD, tried in the same order (most structurally
// specific first; order barely matters in practice since they're mutually
// exclusive by leading character - "<", '"', or a bareword char).
//
// Each pattern's `build` function returns [beforeValue, afterValue] - the
// exact original-line text immediately before/after the value's own span -
// so redactConfigLine() can reconstruct the line as
// beforeValue + wrappedReplacement + afterValue instead of a fragile
// whole-line substring search/replace (which can hit an earlier, unrelated
// occurrence of the same text, e.g. "secret_key=secret").
const KV_XML_ATTR_PAIR = /^(?<prefix>\s*<[\w:.-]+\s+[^>]*?\bkey\s*=\s*["'])(?<key>[^"']+)(?<mid>["'][^>]*?\bvalue\s*=\s*["'])(?<value>[^"']*)(?<suffix>["'].*)$/i;
const KV_XML_ELEMENT = /^(?<prefix>\s*<(?<key>[A-Za-z_][\w.-]*)(?:\s[^>]*)?>)(?<value>[^<]*)(?<suffix><\/\k<key>>\s*)$/;
const KV_JSON_KEY = /^(?<prefix>\s*"(?<key>[^"]+)"\s*:\s*)(?<value>.*?)(?<suffix>,?\s*)$/;
const KV_BAREWORD = /^(?<prefix>\s*(?<key>[A-Za-z0-9_.\-\[\]]+)\s*[:=]\s*)(?<value>.*)$/;

const KV_PATTERN_CONFIGS = [
  { pattern: KV_XML_ATTR_PAIR, build: (g) => [g.prefix + g.key + g.mid, g.suffix] },
  { pattern: KV_XML_ELEMENT, build: (g) => [g.prefix, g.suffix] },
  { pattern: KV_JSON_KEY, build: (g) => [g.prefix, g.suffix] },
  { pattern: KV_BAREWORD, build: (g) => [g.prefix, ""] },
];

// A bare YAML block-scalar indicator ("|", ">", with an optional chomping
// "+"/"-" and/or explicit indentation digit, e.g. "|-", ">+4") - like a
// JSON "{"/"[" opener, this isn't a redactable leaf value; the real content
// is the indented lines that follow, which this function never sees as
// this key's value at all.
const YAML_BLOCK_SCALAR = /^[|>][+-]?\d*$/;

function isNonRedactableValueShape(stripped) {
  return stripped === "{" || stripped === "[" || YAML_BLOCK_SCALAR.test(stripped);
}

/**
 * Extract (key, value, beforeValue, afterValue) from a config line, or
 * (null, null, null, null) if it doesn't look like any recognized shape
 * (redactValuePatternsOnly is used instead in that case).
 */
function findKeyValue(line) {
  for (const { pattern, build } of KV_PATTERN_CONFIGS) {
    const m = pattern.exec(line);
    if (!m) continue;
    const value = m.groups.value;
    if (isNonRedactableValueShape(value.trim())) continue;
    const [beforeValue, afterValue] = build(m.groups);
    return [m.groups.key, value, beforeValue, afterValue];
  }
  return [null, null, null, null];
}

// Wrap `replacementText` (MASK or a placeholder token) in the same quote
// character `value`'s original span used, if any - so a JSON/XML value
// stays syntactically valid after redaction (an unquoted bare token where
// a quoted string used to be would corrupt JSON) and other formats keep
// their original quoting style. Mirrors engine.py's _quote_wrap() (minus
// YAML's force_quote nuance, a separate, pre-existing, not-yet-ported gap
// - see the "Known limitations" note in this file's own module comment).
function quoteWrap(value, replacementText) {
  const v = value.replace(/\s+$/, "");
  if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0]) {
    return v[0] + replacementText + v[0];
  }
  return replacementText;
}

// Commented-out config lines (website-only for now). A line that begins,
// after whitespace, with a comment marker - "#", ";", "//", or "!" in a
// .properties file - or that is a single-line XML comment wrapping one
// element/attribute pair (<!-- <password>x</password> -->) often holds a
// real credential someone "disabled" instead of removing. Such a line is
// masked in place (marker, spacing, quotes and line count kept) ONLY when
// all of these hold - a narrower rule than for uncommented lines, because
// commented config is mostly documentation and sample values (measured: a
// plain "same as uncommented" rule was mostly noise):
//   - the remainder has a key/value shape (findKeyValue());
//   - the key matches one of COMMENTED_SECRET_KEY_SOURCES - the secret-type
//     subset of the existing key_patterns; never host/url/uri/endpoint/ip/
//     port/cert/keystore-style names, and no bare "key";
//   - the value doesn't look like a sample (isCommentedSampleValue()):
//     shorter than 6 characters, contains a space, a lowercase slug with
//     no digits (generate-with-openssl-rand), the placeholder allowlist, changeme/
//     changeit/replace_me, a well-known default (admin, root, guest,
//     postgres, password, secret, test), contains example/change/sample/
//     dummy, your_*_here, put-your-*, a run of xxx, one repeated character
//     (****), <...>, ${...}, {{...}}, %...%, %(...)s, [REDACTED], or exactly this
//     tool's own output (***REDACTED*** / <PASSWORD_1>).
// Otherwise the line gets exactly what every comment line got before this
// existed: redactValuePatternsOnly() on the whole line, so strong value
// shapes (AWS keys, GitHub/Slack tokens, JWTs, URLs with credentials,
// private keys) are still caught regardless of the key name. Free text
// ("# the password is hunter2", "# old password: X") and values with
// spaces stay undetectable.
const CONFIG_LINE_COMMENT = /^(?<lead>\s*(?:#+|;+|\/\/+|!)\s*)(?<body>\S.*)$/;
const CONFIG_XML_COMMENT = /^(?<lead>\s*<!--\s*)(?<body><[^>]*>.*?)(?<tail>\s*-->\s*)$/;
const COMMENTED_SECRET_KEY_SOURCES = new Set([
  "password", "passwd", "pwd", "secret", "token", "api[_-]?key", "apikey",
  "access[_-]?key", "private[_-]?key", "client[_-]?secret", "credential",
  "db\\.password", "encryption[_-]?key", "signing[_-]?key", "session[_-]?key",
]);
// Shorter commented values ("dev", "local") are treated as samples.
const COMMENTED_MIN_VALUE_LENGTH = 6;
const COMMENTED_SAMPLE_WORDS = new Set(["changeme", "changeit", "replace_me", "replaceme"]);
// Well-known default credentials - skipped in COMMENTED lines only (an
// uncommented password=admin is still masked, like any key-name match).
const COMMENTED_DEFAULT_VALUES = new Set(["admin", "root", "guest", "postgres", "password", "secret", "test"]);
// A commented value containing one of these words reads as documentation
// ("please-change-this-secret", AWS's "...EXAMPLEKEY"). Commented lines
// only - and a real password containing one of them in a comment is missed.
const COMMENTED_SAMPLE_SUBSTRING = /example|change|sample|dummy/i;

function splitConfigComment(line, filename) {
  const xml = CONFIG_XML_COMMENT.exec(line);
  if (xml) return { lead: xml.groups.lead, body: xml.groups.body, tail: xml.groups.tail };
  const m = CONFIG_LINE_COMMENT.exec(line);
  if (!m) return null;
  if (m.groups.lead.trim() === "!" && !/\.properties$/i.test(filename || "")) return null;
  return { lead: m.groups.lead, body: m.groups.body, tail: "" };
}

/**
 * A value that is EXACTLY this tool's own output - MASK or one complete
 * "<CATEGORY_N>" placeholder token, optionally in one pair of quotes - so
 * re-scanning an already-sanitized file adds no findings. Anything more
 * ("***REDACTED***-suffix", "<PASSWORD_1>x") is not, and is masked as usual.
 */
function isOwnRedactionToken(value) {
  const v = value.trim().replace(/^(["'])(.*)\1$/, "$2");
  return v === MASK || /^<[A-Z_]+_\d+>$/.test(v);
}

/** Sample/placeholder-looking value in a COMMENTED config line - not masked there. */
function isCommentedSampleValue(value) {
  const v = value.trim().replace(/^(["'])(.*)\1$/, "$2");
  if (v.length < COMMENTED_MIN_VALUE_LENGTH || /\s/.test(v)) return true;
  // A slug - lowercase words joined by - _ or . with no digits
  // ("generate-with-openssl-rand") - reads as an instruction, not a secret.
  // A single word ("hunter2", "letmeinplease") is NOT a slug.
  if (/^[a-z]+(?:[-_.][a-z]+)+$/.test(v)) return true;
  const lower = v.toLowerCase();
  if (isPlaceholder(v) || COMMENTED_SAMPLE_WORDS.has(lower) || COMMENTED_DEFAULT_VALUES.has(lower)) return true;
  if (COMMENTED_SAMPLE_SUBSTRING.test(v)) return true;
  if (isOwnRedactionToken(v)) return true;
  return /^your[_-].*[_-]here$/i.test(v)
    || /^put[_-]your[_-]/i.test(v)
    || /^replace[_-]?me$/i.test(v)
    || /x{3,}/i.test(v)
    || /^(.)\1*$/.test(v)
    || /^<.*>$/.test(v)
    || /^\$\{.*\}$/.test(v)
    || /^\{\{.*\}\}$/.test(v)
    || /^%.*%$/.test(v)
    || /^%\(.*\)s$/.test(v)
    || /^\[REDACTED\]$/i.test(v);
}

function redactCommentedConfigLine(line, comment, lineNo, filename, reportEntries, registry) {
  const [key, value, beforeValue, afterValue] = findKeyValue(comment.body);
  if (key !== null && !isCommentedSampleValue(value)) {
    const matched = KEY_PATTERN_SOURCES.filter((src) => COMMENTED_SECRET_KEY_SOURCES.has(src) && keyPatternMatchesStrict(src, key));
    if (matched.length > 0) {
      const replacement = registry
        ? registry.getOrCreate(mostSpecificCategory(matched.map(categoryForKeyPattern)), normalizeValueForIdentity(value))
        : MASK;
      reportEntries.push({ file: filename, line: lineNo, key, rule: "key_name_match", before: value, after: replacement });
      return comment.lead + beforeValue + quoteWrap(value, replacement) + afterValue + comment.tail;
    }
  }
  return redactValuePatternsOnly(line, lineNo, filename, reportEntries, registry);
}

function redactConfigLine(line, lineNo, filename, reportEntries, registry = null) {
  const comment = splitConfigComment(line, filename);
  if (comment) return redactCommentedConfigLine(line, comment, lineNo, filename, reportEntries, registry);
  const [key, value, beforeValue, afterValue] = findKeyValue(line);
  if (key === null) return redactValuePatternsOnly(line, lineNo, filename, reportEntries, registry);
  if (value.trim() === "") return line;
  // Already this tool's own output (re-scanning a sanitized copy) - nothing
  // left to mask, so no new finding.
  if (isOwnRedactionToken(value)) return line;

  const matchedPatterns = KEY_PATTERN_SOURCES.filter((src) => keyPatternMatchesStrict(src, key));

  if (matchedPatterns.length > 0) {
    const replacement = registry
      ? registry.getOrCreate(mostSpecificCategory(matchedPatterns.map(categoryForKeyPattern)), normalizeValueForIdentity(value))
      : MASK;
    reportEntries.push({ file: filename, line: lineNo, key, rule: "key_name_match", before: value, after: replacement });
    return beforeValue + quoteWrap(value, replacement) + afterValue;
  }

  let valueMatchedName = null;
  // Defaults to the whole value (identical to the pre-existing behavior)
  // unless the matched pattern captures a group (see
  // valuePatternPlaceholderCheckText()'s comment) - checked after the loop,
  // not before, so it reflects whichever pattern (if any) actually matched.
  let placeholderCheckText = value;
  for (const [name, pattern] of VALUE_PATTERNS) {
    const m = value.match(pattern);
    if (m) {
      valueMatchedName = name;
      placeholderCheckText = valuePatternPlaceholderCheckText(m);
      break;
    }
  }

  if (isPlaceholder(placeholderCheckText)) return line;

  const entropyFlag = looksHighEntropy(value);

  if (valueMatchedName || entropyFlag) {
    const reason = valueMatchedName || "high_entropy";
    const replacement = registry
      ? registry.getOrCreate(categoryForValuePattern(reason), normalizeValueForIdentity(value))
      : MASK;
    reportEntries.push({ file: filename, line: lineNo, key, rule: reason, before: value, after: replacement });
    return beforeValue + quoteWrap(value, replacement) + afterValue;
  }

  return line;
}

/**
 * `allowedNames` (optional): restrict matching to only these value_pattern
 * names instead of all of them - used by scanFiles()'s unrecognized-file
 * branch to scope detection to UNRECOGNIZED_FILE_VALUE_PATTERN_NAMES. null
 * (the default) matches every value_pattern, exactly as before this
 * parameter existed.
 *
 * `rulePrefix` (optional): prefixed onto the reported "rule" field (e.g.
 * "fallback:aws_access_key_id") so a fallback-sourced finding is
 * distinguishable from the same pattern firing on a recognized config/code
 * file - including for the ignore system (ignoreKeyFor() keys on the exact
 * rule string), so ignoring one never silently suppresses the other. null
 * (the default) reports the bare pattern name, exactly as before this
 * parameter existed. Never affects categoryForValuePattern() lookups,
 * which stay keyed on the bare name.
 */
function redactValuePatternsOnly(line, lineNo, filename, reportEntries, registry = null, allowedNames = null, rulePrefix = null) {
  let modified = line;
  for (const [name, pattern] of VALUE_PATTERNS) {
    if (allowedNames && !allowedNames.has(name)) continue;
    const m = modified.match(pattern);
    if (m) {
      if (isPlaceholder(valuePatternPlaceholderCheckText(m))) continue;
      const reportedRule = rulePrefix ? `${rulePrefix}:${name}` : name;
      const replacement = registry ? registry.getOrCreate(categoryForValuePattern(name), m[0]) : MASK;
      reportEntries.push({ file: filename, line: lineNo, key: null, rule: reportedRule, before: m[0], after: replacement });
      modified = modified.replace(pattern, replacement);
    }
  }
  return modified;
}

// ---------------------------------------------------------------------
// Hardcoded comparisons - WEBSITE-ONLY until mirrored into
// rules_default.yaml in the app repo; copy these patterns exactly when
// doing that.
//
// Deliberately NOT part of rules-data.js / SHARED_RULES / the FALLBACK_*
// snapshot above: rules-data.js is regenerated from the app repo, and
// replacing it must not delete these. Not affected by the rule editor's
// overrides either.
//
// Each pattern matches a secret-looking name compared to a NON-EMPTY
// string literal: `name == "x"` / `!=` (plus `===`/`!==` in JS/TS), an
// index form (`sent['password'] == 'x'`, `map["token"] == "x"`), and in
// Java/C# `name.equals("x")` / `"x".equals(name)` (Java also
// equalsIgnoreCase). Group 1 (the only capturing group in each source) is
// the literal's inner text. Only the strong keywords below are used -
// never bare "key" or "auth".
//
// The name must also END with the strong keyword - see comparisonNameOk(),
// which is part of the rule and must be mirrored along with the patterns:
// the keyword starts on a camelCase-aware word boundary (same as the
// code_patterns' check) and is the LAST segment of the name, optionally
// followed by "Key"/"_key" (secretKey, apiKey, clientSecretKey). So
// userPassword, db_password, apiToken, clientSecret, sent['password'] and
// config["password"] count, while passwordHash, passwordField, tokenType,
// token_type, tokenStatus and secretary don't, and a bare key (e.key,
// keyName, key == 'x') never does. Measured on realistic fake projects,
// "keyword anywhere in the name" flagged tokenType == 'Bearer'-style checks
// constantly; requiring it to be the last segment removed that noise.
// A name-first pattern only starts at the start of a word, and in JS/TS
// `typeof name === "string"` is not a comparison against a secret.
// Empty strings, placeholder-allowlist values, interpolation-only strings
// (Dart '$x' / '${x}', JS `${x}`), comparisons against a non-literal, and
// names without a strong keyword (status, type, e.key, mode) never match.
// Known false positive: a name ending in a keyword that holds something
// else, e.g. a validation message - errors.password === "tooShort".
// ---------------------------------------------------------------------
const COMPARISON_KEYWORDS = ["password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "credential"];
const COMPARISON_CODE_PATTERNS = {
  java: [
    "(?i)(?<!\\w)\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*(?:==|!=)\\s*\"([^\"\\n]+)\"",
    "(?i)(?<!\\w)\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*\\.\\s*equals(?:IgnoreCase)?\\s*\\(\\s*\"([^\"\\n]+)\"\\s*\\)",
    "(?i)\"([^\"\\n]+)\"\\s*\\.\\s*equals(?:IgnoreCase)?\\s*\\(\\s*(?:\\w+\\.)*\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*\\)",
  ],
  python: [
    "(?i)(?<!\\w)\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*(?:==|!=)\\s*[\"']((?:(?<=\")[^\"\\n]+(?=\")|(?<=')[^'\\n]+(?=')))[\"']",
    "(?i)\\[\\s*[\"'][^\"']*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)[^\"']*[\"']\\s*\\]\\s*(?:==|!=)\\s*[\"']((?:(?<=\")[^\"\\n]+(?=\")|(?<=')[^'\\n]+(?=')))[\"']",
  ],
  javascript: [
    "(?i)(?<!\\w)(?<!typeof )\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*(?:===?|!==?)\\s*(?![`\"'](?:\\$\\{[^}\\n]*\\})+[`\"'])[`\"']((?:(?<=\")[^\"\\n]+(?=\")|(?<=')[^'\\n]+(?=')|(?<=`)[^`\\n]+(?=`)))[`\"']",
    "(?i)\\[\\s*[\"'][^\"']*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)[^\"']*[\"']\\s*\\]\\s*(?:===?|!==?)\\s*(?![`\"'](?:\\$\\{[^}\\n]*\\})+[`\"'])[`\"']((?:(?<=\")[^\"\\n]+(?=\")|(?<=')[^'\\n]+(?=')|(?<=`)[^`\\n]+(?=`)))[`\"']",
  ],
  go: [
    "(?i)(?<!\\w)\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*(?:==|!=)\\s*[\"`]((?:(?<=\")[^\"\\n]+(?=\")|(?<=`)[^`\\n]+(?=`)))[\"`]",
    "(?i)\\[\\s*[\"'][^\"']*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)[^\"']*[\"']\\s*\\]\\s*(?:==|!=)\\s*[\"`]((?:(?<=\")[^\"\\n]+(?=\")|(?<=`)[^`\\n]+(?=`)))[\"`]",
  ],
  csharp: [
    "(?i)(?<!\\w)\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*(?:==|!=)\\s*\"([^\"\\n]+)\"",
    "(?i)(?<!\\w)\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*\\.\\s*equals\\s*\\(\\s*\"([^\"\\n]+)\"\\s*\\)",
    "(?i)\"([^\"\\n]+)\"\\s*\\.\\s*equals\\s*\\(\\s*(?:\\w+\\.)*\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*\\)",
    "(?i)\\[\\s*\"[^\"']*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)[^\"']*\"\\s*\\]\\s*(?:==|!=)\\s*\"([^\"\\n]+)\"",
  ],
  dart: [
    "(?i)(?<!\\w)\\w*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)\\w*\\s*(?:==|!=)\\s*(?:r[\"']|[\"'](?!(?:\\$\\w+|\\$\\{[^}\\n]*\\})+[\"']))((?:(?<=\")[^\"\\n]+(?=\")|(?<=')[^'\\n]+(?=')))[\"']",
    "(?i)\\[\\s*[\"'][^\"']*(?:password|passwd|pwd|secret|token|apikey|api_key|credential)[^\"']*[\"']\\s*\\]\\s*(?:==|!=)\\s*(?:r[\"']|[\"'](?!(?:\\$\\w+|\\$\\{[^}\\n]*\\})+[\"']))((?:(?<=\")[^\"\\n]+(?=\")|(?<=')[^'\\n]+(?=')))[\"']",
  ],
};
const COMPARISON_KEYWORD_CATEGORY = {
  password: "PASSWORD", passwd: "PASSWORD", pwd: "PASSWORD", secret: "GENERIC_SECRET",
  token: "ACCESS_TOKEN", apikey: "API_KEY", api_key: "API_KEY", credential: "GENERIC_SECRET",
};
const COMPARISON_PATTERNS = Object.fromEntries(
  Object.entries(COMPARISON_CODE_PATTERNS).map(([lang, sources]) => [lang, sources.map(compileCodePattern)])
);

// The comparison-name rule (see the block comment above): the keyword
// ("kw" group) begins on a camelCase-aware boundary within the name
// ("ident" group) and nothing follows it in the name except, optionally,
// "Key"/"_key".
const COMPARISON_NAME_SUFFIX = /^_?key$/i;
function comparisonNameOk(m) {
  const g = m.indices && m.indices.groups;
  if (!g || !g.ident || !g.kw) return false;
  const text = m.input;
  const [identStart, identEnd] = g.ident;
  const [kwStart, kwEnd] = g.kw;
  const prevChar = kwStart > identStart ? text[kwStart - 1] : null;
  if (!codeCharBoundaryOk(prevChar, text[kwStart])) return false;
  const rest = text.slice(kwEnd, identEnd);
  return rest === "" || COMPARISON_NAME_SUFFIX.test(rest);
}

// The literal of a comparison match: the one capturing group that isn't
// one of boundCodePattern()'s ident/kw groups (which may come before OR
// after it - "x".equals(name) has the literal first).
function comparisonLiteral(m) {
  const named = m.indices.groups || {};
  const isNamed = (span) => Object.values(named).some((g) => g && span && g[0] === span[0] && g[1] === span[1]);
  for (let i = 1; i < m.length; i++) {
    if (m[i] !== undefined && !isNamed(m.indices[i])) return { value: m[i], start: m.indices[i][0] };
  }
  return null;
}

// Masks every comparison literal on one line (all matches of all patterns,
// not just the first). Same report-entry shape as redactCodeLine()'s
// code_patterns, under its own rule name so ignores key on it separately.
function redactComparisonLiterals(line, lang, lineNo, filename, reportEntries, registry = null) {
  const patterns = COMPARISON_PATTERNS[lang] || [];
  const hits = [];
  for (const pattern of patterns) {
    const re = new RegExp(pattern.source, pattern.flags + "g");
    let m;
    while ((m = re.exec(line)) !== null) {
      if (m[0].length === 0) { re.lastIndex++; continue; }
      if (!comparisonNameOk(m)) continue;
      const lit = comparisonLiteral(m);
      if (!lit || lit.value.trim() === "" || alreadyRedactedText(lit.value, registry) || isOwnRedactionToken(lit.value) || isPlaceholder(lit.value)) continue;
      if (hits.some((h) => h.start === lit.start)) continue; // two patterns, same literal
      const kw = (m.groups && m.groups.kw ? m.groups.kw : "").toLowerCase();
      hits.push({ start: lit.start, value: lit.value, category: COMPARISON_KEYWORD_CATEGORY[kw] || DEFAULT_CATEGORY });
    }
  }
  hits.sort((a, b) => a.start - b.start);
  // Placeholders assigned left-to-right; replacements applied right-to-left
  // so earlier offsets stay valid.
  const replaced = hits.map((h) => ({ ...h, after: registry ? registry.getOrCreate(h.category, h.value) : MASK }));
  let modified = line;
  for (let i = replaced.length - 1; i >= 0; i--) {
    const h = replaced[i];
    modified = modified.slice(0, h.start) + h.after + modified.slice(h.start + h.value.length);
  }
  for (const h of replaced) {
    reportEntries.push({ file: filename, line: lineNo, key: "code_literal", rule: "code_comparison_pattern", before: h.value, after: h.after });
  }
  return modified;
}

function redactCodeLine(line, lang, lineNo, filename, reportEntries, registry = null) {
  let modified = line;
  const patterns = CODE_PATTERNS[lang] || [];

  for (const pattern of patterns) {
    const m = findValidCodeMatch(pattern, modified);
    // The literal string value is always the LAST capturing group, whether
    // or not boundCodePattern() prefixed it with its ident/kw groups -
    // mirrors engine.py's `match.group(match.re.groups)`. Those two groups
    // (when present) are never the value itself, so this stays correct
    // whether a pattern was boundary-wrapped or not.
    const literalGroupIndex = m ? m.length - 1 : -1;
    if (m && literalGroupIndex >= 1 && m[literalGroupIndex] !== undefined && m[literalGroupIndex].trim() !== "" && !isOwnRedactionToken(m[literalGroupIndex])) {
      const literalValue = m[literalGroupIndex];
      const start = m.index + m[0].indexOf(literalValue);
      let replacement;
      if (registry) {
        const precedingText = m[0].slice(0, m[0].indexOf(literalValue));
        replacement = registry.getOrCreate(categoryForCodeKeyword(extractCodeKeyword(precedingText)), literalValue);
      } else {
        replacement = MASK;
      }
      modified = modified.slice(0, start) + replacement + modified.slice(start + literalValue.length);
      reportEntries.push({ file: filename, line: lineNo, key: "code_literal", rule: "code_variable_pattern", before: literalValue, after: replacement });
    }
  }

  modified = redactComparisonLiterals(modified, lang, lineNo, filename, reportEntries, registry);

  for (const [name, pattern] of VALUE_PATTERNS) {
    const m = modified.match(pattern);
    if (m && !alreadyRedactedText(modified.slice(m.index, m.index + m[0].length), registry)) {
      if (isPlaceholder(valuePatternPlaceholderCheckText(m))) continue;
      const replacement = registry ? registry.getOrCreate(categoryForValuePattern(name), m[0]) : MASK;
      reportEntries.push({ file: filename, line: lineNo, key: null, rule: name, before: m[0], after: replacement });
      modified = modified.replace(pattern, replacement);
    }
  }

  return modified;
}

// ---------------------------------------------------------------------
// Multi-line concatenation handling - ported from engine.py's
// scan_multiline_python()/scan_multiline_plus() (see _PY_*/_PLUS_* regexes
// there). MASK-mode only for now (every fragment gets its own MASK) -
// typed-placeholder mode for multiline is a later phase.
// ---------------------------------------------------------------------

const PLUS_CONCAT_LANGS = new Set(["java", "javascript", "csharp", "go", "dart"]); // matches engine.py's PLUS_CONCAT_LANGS

const PY_ASSIGN_OPEN = /^\s*([A-Za-z_]\w*)\s*=\s*\(\s*$/;
const PY_FRAGMENT = /^\s*["']([^"']*)["']\s*$/;
const PY_CLOSE = /^\s*\)\s*$/;

// Matches the FIRST line of a concatenation: `... var = "frag"` with an
// OPTIONAL trailing `+` (covers both the "trailing +" and "leading +" styles).
const PLUS_ASSIGN_START = /^(?:\s*(?:private|public|protected|static|final|readonly|const|let|var)\s+)*[\w<>\[\],\s]*?(\w+)\s*=\s*["']([^"']*)["']\s*(\+\s*)?$/;
// Continuation, "leading +" style:      + "frag"      or      + "frag";
const PLUS_CONT_LEADING = /^\s*\+\s*["']([^"']*)["']\s*(;)?\s*$/;
// Continuation, "trailing +" style:      "frag" +      or      "frag";
const PLUS_CONT_TRAILING = /^\s*["']([^"']*)["']\s*(\+)?\s*(;)?\s*$/;

// Go's `var name Type = "frag"` puts the type AFTER the name, unlike
// Java/C#'s `Type name = ...` - PLUS_ASSIGN_START's "swallow everything
// before the captured name" logic assumes the type comes first, so it
// captures the type ("Type") instead of the name for this form. Needs its
// own pattern. Same capture-group layout as PLUS_ASSIGN_START (1: name,
// 2: first fragment, 3: optional trailing '+') so scanMultilinePlus
// doesn't need to care which one matched. Mirrors engine.py's
// _PLUS_ASSIGN_START_GO_VAR.
const PLUS_ASSIGN_START_GO_VAR = /^\s*var\s+(\w+)\s+[\w.\[\]*]+\s*=\s*["']([^"']*)["']\s*(\+\s*)?$/;
// Go's short variable declaration, `name := "frag"` - PLUS_ASSIGN_START
// requires a bare `=`, not `:=`. Mirrors engine.py's
// _PLUS_ASSIGN_START_GO_SHORT.
const PLUS_ASSIGN_START_GO_SHORT = /^\s*(\w+)\s*:=\s*["']([^"']*)["']\s*(\+\s*)?$/;

// KEY_PATTERN_SOURCES (data-driven, defined near the top of this file
// alongside SHARED_RULES) is reused here too - the same raw pattern list
// now drives both the strict-boundary config-key check above and this
// camelCase-aware variable-name check, so there is exactly one place the
// two could ever drift apart: rules_default.yaml itself. Mirrors
// engine.py's find_key_matches()/key_pattern_matches(camel_aware=True).

function isAlpha(ch) { return /[A-Za-z]/.test(ch); }
function isLower(ch) { return /[a-z]/.test(ch); }

// One side of a camelCase-aware identifier-boundary check - mirrors
// engine.py's _char_boundary_ok(): a valid boundary is no char at all, a
// non-letter (digit/underscore/etc.), or a letter whose case differs from
// the matched keyword's edge char (a camelCase transition, e.g. the "i"/"K"
// join in "apiKey").
function charBoundaryOk(adjacentChar, keywordChar) {
  if (adjacentChar == null) return true;
  if (!isAlpha(adjacentChar)) return true;
  return isLower(adjacentChar) !== isLower(keywordChar);
}

function keyPatternMatchesCamel(source, text) {
  const re = new RegExp(source, "gi");
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) { re.lastIndex++; continue; }
    const start = m.index;
    const end = start + m[0].length;
    const prevChar = start > 0 ? text[start - 1] : null;
    const nextChar = end < text.length ? text[end] : null;
    if (charBoundaryOk(prevChar, text[start]) && charBoundaryOk(nextChar, text[end - 1])) {
      return true;
    }
  }
  return false;
}

// The list of every matching key pattern (possibly empty), for callers
// that need to resolve a placeholder category via categoryForKeyPattern(),
// preferring the most specific match when more than one matches - see
// mostSpecificCategory(). findKeyMatches() below stays a plain boolean for
// existing boolean-context callers (an empty ARRAY is truthy in
// JavaScript, unlike Python, so this distinction matters here).
function matchedKeyPatterns(name) {
  return KEY_PATTERN_SOURCES.filter((src) => keyPatternMatchesCamel(src, name));
}

function findKeyMatches(name) {
  return matchedKeyPatterns(name).length > 0;
}

// Shared tail-end of both multiline scanners below: given the reconstructed
// value and where its fragments live, decide whether to redact and, if so,
// mask (or placeholder-ize) each fragment's quoted span in place and record
// one report entry per fragment - mirrors engine.py's shared
// key_hit/value_hit/entropy_hit gate.
function maybeRedactMultiline(varName, joined, fragIndices, fragments, lines, filename, reportEntries, registry = null) {
  const keyMatches = matchedKeyPatterns(varName);
  const keyHit = keyMatches.length > 0;
  let valueHit = null;
  for (const [name, pattern] of VALUE_PATTERNS) {
    if (pattern.test(joined)) { valueHit = name; break; }
  }
  const entropyHit = looksHighEntropy(joined);
  if (!(keyHit || valueHit || entropyHit)) return;
  if (!keyHit && isPlaceholder(joined)) return;

  const reason = keyHit ? "key_name_match" : (valueHit || "high_entropy");
  const rule = `multiline_concat_${reason}`;
  const category = keyHit
    ? mostSpecificCategory(keyMatches.map(categoryForKeyPattern))
    : categoryForValuePattern(valueHit || "high_entropy");
  const replacements = multilineReplacements(registry, category, joined, fragments.length);

  fragIndices.forEach((idx, k) => {
    const frag = fragments[k];
    const replacement = replacements[k];
    lines[idx] = lines[idx].replace(/(["'])[^"']*\1/, (whole, q) => q + replacement + q);
    reportEntries.push({ file: filename, line: idx + 1, key: varName, rule, before: frag, after: replacement });
  });
}

/** Detect and redact `var = (\n "frag" \n "frag" \n)` across physical lines. */
function scanMultilinePython(lines, filename, reportEntries, registry = null) {
  const n = lines.length;
  let i = 0;
  while (i < n) {
    const m = PY_ASSIGN_OPEN.exec(lines[i]);
    if (m) {
      const varName = m[1];
      const fragIndices = [];
      const fragments = [];
      let j = i + 1;
      let fm;
      while (j < n && (fm = PY_FRAGMENT.exec(lines[j]))) {
        fragments.push(fm[1]);
        fragIndices.push(j);
        j++;
      }
      if (j < n && PY_CLOSE.test(lines[j]) && fragments.length > 0) {
        const joined = fragments.join("");
        maybeRedactMultiline(varName, joined, fragIndices, fragments, lines, filename, reportEntries, registry);
      }
    }
    i++;
  }
}

/**
 * Detect and redact string concatenation spanning multiple physical lines,
 * in either style:
 *     var = "frag" +          var = "frag"
 *         "frag" +                + "frag"
 *         "frag";                 + "frag";
 * Only redacts if the chain is properly terminated with ';' - a chain that
 * trails off without a terminator is left untouched rather than guessed at.
 *
 * Exception: Go (lang="go") doesn't use semicolons by convention (they're
 * auto-inserted at end-of-line, and gofmt strips them) - for Go, a chain
 * that simply stops continuing (next line doesn't extend it, including
 * running to EOF) is ALSO treated as complete, since requiring an explicit
 * ';' would silently miss idiomatic Go source that never has one. Mirrors
 * engine.py's scan_multiline_plus().
 */
function scanMultilinePlus(lines, filename, reportEntries, registry = null, lang = null) {
  const requireTerminator = lang !== "go";
  const n = lines.length;
  let i = 0;
  while (i < n) {
    const m = PLUS_ASSIGN_START.exec(lines[i]) || PLUS_ASSIGN_START_GO_VAR.exec(lines[i]) || PLUS_ASSIGN_START_GO_SHORT.exec(lines[i]);
    if (m) {
      const varName = m[1];
      const firstFrag = m[2];
      const hadTrailingPlus = !!m[3];
      const fragments = [firstFrag];
      const fragIndices = [i];
      let j = i + 1;
      let terminated = false;

      if (hadTrailingPlus) {
        while (true) {
          if (j >= n) { if (!requireTerminator) terminated = true; break; }
          const cont = PLUS_CONT_TRAILING.exec(lines[j]);
          if (!cont) break;
          fragments.push(cont[1]);
          fragIndices.push(j);
          j++;
          if (cont[3]) { terminated = true; break; }
          if (!cont[2]) { if (!requireTerminator) terminated = true; break; }
        }
      } else if (j < n && PLUS_CONT_LEADING.test(lines[j])) {
        while (true) {
          if (j >= n) { if (!requireTerminator) terminated = true; break; }
          const cont = PLUS_CONT_LEADING.exec(lines[j]);
          if (!cont) { if (!requireTerminator) terminated = true; break; }
          fragments.push(cont[1]);
          fragIndices.push(j);
          j++;
          if (cont[2]) { terminated = true; break; }
        }
      }

      if (fragments.length > 1 && terminated) {
        const joined = fragments.join("");
        maybeRedactMultiline(varName, joined, fragIndices, fragments, lines, filename, reportEntries, registry);
      }
    }
    i++;
  }
}

function classifyFile(path) {
  const name = path.split("/").pop();
  if (CONFIG_FILENAMES.has(name) || name.startsWith(".env.")) return "config";
  const dotIdx = name.lastIndexOf(".");
  const ext = dotIdx >= 0 ? name.slice(dotIdx).toLowerCase() : "";
  if (CONFIG_EXTENSIONS.has(ext)) return "config";
  if (CODE_EXTENSIONS[ext]) return `code:${CODE_EXTENSIONS[ext]}`;
  return null;
}

/**
 * Scan a list of {path, content} file objects entirely in-memory.
 * `options.placeholderMode`: opt-in, defaults to false/undefined - false
 * preserves today's behavior exactly (every finding masked with the shared
 * MASK constant). true redacts with deterministic, typed placeholders
 * instead, via one PlaceholderRegistry shared across every file in this
 * one call - the same real value, detected as the same category, always
 * gets the same "<CATEGORY_N>" token anywhere in this one scan; different
 * values never collide on one token. The registry lives only for the
 * duration of this function call and is never returned or persisted.
 * `options.ruleOverrides`: opt-in, defaults to null - a per-browser-session
 * override layered on top of the shared base key_patterns/
 * placeholder_allowlist for the duration of THIS call only (see
 * computeEffectiveKeyPatterns()/computeEffectivePlaceholderAllowlist()
 * above). The base rules-data.js/window.RULES data is never modified,
 * regardless of what's passed here - always restored before this function
 * returns, even if it throws.
 * Returns { sanitizedFiles: [{path, content}], reportEntries: [...],
 * unscannedFiles: [{path, reason}] } - unscannedFiles is every file copied
 * through with zero scanning (binary:true in sanitizedFiles), not a
 * finding or a problem, just the boundary of what this tool reads as text.
 */
function scanFiles(files, options = {}) {
  const reportEntries = [];
  const sanitizedFiles = [];
  // Every file that ends up with binary:true below - copied through with
  // zero scanning of any kind (no size-limit guard exists on this side; the
  // only reason a file lands here is isLikelyTextFile() saying no). Mirrors
  // engine.py's "unscanned_files" (see its _walk_and_classify() docstring),
  // though this side has no "oversize" reason since no size guard exists
  // here - every entry's reason is "binary".
  const unscannedFiles = [];
  const registry = options.placeholderMode ? new PlaceholderRegistry() : null;

  const savedKeyPatternSources = KEY_PATTERN_SOURCES;
  const savedPlaceholderAllowlist = PLACEHOLDER_ALLOWLIST;
  if (options.ruleOverrides) {
    KEY_PATTERN_SOURCES = computeEffectiveKeyPatterns(options.ruleOverrides);
    PLACEHOLDER_ALLOWLIST = new Set(computeEffectivePlaceholderAllowlist(options.ruleOverrides));
  }

  try {
    for (const file of files) {
      const parts = file.path.split("/");
      if (parts.some((p) => SKIP_DIRS.has(p))) continue;

      const classification = classifyFile(file.path);
      const lines = file.content.split(/\r?\n/);

      if (classification === "config") {
        const out = lines.map((l, i) => redactConfigLine(l, i + 1, file.path, reportEntries, registry));
        sanitizedFiles.push({ path: file.path, content: out.join("\n") });
      } else if (classification && classification.startsWith("code:")) {
        const lang = classification.split(":")[1];
        if (lang === "python") {
          scanMultilinePython(lines, file.path, reportEntries, registry);
        }
        if (PLUS_CONCAT_LANGS.has(lang)) {
          scanMultilinePlus(lines, file.path, reportEntries, registry, lang);
        }
        const out = lines.map((l, i) => {
          if (alreadyRedactedText(l, registry)) return l; // already redacted by a multiline pass above - don't double-process
          return redactCodeLine(l, lang, i + 1, file.path, reportEntries, registry);
        });
        sanitizedFiles.push({ path: file.path, content: out.join("\n") });
      } else if (classification === null && isLikelyTextFile(file.path)) {
        // Normalized to "\n"-only line endings (same as `lines.join("\n")`
        // everywhere else in this function) before the multi-line PEM pass,
        // so entry.before/after - and the plain per-line pass below - all
        // agree on line endings.
        const pemMasked = maskMultilinePrivateKeyBlocks(lines.join("\n"), reportEntries, file.path, registry);
        const pemLines = pemMasked.split("\n");
        const out = pemLines.map((l, i) => redactValuePatternsOnly(
          l, i + 1, file.path, reportEntries, registry,
          UNRECOGNIZED_FILE_VALUE_PATTERN_NAMES, UNRECOGNIZED_FILE_RULE_PREFIX,
        ));
        sanitizedFiles.push({ path: file.path, content: out.join("\n") });
      } else {
        sanitizedFiles.push({ path: file.path, content: file.content, binary: true });
        unscannedFiles.push({ path: file.path, reason: "binary" });
      }
    }

    return { sanitizedFiles, reportEntries, unscannedFiles };
  } finally {
    KEY_PATTERN_SOURCES = savedKeyPatternSources;
    PLACEHOLDER_ALLOWLIST = savedPlaceholderAllowlist;
  }
}

function isLikelyTextFile(path) {
  const binaryExts = [".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".exe", ".dll", ".so", ".woff", ".woff2", ".ttf"];
  const lower = path.toLowerCase();
  return !binaryExts.some((ext) => lower.endsWith(ext));
}

// ---------------------------------------------------------------------
// Folder-filter tree (scan-scope selection) - pure, DOM- and storage-
// independent logic for (a) building a nested tree from a flat list of
// "/"-separated relative file paths, and (b) deriving/mutating
// per-folder checked state from a flat Set of checked LEAF (file) paths.
//
// The checked-paths Set is the single source of truth. A folder's own
// checked/indeterminate/unchecked state is always DERIVED from it by
// walking its descendant files (getNodeCheckState) - never stored
// redundantly on the tree node itself - so tree structure and checked
// state can never drift apart the way two independently-updated copies
// could. Every mutating function here returns a brand-new Set rather
// than mutating the one it was given, matching this file's existing
// "never mutate a caller's state in place" convention (see
// computeEffectiveKeyPatterns()).
// ---------------------------------------------------------------------

/**
 * Build a nested tree from a flat list of relative file paths (e.g.
 * ["src/app.py", "src/utils/helper.py", "README.md"]). Returns the
 * synthetic root node: { type: "folder", name: "", path: "", children }.
 * Folders are created implicitly wherever a file path requires one to
 * exist - there is no separate notion of an "empty folder" (matching how
 * a browser's folder picker/drag-drop only ever reports actual files,
 * never empty directories, so this is never asked to represent one).
 * Children are sorted folders-first, then alphabetically within each
 * type, for deterministic, predictable rendering.
 */
function buildFileTree(paths) {
  const root = { type: "folder", name: "", path: "", children: [] };
  const folderIndex = new Map([["", root]]);

  function getOrCreateFolder(path) {
    if (folderIndex.has(path)) return folderIndex.get(path);
    const lastSlash = path.lastIndexOf("/");
    const parentPath = lastSlash === -1 ? "" : path.slice(0, lastSlash);
    const name = lastSlash === -1 ? path : path.slice(lastSlash + 1);
    const parent = getOrCreateFolder(parentPath);
    const node = { type: "folder", name, path, children: [] };
    parent.children.push(node);
    folderIndex.set(path, node);
    return node;
  }

  for (const filePath of paths) {
    const lastSlash = filePath.lastIndexOf("/");
    const parentPath = lastSlash === -1 ? "" : filePath.slice(0, lastSlash);
    const name = lastSlash === -1 ? filePath : filePath.slice(lastSlash + 1);
    const parent = getOrCreateFolder(parentPath);
    parent.children.push({ type: "file", name, path: filePath });
  }

  sortTreeChildren(root);
  return root;
}

function sortTreeChildren(node) {
  node.children.sort((a, b) => {
    if (a.type !== b.type) return a.type === "folder" ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  for (const child of node.children) {
    if (child.type === "folder") sortTreeChildren(child);
  }
}

/** Builds a path -> node lookup for the whole tree (root included, keyed by ""). */
function indexFileTree(node, map = new Map()) {
  map.set(node.path, node);
  if (node.type === "folder") {
    for (const child of node.children) indexFileTree(child, map);
  }
  return map;
}

/** All file (leaf) paths under `node`, in tree order. `node` itself may be a file or a folder. */
function collectFilePaths(node, out = []) {
  if (node.type === "file") {
    out.push(node.path);
    return out;
  }
  for (const child of node.children) collectFilePaths(child, out);
  return out;
}

/**
 * "checked" | "unchecked" | "indeterminate" for a file or folder node,
 * derived from how many of its descendant files are in `checkedPaths`.
 * A file node is simply "checked"/"unchecked" (never indeterminate).
 */
function getNodeCheckState(node, checkedPaths) {
  if (node.type === "file") {
    return checkedPaths.has(node.path) ? "checked" : "unchecked";
  }
  const filePaths = collectFilePaths(node);
  if (filePaths.length === 0) return "unchecked";
  let checkedCount = 0;
  for (const p of filePaths) {
    if (checkedPaths.has(p)) checkedCount++;
  }
  if (checkedCount === 0) return "unchecked";
  if (checkedCount === filePaths.length) return "checked";
  return "indeterminate";
}

/**
 * Returns a NEW checked-paths Set with every file under `node` (or just
 * `node` itself, if it's a file) added (checked=true) or removed
 * (checked=false). Checking/unchecking a folder always applies to ALL of
 * its descendants, regardless of their current individual state.
 */
function setNodeChecked(node, checked, checkedPaths) {
  const next = new Set(checkedPaths);
  const filePaths = node.type === "file" ? [node.path] : collectFilePaths(node);
  for (const p of filePaths) {
    if (checked) next.add(p);
    else next.delete(p);
  }
  return next;
}

/** Only the files whose path is in `checkedPaths` - what actually reaches scanFiles(). */
function filterFilesByCheckedPaths(files, checkedPaths) {
  return files.filter((f) => checkedPaths.has(f.path));
}

/**
 * Reapplies a saved folder-filter selection onto a freshly-read list of
 * paths (folder-filter tree, checkpoint 2). `savedAllPaths` and
 * `savedCheckedPaths` come from a previous saveFolderFilter() call;
 * `currentPaths` is every path just read from disk this time.
 *
 * Three cases, decided per current path:
 *   - matched + was checked before   -> stays checked
 *   - matched + was NOT checked before -> stays unchecked (this is why
 *     `savedAllPaths` has to be stored, not just the checked subset - a
 *     path that existed-but-was-unchecked would otherwise be
 *     indistinguishable from a path that's genuinely new)
 *   - not in savedAllPaths (genuinely new, e.g. a file added since the
 *     last scan) -> defaults to checked, same as the "everything checked"
 *     default used the very first time a folder is selected
 *
 * A saved path that no longer exists in `currentPaths` is simply absent
 * from the result - there's nothing to reapply it onto.
 *
 * Pure function: takes plain arrays/iterables of path strings, returns a
 * new Set, never mutates any input.
 */
function reapplySavedSelection(currentPaths, savedAllPaths, savedCheckedPaths, options = {}) {
  return matchSavedSelection(currentPaths, savedAllPaths, savedCheckedPaths, options).checkedPaths;
}

// ---------------------------------------------------------------------
// Portable saved selections. The three ways of loading a folder name the
// same file differently: "Choose folder" (webkitRelativePath) and a
// dropped folder include the picked folder's own name as the first path
// segment ("proj/src/a.txt"), while the remembered-folder (File System
// Access) walk starts INSIDE the folder ("src/a.txt"). A selection is
// therefore saved and matched by its selection key - the path with that
// root folder name stripped - so it carries across all three methods.
// ---------------------------------------------------------------------

/**
 * The single top-level folder every path sits under, or null if there
 * isn't exactly one (loose files dropped, several items dropped, or a
 * file at the top level). "Choose folder" and a dropped single folder
 * always have one; the remembered-folder walk never includes it, so its
 * caller passes null instead of calling this.
 */
function commonRootFolder(paths) {
  let root = null;
  for (const p of paths) {
    const slash = p.indexOf("/");
    if (slash <= 0) return null;
    const first = p.slice(0, slash);
    if (root === null) root = first;
    else if (root !== first) return null;
  }
  return root;
}

/** `path` with the leading `rootName/` removed - the form a selection is saved and matched in. */
function selectionKey(path, rootName) {
  return rootName && path.startsWith(rootName + "/") ? path.slice(rootName.length + 1) : path;
}

/**
 * reapplySavedSelection() plus match statistics. `options.rootName` is the
 * CURRENT load's root folder name (see commonRootFolder()): current paths
 * are compared by selectionKey(). `options.legacy` marks a record saved by
 * an older version, before keys were normalized - its paths may or may
 * not start with a root folder name, so each saved path is also tried
 * with its first segment stripped, and each current path is also tried
 * in full. An exact match always wins over a stripped one.
 *
 * Returns { checkedPaths: Set (of CURRENT paths), matchedCount (saved
 * entries that matched a current file), savedCount }. Pure.
 */
function matchSavedSelection(currentPaths, savedAllPaths, savedCheckedPaths, options = {}) {
  const rootName = options.rootName || null;
  const legacy = !!options.legacy;
  const savedChecked = new Set(savedCheckedPaths);
  const lookup = new Map(); // candidate key -> saved path it came from
  for (const p of savedAllPaths) lookup.set(p, p);
  if (legacy) {
    for (const p of savedAllPaths) {
      const slash = p.indexOf("/");
      const stripped = slash > 0 ? p.slice(slash + 1) : null;
      if (stripped && !lookup.has(stripped)) lookup.set(stripped, p);
    }
  }
  const checkedPaths = new Set();
  const matchedSaved = new Set();
  for (const path of currentPaths) {
    let origin = lookup.get(selectionKey(path, rootName));
    if (origin === undefined && legacy) origin = lookup.get(path);
    if (origin === undefined) {
      checkedPaths.add(path); // genuinely new - defaults to checked
    } else {
      matchedSaved.add(origin);
      if (savedChecked.has(origin)) checkedPaths.add(path);
    }
  }
  return { checkedPaths, matchedCount: matchedSaved.size, savedCount: new Set(savedAllPaths).size };
}

// ---------------------------------------------------------------------
// Download modes. "selected" (Option A, the default) zips only the
// selected files, sanitized - safe to share. "whole" (Option B) zips the
// whole folder: selected files sanitized, every other file copied
// UNCHANGED, plus a README-NOT-FULLY-SANITIZED.txt at the zip root naming
// each unchanged file - NOT safe to share. Never persisted anywhere.
// ---------------------------------------------------------------------
const DOWNLOAD_MODE_SELECTED = "selected";
const DOWNLOAD_MODE_WHOLE = "whole";
const DEFAULT_DOWNLOAD_MODE = DOWNLOAD_MODE_SELECTED;
const NOT_FULLY_SANITIZED_README = "README-NOT-FULLY-SANITIZED.txt";

function isUnderSkipDir(path) {
  return path.split("/").some((seg) => SKIP_DIRS.has(seg));
}

/** Zip file name for a download mode. */
function zipFileNameForMode(mode) {
  return mode === DOWNLOAD_MODE_WHOLE ? "PARTIALLY-sanitized-project.zip" : "sanitized-project.zip";
}

/** The README text placed at the root of a whole-folder (Option B) zip. */
function buildNotFullySanitizedReadme(unchangedPaths) {
  const n = unchangedPaths.length;
  return [
    "WARNING: THIS DOWNLOAD IS NOT FULLY SANITIZED. DO NOT SHARE IT.",
    "",
    "Only the files you selected were scanned and sanitized. The " + n + " file" + (n === 1 ? "" : "s"),
    "listed below " + (n === 1 ? "was" : "were") + " copied unchanged and may contain real secrets",
    "(passwords, API keys, tokens). This copy is for your own use only.",
    "",
    "Files copied unchanged (" + n + "):",
    ...unchangedPaths.map((p) => "  " + p),
    "",
  ].join("\n");
}

/**
 * Counts and lists behind the Option B warning. `readablePaths` are the
 * folder's text files, `skippedPaths` its binary/oversized ones (SKIP_DIRS
 * paths are ignored). Returns { sanitizedCount, unchangedCount,
 * unchangedSkippedCount, unchangedPaths, riskyUnchangedPaths } - the
 * risky list is the unselected files the scanner would normally check
 * (config and code files - classifyFile() recognizes them).
 */
function describeWholeFolderOutput(readablePaths, skippedPaths, checkedPaths) {
  const checked = checkedPaths || new Set();
  const readable = readablePaths.filter((p) => !isUnderSkipDir(p));
  const skipped = skippedPaths.filter((p) => !isUnderSkipDir(p));
  const unchangedReadable = readable.filter((p) => !checked.has(p));
  const unchangedSkipped = skipped.filter((p) => !checked.has(p));
  return {
    sanitizedCount: readable.length - unchangedReadable.length,
    unchangedCount: unchangedReadable.length + unchangedSkipped.length,
    unchangedSkippedCount: unchangedSkipped.length,
    unchangedPaths: unchangedReadable.concat(unchangedSkipped).sort(),
    riskyUnchangedPaths: unchangedReadable.filter((p) => classifyFile(p) !== null).sort(),
  };
}

/** Why Generate is blocked right now, or null if it isn't. */
function generateBlockReason(mode, confirmed, outputCount) {
  if (!outputCount) return "empty-selection";
  if (mode === DOWNLOAD_MODE_WHOLE && !confirmed) return "needs-confirmation";
  return null;
}

/**
 * Exactly what goes into the generated zip. Pure; entries are passed
 * through as-is (skipped and unchanged files stay byte-identical).
 *
 *  - mode "selected" (default): the scanned (sanitized) files plus the
 *    binary/oversized files that skipped scanning, each kept ONLY if its
 *    path is in `checkedPaths`.
 *  - mode "whole": the same, plus every UNSELECTED file copied unchanged -
 *    `originalFiles` (the folder's readable files as read: {path,
 *    content, file?}; `file`, the original File, is preferred so the copy
 *    is byte-identical) and unselected `skippedFiles` - plus a
 *    README-NOT-FULLY-SANITIZED.txt entry (readme: true) listing them.
 *
 * Both modes: a skipped file without content (its File couldn't be read)
 * is left out; paths under SKIP_DIRS never appear; the first entry for a
 * path wins; and a missing or empty `checkedPaths` yields [] - never a
 * full copy of the folder.
 */
function buildOutputFileList(sanitizedFiles, skippedFiles, checkedPaths, mode = DEFAULT_DOWNLOAD_MODE, originalFiles = []) {
  if (!checkedPaths || checkedPaths.size === 0) return [];
  const out = [];
  const seen = new Set();
  const add = (entry) => {
    if (seen.has(entry.path) || isUnderSkipDir(entry.path)) return false;
    seen.add(entry.path);
    out.push(entry);
    return true;
  };
  for (const f of sanitizedFiles || []) {
    if (checkedPaths.has(f.path)) add(f);
  }
  for (const f of skippedFiles || []) {
    if (checkedPaths.has(f.path) && f.content != null) add(f);
  }
  if (mode !== DOWNLOAD_MODE_WHOLE) return out;

  const unchangedPaths = [];
  for (const f of originalFiles || []) {
    if (checkedPaths.has(f.path)) continue;
    const content = f.file != null ? f.file : f.content;
    if (content != null && add({ path: f.path, content, unchanged: true })) unchangedPaths.push(f.path);
  }
  for (const f of skippedFiles || []) {
    if (checkedPaths.has(f.path) || f.content == null) continue;
    if (add({ ...f, unchanged: true })) unchangedPaths.push(f.path);
  }
  unchangedPaths.sort();
  out.push({ path: NOT_FULLY_SANITIZED_README, content: buildNotFullySanitizedReadme(unchangedPaths), readme: true });
  return out;
}

// ---------------------------------------------------------------------
// File System Access API directory walking (Phase 5) - pure, storage-
// and DOM-independent logic for recursively reading a
// FileSystemDirectoryHandle's contents into the same {path, content}
// shape scanFiles() already expects. Kept here (not in scanner-ui.js) so
// it's testable under plain Node with a fake directory-handle tree (see
// tests/fake-fs-access.js) - the real File System Access API itself only
// exists in a browser (Chromium-based ones today) and cannot be exercised
// here; see this project's final summary for what is and isn't covered
// by an actual live test versus this pure-logic unit test.
//
// `dirHandle` need only implement the standard FileSystemDirectoryHandle
// shape used here: an async-iterable `.values()` yielding entries with
// `.kind` ("file"/"directory") and `.name`, and (for files) an async
// `.getFile()` returning a File-like object with `.size` and an async
// `.text()`. A real browser's FileSystemDirectoryHandle satisfies this
// exactly; so does tests/fake-fs-access.js's in-memory tree.
// ---------------------------------------------------------------------

async function collectFilesFromDirectoryHandle(dirHandle, options = {}) {
  const maxBytes = options.maxFileBytes != null ? options.maxFileBytes : 2 * 1024 * 1024;
  const isBinaryByName = options.isBinaryByName || (() => false);

  const files = [];
  const skipped = [];

  async function walk(handle, path) {
    for await (const entry of handle.values()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const entryPath = path ? `${path}/${entry.name}` : entry.name;
      if (entry.kind === "directory") {
        await walk(entry, entryPath);
      } else if (entry.kind === "file") {
        if (isBinaryByName(entryPath)) {
          // `file` (when retrievable) is the real binary-safe File/Blob,
          // kept so the caller can still mirror it into a generated zip
          // untouched - the same thing handleFileList()'s rawFilesForZip
          // already does for the drag-drop/file-input read path. Its
          // absence (getFile() itself failing) is not fatal - the file is
          // still reported as skipped, just not zip-able.
          try {
            skipped.push({ path: entryPath, reason: "binary", file: await entry.getFile() });
          } catch (e) {
            skipped.push({ path: entryPath, reason: "binary" });
          }
          continue;
        }
        try {
          const file = await entry.getFile();
          if (file.size > maxBytes) {
            skipped.push({ path: entryPath, reason: "oversize", file });
            continue;
          }
          const content = await file.text();
          // options.keepFile: also keep the original File, so a caller can
          // copy it byte-identically (whole-folder download mode).
          files.push(options.keepFile ? { path: entryPath, content, file } : { path: entryPath, content });
        } catch (e) {
          skipped.push({ path: entryPath, reason: "binary" });
        }
      }
    }
  }

  await walk(dirHandle, "");
  return { files, skipped };
}

// ---------------------------------------------------------------------
// Ignore-list reconciliation - mirrors engine.py's hash_value()/
// check_ignore(): a finding is identified by (file, key, rule), never by
// its value directly. The stored "ignore" is a one-way SHA-256 hash of the
// value at the moment it was ignored, so the real value is never written
// to storage.js/IndexedDB, only its hash - if a later scan's candidate
// value hashes to something different, the finding reappears (flagged),
// rather than staying silently suppressed.
//
// SHA-256 here uses the Web Crypto API (`crypto.subtle`), available as a
// standard global in every modern browser AND in Node (used by the test
// script) - no hand-rolled crypto, no external dependency. Its only
// downside is that it's Promise-based, which is why this reconciliation
// happens as a separate pass AFTER scanFiles() rather than inline during
// redaction (keeping scanFiles() itself fully synchronous, so every
// existing call site and test is unaffected).
// ---------------------------------------------------------------------

async function hashValue(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Identifies a finding the same way engine.py's ignore_map keys do:
// (file, key, rule) - never the value itself. `key` may be null (e.g. a
// bare value-pattern match with no associated config key/variable name).
function ignoreKeyFor(file, key, rule) {
  return `${file}\u0000${key || ""}\u0000${rule}`;
}

// Replace the (occurrenceIndex)-th occurrence of `search` in `str` with
// `replacement` (0-indexed). Used to restore a suppressed finding's exact
// original text even when the same line contains more than one finding
// that happens to share identical replacement text (e.g. two MASKed values
// on one line) - each report entry's position in scan order determines
// which occurrence is "its" occurrence.
function replaceNthOccurrence(str, search, replacement, occurrenceIndex) {
  if (!search) return str;
  let idx = -1;
  for (let i = 0; i <= occurrenceIndex; i++) {
    idx = str.indexOf(search, idx + 1);
    if (idx === -1) return str;
  }
  return str.slice(0, idx) + replacement + str.slice(idx + search.length);
}

/**
 * Replace `search` with `replacement` in `lines` (an array of line
 * strings, no "\n") starting at 0-indexed `lineIdx`, mutating `lines` in
 * place. For a `search` confined to one line (every finding except a real
 * multi-line private-key block - see maskMultilinePrivateKeyBlocks()),
 * this is exactly replaceNthOccurrence() applied to lines[lineIdx].
 *
 * For a `search` spanning multiple lines, `occurrenceIndex` doesn't apply
 * (such a block is a single self-contained unit, never sharing its span
 * with another finding) - instead, the same number of lines `search`
 * itself spans is spliced out starting at lineIdx and replaced with
 * `replacement`'s own lines. maskMultilinePrivateKeyBlocks() always
 * builds `before`/`after` to span the identical number of lines as each
 * other, so this splice is exactly symmetric in both restore directions
 * (real value <-> masked value).
 */
function replaceAcrossLines(lines, lineIdx, search, replacement, occurrenceIndex) {
  if (lines[lineIdx] === undefined || !search) return;
  const searchLines = search.split("\n");
  if (searchLines.length === 1) {
    lines[lineIdx] = replaceNthOccurrence(lines[lineIdx], search, replacement, occurrenceIndex);
    return;
  }
  const spanLen = Math.min(searchLines.length, lines.length - lineIdx);
  lines.splice(lineIdx, spanLen, ...replacement.split("\n"));
}

/**
 * Reconcile a completed scanFiles() result against a persisted ignore map.
 *
 * `ignoreMap`: a plain object, `{ [ignoreKeyFor(file,key,rule)]: storedHash }`
 * - exactly what storage.js's getIgnoreMap() returns. Not tied to
 * IndexedDB or any other storage mechanism here - this function only
 * consumes a plain object, so it's fully testable without a browser.
 *
 * For each report entry:
 *   - no matching ignore entry at all       -> kept as-is (unchanged)
 *   - matching entry, hash matches current  -> suppressed: removed from
 *                                              the report, original text
 *                                              restored in the output
 *   - matching entry, hash differs (or was
 *     never recorded)                       -> kept, flagged
 *                                              `previously_ignored_value_changed`,
 *                                              output stays redacted
 *
 * Returns a NEW { sanitizedFiles, reportEntries } - does not mutate the
 * input scanResult.
 */
async function applyIgnores(scanResult, ignoreMap) {
  const survivingEntries = [];
  const restorations = [];
  const occurrenceCounters = new Map();

  for (const entry of scanResult.reportEntries) {
    const occKey = `${entry.file}\u0000${entry.line}\u0000${entry.after}`;
    const occurrenceIndex = occurrenceCounters.get(occKey) || 0;
    occurrenceCounters.set(occKey, occurrenceIndex + 1);

    const ignoreKey = ignoreKeyFor(entry.file, entry.key, entry.rule);
    if (!Object.prototype.hasOwnProperty.call(ignoreMap, ignoreKey)) {
      survivingEntries.push(entry);
      continue;
    }

    const storedHash = ignoreMap[ignoreKey];
    const currentHash = await hashValue(entry.before);
    if (storedHash !== null && storedHash === currentHash) {
      // Still ignored - suppress, and (when there's non-empty replacement
      // text to look for - an emptied multiline-fragment placeholder has
      // nothing textual to restore) schedule restoring the original text.
      if (entry.after) {
        restorations.push({ file: entry.file, line: entry.line, after: entry.after, before: entry.before, occurrenceIndex, entry });
      }
    } else {
      survivingEntries.push({ ...entry, previously_ignored_value_changed: true });
    }
  }

  // restoredEntries - the original report entry for each finding actually
  // un-redacted above, each carrying the exact occurrenceIndex used, so a
  // caller (scanner-ui.js's "ignored findings" list) can later reverse
  // this specific restoration with reapplyRedaction() without having to
  // re-derive which occurrence on the line was touched.
  const restoredEntries = restorations.map((r) => ({ ...r.entry, occurrenceIndex: r.occurrenceIndex }));

  if (restorations.length === 0) {
    return { sanitizedFiles: scanResult.sanitizedFiles, reportEntries: survivingEntries, restoredEntries };
  }

  const restorationsByFile = new Map();
  for (const r of restorations) {
    if (!restorationsByFile.has(r.file)) restorationsByFile.set(r.file, []);
    restorationsByFile.get(r.file).push(r);
  }

  const patchedFiles = scanResult.sanitizedFiles.map((f) => {
    const fileRestorations = restorationsByFile.get(f.path);
    if (!fileRestorations || f.binary) return f;
    const lines = f.content.split("\n");
    for (const r of fileRestorations) {
      replaceAcrossLines(lines, r.line - 1, r.after, r.before, r.occurrenceIndex);
    }
    return { path: f.path, content: lines.join("\n") };
  });

  return { sanitizedFiles: patchedFiles, reportEntries: survivingEntries, restoredEntries };
}

/**
 * The inverse of one entry's restoration above: re-masks the
 * `entry.occurrenceIndex`-th occurrence of `entry.before` (the real value
 * that was restored into the file when this entry was ignored) on
 * `entry.line` of `entry.file`, replacing it with `entry.after` again -
 * whatever that was, `MASK` or a placeholder token, exactly as the
 * original scan produced it. Used by the "ignored findings" list's
 * "Restore redaction" action. Pure - returns a NEW sanitizedFiles array,
 * never mutates its input. A no-op (returns the input array unchanged) for
 * an entry with no `after` text to restore back onto, mirroring
 * applyIgnores()'s own restoration skip for that same case.
 */
function reapplyRedaction(sanitizedFiles, entry) {
  if (!entry.after) return sanitizedFiles;
  return sanitizedFiles.map((f) => {
    if (f.path !== entry.file || f.binary) return f;
    const lines = f.content.split("\n");
    replaceAcrossLines(lines, entry.line - 1, entry.before, entry.after, entry.occurrenceIndex || 0);
    return { path: f.path, content: lines.join("\n") };
  });
}

if (typeof module !== "undefined") {
  module.exports = {
    scanFiles, MASK,
    scanMultilinePython, scanMultilinePlus, findKeyMatches,
    redactConfigLine, redactCodeLine, redactValuePatternsOnly,
    PlaceholderRegistry, categoryForKeyPattern, categoryForValuePattern,
    categoryForCodeKeyword, extractCodeKeyword, mostSpecificCategory,
    hashValue, ignoreKeyFor, applyIgnores, replaceNthOccurrence, reapplyRedaction,
    maskMultilinePrivateKeyBlocks,
    computeEffectiveKeyPatterns, computeEffectivePlaceholderAllowlist,
    findKeyValue, quoteWrap, classifyFile,
    collectFilesFromDirectoryHandle,
    SKIP_DIRS,
    buildFileTree, indexFileTree, collectFilePaths,
    getNodeCheckState, setNodeChecked, filterFilesByCheckedPaths,
    reapplySavedSelection, matchSavedSelection, commonRootFolder, selectionKey,
    COMPARISON_CODE_PATTERNS, COMPARISON_KEYWORDS, redactComparisonLiterals, comparisonNameOk,
    COMMENTED_SECRET_KEY_SOURCES, isCommentedSampleValue, isOwnRedactionToken,
    buildOutputFileList, buildNotFullySanitizedReadme, describeWholeFolderOutput,
    generateBlockReason, zipFileNameForMode,
    DOWNLOAD_MODE_SELECTED, DOWNLOAD_MODE_WHOLE, DEFAULT_DOWNLOAD_MODE, NOT_FULLY_SANITIZED_README,
    getBaseRuleSnapshot,
  };
}

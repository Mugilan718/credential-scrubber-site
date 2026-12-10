/**
 * Plain Node.js test script for scanner-engine.js - no framework, no
 * package.json, no dependencies (matches the site's own no-build-tool
 * constraint). Run with:
 *
 *     node tests/scanner-engine.test.js
 *
 * Exits non-zero if any assertion fails.
 */

const assert = require("assert");
const path = require("path");
const {
  scanFiles, MASK,
  scanMultilinePython, scanMultilinePlus, findKeyMatches,
  redactConfigLine, redactCodeLine, redactValuePatternsOnly,
  PlaceholderRegistry, categoryForKeyPattern, categoryForValuePattern,
  categoryForCodeKeyword, extractCodeKeyword, mostSpecificCategory,
  hashValue, ignoreKeyFor, applyIgnores, replaceNthOccurrence, reapplyRedaction,
  maskMultilinePrivateKeyBlocks,
  computeEffectiveKeyPatterns, computeEffectivePlaceholderAllowlist, getBaseRuleSnapshot,
  findKeyValue, quoteWrap, classifyFile,
  collectFilesFromDirectoryHandle,
  SKIP_DIRS, buildFileTree, indexFileTree, collectFilePaths,
  getNodeCheckState, setNodeChecked, filterFilesByCheckedPaths,
  reapplySavedSelection, matchSavedSelection, commonRootFolder, selectionKey,
  COMPARISON_CODE_PATTERNS, COMPARISON_KEYWORDS,
  COMMENTED_SECRET_KEY_SOURCES, isCommentedSampleValue,
  buildOutputFileList, buildNotFullySanitizedReadme, describeWholeFolderOutput,
  generateBlockReason, zipFileNameForMode,
  DOWNLOAD_MODE_SELECTED, DOWNLOAD_MODE_WHOLE, DEFAULT_DOWNLOAD_MODE, NOT_FULLY_SANITIZED_README,
} = require(path.join(__dirname, "..", "scanner-engine.js"));
const { buildFakeDirectory } = require(path.join(__dirname, "fake-fs-access.js"));

let passed = 0;
let failed = 0;

// async so a test body can `await` (hashValue()/applyIgnores() are
// Promise-based - see scanner-engine.js's module comment for why). Every
// call site below is `await test(...)`, and the whole script body runs
// inside an async main() (see the bottom of this file) so tests execute
// strictly in order with correct pass/fail accounting either way.
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ok  - ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL  - ${name}`);
    console.log(`        ${e.message}`);
  }
}

async function main() {
// -----------------------------------------------------------------------
// PHASE 1 - multi-line concatenated secret detection
// -----------------------------------------------------------------------

console.log("Python parenthesized concatenation:");

await test("basic two-fragment concatenation is masked, both fragments gone", () => {
  const lines = [
    "API_SECRET = (",
    '    "fake"',
    '    "secret"',
    ")",
  ];
  const entries = [];
  scanMultilinePython(lines, "f.py", entries);
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fakesecret"));
  assert.ok(!joined.includes("fake") && !joined.includes("secret"));
  assert.strictEqual(entries.length, 2, "one report entry per fragment line");
  assert.strictEqual(entries[0].rule, "multiline_concat_key_name_match");
});

await test("three-fragment concatenation - every fragment masked, line count unchanged", () => {
  const lines = [
    "db_password = (",
    '    "part1"',
    '    "part2"',
    '    "part3"',
    ")",
  ];
  const entries = [];
  scanMultilinePython(lines, "f.py", entries);
  assert.strictEqual(lines.length, 5, "line count must not change");
  assert.strictEqual(entries.length, 3);
  for (const l of ["part1", "part2", "part3"]) assert.ok(!lines.join("\n").includes(l));
});

await test("no closing paren - left untouched (malformed, not guessed at)", () => {
  const lines = [
    "API_SECRET = (",
    '    "fake"',
    '    "secret"',
    // no closing ')'
    "other_code_here()",
  ];
  const entries = [];
  scanMultilinePython(lines, "f.py", entries);
  assert.strictEqual(entries.length, 0);
  assert.ok(lines.join("\n").includes("fake") && lines.join("\n").includes("secret"));
});

await test("harmless variable name + non-sensitive value - not flagged", () => {
  const lines = [
    "message = (",
    '    "hello "',
    '    "world"',
    ")",
  ];
  const entries = [];
  scanMultilinePython(lines, "f.py", entries);
  assert.strictEqual(entries.length, 0);
  assert.ok(lines.join("\n").includes("hello"));
});

console.log("\nJava/JS/C# '+' concatenation (trailing-+ style):");

await test("Java trailing-+ style masks every fragment", () => {
  const lines = [
    'String authToken = "fake1234" +',
    '    "5678secret";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.java", entries);
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fake1234"));
  assert.ok(!joined.includes("5678secret"));
  assert.strictEqual(entries.length, 2);
});

await test("JavaScript trailing-+ style (const declaration) is masked", () => {
  const lines = [
    'const apiKey = "fakeJS1234" +',
    '    "moreSecretJS";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.js", entries);
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fakeJS1234"));
  assert.ok(!joined.includes("moreSecretJS"));
  assert.strictEqual(entries.length, 2);
});

await test("C# trailing-+ style (string declaration) is masked", () => {
  const lines = [
    'string clientSecret = "fakeCS1234" +',
    '    "moreSecretCS";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.cs", entries);
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fakeCS1234"));
  assert.ok(!joined.includes("moreSecretCS"));
  assert.strictEqual(entries.length, 2);
});

await test("three-fragment trailing-+ chain - all three fragments masked", () => {
  const lines = [
    'String authToken = "fake-plusfrag-one" +',
    '        "fake-plusfrag-two" +',
    '        "fake-plusfrag-three";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.java", entries);
  assert.strictEqual(entries.length, 3);
  const joined = lines.join("\n");
  for (const frag of ["fake-plusfrag-one", "fake-plusfrag-two", "fake-plusfrag-three"]) {
    assert.ok(!joined.includes(frag));
  }
});

console.log("\nLeading-+ style:");

await test("Java leading-+ style masks every fragment", () => {
  const lines = [
    'String authToken = "fakeLead1234"',
    '    + "moreSecretLead";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.java", entries);
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fakeLead1234"));
  assert.ok(!joined.includes("moreSecretLead"));
  assert.strictEqual(entries.length, 2);
});

await test("leading-+ chain with three fragments, terminated by ';' on the last", () => {
  const lines = [
    'String secretValue = "fakeA"',
    '    + "fakeB"',
    '    + "fakeC";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.java", entries);
  assert.strictEqual(entries.length, 3);
});

console.log("\nUnterminated / malformed chains - left untouched:");

await test("trailing-+ chain with no terminating ';' is left untouched entirely", () => {
  const lines = [
    'String authToken = "fake1234" +',
    '    "5678secret"', // no trailing + and no ';' - malformed
    "someOtherStatement();",
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.java", entries);
  assert.strictEqual(entries.length, 0, "must not redact an unterminated chain");
  assert.ok(lines.join("\n").includes("fake1234"));
});

await test("single fragment only (no real concatenation) is not treated as multiline", () => {
  const lines = [
    'String authToken = "fake1234";', // already terminated on line 1, no continuation
    "int x = 5;",
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.java", entries);
  assert.strictEqual(entries.length, 0);
});

console.log("\nGo '+' concatenation (var and := forms, both styles - mirrors engine.py):");

await test("Go var-declared trailing-+ style (with semicolon) masks every fragment", () => {
  const lines = [
    'var connString string = "fake-conn-A1b2" +',
    '    "C3d4-secret";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.go", entries, null, "go");
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fake-conn-A1b2"));
  assert.ok(!joined.includes("C3d4-secret"));
  assert.strictEqual(entries.length, 2);
});

await test("Go var-declared leading-+ style (no semicolon, idiomatic) masks every fragment", () => {
  const lines = [
    'var apiToken string = "fakeTok3n-X9z"',
    '    + "Y8w7-Value"',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.go", entries, null, "go");
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fakeTok3n-X9z"));
  assert.ok(!joined.includes("Y8w7-Value"));
  assert.strictEqual(entries.length, 2);
});

await test("Go short-declaration (:=) trailing-+ style (no semicolon, idiomatic) masks every fragment", () => {
  const lines = [
    'dbPassword := "fakeP4ss-Qr5t" +',
    '    "Uv6w-End"',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.go", entries, null, "go");
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fakeP4ss-Qr5t"));
  assert.ok(!joined.includes("Uv6w-End"));
  assert.strictEqual(entries.length, 2);
});

await test("Go short-declaration (:=) leading-+ style (with semicolon) masks every fragment", () => {
  const lines = [
    'secretKey := "fakeKey-Ab12"',
    '    + "Cd34-Final";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.go", entries, null, "go");
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fakeKey-Ab12"));
  assert.ok(!joined.includes("Cd34-Final"));
  assert.strictEqual(entries.length, 2);
});

await test("Go chain without a lang hint is not terminated (guards the relaxed no-semicolon path from leaking into the default)", () => {
  const lines = [
    'apiKey := "fakeNoTerm123" +',
    '    "456Value"',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.go", entries); // no lang passed - requireTerminator stays true
  assert.strictEqual(entries.length, 0);
  assert.ok(lines.join("\n").includes("fakeNoTerm123"));
});

// -----------------------------------------------------------------------
// Dart support: declaration, named-argument, and quoted-map-key
// code_patterns, plus '+' concatenation via PLUS_CONCAT_LANGS.
// -----------------------------------------------------------------------

console.log("\nDart code_patterns and '+' concatenation:");

await test("Dart: variable declaration with a suspicious name is masked", () => {
  const entries = [];
  const out = redactCodeLine('final String apiKey = "fakeDartSecret1";', "dart", 1, "f.dart", entries);
  assert.ok(!out.includes("fakeDartSecret1"));
  assert.strictEqual(entries.length, 1);
});

await test("Dart: suspicious named constructor argument is masked", () => {
  const entries = [];
  const out = redactCodeLine('final client = ApiClient(apiKey: "fakeDartSecret2");', "dart", 1, "f.dart", entries);
  assert.ok(!out.includes("fakeDartSecret2"));
  assert.strictEqual(entries.length, 1);
});

await test("Dart: suspicious quoted map key is masked", () => {
  const entries = [];
  const out = redactCodeLine('final config = {"apiKey": "fakeDartSecret3"};', "dart", 1, "f.dart", entries);
  assert.ok(!out.includes("fakeDartSecret3"));
  assert.strictEqual(entries.length, 1);
});

await test("Dart: '+' concatenated secret across lines is masked", () => {
  const lines = [
    'final apiKey = "fakeDartPart1" +',
    '    "fakeDartPart2";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.dart", entries, null, "dart");
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fakeDartPart1"));
  assert.ok(!joined.includes("fakeDartPart2"));
  assert.strictEqual(entries.length, 2);
});

await test("Dart near-miss: a bare declaration with no assignment is not matched", () => {
  const entries = [];
  const out = redactCodeLine("String password;", "dart", 1, "f.dart", entries);
  assert.strictEqual(entries.length, 0);
});

await test("Dart near-miss: an empty string value is not matched", () => {
  const entries = [];
  const out = redactCodeLine('final String token = "";', "dart", 1, "f.dart", entries);
  assert.strictEqual(entries.length, 0);
  assert.ok(out.includes('""'));
});

await test("Dart near-miss: a value that's only a single string interpolation is not matched", () => {
  const entries = [];
  const out = redactCodeLine("final password = '$token';", "dart", 1, "f.dart", entries);
  assert.strictEqual(entries.length, 0);
  assert.ok(out.includes("$token"));
});

await test("Dart near-miss: a variable name with no suspicious keyword segment ('appName') is not matched", () => {
  const entries = [];
  const out = redactCodeLine('final appName = "MyCoolApp";', "dart", 1, "f.dart", entries);
  assert.strictEqual(entries.length, 0);
  assert.ok(out.includes("MyCoolApp"));
});

console.log("\nFull pipeline (scanFiles) - multiline integrates correctly with single-line pass:");

await test("scanFiles(): Python file with both a multiline secret and a single-line secret - both caught, no double-processing", () => {
  const files = [{
    path: "config.py",
    content: [
      "API_SECRET = (",
      '    "fake"',
      '    "secret"',
      ")",
      'db_password = "single-line-fake-pw"',
    ].join("\n"),
  }];
  const { sanitizedFiles, reportEntries } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 3, "2 multiline fragments + 1 single-line finding");
  const out = sanitizedFiles[0].content;
  assert.ok(!out.includes("fake") || out.includes(MASK));
  assert.ok(!out.includes("secret") || out.includes(MASK));
  assert.ok(!out.includes("single-line-fake-pw"));
  // The multiline handler must have run before the single-line code-pattern
  // pass, and the already-redacted lines must be skipped by it (no MASK
  // duplicated onto an already-masked line).
  const maskCount = (out.match(/\*\*\*REDACTED\*\*\*/g) || []).length;
  assert.strictEqual(maskCount, 3);
});

await test("scanFiles(): Java file with a multiline secret - sanitized output never contains the real value", () => {
  const files = [{
    path: "Config.java",
    content: [
      "public class Config {",
      '    String authToken = "fakeToken123" +',
      '        "moreSecretPart";',
      "}",
    ].join("\n"),
  }];
  const { sanitizedFiles, reportEntries } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 2);
  const out = sanitizedFiles[0].content;
  assert.ok(!out.includes("fakeToken123"));
  assert.ok(!out.includes("moreSecretPart"));
});

// -----------------------------------------------------------------------
// REGRESSION - existing single-line detection must be unaffected
// -----------------------------------------------------------------------

console.log("\nRegression - existing single-line behavior unchanged:");

await test("config key-name match still redacts (password=)", () => {
  const entries = [];
  const out = redactConfigLine("password=fakeSup3rSecret!", 1, "f.env", entries);
  assert.ok(out.includes(MASK));
  assert.strictEqual(entries.length, 1);
  assert.strictEqual(entries[0].rule, "key_name_match");
});

await test("config: ordinary non-secret value untouched", () => {
  const entries = [];
  const out = redactConfigLine("region=us-east-1", 1, "f.env", entries);
  assert.strictEqual(out, "region=us-east-1");
  assert.strictEqual(entries.length, 0);
});

await test("config: placeholder allow-list still suppresses a value-only match", () => {
  const entries = [];
  const out = redactConfigLine("some_value=localhost", 1, "f.env", entries);
  assert.strictEqual(entries.length, 0);
  assert.strictEqual(out, "some_value=localhost");
});

await test("value-pattern: AWS access key id still detected in free text", () => {
  const entries = [];
  const out = redactValuePatternsOnly("key = AKIAABCDEFGHIJKLMNOP", 1, "f.txt", entries);
  assert.ok(out.includes(MASK));
  assert.strictEqual(entries[0].rule, "aws_access_key_id");
});

await test("value-pattern: JWT still detected", () => {
  const entries = [];
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dQw4w9WgXcQ";
  const out = redactValuePatternsOnly(`token: ${jwt}`, 1, "f.txt", entries);
  assert.ok(out.includes(MASK));
  assert.strictEqual(entries[0].rule, "jwt_token");
});

await test("code: single-line Java secret literal still detected (unrelated to multiline change)", () => {
  const entries = [];
  const out = redactCodeLine('String password = "fakeSingleLine123";', "java", 1, "f.java", entries);
  assert.ok(!out.includes("fakeSingleLine123"));
  assert.strictEqual(entries.length, 1);
});

await test("findKeyMatches(): camelCase-aware - 'authToken' matches, 'author' does not", () => {
  assert.strictEqual(findKeyMatches("authToken"), true);
  assert.strictEqual(findKeyMatches("author"), false);
});

await test("findKeyMatches(): 'dbPassword' matches via camelCase transition", () => {
  assert.strictEqual(findKeyMatches("dbPassword"), true);
});

await test("findKeyMatches(): a harmless variable name does not match", () => {
  assert.strictEqual(findKeyMatches("message"), false);
});

// -----------------------------------------------------------------------
// Data-driven rules sync (rules-data.js, generated from rules_default.yaml)
// -----------------------------------------------------------------------

console.log("\nData-driven rules sync (rules-data.js):");

await test("config: 'username' is no longer a key pattern (matches current rules_default.yaml)", () => {
  const entries = [];
  const out = redactConfigLine("username=admin", 1, "f.env", entries);
  assert.strictEqual(entries.length, 0, "username should not be flagged - it was removed from rules_default.yaml");
  assert.strictEqual(out, "username=admin");
});

await test("config: 'port' is no longer a key pattern (matches current rules_default.yaml)", () => {
  const entries = [];
  const out = redactConfigLine("port=5432", 1, "f.env", entries);
  assert.strictEqual(entries.length, 0, "port should not be flagged - it was removed from rules_default.yaml");
  assert.strictEqual(out, "port=5432");
});

await test("config: 'db_port' still fine (not a real secret either, and 'port' isn't a pattern anymore anyway)", () => {
  const entries = [];
  redactConfigLine("db_port=5432", 1, "f.env", entries);
  assert.strictEqual(entries.length, 0);
});

await test("bonus fix from switching to strict uniform boundary checking: 'secretary_name' no longer falsely matches bare 'secret'", () => {
  const entries = [];
  const out = redactConfigLine("secretary_name = John Smith", 1, "f.env", entries);
  assert.strictEqual(entries.length, 0, "'secret' must not match as a substring of 'secretary'");
  assert.strictEqual(out, "secretary_name = John Smith");
});

await test("uniform boundary checking still correctly matches genuine keys sharing a word boundary with 'secret'", () => {
  const entries = [];
  const out = redactConfigLine("client_secret=fakeSecretValue123", 1, "f.env", entries);
  assert.ok(out.includes(MASK));
  assert.strictEqual(entries.length, 1);
});

await test("bonus coverage gained from data-driven code_patterns: Python os.getenv(...) fallback default is now detected", () => {
  const entries = [];
  const out = redactCodeLine('DB_PASSWORD = os.getenv("DB_PASSWORD", "fake-PlainOldPassword1")', "python", 1, "f.py", entries);
  assert.ok(!out.includes("fake-PlainOldPassword1"), "the hardcoded fallback default should be masked");
  assert.ok(entries.length >= 1);
});

// -----------------------------------------------------------------------
// redactCodeLine() identifier-boundary parity with engine.py: a
// code_pattern's suspicious keyword (password/secret/token/apikey/key/
// credential/auth) must be a genuine whole/snake_case/camelCase segment of
// the variable name, not merely a substring of an unrelated longer word
// (mirrors findKeyMatches()'s own camelCase-aware check above, which only
// ever applied to config keys, not source-code variable literals).
// -----------------------------------------------------------------------

console.log("\nredactCodeLine() identifier-boundary parity (code_patterns, not just config keys):");

await test("Java: 'author' (contains 'auth') does NOT match", () => {
  const entries = [];
  const out = redactCodeLine('String author = "fakeNotASecret1";', "java", 1, "f.java", entries);
  assert.strictEqual(entries.length, 0);
  assert.ok(out.includes("fakeNotASecret1"));
});

await test("Python: 'monkey' (contains 'key') does NOT match", () => {
  const entries = [];
  const out = redactCodeLine('monkey = "fakeNotASecret2"', "python", 1, "f.py", entries);
  assert.strictEqual(entries.length, 0);
  assert.ok(out.includes("fakeNotASecret2"));
});

await test("JavaScript: 'keyboard' (contains 'key') does NOT match", () => {
  const entries = [];
  const out = redactCodeLine('const keyboard = "fakeNotASecret3";', "javascript", 1, "f.js", entries);
  assert.strictEqual(entries.length, 0);
  assert.ok(out.includes("fakeNotASecret3"));
});

await test("Java: 'secretKey' (camelCase, genuine) still matches", () => {
  const entries = [];
  const out = redactCodeLine('String secretKey = "fakeSecretValue1";', "java", 1, "f.java", entries);
  assert.strictEqual(entries.length, 1);
  assert.ok(!out.includes("fakeSecretValue1"));
});

await test("C#: 'dbPassword' (camelCase, genuine) still matches", () => {
  const entries = [];
  const out = redactCodeLine('string dbPassword = "fakeSecretValue2";', "csharp", 1, "f.cs", entries);
  assert.strictEqual(entries.length, 1);
  assert.ok(!out.includes("fakeSecretValue2"));
});

await test("JavaScript: 'authToken' (camelCase, genuine) still matches", () => {
  const entries = [];
  const out = redactCodeLine('const authToken = "fakeSecretValue3";', "javascript", 1, "f.js", entries);
  assert.strictEqual(entries.length, 1);
  assert.ok(!out.includes("fakeSecretValue3"));
});

await test("Go: 'API_SECRET' (snake/caps, genuine) still matches", () => {
  const entries = [];
  const out = redactCodeLine('API_SECRET := "fakeSecretValue4"', "go", 1, "f.go", entries);
  assert.strictEqual(entries.length, 1);
  assert.ok(!out.includes("fakeSecretValue4"));
});

// -----------------------------------------------------------------------
// PHASE 2 - placeholder mode (typed, numbered placeholders)
// -----------------------------------------------------------------------

console.log("\nPlaceholderRegistry - determinism and distinctness (mirrors test_placeholders.py):");

await test("same value + same category gives the same placeholder", () => {
  const reg = new PlaceholderRegistry();
  const a = reg.getOrCreate("PASSWORD", "fakeSecret123");
  const b = reg.getOrCreate("PASSWORD", "fakeSecret123");
  assert.strictEqual(a, b);
});

await test("different values in the same category give different placeholders", () => {
  const reg = new PlaceholderRegistry();
  const a = reg.getOrCreate("API_KEY", "keyOne");
  const b = reg.getOrCreate("API_KEY", "keyTwo");
  assert.notStrictEqual(a, b);
});

await test("repeated value (3+ times) all correlate to the same token", () => {
  const reg = new PlaceholderRegistry();
  const first = reg.getOrCreate("GENERIC_SECRET", "PF001");
  const second = reg.getOrCreate("GENERIC_SECRET", "PF001");
  const third = reg.getOrCreate("GENERIC_SECRET", "PF001");
  assert.strictEqual(first, second);
  assert.strictEqual(second, third);
});

await test("same value under a different category gives a different placeholder (categories never share a counter)", () => {
  const reg = new PlaceholderRegistry();
  const a = reg.getOrCreate("PASSWORD", "sameRawValue");
  const b = reg.getOrCreate("API_KEY", "sameRawValue");
  assert.notStrictEqual(a, b);
});

await test("multiple categories get independent per-category counters", () => {
  const reg = new PlaceholderRegistry();
  assert.strictEqual(reg.getOrCreate("PASSWORD", "p1"), "<PASSWORD_1>");
  assert.strictEqual(reg.getOrCreate("API_KEY", "k1"), "<API_KEY_1>");
  assert.strictEqual(reg.getOrCreate("PASSWORD", "p2"), "<PASSWORD_2>");
  assert.strictEqual(reg.getOrCreate("API_KEY", "k2"), "<API_KEY_2>");
});

await test("placeholder text is built only from category + counter - never contains any part of the real value", () => {
  const reg = new PlaceholderRegistry();
  const secretValue = "SuperSecretDatabasePassword9000";
  const token = reg.getOrCreate("PASSWORD", secretValue);
  assert.ok(!token.includes(secretValue));
  // Not even a meaningful substring of it.
  assert.ok(!token.toLowerCase().includes("superdatabase"));
  assert.match(token, /^<PASSWORD_\d+>$/);
});

console.log("\nPlaceholder mode wired into detection functions:");

await test("config: key-name match produces a typed placeholder instead of MASK when a registry is given", () => {
  const reg = new PlaceholderRegistry();
  const entries = [];
  const out = redactConfigLine("password=fakeSup3rSecret!", 1, "f.env", entries, reg);
  assert.ok(!out.includes(MASK));
  assert.match(out, /password=<PASSWORD_1>/);
  assert.strictEqual(entries[0].after, "<PASSWORD_1>");
});

await test("config: same real value redacted under two different keys still correlates to one placeholder", () => {
  const reg = new PlaceholderRegistry();
  const e1 = [];
  const e2 = [];
  redactConfigLine("password=fakeShared123", 1, "f.env", e1, reg);
  redactConfigLine("db.password=fakeShared123", 2, "f.env", e2, reg);
  assert.strictEqual(e1[0].after, e2[0].after);
});

await test("config: quoted vs. unquoted occurrences of the same value still correlate (identity normalization)", () => {
  const reg = new PlaceholderRegistry();
  const e1 = [];
  const e2 = [];
  redactConfigLine('password="fakeQuoted123"', 1, "f.env", e1, reg);
  redactConfigLine("password=fakeQuoted123", 2, "f.env", e2, reg);
  assert.strictEqual(e1[0].after, e2[0].after);
});

await test("config: value-pattern match (no key hit) still gets a category-appropriate placeholder", () => {
  const reg = new PlaceholderRegistry();
  const entries = [];
  redactConfigLine("some_value=AKIAABCDEFGHIJKLMNOP", 1, "f.env", entries, reg);
  assert.match(entries[0].after, /^<API_KEY_\d+>$/);
});

await test("code: single-line literal gets a typed placeholder, category resolved from the variable name", () => {
  const reg = new PlaceholderRegistry();
  const entries = [];
  const out = redactCodeLine('String apiKey = "fakeApiKeyValue123";', "java", 1, "f.java", entries, reg);
  assert.ok(!out.includes("fakeApiKeyValue123"));
  assert.match(entries[0].after, /^<API_KEY_\d+>$/);
});

await test("multiline (Python paren-style): whole value gets ONE placeholder on the first fragment, rest emptied", () => {
  const reg = new PlaceholderRegistry();
  const lines = [
    "API_SECRET = (",
    '    "fake-frag-one"',
    '    "fake-frag-two"',
    ")",
  ];
  const entries = [];
  scanMultilinePython(lines, "f.py", entries, reg);
  assert.strictEqual(lines.length, 4, "line count unchanged");
  assert.match(entries[0].after, /^</);
  assert.strictEqual(entries[1].after, "");
  const joined = lines.join("\n");
  assert.ok(!joined.includes("fake-frag-one"));
  assert.ok(!joined.includes("fake-frag-two"));
});

await test("multiline (Java plus-style, 3 fragments): one placeholder on the first fragment, both later ones emptied", () => {
  const reg = new PlaceholderRegistry();
  const lines = [
    'String authToken = "fake-plusfrag-one" +',
    '        "fake-plusfrag-two" +',
    '        "fake-plusfrag-three";',
  ];
  const entries = [];
  scanMultilinePlus(lines, "f.java", entries, reg);
  assert.match(entries[0].after, /^<ACCESS_TOKEN_\d+>$/);
  assert.strictEqual(entries[1].after, "");
  assert.strictEqual(entries[2].after, "");
  const joined = lines.join("\n");
  for (const frag of ["fake-plusfrag-one", "fake-plusfrag-two", "fake-plusfrag-three"]) {
    assert.ok(!joined.includes(frag));
  }
  // Still syntactically a 3-term concatenation, not collapsed to one line.
  assert.strictEqual((joined.match(/\+/g) || []).length, 2);
});

await test("multiline value correlates with a single-line occurrence of the same reconstructed value elsewhere", () => {
  const reg = new PlaceholderRegistry();
  const multilineLines = [
    'String authToken = "fakeAB" +',
    '        "CD90";',
  ];
  const entries = [];
  scanMultilinePlus(multilineLines, "f.java", entries, reg);
  const multilinePlaceholder = entries[0].after;

  const singleEntries = [];
  redactCodeLine('String backupAuthToken = "fakeABCD90";', "java", 2, "f.java", singleEntries, reg);
  assert.strictEqual(singleEntries[0].after, multilinePlaceholder);
});

console.log("\nFull pipeline (scanFiles) with placeholderMode option:");

await test("scanFiles({placeholderMode:false}) (default) - unchanged MASK behavior", () => {
  const files = [{ path: "app.properties", content: "password=fakeDefault123" }];
  const { sanitizedFiles } = scanFiles(files);
  assert.ok(sanitizedFiles[0].content.includes(MASK));
});

await test("scanFiles({placeholderMode:true}) - typed placeholders throughout, no MASK anywhere", () => {
  const files = [{
    path: "app.properties",
    content: [
      "password=fakeAppPass123",
      "api_key=fakeAppKey456",
    ].join("\n"),
  }];
  const { sanitizedFiles, reportEntries } = scanFiles(files, { placeholderMode: true });
  const out = sanitizedFiles[0].content;
  assert.ok(!out.includes(MASK));
  assert.ok(out.includes("<PASSWORD_1>"));
  assert.ok(out.includes("<API_KEY_1>"));
  assert.strictEqual(reportEntries.length, 2);
});

await test("scanFiles({placeholderMode:true}) - determinism: repeated scans of the same input produce identical output", () => {
  const files = [{
    path: "app.properties",
    content: ["api_key=fakeDetKey1", "another_key=fakeDetKey2", "third=fakeDetKey1"].join("\n"),
  }];
  const run1 = scanFiles(files, { placeholderMode: true });
  const run2 = scanFiles(files, { placeholderMode: true });
  assert.strictEqual(run1.sanitizedFiles[0].content, run2.sanitizedFiles[0].content);
});

await test("scanFiles({placeholderMode:true}) - distinctness across an entire multi-file scan: two different secrets never share a token", () => {
  const files = [
    { path: "a.properties", content: "password=fakeUniqueValueOne" },
    { path: "b.properties", content: "password=fakeUniqueValueTwo" },
  ];
  const { reportEntries } = scanFiles(files, { placeholderMode: true });
  assert.strictEqual(reportEntries.length, 2);
  assert.notStrictEqual(reportEntries[0].after, reportEntries[1].after);
});

await test("scanFiles({placeholderMode:true}) - the same secret repeated across two different files still correlates", () => {
  const files = [
    { path: "a.properties", content: "password=fakeSharedAcrossFiles" },
    { path: "b.properties", content: "backup_password=fakeSharedAcrossFiles" },
  ];
  const { reportEntries } = scanFiles(files, { placeholderMode: true });
  assert.strictEqual(reportEntries[0].after, reportEntries[1].after);
});

await test("scanFiles({placeholderMode:true}) - no original secret value remains anywhere in the sanitized output", () => {
  const files = [{
    path: "secrets.py",
    content: [
      'API_SECRET = (',
      '    "fakeMultilinePartA"',
      '    "fakeMultilinePartB"',
      ')',
      'password = "fakeSingleLineSecret"',
    ].join("\n"),
  }];
  const { sanitizedFiles } = scanFiles(files, { placeholderMode: true });
  const out = sanitizedFiles[0].content;
  for (const secret of ["fakeMultilinePartA", "fakeMultilinePartB", "fakeSingleLineSecret"]) {
    assert.ok(!out.includes(secret));
  }
});

await test("category helpers resolve as expected (spot checks against engine.py's mapping tables)", () => {
  assert.strictEqual(categoryForKeyPattern("password"), "PASSWORD");
  assert.strictEqual(categoryForKeyPattern("api[_-]?key"), "API_KEY");
  assert.strictEqual(categoryForKeyPattern("some_unmapped_future_pattern"), "GENERIC_SECRET");
  assert.strictEqual(categoryForValuePattern("aws_access_key_id"), "API_KEY");
  assert.strictEqual(categoryForValuePattern("high_entropy"), "GENERIC_SECRET");
  assert.strictEqual(categoryForCodeKeyword("apikey"), "API_KEY");
  assert.strictEqual(categoryForCodeKeyword("key"), "GENERIC_SECRET");
  assert.strictEqual(extractCodeKeyword("String apiKeyForService"), "apikey");
  assert.strictEqual(mostSpecificCategory(["GENERIC_SECRET", "API_KEY"]), "API_KEY");
  assert.strictEqual(mostSpecificCategory(["GENERIC_SECRET", "GENERIC_SECRET"]), "GENERIC_SECRET");
});

// -----------------------------------------------------------------------
// PHASE 3 - ignore-list hash verification (applyIgnores/hashValue)
// -----------------------------------------------------------------------

console.log("\nhashValue() - standard SHA-256 (Web Crypto), known test vectors:");

await test("SHA-256 of the empty string matches the well-known vector", async () => {
  assert.strictEqual(await hashValue(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

await test("SHA-256 of 'abc' matches the well-known vector", async () => {
  assert.strictEqual(await hashValue("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

await test("hashValue is deterministic and distinguishes different inputs", async () => {
  const h1 = await hashValue("fakeSecretABC");
  const h2 = await hashValue("fakeSecretABC");
  const h3 = await hashValue("fakeSecretXYZ");
  assert.strictEqual(h1, h2);
  assert.notStrictEqual(h1, h3);
});

console.log("\napplyIgnores() - suppression, change-detection, and restoration:");

await test("no matching ignore entry - report entry and output untouched", async () => {
  const scanResult = { sanitizedFiles: [{ path: "f.env", content: `password=${MASK}` }], reportEntries: [{ file: "f.env", line: 1, key: "password", rule: "key_name_match", before: "fakeVal", after: MASK }] };
  const result = await applyIgnores(scanResult, {});
  assert.strictEqual(result.reportEntries.length, 1);
  assert.strictEqual(result.sanitizedFiles[0].content, `password=${MASK}`);
});

await test("matching ignore + unchanged value - suppressed from report AND original text restored in output", async () => {
  const before = "fakeIgnoredSecret";
  const hash = await hashValue(before);
  const ignoreMap = { [ignoreKeyFor("f.env", "password", "key_name_match")]: hash };
  const scanResult = {
    sanitizedFiles: [{ path: "f.env", content: `password=${MASK}` }],
    reportEntries: [{ file: "f.env", line: 1, key: "password", rule: "key_name_match", before, after: MASK }],
  };
  const result = await applyIgnores(scanResult, ignoreMap);
  assert.strictEqual(result.reportEntries.length, 0, "suppressed from the report entirely");
  assert.strictEqual(result.sanitizedFiles[0].content, `password=${before}`, "original value restored in the sanitized output");
});

await test("matching ignore + CHANGED value - reappears, flagged, output stays redacted (not silently suppressed)", async () => {
  const oldValue = "fakeOldSecret";
  const staleHash = await hashValue(oldValue); // hash recorded against the OLD value
  const newValue = "fakeRotatedSecret"; // the value has since changed
  const ignoreMap = { [ignoreKeyFor("f.env", "password", "key_name_match")]: staleHash };
  const scanResult = {
    sanitizedFiles: [{ path: "f.env", content: `password=${MASK}` }],
    reportEntries: [{ file: "f.env", line: 1, key: "password", rule: "key_name_match", before: newValue, after: MASK }],
  };
  const result = await applyIgnores(scanResult, ignoreMap);
  assert.strictEqual(result.reportEntries.length, 1, "must NOT be silently suppressed");
  assert.strictEqual(result.reportEntries[0].previously_ignored_value_changed, true);
  assert.strictEqual(result.sanitizedFiles[0].content, `password=${MASK}`, "stays redacted, not reverted to the new real value");
});

await test("ignore entry with hash null (recorded with no hash) always reflags rather than suppressing", async () => {
  const ignoreMap = { [ignoreKeyFor("f.env", "password", "key_name_match")]: null };
  const scanResult = {
    sanitizedFiles: [{ path: "f.env", content: `password=${MASK}` }],
    reportEntries: [{ file: "f.env", line: 1, key: "password", rule: "key_name_match", before: "fakeAnyValue", after: MASK }],
  };
  const result = await applyIgnores(scanResult, ignoreMap);
  assert.strictEqual(result.reportEntries.length, 1);
  assert.strictEqual(result.reportEntries[0].previously_ignored_value_changed, true);
});

await test("two findings on the same line sharing identical replacement text - ignoring one restores only that occurrence", async () => {
  const before1 = "fakeLineSecretOne";
  const before2 = "fakeLineSecretTwo";
  const hash1 = await hashValue(before1);
  // Only the FIRST finding on the line is ignored.
  const ignoreMap = { [ignoreKeyFor("f.env", "password", "key_name_match")]: hash1 };
  const scanResult = {
    sanitizedFiles: [{ path: "f.env", content: `password=${MASK} password2=${MASK}` }],
    reportEntries: [
      { file: "f.env", line: 1, key: "password", rule: "key_name_match", before: before1, after: MASK },
      { file: "f.env", line: 1, key: "password2", rule: "key_name_match", before: before2, after: MASK },
    ],
  };
  const result = await applyIgnores(scanResult, ignoreMap);
  assert.strictEqual(result.reportEntries.length, 1, "only the second (not ignored) finding remains reported");
  assert.strictEqual(result.reportEntries[0].before, before2);
  assert.strictEqual(result.sanitizedFiles[0].content, `password=${before1} password2=${MASK}`, "first occurrence restored, second stays masked");
});

await test("end-to-end scenario matching the exact desktop-parity spec: ignore -> rescan suppressed -> value changes -> rescan reflagged", async () => {
  // 1. Original scan finds a secret.
  const files1 = [{ path: "app.properties", content: "api_key=fakeOriginalKey123" }];
  const scan1 = scanFiles(files1);
  assert.strictEqual(scan1.reportEntries.length, 1);
  const finding = scan1.reportEntries[0];

  // 2. User reviews it and clicks "ignore" - the app hashes the CURRENT value and stores it.
  const storedHash = await hashValue(finding.before);
  const ignoreMap = { [ignoreKeyFor(finding.file, finding.key, finding.rule)]: storedHash };

  // 3. Re-scan with the SAME (unchanged) source - ignore should suppress it.
  const scan2 = scanFiles(files1);
  const reconciled2 = await applyIgnores(scan2, ignoreMap);
  assert.strictEqual(reconciled2.reportEntries.length, 0, "unchanged value: suppressed");
  assert.ok(reconciled2.sanitizedFiles[0].content.includes("fakeOriginalKey123"), "restored to original in the output");

  // 4. The underlying value changes (e.g. key rotated) - re-scan with the SAME STALE ignoreMap.
  const files2 = [{ path: "app.properties", content: "api_key=fakeRotatedKey456" }];
  const scan3 = scanFiles(files2);
  const reconciled3 = await applyIgnores(scan3, ignoreMap);
  assert.strictEqual(reconciled3.reportEntries.length, 1, "changed value: reappears, not silently suppressed");
  assert.strictEqual(reconciled3.reportEntries[0].previously_ignored_value_changed, true);
  assert.ok(!reconciled3.sanitizedFiles[0].content.includes("fakeRotatedKey456"), "new value stays redacted");
});

console.log("\nreapplyRedaction() - reversing an ignore (revertible ignores, checkpoint 1):");

await test("applyIgnores() returns a restoredEntries list carrying the occurrenceIndex used for each restoration", async () => {
  const before = "fakeRestoreMe";
  const hash = await hashValue(before);
  const ignoreMap = { [ignoreKeyFor("f.env", "password", "key_name_match")]: hash };
  const scanResult = {
    sanitizedFiles: [{ path: "f.env", content: `password=${MASK}` }],
    reportEntries: [{ file: "f.env", line: 1, key: "password", rule: "key_name_match", before, after: MASK }],
  };
  const result = await applyIgnores(scanResult, ignoreMap);
  assert.strictEqual(result.restoredEntries.length, 1);
  assert.strictEqual(result.restoredEntries[0].before, before);
  assert.strictEqual(result.restoredEntries[0].occurrenceIndex, 0);
});

await test("reapplyRedaction() reverses a MASK restoration: masked -> ignored/unmasked -> restored/masked again", () => {
  const before = "fakeRoundTripSecret";
  const sanitizedAfterIgnore = [{ path: "f.env", content: `password=${before}` }];
  const entry = { file: "f.env", line: 1, key: "password", rule: "key_name_match", before, after: MASK, occurrenceIndex: 0 };
  const reMasked = reapplyRedaction(sanitizedAfterIgnore, entry);
  assert.strictEqual(reMasked[0].content, `password=${MASK}`);
  // Original array untouched (pure function).
  assert.strictEqual(sanitizedAfterIgnore[0].content, `password=${before}`);
});

await test("reapplyRedaction() restores the correct PLACEHOLDER token, not just MASK, when the original scan ran in placeholder mode", () => {
  const files = [{ path: "app.properties", content: "api_key=fakePlaceholderRoundTrip123" }];
  const scan = scanFiles(files, { placeholderMode: true });
  const entry = scan.reportEntries[0];
  assert.notStrictEqual(entry.after, MASK, "sanity check: placeholder mode really did produce a token, not ***REDACTED***");

  // Simulate: ignore this entry (restores the real value)...
  const unmasked = scan.sanitizedFiles.map((f) => ({ ...f, content: f.content.replace(entry.after, entry.before) }));
  // ...then restore the redaction (should bring back the SAME placeholder token).
  const reMasked = reapplyRedaction(unmasked, { ...entry, occurrenceIndex: 0 });
  assert.ok(reMasked[0].content.includes(entry.after), "the original placeholder token, not a generic mask, is restored");
  assert.ok(!reMasked[0].content.includes(entry.before), "the real value is no longer present");
});

await test("reapplyRedaction() is a no-op (returns input unchanged) when entry.after is empty - mirrors applyIgnores()'s own skip", () => {
  const sanitized = [{ path: "f.env", content: "unrelated content" }];
  const entry = { file: "f.env", line: 1, before: "x", after: "", occurrenceIndex: 0 };
  const result = reapplyRedaction(sanitized, entry);
  assert.strictEqual(result, sanitized);
});

await test("reapplyRedaction() only touches the matching file, leaving others untouched", () => {
  const sanitized = [
    { path: "a.env", content: "password=realValueA" },
    { path: "b.env", content: "password=realValueA" }, // same real value, different file
  ];
  const entry = { file: "a.env", line: 1, before: "realValueA", after: MASK, occurrenceIndex: 0 };
  const result = reapplyRedaction(sanitized, entry);
  assert.strictEqual(result.find((f) => f.path === "a.env").content, `password=${MASK}`);
  assert.strictEqual(result.find((f) => f.path === "b.env").content, "password=realValueA", "other files are untouched");
});

await test("end-to-end: ignore then restore round-trips back to the exact original masked output", async () => {
  const files = [{ path: "app.properties", content: "api_key=fakeEndToEndRoundTrip789" }];
  const scan = scanFiles(files);
  const originalMaskedContent = scan.sanitizedFiles[0].content;
  const entry = scan.reportEntries[0];

  // Ignore it.
  const hash = await hashValue(entry.before);
  const ignoreMap = { [ignoreKeyFor(entry.file, entry.key, entry.rule)]: hash };
  const afterIgnore = await applyIgnores(scan, ignoreMap);
  assert.strictEqual(afterIgnore.reportEntries.length, 0);
  assert.strictEqual(afterIgnore.restoredEntries.length, 1);

  // Restore it using the occurrenceIndex applyIgnores() handed back.
  const restoredEntry = afterIgnore.restoredEntries[0];
  const afterRestore = reapplyRedaction(afterIgnore.sanitizedFiles, restoredEntry);
  assert.strictEqual(afterRestore[0].content, originalMaskedContent, "back to exactly the original masked output");
});

// -----------------------------------------------------------------------
// PHASE 4 - visual rule editor: per-session overrides layered on the base
// -----------------------------------------------------------------------

console.log("\ncomputeEffectiveKeyPatterns() / computeEffectivePlaceholderAllowlist() - pure merge logic:");

await test("no overrides - effective list equals the base list (same content, different array instance)", () => {
  const base = getBaseRuleSnapshot();
  const effective = computeEffectiveKeyPatterns(null);
  assert.deepStrictEqual(effective, base.keyPatternSources);
});

await test("added key pattern appears in the effective list, base list is untouched", () => {
  const before = getBaseRuleSnapshot();
  const effective = computeEffectiveKeyPatterns({ keyPatternsAdded: ["totallycustomsecret"], keyPatternsRemoved: [] });
  assert.ok(effective.includes("totallycustomsecret"));
  const after = getBaseRuleSnapshot();
  assert.deepStrictEqual(before, after, "base snapshot must be byte-identical before and after");
});

await test("removed key pattern is absent from the effective list, base list still has it", () => {
  const effective = computeEffectiveKeyPatterns({ keyPatternsAdded: [], keyPatternsRemoved: ["password"] });
  assert.ok(!effective.includes("password"));
  const base = getBaseRuleSnapshot();
  assert.ok(base.keyPatternSources.includes("password"), "base is untouched - still has 'password'");
});

await test("placeholder-allowlist add/remove, case-insensitive", () => {
  const effective = computeEffectivePlaceholderAllowlist({
    placeholderAllowlistAdded: ["MyTeamsSharedFakeToken"],
    placeholderAllowlistRemoved: ["DUMMY"], // base has "dummy" - must match case-insensitively
  });
  assert.ok(effective.includes("myteamssharedfaketoken"));
  assert.ok(!effective.map((v) => v.toLowerCase()).includes("dummy"));
});

console.log("\nscanFiles({ ruleOverrides }) - overrides actually affect detection, base rules never modified:");

await test("adding a custom key pattern makes scanFiles() detect a key it wouldn't otherwise", () => {
  const files = [{ path: "app.properties", content: "totallycustomsecret=fakeCustomValue123" }];
  const withoutOverride = scanFiles(files);
  assert.strictEqual(withoutOverride.reportEntries.length, 0, "not detected without the override");

  const withOverride = scanFiles(files, { ruleOverrides: { keyPatternsAdded: ["totallycustomsecret"], keyPatternsRemoved: [] } });
  assert.strictEqual(withOverride.reportEntries.length, 1, "detected once the user adds this pattern locally");
  assert.ok(!withOverride.sanitizedFiles[0].content.includes("fakeCustomValue123"));
});

await test("removing 'password' via override stops THIS scan from flagging it, without touching the base", () => {
  const files = [{ path: "app.properties", content: "password=fakeStillSecret123" }];
  const withOverride = scanFiles(files, { ruleOverrides: { keyPatternsAdded: [], keyPatternsRemoved: ["password"] } });
  assert.strictEqual(withOverride.reportEntries.length, 0, "suppressed for this scan by the local override");

  // A later scan with NO override must behave exactly as before - the
  // override must not have leaked into the shared base.
  const withoutOverride = scanFiles(files);
  assert.strictEqual(withoutOverride.reportEntries.length, 1, "base behavior fully restored for a scan with no override");
});

await test("base rule snapshot is byte-identical before and after a scan that uses overrides", () => {
  const before = getBaseRuleSnapshot();
  scanFiles(
    [{ path: "app.properties", content: "password=fakeVal\ncustomthing=fakeVal2" }],
    { ruleOverrides: { keyPatternsAdded: ["customthing"], keyPatternsRemoved: ["password"] } }
  );
  const after = getBaseRuleSnapshot();
  assert.deepStrictEqual(before, after);
});

await test("adding a placeholder-allowlist entry suppresses a value/entropy-only finding for this scan only", () => {
  const files = [{ path: "app.properties", content: "some_value=MyTeamsSharedFakeToken1234567890AB" }];
  const withoutOverride = scanFiles(files);
  assert.strictEqual(withoutOverride.reportEntries.length, 1, "flagged as high-entropy without the override");

  const withOverride = scanFiles(files, {
    ruleOverrides: { placeholderAllowlistAdded: ["myteamssharedfaketoken1234567890ab"], placeholderAllowlistRemoved: [] },
  });
  assert.strictEqual(withOverride.reportEntries.length, 0, "suppressed once locally allow-listed");

  const afterOverride = scanFiles(files);
  assert.strictEqual(afterOverride.reportEntries.length, 1, "base behavior restored for a scan with no override");
});

await test("overrides reach multiline detection too (findKeyMatches consults the same effective KEY_PATTERN_SOURCES scanFiles() swaps in)", () => {
  const lines = ["totallycustomsecret = (", '    "fake"', '    "secret"', ")"];

  const withoutOverrideEntries = [];
  scanMultilinePython(lines.slice(), "f.py", withoutOverrideEntries);
  assert.strictEqual(withoutOverrideEntries.length, 0, "not matched without the override");

  const files = [{ path: "f.py", content: lines.join("\n") }];
  const withOverride = scanFiles(files, { ruleOverrides: { keyPatternsAdded: ["totallycustomsecret"], keyPatternsRemoved: [] } });
  assert.strictEqual(withOverride.reportEntries.length, 2, "multiline concatenation now matched via the added key pattern");
});

await test("does not break Phase 1 (multiline) / Phase 2 (placeholder mode) when combined with ruleOverrides", () => {
  const files = [{
    path: "Config.java",
    content: [
      'String totallycustomsecret = "fakePart1" +',
      '    "fakePart2";',
    ].join("\n"),
  }];
  const result = scanFiles(files, {
    placeholderMode: true,
    ruleOverrides: { keyPatternsAdded: ["totallycustomsecret"], keyPatternsRemoved: [] },
  });
  assert.strictEqual(result.reportEntries.length, 2);
  assert.match(result.reportEntries[0].after, /^</, "placeholder mode still applies alongside rule overrides");
  assert.ok(!result.sanitizedFiles[0].content.includes("fakePart1"));
  assert.ok(!result.sanitizedFiles[0].content.includes("fakePart2"));
});

// -----------------------------------------------------------------------
// JSON / XML / .config detection - ported from engine.py's
// _KV_XML_ATTR_PAIR/_KV_XML_ELEMENT/_KV_JSON_KEY, using the desktop's own
// pinned regression fixtures (tests/test_regressions.py in the app repo)
// as the reference input for each, adapted only by dropping the trailing
// "\n" the Python fixtures include - lines reach redactConfigLine() in
// this codebase without a trailing newline (scanFiles() splits on \r?\n
// first), consistent with every other existing test in this file.
// -----------------------------------------------------------------------

console.log("\nJSON quoted-key detection (desktop-pinned fixtures):");

await test("[desktop: test_f1_json_quoted_key_is_detected] quoted JSON key/value is detected and redacted, quotes preserved", () => {
  const entries = [];
  const out = redactConfigLine('  "password": "fake-supersecret123",', 1, "f.json", entries);
  assert.ok(!out.includes("fake-supersecret123"));
  assert.strictEqual(entries.length, 1);
  assert.strictEqual(entries[0].key, "password");
  assert.strictEqual(entries[0].rule, "key_name_match");
  assert.strictEqual(out.trim(), `"password": "${MASK}",`);
});

await test("[desktop: test_f1_json_short_low_entropy_secret_is_still_caught_via_key_name] a short, low-entropy value is still caught via the key name", () => {
  const entries = [];
  const out = redactConfigLine('  "db_password" : "hunter2",', 1, "f.json", entries);
  assert.ok(!out.includes("hunter2"));
  assert.strictEqual(entries[0].rule, "key_name_match");
});

await test("[desktop: test_f1_json_object_opener_is_not_treated_as_a_scalar_value] a nested-object opener is left completely untouched", () => {
  const entries = [];
  const line = '  "auth": {';
  const out = redactConfigLine(line, 1, "f.json", entries);
  assert.strictEqual(out, line);
  assert.strictEqual(entries.length, 0);
});

await test("own fixture: JSON array opener is also left untouched (same guard as the object-opener case)", () => {
  const entries = [];
  const line = '  "tags": [';
  const out = redactConfigLine(line, 1, "f.json", entries);
  assert.strictEqual(out, line);
  assert.strictEqual(entries.length, 0);
});

await test("own fixture: JSON value-pattern-only match (no key hit) is still detected through the new JSON shape", () => {
  const entries = [];
  const out = redactConfigLine('  "note": "AKIAABCDEFGHIJKLMNOP",', 1, "f.json", entries);
  assert.ok(!out.includes("AKIAABCDEFGHIJKLMNOP"));
  assert.strictEqual(entries[0].rule, "aws_access_key_id");
});

await test("own fixture: placeholder mode on a JSON line still preserves the surrounding quotes", () => {
  const reg = new PlaceholderRegistry();
  const entries = [];
  const out = redactConfigLine('  "api_key": "fakeJsonKey123",', 1, "f.json", entries, reg);
  assert.match(out.trim(), /^"api_key": "<API_KEY_\d+>",$/);
});

console.log("\nXML element-text detection (desktop-pinned fixtures):");

await test("[desktop: test_f1_xml_element_is_detected] <password>value</password> is detected and redacted", () => {
  const entries = [];
  const out = redactConfigLine("<password>fake-password</password>", 1, "f.xml", entries);
  assert.ok(!out.includes("fake-password"));
  assert.strictEqual(out.trim(), `<password>${MASK}</password>`);
});

await test("own fixture: XML element with a non-matching tag name but a suspicious VALUE is still caught via value-pattern", () => {
  const entries = [];
  const out = redactConfigLine("<note>AKIAABCDEFGHIJKLMNOP</note>", 1, "f.xml", entries);
  assert.ok(!out.includes("AKIAABCDEFGHIJKLMNOP"));
  assert.strictEqual(entries[0].rule, "aws_access_key_id");
});

await test("own fixture: XML element with harmless content is left untouched", () => {
  const entries = [];
  const line = "<environment>production</environment>";
  const out = redactConfigLine(line, 1, "f.xml", entries);
  assert.strictEqual(out, line);
  assert.strictEqual(entries.length, 0);
});

console.log("\nXML/.config attribute-pair detection (desktop-pinned fixtures):");

await test("[desktop: test_f1_dotnet_config_attribute_pair_is_detected] <add key=\"password\" value=\"...\"/> is detected, key attribute untouched", () => {
  const entries = [];
  const line = '    <add key="password" value="fake-password"/>';
  const out = redactConfigLine(line, 1, "Web.config", entries);
  assert.ok(!out.includes("fake-password"));
  assert.ok(out.includes('key="password"'), "the key attribute itself is untouched");
  assert.ok(out.includes(`value="${MASK}"`));
});

await test("[desktop: test_f1_dotnet_config_connection_string_attribute] a ConnectionString-style attribute pair is detected", () => {
  const entries = [];
  const line = '<add key="ConnectionString" value="Server=fake-host;Password=fake-Sup3rSecret!"/>';
  const out = redactConfigLine(line, 1, "Web.config", entries);
  assert.ok(!out.includes("fake-Sup3rSecret!"));
  assert.strictEqual(entries[0].key, "ConnectionString");
});

await test("[desktop: test_f1_dotconfig_extension_is_classified_as_config] .config files are classified as config", () => {
  assert.strictEqual(classifyFile("Web.config"), "config");
  assert.strictEqual(classifyFile("App.config"), "config");
});

await test("own fixture: full scanFiles() pipeline correctly redacts a .config file end-to-end", () => {
  const files = [{ path: "Web.config", content: '<add key="password" value="fakeEndToEnd123"/>' }];
  const { sanitizedFiles, reportEntries } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 1);
  assert.ok(!sanitizedFiles[0].content.includes("fakeEndToEnd123"));
});

await test("own fixture: single-quoted .config attribute values are also matched (not just double-quoted)", () => {
  const entries = [];
  const line = "<add key='password' value='fake-single-quoted'/>";
  const out = redactConfigLine(line, 1, "Web.config", entries);
  assert.ok(!out.includes("fake-single-quoted"));
  assert.ok(out.includes(`value='${MASK}'`));
});

console.log("\nQuote-preservation fix (bonus correctness improvement from this refactor):");

await test("own fixture: a double-quoted properties-style value now preserves its quotes (previously stripped entirely)", () => {
  const entries = [];
  const out = redactConfigLine('password = "fakeQuotedProps123"', 1, "f.properties", entries);
  assert.strictEqual(out, `password = "${MASK}"`);
});

await test("own fixture: YAML block-scalar header is left alone even when the key itself matches a key pattern", () => {
  // "encryption_key" matches the "encryption[_-]?key" key pattern, but the
  // VALUE here is a bare block-scalar header, not a redactable leaf - the
  // real content is the indented lines that would follow, never seen as
  // this key's value at all (same guard as the JSON {/[ opener case).
  const entries = [];
  const line = "encryption_key: |";
  const out = redactConfigLine(line, 1, "f.yaml", entries);
  assert.strictEqual(out, line);
  assert.strictEqual(entries.length, 0);
});

// -----------------------------------------------------------------------
// PHASE 5 - directory walking for the File System Access API
// -----------------------------------------------------------------------
// collectFilesFromDirectoryHandle() is pure logic exercised here against
// tests/fake-fs-access.js's in-memory tree. It does NOT and CANNOT test
// the real browser APIs (showDirectoryPicker(), permission prompts) -
// those only exist in a real browser; see the final project summary for
// this distinction spelled out explicitly.

console.log("\ncollectFilesFromDirectoryHandle() - pure directory-walk logic:");

await test("flat directory: every file collected with its content", async () => {
  const dir = buildFakeDirectory({
    "config.json": '{"password": "fakeDirScan123"}',
    "readme.md": "hello",
  });
  const { files, skipped } = await collectFilesFromDirectoryHandle(dir);
  assert.strictEqual(files.length, 2);
  assert.strictEqual(skipped.length, 0);
  const configFile = files.find((f) => f.path === "config.json");
  assert.ok(configFile);
  assert.ok(configFile.content.includes("fakeDirScan123"));
});

await test("nested directories: paths built with '/' separators", async () => {
  const dir = buildFakeDirectory({
    src: { nested: { "deep.py": "password = 'fakeDeep123'" } },
    "top.env": "TOKEN=fakeTop456",
  });
  const { files } = await collectFilesFromDirectoryHandle(dir);
  const paths = files.map((f) => f.path).sort();
  assert.deepStrictEqual(paths, ["src/nested/deep.py", "top.env"]);
});

await test("SKIP_DIRS (e.g. node_modules, .git) are never descended into", async () => {
  const dir = buildFakeDirectory({
    "node_modules": { "somepkg.js": "should never appear" },
    ".git": { "config": "should never appear either" },
    "app.js": "const password = 'fakeSkipDirsTest';",
  });
  const { files } = await collectFilesFromDirectoryHandle(dir);
  assert.strictEqual(files.length, 1);
  assert.strictEqual(files[0].path, "app.js");
});

await test("binary-by-name files are skipped, not read", async () => {
  const dir = buildFakeDirectory({ "logo.png": "not real image bytes but shouldn't matter", "app.py": "x = 1" });
  const { files, skipped } = await collectFilesFromDirectoryHandle(dir, {
    isBinaryByName: (name) => name.toLowerCase().endsWith(".png"),
  });
  assert.strictEqual(files.length, 1);
  assert.strictEqual(skipped.length, 1);
  assert.strictEqual(skipped[0].path, "logo.png");
  assert.strictEqual(skipped[0].reason, "binary");
});

await test("oversized files are skipped, not read", async () => {
  const bigContent = "x".repeat(100);
  const dir = buildFakeDirectory({ "big.txt": bigContent, "small.txt": "ok" });
  const { files, skipped } = await collectFilesFromDirectoryHandle(dir, { maxFileBytes: 50 });
  assert.strictEqual(files.length, 1);
  assert.strictEqual(files[0].path, "small.txt");
  assert.strictEqual(skipped.length, 1);
  assert.strictEqual(skipped[0].path, "big.txt");
  assert.strictEqual(skipped[0].reason, "oversize");
});

await test("skipped entries carry the real File object, binary-safe and ready to mirror into a generated zip - both binary-by-name and oversized", async () => {
  const dir = buildFakeDirectory({
    "logo.png": "fake-binary-bytes-should-pass-through-untouched",
    "big.txt": "x".repeat(100),
    "small.txt": "ok",
  });
  const { skipped } = await collectFilesFromDirectoryHandle(dir, {
    isBinaryByName: (name) => name.toLowerCase().endsWith(".png"),
    maxFileBytes: 50,
  });
  const byPath = Object.fromEntries(skipped.map((s) => [s.path, s]));
  assert.ok(byPath["logo.png"].file, "binary-by-name skip still retrieves the File object");
  assert.strictEqual(await byPath["logo.png"].file.text(), "fake-binary-bytes-should-pass-through-untouched");
  assert.ok(byPath["big.txt"].file, "oversize skip still retrieves the File object");
  assert.strictEqual(await byPath["big.txt"].file.text(), "x".repeat(100));
});

await test("remembered-folder (directory-handle) scan: skipped files reach the exact shape scanner-ui.js mirrors into the generated zip, byte-identical - and are listed in the notice", async () => {
  // Reproduces scanDirectoryHandle()'s own wiring (scanner-ui.js) at the
  // engine level, since JSZip/real zip generation itself is browser-only
  // and not exercised by this plain-Node test script (same documented
  // limitation as showDirectoryPicker()/permission prompts above) - this
  // confirms the DATA reaching that point is correct and byte-identical,
  // which is what "the zip would contain it untouched" actually depends on.
  const binaryContent = "fake-binary-bytes-should-pass-through-untouched";
  const oversizeContent = "x".repeat(100);
  const dir = buildFakeDirectory({
    "logo.png": binaryContent,
    "big.txt": oversizeContent,
    "normal.properties": "password=fakeHandleZip789",
  });
  const { files: readable, skipped } = await collectFilesFromDirectoryHandle(dir, {
    isBinaryByName: (name) => name.toLowerCase().endsWith(".png"),
    maxFileBytes: 50,
  });

  const rawFilesForZip = skipped.filter((s) => s.file).map((s) => (
    { path: s.path, content: s.file, binary: true, rawFile: true, unscannedReason: s.reason }
  ));
  const unscanned = skipped.map((s) => ({ path: s.path, reason: s.reason }));

  assert.strictEqual(rawFilesForZip.length, 2, "both the binary and the oversized file reach the zip-bound list");
  const zipByPath = Object.fromEntries(rawFilesForZip.map((f) => [f.path, f]));
  assert.strictEqual(await zipByPath["logo.png"].content.text(), binaryContent, "byte-identical to the original");
  assert.strictEqual(await zipByPath["big.txt"].content.text(), oversizeContent, "byte-identical to the original");

  assert.deepStrictEqual(
    unscanned.sort((a, b) => a.path.localeCompare(b.path)),
    [{ path: "big.txt", reason: "oversize" }, { path: "logo.png", reason: "binary" }],
    "both are listed in the notice, by the same reasons"
  );

  const scan = scanFiles(readable);
  assert.strictEqual(scan.reportEntries.length, 1); // only normal.properties was actually scanned
});

await test("end-to-end: files collected from a directory handle feed straight into scanFiles()", async () => {
  const dir = buildFakeDirectory({
    "app.properties": "password=fakeDirEndToEnd123",
    "config.json": '{\n  "api_key": "fakeDirJsonKey456"\n}',
  });
  const { files } = await collectFilesFromDirectoryHandle(dir);
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 2);
  for (const f of sanitizedFiles) {
    assert.ok(!f.content.includes("fakeDirEndToEnd123"));
    assert.ok(!f.content.includes("fakeDirJsonKey456"));
  }
});

console.log("\n\"Scan again\" (Phase A) - persistent-handle fresh-read vs in-memory re-scan:");

await test("persistent-handle path: re-calling collectFilesFromDirectoryHandle() on the SAME handle picks up an on-disk edit", async () => {
  let currentContent = "api_key=fakeBeforeEdit111";
  const dir = buildFakeDirectory({ "app.properties": () => currentContent });

  const firstRead = await collectFilesFromDirectoryHandle(dir);
  assert.strictEqual(firstRead.files[0].content, "api_key=fakeBeforeEdit111");
  const firstScan = scanFiles(firstRead.files);
  assert.strictEqual(firstScan.reportEntries[0].before, "fakeBeforeEdit111");

  // Simulate an edit made to the file on disk, between the first and
  // second "scan" - a genuinely fresh read of the SAME handle must see it.
  currentContent = "api_key=fakeAfterEdit222";

  const secondRead = await collectFilesFromDirectoryHandle(dir);
  assert.strictEqual(secondRead.files[0].content, "api_key=fakeAfterEdit222", "the fresh re-read picked up the on-disk edit");
  const secondScan = scanFiles(secondRead.files);
  assert.strictEqual(secondScan.reportEntries[0].before, "fakeAfterEdit222");
});

await test("in-memory path: re-scanning the SAME already-loaded file contents never reflects a later edit (no re-read happens)", () => {
  // This models handleFileList()'s drag-and-drop/file-input path: content
  // is read into memory ONCE (readFileAsText(), outside the engine
  // entirely), and "Scan again" for this path just re-runs scanFiles() on
  // that same already-loaded array - there is no second read to pick up
  // an edit, unlike the persistent-handle path above. This is exactly the
  // property scanAgainSourceNote's disclosure text depends on being true.
  const inMemoryFiles = [{ path: "app.properties", content: "api_key=fakeLoadedOnce333" }];

  const firstScan = scanFiles(inMemoryFiles);
  assert.strictEqual(firstScan.reportEntries[0].before, "fakeLoadedOnce333");

  // The "file on disk" changes here, but nothing re-reads it - the
  // in-memory re-scan below can only ever see what's already in `inMemoryFiles`.
  const secondScan = scanFiles(inMemoryFiles); // "Scan again" on the same in-memory array
  assert.strictEqual(secondScan.reportEntries[0].before, "fakeLoadedOnce333", "still the original in-memory content - no fresh read occurred");
});

await test("\"Scan again\" preserves the filter selection: filterFilesByCheckedPaths() applied again with the SAME checkedPaths, not reset to everything", () => {
  const files = [
    { path: "keep/a.properties", content: "x" },
    { path: "exclude/b.properties", content: "y" },
  ];
  const checkedPaths = new Set(["keep/a.properties"]); // exclude/b.properties was unchecked before "Scan again"

  // First scan (already filtered).
  const firstFiltered = filterFilesByCheckedPaths(files, checkedPaths);
  assert.deepStrictEqual(firstFiltered.map((f) => f.path), ["keep/a.properties"]);

  // "Scan again" - same checkedPaths, reapplied to a fresh (here,
  // identical) file list, exactly as scanAgainBtn's handler does by never
  // touching checkedPaths itself.
  const secondFiltered = filterFilesByCheckedPaths(files, checkedPaths);
  assert.deepStrictEqual(secondFiltered.map((f) => f.path), ["keep/a.properties"], "selection preserved, not reset to everything checked");
});

// -----------------------------------------------------------------------
// PHASE 6 (checkpoint 1) - folder-filter tree: build, check-state, filter
// -----------------------------------------------------------------------

console.log("\nbuildFileTree() - flat path list -> nested tree:");

await test("flat, single-level files - all become direct children of root, folders-first-then-alpha ordering", () => {
  const tree = buildFileTree(["b.txt", "a.txt"]);
  assert.strictEqual(tree.type, "folder");
  assert.strictEqual(tree.path, "");
  assert.strictEqual(tree.children.length, 2);
  assert.deepStrictEqual(tree.children.map((c) => c.name), ["a.txt", "b.txt"]);
  assert.ok(tree.children.every((c) => c.type === "file"));
});

await test("nested paths create the correct folder hierarchy, deduplicated (not one folder node per file)", () => {
  const tree = buildFileTree(["src/app.py", "src/utils/helper.py", "src/utils/other.py", "README.md"]);
  assert.strictEqual(tree.children.length, 2, "src/ folder + README.md at top level");
  const [srcNode, readmeNode] = tree.children;
  assert.strictEqual(srcNode.type, "folder");
  assert.strictEqual(srcNode.path, "src");
  assert.strictEqual(readmeNode.type, "file");
  assert.strictEqual(readmeNode.path, "README.md");

  assert.strictEqual(srcNode.children.length, 2, "app.py + utils/ - not duplicated per file");
  const utilsNode = srcNode.children.find((c) => c.name === "utils");
  assert.strictEqual(utilsNode.type, "folder");
  assert.strictEqual(utilsNode.path, "src/utils");
  assert.strictEqual(utilsNode.children.length, 2);
  assert.deepStrictEqual(utilsNode.children.map((c) => c.path).sort(), ["src/utils/helper.py", "src/utils/other.py"]);
});

await test("folders sort before files at the same level, both alphabetically among themselves", () => {
  const tree = buildFileTree(["zzz.txt", "aaa_folder/inner.txt", "mmm.txt"]);
  assert.deepStrictEqual(tree.children.map((c) => c.name), ["aaa_folder", "mmm.txt", "zzz.txt"]);
});

await test("indexFileTree() finds any node (including root and nested folders) by exact path", () => {
  const tree = buildFileTree(["src/utils/helper.py"]);
  const index = indexFileTree(tree);
  assert.strictEqual(index.get(""), tree);
  assert.strictEqual(index.get("src").path, "src");
  assert.strictEqual(index.get("src/utils").path, "src/utils");
  assert.strictEqual(index.get("src/utils/helper.py").type, "file");
});

await test("collectFilePaths() returns every descendant file path, none of the folder paths themselves", () => {
  const tree = buildFileTree(["a/1.txt", "a/b/2.txt", "3.txt"]);
  assert.deepStrictEqual(collectFilePaths(tree).sort(), ["3.txt", "a/1.txt", "a/b/2.txt"]);
});

console.log("\ngetNodeCheckState()/setNodeChecked() - checkbox propagation:");

await test("a folder is 'checked' only when every descendant file is in checkedPaths", () => {
  const tree = buildFileTree(["a/1.txt", "a/2.txt"]);
  const aNode = indexFileTree(tree).get("a");
  assert.strictEqual(getNodeCheckState(aNode, new Set(["a/1.txt", "a/2.txt"])), "checked");
});

await test("a folder is 'unchecked' when none of its descendant files are in checkedPaths", () => {
  const tree = buildFileTree(["a/1.txt", "a/2.txt"]);
  const aNode = indexFileTree(tree).get("a");
  assert.strictEqual(getNodeCheckState(aNode, new Set()), "unchecked");
});

await test("a folder is 'indeterminate' when SOME but not all descendant files are checked", () => {
  const tree = buildFileTree(["a/1.txt", "a/2.txt", "a/3.txt"]);
  const aNode = indexFileTree(tree).get("a");
  assert.strictEqual(getNodeCheckState(aNode, new Set(["a/1.txt"])), "indeterminate");
});

await test("indeterminate propagates upward through multiple levels of nesting", () => {
  const tree = buildFileTree(["a/b/c/1.txt", "a/b/c/2.txt", "a/other.txt"]);
  const index = indexFileTree(tree);
  const checked = new Set(["a/b/c/1.txt"]); // only one of three total files under 'a'
  assert.strictEqual(getNodeCheckState(index.get("a/b/c"), checked), "indeterminate");
  assert.strictEqual(getNodeCheckState(index.get("a/b"), checked), "indeterminate");
  assert.strictEqual(getNodeCheckState(index.get("a"), checked), "indeterminate");
});

await test("checking a folder checks ALL of its descendants, regardless of their prior individual state", () => {
  const tree = buildFileTree(["a/1.txt", "a/2.txt", "a/b/3.txt"]);
  const aNode = indexFileTree(tree).get("a");
  const before = new Set(["a/1.txt"]); // 2.txt and b/3.txt currently unchecked
  const after = setNodeChecked(aNode, true, before);
  assert.deepStrictEqual([...after].sort(), ["a/1.txt", "a/2.txt", "a/b/3.txt"]);
  // Original Set passed in must be untouched (never mutated in place).
  assert.deepStrictEqual([...before], ["a/1.txt"]);
});

await test("unchecking a folder unchecks ALL of its descendants", () => {
  const tree = buildFileTree(["a/1.txt", "a/2.txt", "a/b/3.txt"]);
  const aNode = indexFileTree(tree).get("a");
  const before = new Set(["a/1.txt", "a/2.txt", "a/b/3.txt", "outside.txt"]);
  const after = setNodeChecked(aNode, false, before);
  assert.deepStrictEqual([...after], ["outside.txt"]);
});

await test("unchecking one file makes its parent folder indeterminate, not unchecked", () => {
  const tree = buildFileTree(["a/1.txt", "a/2.txt"]);
  const index = indexFileTree(tree);
  const fileNode = index.get("a/1.txt");
  const allChecked = new Set(["a/1.txt", "a/2.txt"]);
  const afterUncheckOne = setNodeChecked(fileNode, false, allChecked);
  assert.strictEqual(getNodeCheckState(index.get("a"), afterUncheckOne), "indeterminate");
});

await test("checking every individual file back makes the folder fully 'checked' again", () => {
  const tree = buildFileTree(["a/1.txt", "a/2.txt"]);
  const index = indexFileTree(tree);
  let checked = new Set(["a/1.txt"]);
  assert.strictEqual(getNodeCheckState(index.get("a"), checked), "indeterminate");
  checked = setNodeChecked(index.get("a/2.txt"), true, checked);
  assert.strictEqual(getNodeCheckState(index.get("a"), checked), "checked");
});

console.log("\nfilterFilesByCheckedPaths() - scan integration:");

await test("only checked paths are passed through, in their original order", () => {
  const files = [
    { path: "a.txt", content: "x" },
    { path: "b.txt", content: "y" },
    { path: "c.txt", content: "z" },
  ];
  const filtered = filterFilesByCheckedPaths(files, new Set(["a.txt", "c.txt"]));
  assert.deepStrictEqual(filtered.map((f) => f.path), ["a.txt", "c.txt"]);
});

await test("end-to-end: unchecking a folder in the tree actually excludes its files from scanFiles()", () => {
  const files = [
    { path: "keep/app.properties", content: "password=fakeKeepThis123" },
    { path: "exclude/secrets.properties", content: "api_key=fakeShouldNotAppear456" },
  ];
  const tree = buildFileTree(files.map((f) => f.path));
  const index = indexFileTree(tree);
  let checked = new Set(files.map((f) => f.path)); // everything checked by default
  checked = setNodeChecked(index.get("exclude"), false, checked);

  const filtered = filterFilesByCheckedPaths(files, checked);
  assert.strictEqual(filtered.length, 1);
  assert.strictEqual(filtered[0].path, "keep/app.properties");

  const { reportEntries, sanitizedFiles } = scanFiles(filtered);
  assert.strictEqual(reportEntries.length, 1, "the excluded file was never even handed to scanFiles()");
  assert.strictEqual(sanitizedFiles.length, 1);
  assert.strictEqual(sanitizedFiles[0].path, "keep/app.properties");
});

await test("SKIP_DIRS is exported and matches what scanFiles() itself actually skips (single source of truth for the tree to filter the same way)", () => {
  assert.ok(SKIP_DIRS.has("node_modules"));
  assert.ok(SKIP_DIRS.has(".git"));
  const files = [
    { path: "node_modules/pkg/index.js", content: "const password = 'shouldNeverBeScanned';" },
    { path: "app.js", content: "const password = 'fakeShouldBeScanned123';" },
  ];
  const { reportEntries } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 1, "scanFiles() itself already skips SKIP_DIRS content");
});

// -----------------------------------------------------------------------
// Folder-filter tree (checkpoint 2) - reapplySavedSelection
// -----------------------------------------------------------------------

await test("reapplySavedSelection: a matched path that was checked before stays checked", () => {
  const result = reapplySavedSelection(
    ["a.txt", "b.txt"],
    ["a.txt", "b.txt"],
    ["a.txt", "b.txt"]
  );
  assert.deepStrictEqual([...result].sort(), ["a.txt", "b.txt"]);
});

await test("reapplySavedSelection: a matched path that was UNCHECKED before stays unchecked (not silently defaulted to checked)", () => {
  const result = reapplySavedSelection(
    ["a.txt", "b.txt"],
    ["a.txt", "b.txt"], // both existed before
    ["a.txt"]           // only a.txt was checked
  );
  assert.deepStrictEqual([...result], ["a.txt"]);
});

await test("reapplySavedSelection: a saved path that no longer exists is simply absent from the result", () => {
  const result = reapplySavedSelection(
    ["a.txt"], // b.txt no longer present this time
    ["a.txt", "b.txt"],
    ["a.txt", "b.txt"]
  );
  assert.deepStrictEqual([...result], ["a.txt"]);
});

await test("reapplySavedSelection: a genuinely new path (never seen in the saved selection) defaults to checked", () => {
  const result = reapplySavedSelection(
    ["a.txt", "new.txt"],
    ["a.txt"],
    ["a.txt"]
  );
  assert.deepStrictEqual([...result].sort(), ["a.txt", "new.txt"]);
});

await test("reapplySavedSelection: mixed matched/missing/new paths all resolve independently in one call", () => {
  const result = reapplySavedSelection(
    ["kept-checked.txt", "kept-unchecked.txt", "brand-new.txt"], // missing.txt absent this time
    ["kept-checked.txt", "kept-unchecked.txt", "missing.txt"],
    ["kept-checked.txt", "missing.txt"]
  );
  assert.deepStrictEqual([...result].sort(), ["brand-new.txt", "kept-checked.txt"]);
});

await test("reapplySavedSelection: never mutates any of its input arrays", () => {
  const currentPaths = ["a.txt", "b.txt"];
  const savedAllPaths = ["a.txt", "b.txt"];
  const savedCheckedPaths = ["a.txt"];
  reapplySavedSelection(currentPaths, savedAllPaths, savedCheckedPaths);
  assert.deepStrictEqual(currentPaths, ["a.txt", "b.txt"]);
  assert.deepStrictEqual(savedAllPaths, ["a.txt", "b.txt"]);
  assert.deepStrictEqual(savedCheckedPaths, ["a.txt"]);
});

await test("reapplySavedSelection: an empty saved selection (first-ever visit) defaults every current path to checked", () => {
  const result = reapplySavedSelection(["a.txt", "b.txt"], [], []);
  assert.deepStrictEqual([...result].sort(), ["a.txt", "b.txt"]);
});

// -----------------------------------------------------------------------
// Unrecognized-file fallback restriction (mirrors engine.py's
// FALLBACK_VALUE_PATTERN_NAMES): classifyFile() returns null for a
// lockfile/Dockerfile/.rb script/etc., and scanFiles() scans it with a
// high-confidence SUBSET of value_patterns instead of all of them -
// measured against a realistic project and found the broader patterns
// (ipv4_address, generic_url, email_address, bearer_token) are almost
// entirely false positives (lockfile version numbers, doc example IPs/
// emails, ordinary prose) on a file type this tool doesn't recognize.
// -----------------------------------------------------------------------

console.log("\nUnrecognized-file fallback - restricted to high-confidence value patterns:");

await test("an AWS access key in an unrecognized-extension file is still redacted, rule is fallback-prefixed", () => {
  const files = [{ path: "config.rb", content: 'aws_key = "AKIAIOSFODNN7EXAMPLE"' }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:aws_access_key_id");
  assert.strictEqual(reportEntries[0].key, null);
  assert.ok(!sanitizedFiles[0].content.includes("AKIAIOSFODNN7EXAMPLE"));
});

await test("a lockfile version number in an unrecognized-extension file is NOT masked", () => {
  const files = [{ path: "Gemfile.lock", content: "    rails (7.0.4.3)\n" }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 0);
  assert.ok(sanitizedFiles[0].content.includes("7.0.4.3"));
});

await test("a plain URL (no embedded credentials) in an unrecognized-extension file is NOT masked", () => {
  const files = [{ path: "README.rst", content: "API docs: https://api.example.com/v1/health\n" }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 0);
  assert.ok(sanitizedFiles[0].content.includes("https://api.example.com/v1/health"));
});

await test("an email address in an unrecognized-extension file is NOT masked", () => {
  const files = [{ path: "CONTRIBUTING.rst", content: "Questions: dev-team@example.com\n" }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 0);
  assert.ok(sanitizedFiles[0].content.includes("dev-team@example.com"));
});

await test("a URL WITH embedded credentials in an unrecognized-extension file IS masked (in the high-confidence subset)", () => {
  const files = [{ path: "notes.rb", content: "endpoint = 'https://user:hunter2@example.com/db'\n" }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:url_with_credentials");
  assert.ok(!sanitizedFiles[0].content.includes("hunter2"));
});

await test("a plain password assignment in an unrecognized-extension file is NOT redacted (documented limit - no key-name awareness outside config/code files)", () => {
  const files = [{ path: "notes.txt", content: 'password = "hunter2"\n' }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 0);
  assert.ok(sanitizedFiles[0].content.includes("hunter2"));
});

await test("a binary-by-name file is still copied through untouched and reported in unscannedFiles", () => {
  const files = [{ path: "photo.png", content: "AKIAIOSFODNN7EXAMPLE" }];
  const { reportEntries, sanitizedFiles, unscannedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 0);
  assert.strictEqual(sanitizedFiles[0].binary, true);
  assert.deepStrictEqual(unscannedFiles, [{ path: "photo.png", reason: "binary" }]);
});

await test("a fallback finding is suppressible via the ignore system (key: null)", async () => {
  const files = [{ path: "config.rb", content: 'aws_key = "AKIAIOSFODNN7EXAMPLE"\n' }];
  const scan = scanFiles(files);
  assert.strictEqual(scan.reportEntries.length, 1);
  const ignoreKey = ignoreKeyFor("config.rb", null, "fallback:aws_access_key_id");
  const valueHash = await hashValue("AKIAIOSFODNN7EXAMPLE");
  const ignoreMap = { [ignoreKey]: valueHash };
  const reconciled = await applyIgnores(scan, ignoreMap);
  assert.strictEqual(reconciled.reportEntries.length, 0, "a fallback finding (key=null) must be suppressible via the ignore system");
});

await test("a fallback finding respects placeholder mode (typed token, same value across files correlates)", () => {
  const files = [
    { path: "a.rb", content: 'key1 = "AKIAIOSFODNN7EXAMPLE"\n' },
    { path: "b.rb", content: 'key2 = "AKIAIOSFODNN7EXAMPLE"\n' },
  ];
  const { reportEntries, sanitizedFiles } = scanFiles(files, { placeholderMode: true });
  assert.strictEqual(reportEntries.length, 2);
  const a = sanitizedFiles.find((f) => f.path === "a.rb");
  const b = sanitizedFiles.find((f) => f.path === "b.rb");
  assert.ok(a.content.includes("<API_KEY_1>"));
  assert.ok(b.content.includes("<API_KEY_1>"));
  assert.ok(!a.content.includes("AKIAIOSFODNN7EXAMPLE"));
});

// -----------------------------------------------------------------------
// bearer_token regression tests (mirrors engine.py's rules_default.yaml
// comment on the pattern): previously, "bearer\s+[A-Za-z0-9\-._~+/]+=*"
// matched ordinary prose ("a bearer token in the header") because any
// single word after "bearer" satisfied it, and the placeholder allow-list
// was checked against the WHOLE match ("Bearer YOUR_TOKEN_HERE") instead of
// just the token portion, so a documented placeholder was never recognized
// as one. Fixed by (1) a {20,} minimum length on the token, and (2)
// capturing the token in a group so isPlaceholder() can check it alone.
// -----------------------------------------------------------------------

console.log("\nbearer_token bug fix:");

await test("bearer prose is not flagged", () => {
  const files = [{ path: "AUTH.rst", content: "Send requests with a bearer token in the Authorization header.\n" }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 0);
  assert.ok(sanitizedFiles[0].content.includes("bearer token"));
});

await test("bearer placeholder is not flagged", () => {
  const files = [{ path: "AUTH.rst", content: "Authorization: Bearer YOUR_BEARER_TOKEN_HERE\n" }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 0);
  assert.ok(sanitizedFiles[0].content.includes("YOUR_BEARER_TOKEN_HERE"));
});

await test("a realistic bearer token is still redacted", () => {
  const fakeToken = "qXz9K2mN8pL4vR7tY1wA6sD3fG5hJ0cE9rT2";
  const files = [{ path: "auth.properties", content: `Authorization: Bearer ${fakeToken}\n` }];
  const { reportEntries, sanitizedFiles } = scanFiles(files);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "bearer_token");
  assert.ok(!sanitizedFiles[0].content.includes(fakeToken));
});

await test("bearer placeholder in a config file (redactConfigLine's separate code path) is not flagged", () => {
  const entries = [];
  const line = "Authorization: Bearer YOUR_BEARER_TOKEN_HERE\n";
  const result = redactConfigLine(line, 1, "settings.properties", entries);
  assert.strictEqual(entries.length, 0);
  assert.strictEqual(result, line);
});

await test("a realistic bearer token in a config file is still redacted", () => {
  const entries = [];
  const fakeToken = "qXz9K2mN8pL4vR7tY1wA6sD3fG5hJ0cE9rT2";
  const line = `Authorization: Bearer ${fakeToken}\n`;
  const result = redactConfigLine(line, 1, "settings.properties", entries);
  assert.strictEqual(entries.length, 1);
  assert.strictEqual(entries[0].rule, "bearer_token");
  assert.ok(!result.includes(fakeToken));
});

// -----------------------------------------------------------------------
// Multi-line private-key block detection (mirrors engine.py's
// _mask_multiline_private_key_blocks()): unlike VALUE_PATTERNS' own
// "private_key_block" entry (which only ever matches within one physical
// line), a REAL multi-line key (id_rsa, server.pem, ...) spans many lines
// and needed its own, separate detector in the unrecognized-file branch.
// -----------------------------------------------------------------------

console.log("\nMulti-line private-key block detection:");

const ID_RSA =
  "-----BEGIN RSA PRIVATE KEY-----\n" +
  "MIIEpQIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n" +
  "KLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n" +
  "KLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz==\n" +
  "-----END RSA PRIVATE KEY-----\n";

await test("realistic id_rsa fixture is masked, line count preserved", () => {
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "id_rsa", content: ID_RSA }]);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:private_key_block");
  assert.strictEqual(reportEntries[0].key, null);
  assert.strictEqual(reportEntries[0].line, 1);
  const written = sanitizedFiles[0].content;
  assert.ok(!written.includes("MIIEpQIBAAKCAQEA"));
  assert.ok(written.startsWith("-----BEGIN RSA PRIVATE KEY-----\n"));
  assert.ok(written.includes("-----END RSA PRIVATE KEY-----"));
  assert.strictEqual(written.split("\n").length, ID_RSA.split(/\r?\n/).length);
});

const SERVER_PEM_CRLF =
  "-----BEGIN EC PRIVATE KEY-----\r\n" +
  "MIIFAKEFAKEFAKEFAKEFAKEFAKEFAKE\r\n" +
  "MOREFAKEDATAHEREFAKEFAKEFAKEFAKE\r\n" +
  "-----END EC PRIVATE KEY-----\r\n";

await test("realistic server.pem fixture with CRLF line endings is masked", () => {
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "server.pem", content: SERVER_PEM_CRLF }]);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:private_key_block");
  const written = sanitizedFiles[0].content;
  assert.ok(!written.includes("MIIFAKEFAKE"));
  assert.ok(written.includes("-----BEGIN EC PRIVATE KEY-----"));
  assert.ok(written.includes("-----END EC PRIVATE KEY-----"));
});

await test("a .txt file containing a key block is masked", () => {
  const content = `Here is a key dump for debugging:\n${ID_RSA}End of dump.\n`;
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "notes.txt", content }]);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:private_key_block");
  assert.strictEqual(reportEntries[0].line, 2);
  const written = sanitizedFiles[0].content;
  assert.ok(!written.includes("MIIEpQIBAAKCAQEA"));
  assert.ok(written.includes("Here is a key dump for debugging:"));
  assert.ok(written.includes("End of dump."));
  assert.strictEqual(written.split("\n").length, content.split(/\r?\n/).length);
});

await test("a truncated key with no END line is masked to end of file", () => {
  const truncated =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUFAKEFAKEFAKEFAKEFAKE\n" +
    "AAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOUFAKE\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "id_ed25519", content: truncated }]);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:private_key_block");
  const written = sanitizedFiles[0].content;
  assert.ok(!written.includes("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"));
  assert.ok(!written.includes("AAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUx"));
  assert.ok(written.startsWith("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
});

await test("a CERTIFICATE block is NOT masked", () => {
  const cert =
    "-----BEGIN CERTIFICATE-----\n" +
    "MIIBFAKECERTDATAHEREFAKEFAKEFAKEFAKE1234567890\n" +
    "-----END CERTIFICATE-----\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "cert.pem", content: cert }]);
  assert.strictEqual(reportEntries.length, 0);
  assert.strictEqual(sanitizedFiles[0].content, cert.replace(/\r?\n/g, "\n"));
});

await test("the single-line escaped-\\n PEM case still passes alongside the new multi-line detector", () => {
  const pem = "-----BEGIN RSA PRIVATE KEY-----\\nMIIFAKEFAKEFAKEFAKEFAKEFAKEFAKE\\n-----END RSA PRIVATE KEY-----\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "id_rsa.bak", content: pem }]);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:private_key_block");
  assert.ok(!sanitizedFiles[0].content.includes("MIIFAKEFAKE"));
});

await test("a multi-line key finding (key=null) is suppressible via the ignore system, byte-for-byte restore", async () => {
  const scan = scanFiles([{ path: "id_rsa", content: ID_RSA }]);
  const ignoreKey = ignoreKeyFor("id_rsa", null, "fallback:private_key_block");
  const valueHash = await hashValue(scan.reportEntries[0].before);
  const reconciled = await applyIgnores(scan, { [ignoreKey]: valueHash });
  assert.strictEqual(reconciled.reportEntries.length, 0);
  assert.strictEqual(reconciled.sanitizedFiles[0].content, ID_RSA, "restored content matches the original exactly");
});

await test("undoing that ignore (reapplyRedaction) re-masks the multi-line block correctly", async () => {
  const scan = scanFiles([{ path: "id_rsa", content: ID_RSA }]);
  const ignoreKey = ignoreKeyFor("id_rsa", null, "fallback:private_key_block");
  const valueHash = await hashValue(scan.reportEntries[0].before);
  const reconciled = await applyIgnores(scan, { [ignoreKey]: valueHash });
  const reMasked = reapplyRedaction(reconciled.sanitizedFiles, reconciled.restoredEntries[0]);
  assert.ok(!reMasked[0].content.includes("MIIEpQIBAAKCAQEA"));
  assert.ok(reMasked[0].content.includes("-----BEGIN RSA PRIVATE KEY-----"));
});

await test("a multi-line key finding respects placeholder mode (typed token, correlates across files)", () => {
  const files = [{ path: "a_key", content: ID_RSA }, { path: "b_key", content: ID_RSA }];
  const { reportEntries, sanitizedFiles } = scanFiles(files, { placeholderMode: true });
  assert.strictEqual(reportEntries.length, 2);
  const a = sanitizedFiles.find((f) => f.path === "a_key");
  const b = sanitizedFiles.find((f) => f.path === "b_key");
  assert.ok(a.content.includes("<PRIVATE_KEY_1>"));
  assert.ok(b.content.includes("<PRIVATE_KEY_1>"));
  assert.ok(!a.content.includes("MIIEpQIBAAKCAQEA"));
});

await test("investigative, not a requirement: a PEM in a YAML block-scalar value is NOT caught (pre-existing, undocumented-as-fixed limitation, out of scope)", () => {
  const yml = "private_key: |\n  -----BEGIN RSA PRIVATE KEY-----\n  MIIFAKEDATA1234567890ABCDEFGHIJ\n  -----END RSA PRIVATE KEY-----\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "config.yml", content: yml }]);
  assert.strictEqual(reportEntries.length, 0);
  assert.ok(sanitizedFiles[0].content.includes("MIIFAKEDATA1234567890ABCDEFGHIJ"));
});

await test("investigative, not a requirement: a PEM across .properties backslash-continuation lines is NOT caught (no continuation-joining exists, out of scope)", () => {
  // A real 3-physical-line continuation (each non-final line ending in a
  // literal backslash) - written with explicit \n so there's no ambiguity
  // about whether these are real line breaks.
  const props = "server.key=-----BEGIN RSA PRIVATE KEY-----\\\nMIIFAKEDATA1234567890ABCDEFGHIJ\\\n-----END RSA PRIVATE KEY-----\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "app.properties", content: props }]);
  assert.strictEqual(reportEntries.length, 0);
  assert.ok(sanitizedFiles[0].content.includes("MIIFAKEDATA1234567890ABCDEFGHIJ"));
});

// -----------------------------------------------------------------------
// BEGIN marker must start a line (leading whitespace/quote allowed), and
// the no-END case only masks consecutive key-material lines.
// -----------------------------------------------------------------------

console.log("\nPEM detector edge cases - BEGIN-at-line-start, stop at first non-key-material line:");

await test("(a) a mid-sentence mention of the marker in markdown prose is left untouched", () => {
  const md =
    "The PEM format starts with -----BEGIN RSA PRIVATE KEY----- and ends " +
    "with the matching END marker.\n" +
    "Second line unaffected.\n" +
    "Third line, also untouched, still mentioning -----END RSA PRIVATE KEY----- in prose.\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "docs.md", content: md }]);
  assert.strictEqual(reportEntries.length, 0);
  assert.strictEqual(sanitizedFiles[0].content, md);
});

await test("(b) a truncated key (BEGIN + base64 lines, no END, EOF) is fully masked", () => {
  const truncated =
    "-----BEGIN RSA PRIVATE KEY-----\n" +
    "MIIEpQIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n" +
    "KLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "id_rsa_truncated", content: truncated }]);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:private_key_block");
  const written = sanitizedFiles[0].content;
  assert.ok(!written.includes("MIIEpQIBAAKCAQEA"));
  assert.ok(!written.includes("KLMNOPQRSTUVWXYZ0123456789"));
  assert.ok(written.startsWith("-----BEGIN RSA PRIVATE KEY-----\n"));
  assert.strictEqual(written.split("\n").length, truncated.split(/\r?\n/).length);
});

await test("(c) BEGIN + base64 lines, then a prose paragraph, then EOF: key masked, prose kept", () => {
  const mixed =
    "-----BEGIN RSA PRIVATE KEY-----\n" +
    "MIIEpQIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n" +
    "KLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n" +
    "This is a prose paragraph explaining the key above in more detail.\n" +
    "It continues for a couple more lines of ordinary text.\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "mixed.txt", content: mixed }]);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:private_key_block");
  const written = sanitizedFiles[0].content;
  assert.ok(!written.includes("MIIEpQIBAAKCAQEA"));
  assert.ok(written.includes("This is a prose paragraph explaining the key above in more detail."));
  assert.ok(written.includes("It continues for a couple more lines of ordinary text."));
  assert.strictEqual(written.split("\n").length, mixed.split(/\r?\n/).length);
});

await test("a BEGIN marker alone, immediately followed by prose with no key material, is not treated as a block", () => {
  const content =
    "-----BEGIN RSA PRIVATE KEY-----\n" +
    "This marker indicates where a key begins, as explained above.\n" +
    "More prose continues here.\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "marker_then_prose.md", content }]);
  assert.strictEqual(reportEntries.length, 0);
  assert.strictEqual(sanitizedFiles[0].content, content);
});

await test("PEM encryption header lines (Proc-Type:, DEK-Info:) are treated as key material", () => {
  const encrypted =
    "-----BEGIN RSA PRIVATE KEY-----\n" +
    "Proc-Type: 4,ENCRYPTED\n" +
    "DEK-Info: AES-128-CBC,D54228DB5838F4A43B5E2184A3E1B2C1\n" +
    "\n" +
    "MIIEpQIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n" +
    "KLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n" +
    "-----END RSA PRIVATE KEY-----\n";
  const { reportEntries, sanitizedFiles } = scanFiles([{ path: "id_rsa_enc", content: encrypted }]);
  assert.strictEqual(reportEntries.length, 1);
  assert.strictEqual(reportEntries[0].rule, "fallback:private_key_block");
  const written = sanitizedFiles[0].content;
  assert.ok(!written.includes("MIIEpQIBAAKCAQEA"));
  assert.strictEqual(written.split("\n").length, encrypted.split(/\r?\n/).length);
});

// -----------------------------------------------------------------------
// Zip contents follow the selection - buildOutputFileList()
// -----------------------------------------------------------------------

function outputFixture() {
  const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff]);
  const bigBytes = Buffer.alloc(2 * 1024 * 1024 + 100, 0x78);
  const scanned = scanFiles([
    { path: "proj/module-a/src/main/resources/application.properties", content: "spring.datasource.password=SuperSecret123!\n" },
    { path: "proj/module-a/src/main/java/App.java", content: 'public class App { String apiKey = "sk_live_---------FAKEFAKEFAKE1234567890abcd"; }\n' },
    { path: "proj/module-a/src/main/resources/config.yml", content: "server:\n  port: 8080\n" },
  ]);
  const skipped = [
    { path: "proj/module-a/logo.png", content: pngBytes, binary: true, rawFile: true, unscannedReason: "binary" },
    { path: "proj/module-a/big.log", content: bigBytes, binary: true, rawFile: true, unscannedReason: "oversize" },
  ];
  const allPaths = scanned.sanitizedFiles.map((f) => f.path).concat(skipped.map((f) => f.path));
  return { scanned, skipped, allPaths, pngBytes, bigBytes };
}

await test("buildOutputFileList: selecting only one file gives exactly one zip entry, sanitized", () => {
  const { scanned, skipped } = outputFixture();
  const out = buildOutputFileList(scanned.sanitizedFiles, skipped, new Set(["proj/module-a/src/main/resources/application.properties"]));
  assert.deepStrictEqual(out.map((f) => f.path), ["proj/module-a/src/main/resources/application.properties"]);
  assert.ok(!out[0].content.includes("SuperSecret123!"));
});

await test("buildOutputFileList: selecting everything keeps every file, skipped binary/oversized ones byte-identical", () => {
  const { scanned, skipped, allPaths, pngBytes, bigBytes } = outputFixture();
  const out = buildOutputFileList(scanned.sanitizedFiles, skipped, new Set(allPaths));
  assert.deepStrictEqual(out.map((f) => f.path).sort(), allPaths.slice().sort());
  const png = out.find((f) => f.path.endsWith("logo.png"));
  const big = out.find((f) => f.path.endsWith("big.log"));
  assert.ok(Buffer.compare(png.content, pngBytes) === 0);
  assert.ok(Buffer.compare(big.content, bigBytes) === 0);
  assert.strictEqual(png, skipped[0]); // passed through untouched, not copied/re-encoded
});

await test("buildOutputFileList: a folder selection includes only files under that folder", () => {
  const { scanned, skipped, allPaths } = outputFixture();
  const index = indexFileTree(buildFileTree(allPaths));
  const folder = index.get("proj/module-a/src/main/resources");
  const out = buildOutputFileList(scanned.sanitizedFiles, skipped, new Set(collectFilePaths(folder)));
  assert.deepStrictEqual(out.map((f) => f.path).sort(), [
    "proj/module-a/src/main/resources/application.properties",
    "proj/module-a/src/main/resources/config.yml",
  ]);
});

await test("buildOutputFileList: unselected binary/oversized files are never carried into the zip", () => {
  const { scanned, skipped } = outputFixture();
  const out = buildOutputFileList(scanned.sanitizedFiles, skipped, new Set(["proj/module-a/src/main/java/App.java", "proj/module-a/logo.png"]));
  assert.deepStrictEqual(out.map((f) => f.path).sort(), ["proj/module-a/logo.png", "proj/module-a/src/main/java/App.java"]);
});

await test("buildOutputFileList: an empty (or missing) selection gives an empty list, never the full folder", () => {
  const { scanned, skipped } = outputFixture();
  assert.deepStrictEqual(buildOutputFileList(scanned.sanitizedFiles, skipped, new Set()), []);
  assert.deepStrictEqual(buildOutputFileList(scanned.sanitizedFiles, skipped, null), []);
  assert.deepStrictEqual(buildOutputFileList(scanned.sanitizedFiles, skipped, undefined), []);
});

await test("buildOutputFileList: a selected skipped file whose content couldn't be read is left out", () => {
  const out = buildOutputFileList([], [{ path: "x.png", reason: "binary" }], new Set(["x.png"]));
  assert.deepStrictEqual(out, []);
});

// -----------------------------------------------------------------------
// Portable saved selections - commonRootFolder/selectionKey/matchSavedSelection
// -----------------------------------------------------------------------

const WITH_ROOT = [ // "Choose folder" / drag-and-drop naming
  "proj/module-a/big.log", "proj/module-a/logo.png", "proj/module-a/src/main/java/App.java",
  "proj/module-a/src/main/resources/application.properties", "proj/module-a/src/main/resources/config.yml",
];
const NO_ROOT = WITH_ROOT.map((p) => p.slice("proj/".length)); // remembered-folder naming

await test("commonRootFolder: the shared first segment, or null when there isn't exactly one", () => {
  assert.strictEqual(commonRootFolder(WITH_ROOT), "proj");
  assert.strictEqual(commonRootFolder(["a/x.txt", "b/y.txt"]), null);
  assert.strictEqual(commonRootFolder(["a/x.txt", "top.txt"]), null);
  assert.strictEqual(commonRootFolder(["loose.txt"]), null);
});

await test("selectionKey: strips the given root folder name, and only that", () => {
  assert.strictEqual(selectionKey("proj/src/a.txt", "proj"), "src/a.txt");
  assert.strictEqual(selectionKey("src/a.txt", null), "src/a.txt");
  assert.strictEqual(selectionKey("project2/a.txt", "proj"), "project2/a.txt");
});

await test("cross-method: select one file via Choose folder, reload via remembered folder, Use last selection -> 1 of 5, not 5 of 5", () => {
  const root = commonRootFolder(WITH_ROOT);
  const checked = ["proj/module-a/src/main/resources/application.properties"];
  const savedAll = WITH_ROOT.map((p) => selectionKey(p, root));
  const savedChecked = checked.map((p) => selectionKey(p, root));
  const match = matchSavedSelection(NO_ROOT, savedAll, savedChecked, { rootName: null });
  assert.deepStrictEqual([...match.checkedPaths], ["module-a/src/main/resources/application.properties"]);
  assert.strictEqual(match.matchedCount, 5);
  assert.strictEqual(match.savedCount, 5);
});

await test("cross-method: select one file via remembered folder, reload via Choose folder/drag-and-drop -> 1 of 5", () => {
  const match = matchSavedSelection(WITH_ROOT, NO_ROOT, ["module-a/src/main/resources/application.properties"], { rootName: "proj" });
  assert.deepStrictEqual([...match.checkedPaths], ["proj/module-a/src/main/resources/application.properties"]);
  assert.strictEqual(match.matchedCount, 5);
});

await test("legacy record saved WITH the root name still matches files loaded without it (and with it)", () => {
  const legacyChecked = ["proj/module-a/src/main/resources/application.properties"];
  const viaHandle = matchSavedSelection(NO_ROOT, WITH_ROOT, legacyChecked, { rootName: null, legacy: true });
  assert.deepStrictEqual([...viaHandle.checkedPaths], ["module-a/src/main/resources/application.properties"]);
  assert.strictEqual(viaHandle.matchedCount, 5);
  const viaInput = matchSavedSelection(WITH_ROOT, WITH_ROOT, legacyChecked, { rootName: "proj", legacy: true });
  assert.deepStrictEqual([...viaInput.checkedPaths], legacyChecked);
});

await test("legacy record saved WITHOUT a root name (remembered folder) matches files loaded with it", () => {
  const match = matchSavedSelection(WITH_ROOT, NO_ROOT, ["module-a/logo.png"], { rootName: "proj", legacy: true });
  assert.deepStrictEqual([...match.checkedPaths], ["proj/module-a/logo.png"]);
  assert.strictEqual(match.matchedCount, 5);
});

await test("matchSavedSelection: nothing matching reports matchedCount 0 (caller skips the prompt)", () => {
  const match = matchSavedSelection(WITH_ROOT, ["other/a.txt", "other/b.txt"], ["other/a.txt"], { rootName: "proj" });
  assert.strictEqual(match.matchedCount, 0);
  assert.strictEqual(match.savedCount, 2);
  assert.strictEqual(match.checkedPaths.size, 5);
});

await test("matchSavedSelection: partial match reports X of Y saved items matched", () => {
  const saved = ["module-a/logo.png", "module-a/big.log", "module-a/gone.txt"];
  const match = matchSavedSelection(WITH_ROOT, saved, ["module-a/logo.png"], { rootName: "proj" });
  assert.strictEqual(match.matchedCount, 2);
  assert.strictEqual(match.savedCount, 3);
  // matched+checked kept, matched+unchecked dropped, new files default checked
  assert.deepStrictEqual([...match.checkedPaths].sort(), WITH_ROOT.filter((p) => !p.endsWith("big.log")).sort());
});

// -----------------------------------------------------------------------
// Download modes - Option A (selected only) vs Option B (whole folder)
// -----------------------------------------------------------------------

function modeFixture() {
  const props = "proj/module-a/src/main/resources/application.properties";
  const originals = [
    { path: props, content: "spring.datasource.password=SuperSecret123!\n" },
    { path: "proj/module-a/src/main/java/App.java", content: 'class App { String password = "JavaSecret456!"; }\n' },
    { path: "proj/module-a/src/main/resources/config.yml", content: "server:\r\n  port: 8080\r\n" },
    { path: "proj/node_modules/lib/index.js", content: 'const password = "nm";\n' },
  ];
  const skipped = [
    { path: "proj/module-a/logo.png", content: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff]), binary: true, rawFile: true, unscannedReason: "binary" },
    { path: "proj/module-a/big.log", content: Buffer.alloc(2 * 1024 * 1024 + 100, 0x78), binary: true, rawFile: true, unscannedReason: "oversize" },
    { path: "proj/node_modules/lib/pic.png", content: Buffer.from([1, 2, 3]), binary: true, rawFile: true, unscannedReason: "binary" },
  ];
  const checked = new Set([props]);
  const scanned = scanFiles(originals.filter((f) => checked.has(f.path)));
  return { props, originals, skipped, checked, scanned };
}

await test("download modes: the default is Option A (selected files only), and omitting the mode means A", () => {
  assert.strictEqual(DEFAULT_DOWNLOAD_MODE, DOWNLOAD_MODE_SELECTED);
  const { scanned, skipped, checked, originals } = modeFixture();
  const implicit = buildOutputFileList(scanned.sanitizedFiles, skipped, checked);
  const explicit = buildOutputFileList(scanned.sanitizedFiles, skipped, checked, DEFAULT_DOWNLOAD_MODE, originals);
  assert.deepStrictEqual(implicit.map((f) => f.path), explicit.map((f) => f.path));
});

await test("mode A: one selected file gives exactly one entry, sanitized, and no README", () => {
  const { props, scanned, skipped, checked, originals } = modeFixture();
  const out = buildOutputFileList(scanned.sanitizedFiles, skipped, checked, DOWNLOAD_MODE_SELECTED, originals);
  assert.deepStrictEqual(out.map((f) => f.path), [props]);
  assert.ok(!out[0].content.includes("SuperSecret123!"));
  assert.ok(!out.some((f) => f.path === NOT_FULLY_SANITIZED_README));
});

await test("mode B: one selected file gives every non-SKIP_DIRS file - selected sanitized, the rest byte-identical - plus the README", () => {
  const { props, scanned, skipped, checked, originals } = modeFixture();
  const out = buildOutputFileList(scanned.sanitizedFiles, skipped, checked, DOWNLOAD_MODE_WHOLE, originals);
  const unchanged = [
    "proj/module-a/big.log", "proj/module-a/logo.png",
    "proj/module-a/src/main/java/App.java", "proj/module-a/src/main/resources/config.yml",
  ];
  assert.deepStrictEqual(out.map((f) => f.path).sort(), [NOT_FULLY_SANITIZED_README, props, ...unchanged].sort());
  assert.ok(!out.find((f) => f.path === props).content.includes("SuperSecret123!"));
  for (const p of unchanged) {
    const input = originals.find((f) => f.path === p) || skipped.find((f) => f.path === p);
    const entry = out.find((f) => f.path === p);
    assert.strictEqual(entry.content, input.content, p + " must be passed through untouched");
    assert.strictEqual(entry.unchanged, true);
  }
  assert.ok(out.find((f) => f.path.endsWith("App.java")).content.includes("JavaSecret456!"));
  const readme = out.find((f) => f.path === NOT_FULLY_SANITIZED_README).content;
  assert.ok(readme.includes("DO NOT SHARE"));
  const listed = readme.split("\n").filter((l) => l.startsWith("  ")).map((l) => l.trim());
  assert.deepStrictEqual(listed, unchanged.slice().sort());
});

await test("mode B: the original File (when kept) is preferred over the decoded text, for a byte-identical copy", () => {
  const fileObj = { fake: "File" };
  const out = buildOutputFileList([], [], new Set(["a.txt"]), DOWNLOAD_MODE_WHOLE,
    [{ path: "a.txt", content: "sel" }, { path: "b.txt", content: "decoded", file: fileObj }]);
  assert.strictEqual(out.find((f) => f.path === "b.txt").content, fileObj);
});

await test("download modes: SKIP_DIRS paths are excluded in BOTH modes, even if handed in", () => {
  const { skipped, checked, originals } = modeFixture();
  const sanitized = [{ path: "proj/node_modules/lib/index.js", content: "x" }, { path: "proj/.git/config", content: "x" }];
  const all = new Set([...checked, "proj/node_modules/lib/index.js", "proj/.git/config", "proj/node_modules/lib/pic.png"]);
  for (const mode of [DOWNLOAD_MODE_SELECTED, DOWNLOAD_MODE_WHOLE]) {
    const out = buildOutputFileList(sanitized, skipped, all, mode, originals);
    assert.ok(!out.some((f) => isUnderSkip(f.path)), mode + ": " + out.map((f) => f.path).join(", "));
  }
  function isUnderSkip(p) { return p.split("/").some((seg) => SKIP_DIRS.has(seg)); }
});

await test("download modes: an empty selection never produces a zip - not in A, and not a full unsanitized copy in B", () => {
  const { scanned, skipped, originals } = modeFixture();
  assert.deepStrictEqual(buildOutputFileList(scanned.sanitizedFiles, skipped, new Set(), DOWNLOAD_MODE_SELECTED, originals), []);
  assert.deepStrictEqual(buildOutputFileList(scanned.sanitizedFiles, skipped, new Set(), DOWNLOAD_MODE_WHOLE, originals), []);
});

await test("generateBlockReason: mode B is blocked until confirmed; A never needs confirmation; empty selection always blocked", () => {
  assert.strictEqual(generateBlockReason(DOWNLOAD_MODE_WHOLE, false, 1), "needs-confirmation");
  assert.strictEqual(generateBlockReason(DOWNLOAD_MODE_WHOLE, true, 1), null);
  assert.strictEqual(generateBlockReason(DOWNLOAD_MODE_SELECTED, false, 1), null);
  assert.strictEqual(generateBlockReason(DOWNLOAD_MODE_SELECTED, false, 0), "empty-selection");
  assert.strictEqual(generateBlockReason(DOWNLOAD_MODE_WHOLE, true, 0), "empty-selection");
});

await test("zipFileNameForMode: PARTIALLY-sanitized-project.zip for B, sanitized-project.zip for A", () => {
  assert.strictEqual(zipFileNameForMode(DOWNLOAD_MODE_WHOLE), "PARTIALLY-sanitized-project.zip");
  assert.strictEqual(zipFileNameForMode(DOWNLOAD_MODE_SELECTED), "sanitized-project.zip");
});

await test("describeWholeFolderOutput: counts and the risky (config/code) unselected list", () => {
  const { originals, skipped, checked } = modeFixture();
  const info = describeWholeFolderOutput(originals.map((f) => f.path), skipped.map((f) => f.path), checked);
  assert.strictEqual(info.sanitizedCount, 1);
  assert.strictEqual(info.unchangedCount, 4);
  assert.strictEqual(info.unchangedSkippedCount, 2);
  assert.deepStrictEqual(info.riskyUnchangedPaths, ["proj/module-a/src/main/java/App.java", "proj/module-a/src/main/resources/config.yml"]);
});

await test("buildNotFullySanitizedReadme: states the warning and lists every unchanged file", () => {
  const text = buildNotFullySanitizedReadme(["a.env", "b/c.yml"]);
  assert.ok(text.includes("NOT FULLY SANITIZED"));
  assert.ok(text.includes("may contain real secrets"));
  assert.ok(text.includes("\n  a.env\n  b/c.yml\n"));
});

await test("collectFilesFromDirectoryHandle({ keepFile: true }) keeps the original File alongside the text", async () => {
  const dir = buildFakeDirectory({ "a.txt": "hello" });
  const { files } = await collectFilesFromDirectoryHandle(dir, { keepFile: true });
  assert.strictEqual(files[0].content, "hello");
  assert.ok(files[0].file && typeof files[0].file.text === "function");
});

// -----------------------------------------------------------------------
// Hardcoded comparisons (website-only COMPARISON_CODE_PATTERNS)
// -----------------------------------------------------------------------

function cmpScan(path, line, options) {
  const r = scanFiles([{ path, content: line }], options);
  return { out: r.sanitizedFiles[0].content, entries: r.reportEntries.filter((e) => e.rule === "code_comparison_pattern"), all: r.reportEntries };
}

const CMP_MUST_MASK = [
  // [file, line, fake secret] - one per form and language
  ["A.java", 'if (password == "FakeJava-Pass1") {}', "FakeJava-Pass1"],
  ["A.java", 'if (dbPassword != "FakeJava-Pass2") {}', "FakeJava-Pass2"],
  ["A.java", 'if (password.equals("FakeJava-Pass3")) {}', "FakeJava-Pass3"],
  ["A.java", 'if (pwd.equalsIgnoreCase("FakeJava-Pass4")) {}', "FakeJava-Pass4"],
  ["A.java", 'if ("FakeJava-Pass5".equals(this.password)) {}', "FakeJava-Pass5"],
  ["a.py", 'if password == "FakePy-Pass1":', "FakePy-Pass1"],
  ["a.py", "if token != 'FakePy-Token2':", "FakePy-Token2"],
  ["a.py", "if sent['password'] == 'NotARealPass-1':", "NotARealPass-1"],
  ["a.ts", 'if (password === "FakeJs-Pass1") {}', "FakeJs-Pass1"],
  ["a.ts", "if (apiToken !== 'FakeJs-Token2') {}", "FakeJs-Token2"],
  ["a.js", "if (secret == `FakeJs-Secret3`) {}", "FakeJs-Secret3"],
  ["a.js", 'if (config["password"] === "FakeJs-Pass4") {}', "FakeJs-Pass4"],
  ["a.go", 'if token != "FakeGo-Token1" {}', "FakeGo-Token1"],
  ["a.go", "if secret == `FakeGo-Secret2` {}", "FakeGo-Secret2"],
  ["a.go", 'if m["token"] == "FakeGo-Token3" {}', "FakeGo-Token3"],
  ["A.cs", 'if (password == "FakeCs-Pass1") {}', "FakeCs-Pass1"],
  ["A.cs", 'if (password.Equals("FakeCs-Pass2")) {}', "FakeCs-Pass2"],
  ["A.cs", 'if ("FakeCs-Key3".Equals(apiKey)) {}', "FakeCs-Key3"],
  ["A.cs", 'if (settings["password"] != "FakeCs-Pass4") {}', "FakeCs-Pass4"],
  ["a.dart", "if (password == 'FakeDart-Pass1') {}", "FakeDart-Pass1"],
  ["a.dart", "if (sent['password'] == 'FakeDart-Pass2') {}", "FakeDart-Pass2"],
  ["a.dart", "if (token != r'FakeDart-Token3') {}", "FakeDart-Token3"],
];
for (const [file, line, secret] of CMP_MUST_MASK) {
  await test(`comparison: masked - ${file}: ${line}`, () => {
    const { out, entries } = cmpScan(file, line);
    assert.strictEqual(entries.length, 1, JSON.stringify(entries));
    assert.strictEqual(entries[0].before, secret);
    assert.strictEqual(entries[0].key, "code_literal");
    assert.ok(!out.includes(secret));
    assert.strictEqual(out, line.replace(secret, MASK));
  });
}

const CMP_NAMES_MATCH = ["userPassword", "db_password", "apiToken", "clientSecret", "secretKey", "apiKey", "api_key", "clientSecretKey", "passwd", "credential", "DB_PASSWORD"];
for (const name of CMP_NAMES_MATCH) {
  await test(`comparison: name ending in a strong keyword (or keyword + Key) matches - ${name}`, () => {
    assert.strictEqual(cmpScan("a.ts", `if (${name} === "Fake-Value-123") {}`).entries.length, 1);
  });
}
for (const line of ["if (sent['password'] == 'Fake-Value-123') {}", 'if (config["password"] == "Fake-Value-123") {}']) {
  await test(`comparison: index form matches - ${line}`, () => {
    assert.strictEqual(cmpScan("a.dart", line).entries.length, 1);
  });
}

const CMP_MUST_NOT_MATCH = [
  ["a.py", "if status == 'active':"],
  ["a.ts", "if (e.key === 'Enter') {}"],
  ["a.py", "if password == '':"],
  ["a.ts", 'if (password === "") {}'],
  ["a.ts", "if (type == 'password') {}"],
  ["a.ts", "if (passwordHash == 'Fake-Value-123') {}"],
  ["a.ts", "if (passwordField == 'Fake-Value-123') {}"],
  ["a.ts", "if (tokenType == 'Bearer') {}"],
  ["a.py", "if token_type == 'Bearer':"],
  ["a.ts", "if (tokenStatus === 'expired') {}"],
  ["a.ts", "if (secretary == 'Fake-Value-123') {}"],
  ["a.ts", "if (key == 'Fake-Value-123') {}"],
  ["a.ts", "if (keyName === 'Fake-Value-123') {}"],
  ["a.ts", "if (authHeader === 'Fake-Value-123') {}"],
  ["a.ts", 'if (typeof resetToken !== "string") {}'],
  ["a.ts", "if (token === `${other}`) {}"],
  ["a.dart", "if (token == '$password') {}"],
  ["a.dart", "if (token == '${a.b}') {}"],
  ["a.py", "if password == other_password:"],
  ["A.java", "if (password == null) {}"],
  ["A.java", 'if (grantType.equals("password")) {}'],
  ["a.py", "if sent['password_hash'] == 'Fake-Value-123':"],
  ["a.py", "if password == 'changeme':"], // placeholder allowlist
];
for (const [file, line] of CMP_MUST_NOT_MATCH) {
  await test(`comparison: NOT matched - ${file}: ${line}`, () => {
    const { out, entries } = cmpScan(file, line);
    assert.deepStrictEqual(entries, []);
    assert.strictEqual(out, line);
  });
}

await test("comparison: every comparison on a line is masked, not just the first", () => {
  const { out, entries } = cmpScan("a.ts", 'if (password === "Fake-One-111" || password === "Fake-Two-222") {}');
  assert.deepStrictEqual(entries.map((e) => e.before), ["Fake-One-111", "Fake-Two-222"]);
  assert.strictEqual(out, `if (password === "${MASK}" || password === "${MASK}") {}`);
});

await test("comparison: placeholder mode gives typed, stable placeholders", () => {
  const content = [
    'if (password == "Fake-Pass-111") {}',
    'if (adminPassword == "Fake-Pass-111") {}',
    'if (apiToken == "Fake-Token-222") {}',
  ].join("\n");
  const r = scanFiles([{ path: "a.ts", content }], { placeholderMode: true });
  const lines = r.sanitizedFiles[0].content.split("\n");
  assert.strictEqual(lines[0], 'if (password == "<PASSWORD_1>") {}');
  assert.strictEqual(lines[1], 'if (adminPassword == "<PASSWORD_1>") {}');
  assert.strictEqual(lines[2], 'if (apiToken == "<ACCESS_TOKEN_1>") {}');
});

await test("comparison: an ignored comparison finding is suppressed and its value restored", async () => {
  const line = 'if (password == "Fake-Pass-333") {}';
  const scan = scanFiles([{ path: "a.ts", content: line }]);
  const ignoreMap = { [ignoreKeyFor("a.ts", "code_literal", "code_comparison_pattern")]: await hashValue("Fake-Pass-333") };
  const result = await applyIgnores(scan, ignoreMap);
  assert.strictEqual(result.reportEntries.length, 0);
  assert.strictEqual(result.sanitizedFiles[0].content, line);
  const reapplied = reapplyRedaction(result.sanitizedFiles, result.restoredEntries[0]);
  assert.strictEqual(reapplied[0].content, `if (password == "${MASK}") {}`);
});

await test("comparison: the sanitized file goes into the zip list masked", () => {
  const scan = scanFiles([{ path: "a.ts", content: 'if (password === "Fake-Pass-444") {}' }]);
  const out = buildOutputFileList(scan.sanitizedFiles, [], new Set(["a.ts"]));
  assert.ok(!out[0].content.includes("Fake-Pass-444"));
});

await test("comparison patterns are NOT stored in rules-data.js (replacing it can't delete them)", () => {
  const rules = require(path.join(__dirname, "..", "rules-data.js"));
  const ruleSources = JSON.stringify(rules);
  for (const sources of Object.values(COMPARISON_CODE_PATTERNS)) {
    for (const src of sources) assert.ok(!ruleSources.includes(JSON.stringify(src).slice(1, -1)), src);
  }
  for (const sources of Object.values(rules.code_patterns)) {
    for (const src of sources) assert.ok(!/==|equals/i.test(src), src);
  }
  assert.ok(Object.keys(COMPARISON_CODE_PATTERNS).length === 6);
});

await test("comparison keywords are the strong ones only - never bare key or auth", () => {
  assert.deepStrictEqual(COMPARISON_KEYWORDS, ["password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "credential"]);
  for (const sources of Object.values(COMPARISON_CODE_PATTERNS)) {
    for (const src of sources) assert.ok(!/\|(?:key|auth)[|)]/.test(src), src);
  }
});

// -----------------------------------------------------------------------
// Commented-out config credentials (narrower rule for commented lines)
// -----------------------------------------------------------------------

function cfgScan(path, content, options) {
  const r = scanFiles([{ path, content }], options);
  return { out: r.sanitizedFiles[0].content, entries: r.reportEntries, r };
}

const COMMENTED_MUST_MASK = [
  [".env", "# DB_PASSWORD=NotARealPass-1", "# DB_PASSWORD=***REDACTED***"],
  ["application.properties", "# spring.datasource.password=NotARealPass-1", "# spring.datasource.password=***REDACTED***"],
  ["application.properties", "! db.password=NotARealPass-1", "! db.password=***REDACTED***"],
  ["config.yml", "# password: NotARealPass-1", "# password: ***REDACTED***"],
  ["config.yml", "  #   client-secret: 9f8e7d6c5b4a3f2e1d0c", "  #   client-secret: ***REDACTED***"],
  ["settings.ini", "; password = NotARealPass-1", "; password = ***REDACTED***"],
  ["app.conf", "# secret_key = NotARealPass-1", "# secret_key = ***REDACTED***"],
  ["app.conf", "// api_key = NotARealKey-1", "// api_key = ***REDACTED***"],
  ["web.xml", "<!-- <password>NotARealPass-1</password> -->", "<!-- <password>***REDACTED***</password> -->"],
  ["web.config", '<!-- <add key="password" value="NotARealPass-1" /> -->', '<!-- <add key="password" value="***REDACTED***" /> -->'],
  ["values.yaml", '  # DB_PASSWORD: "Helm-Db-Pass-9"', '  # DB_PASSWORD: "***REDACTED***"'],
  [".env", "# password=hunter2", "# password=***REDACTED***"],
  [".env", "#OPENAI_API_KEY=sk-proj-FAKE4f7Hq2Lm9Zx1Vb8Nc3Kd", "#OPENAI_API_KEY=***REDACTED***"],
];
for (const [file, line, expected] of COMMENTED_MUST_MASK) {
  await test(`commented config: masked in place - ${file}: ${line}`, () => {
    const { out, entries } = cfgScan(file, line);
    assert.strictEqual(out, expected);
    assert.strictEqual(entries.length, 1);
    assert.strictEqual(entries[0].rule, "key_name_match");
  });
}

// Reproduced cases that were already masked before (code comments) - kept masked.
const COMMENTED_CODE_STILL_MASKED = [
  ["App.java", '// String password = "NotARealPass-1";'],
  ["app.js", '// const password = "NotARealPass-1";'],
  ["main.go", '// password := "NotARealPass-1"'],
  ["App.cs", '// string password = "NotARealPass-1";'],
  ["main.dart", "// final password = 'NotARealPass-1';"],
  ["app.py", '# password = "NotARealPass-1"'],
  ["app.js", '/* const apiKey = "NotARealKey-1"; */'],
  ["app.js", '/*\n  const apiKey = "NotARealKey-2";\n*/'],
  ["app.py", 'host = "x"  # old password = "NotARealPass-1"'],
];
for (const [file, content] of COMMENTED_CODE_STILL_MASKED) {
  await test(`commented code: still masked - ${file}: ${JSON.stringify(content)}`, () => {
    const { out } = cfgScan(file, content);
    assert.ok(!/NotAReal(Pass|Key)-\d/.test(out), out);
    assert.strictEqual(out.split("\n").length, content.split("\n").length);
  });
}

const COMMENTED_DO_NOT_MASK = [
  [".env", "# Database settings"],
  [".env", "# TODO: change the password"],
  [".env", "# the password is hunter2"],
  [".env", "# old password: NotARealPass-1"],
  [".env", "# password"],
  [".env", "# password="],
  [".env", "# password = changeme"],
  [".env", "# DB_PASSWORD=your_password_here"],
  [".env", "# password=dev"],
  [".env", "# NEXTAUTH_SECRET=generate-with-openssl-rand"],
  ["alembic.ini", "; password = %(DB_PASSWORD)s"],
  [".env", "# password=admin"],
  [".env", "# POSTGRES_PASSWORD=postgres"],
  [".env", "# JWT_SECRET=please-change-this-secret"],
  [".env", "# token=put-your-token-here"],
  [".env", "# password=replace_me"],
  [".env", "# api_key=sk_test_---xxx"],
  [".env", "# password=********"],
  [".env", "# password=<set-me>"],
  [".env", "# password=${DB_PASSWORD}"],
  ["config.yml", "# secret: {{ vault.secret }}"],
  ["settings.ini", "; token = %WAREHOUSE_TOKEN%"],
  [".env", "# password=[REDACTED]"],
  [".env", "# password=***REDACTED***"],
  [".env", "# password=<PASSWORD_1>"],
  [".env", "# password: correct horse battery staple"],
  [".env", "# db.host=prod-db-01.internal"],
  ["settings.ini", "! password=NotARealPass-1"], // "!" is a comment only in .properties
  ["deploy.rb", "# password = NotARealPass-1"], // unrecognized type: strong shapes only
];
for (const [file, line] of COMMENTED_DO_NOT_MASK) {
  await test(`commented config: NOT masked - ${file}: ${line}`, () => {
    const { out, entries } = cfgScan(file, line);
    assert.strictEqual(out, line);
    assert.deepStrictEqual(entries, []);
  });
}

await test("commented config: strong value shapes are still caught whatever the key name", () => {
  assert.strictEqual(cfgScan(".env", "# BUILD_ID=AKIAABCDEFGHIJKLMNOP").out, "# BUILD_ID=***REDACTED***");
  assert.ok(!cfgScan(".env", "# DATABASE_URL=postgres://app:Pg-Pass-42@db/app").out.includes("Pg-Pass-42"));
});

await test("commented config: sample/non-secret keys fall back to the value-shape checks every comment line already had", () => {
  // Skipped by the key rule (EXAMPLE / an endpoint name), but still seen by
  // the pre-existing value patterns - exactly as before this rule existed.
  for (const line of ["# AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "# endpoint=https://api.internal/v2"]) {
    const { entries } = cfgScan(".env", line);
    assert.ok(entries.length >= 1 && entries.every((e) => e.rule !== "key_name_match"), JSON.stringify(entries));
  }
});

await test("uncommented config keeps 'key-name match always masks': password=admin and password=postgres are masked", () => {
  assert.strictEqual(cfgScan(".env", "password=admin").out, "password=***REDACTED***");
  assert.strictEqual(cfgScan(".env", "POSTGRES_PASSWORD=postgres").out, "POSTGRES_PASSWORD=***REDACTED***");
  assert.strictEqual(cfgScan(".env", "password=dev").out, "password=***REDACTED***");
});

await test("commented config: marker, spacing, quotes and line count are preserved", () => {
  const content = "# header\n  ;   password =  \"Real-Pass-22\"\nhost=db\n#password: 'Real-Pass-33'\n";
  const { out } = cfgScan("settings.ini", content);
  assert.strictEqual(out, "# header\n  ;   password =  \"***REDACTED***\"\nhost=***REDACTED***\n#password: '***REDACTED***'\n");
  assert.strictEqual(out.split("\n").length, content.split("\n").length);
});

await test("commented config: placeholder mode shares tokens with uncommented lines", () => {
  const { out } = cfgScan(".env", "DB_PASSWORD=Real-Pass-44\n# DB_PASSWORD=Real-Pass-44\n# OLD_PASSWORD=Real-Pass-55", { placeholderMode: true });
  assert.strictEqual(out, "DB_PASSWORD=<PASSWORD_1>\n# DB_PASSWORD=<PASSWORD_1>\n# OLD_PASSWORD=<PASSWORD_2>");
});

await test("commented config: ignore restores the value, and restore-redaction re-masks it", async () => {
  const line = "# DB_PASSWORD=Real-Pass-66";
  const scan = scanFiles([{ path: ".env", content: line }]);
  const ignoreMap = { [ignoreKeyFor(".env", "DB_PASSWORD", "key_name_match")]: await hashValue("Real-Pass-66") };
  const result = await applyIgnores(scan, ignoreMap);
  assert.strictEqual(result.reportEntries.length, 0);
  assert.strictEqual(result.sanitizedFiles[0].content, line);
  assert.strictEqual(reapplyRedaction(result.sanitizedFiles, result.restoredEntries[0])[0].content, `# DB_PASSWORD=${MASK}`);
});

await test("idempotence: exact tool output is not re-reported; anything more still is", () => {
  assert.deepStrictEqual(cfgScan(".env", "password=***REDACTED***").entries, []);
  assert.deepStrictEqual(cfgScan(".env", 'password="***REDACTED***"').entries, []);
  assert.deepStrictEqual(cfgScan(".env", 'password="<PASSWORD_1>"').entries, []);
  const suffix = cfgScan(".env", "password=***REDACTED***-real-suffix");
  assert.strictEqual(suffix.out, "password=***REDACTED***");
  assert.strictEqual(suffix.entries.length, 1);
  const glued = cfgScan(".env", "password=<PASSWORD_1>x");
  assert.strictEqual(glued.out, "password=***REDACTED***");
  assert.strictEqual(glued.entries.length, 1);
});

for (const placeholderMode of [false, true]) {
  await test(`idempotence: re-scanning an already-sanitized project adds no findings (placeholderMode=${placeholderMode})`, () => {
    const files = [
      { path: ".env", content: "DB_PASSWORD=Real-Pass-77\n# OLD_PASSWORD=Real-Pass-88\nAPI_TOKEN='tok-Real-99'" },
      { path: "web.xml", content: "<password>Real-Pass-11</password>\n<!-- <password>Real-Pass-12</password> -->" },
      { path: "App.java", content: 'String password = "Real-Pass-13";\nif (password.equals("Real-Pass-14")) {}' },
      { path: "app.py", content: 'secret = "Real-Pass-15"\nif token == "Real-Pass-16":\n    pass' },
    ];
    const first = scanFiles(files, { placeholderMode });
    assert.ok(first.reportEntries.length >= 8);
    for (const mode of [false, true]) {
      const again = scanFiles(first.sanitizedFiles.map((f) => ({ path: f.path, content: f.content })), { placeholderMode: mode });
      assert.deepStrictEqual(again.reportEntries.map((e) => `${e.file}:${e.line} ${e.rule} ${e.before}`), []);
      assert.deepStrictEqual(again.sanitizedFiles.map((f) => f.content), first.sanitizedFiles.map((f) => f.content));
    }
  });
}

await test("commented config: secret-type key list has no bare key and no host/url/uri/endpoint/cert/keystore names", () => {
  const banned = ["key", "auth", "host", "hostname", "url", "uri", "endpoint", "ip[_-]?address", "cert", "keystore", "truststore"];
  for (const b of banned) assert.ok(!COMMENTED_SECRET_KEY_SOURCES.has(b), b);
});

await test("isCommentedSampleValue: minimum length 6 and slug-style values", () => {
  assert.strictEqual(isCommentedSampleValue("abc12"), true);
  assert.strictEqual(isCommentedSampleValue("hunter2"), false);
  assert.strictEqual(isCommentedSampleValue("letmeinplease"), false);
  assert.strictEqual(isCommentedSampleValue("rotate-me-quarterly"), true);
  assert.strictEqual(isCommentedSampleValue("Rotate-Me-2"), false);
});

// -----------------------------------------------------------------------

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
}

main();

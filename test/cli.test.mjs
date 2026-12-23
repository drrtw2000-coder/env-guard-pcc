import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PKG = path.resolve(HERE, "..");
const BIN = path.join(PKG, "bin", "env-guard-pcc.mjs");
const SECRET_VALUES = [
  "FIXTURE_MCP_SECRET_VALUE_NEVER_PRINT",
  "FIXTURE_ENV_SECRET_VALUE_NEVER_PRINT",
  "FIXTURE_CURSOR_SECRET_VALUE_NEVER_PRINT",
  "FIXTURE_CLAUDE_SECRET_VALUE_NEVER_PRINT",
  "FIXTURE_MEDIUM_VALUE_NEVER_PRINT",
];

function run(args) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd: PKG,
    encoding: "utf8",
  });
}

test("CLI --json returns parseable scan output and --fail-on high controls exit code", () => {
  const reportOnly = run(["scan", "--root", "fixtures/skill-curl", "--json"]);
  assert.equal(reportOnly.status, 0);
  const parsed = JSON.parse(reportOnly.stdout);
  assert.equal(parsed.tool, "env-guard-pcc");
  assert.equal(parsed.findings.length, 2);

  const failing = run(["scan", "--root", "fixtures/skill-curl", "--json", "--fail-on", "high"]);
  assert.equal(failing.status, 1);
  assert.equal(JSON.parse(failing.stdout).findings.length, 2);

  const failingLow = run(["scan", "--root", "fixtures/skill-curl", "--fail-on", "low"]);
  assert.equal(failingLow.status, 1);
});

test("CLI --fail-on threshold respects medium-only findings", () => {
  const highThreshold = run(["scan", "--root", "fixtures/medium-agents", "--fail-on", "high"]);
  assert.equal(highThreshold.status, 0);
  const mediumThreshold = run(["scan", "--root", "fixtures/medium-agents", "--fail-on", "medium"]);
  assert.equal(mediumThreshold.status, 1);
  const lowThreshold = run(["scan", "--root", "fixtures/medium-agents", "--fail-on", "low", "--json"]);
  assert.equal(lowThreshold.status, 1);
  assert.equal(JSON.parse(lowThreshold.stdout).summary.bySeverity.medium, 2);
});

test("CLI default scan of benign fixture exits 0 and reports no witnesses", () => {
  const result = run(["scan", "--root", "fixtures/benign", "--json"]);
  assert.equal(result.status, 0);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.findings.length, 0);
  assert.equal(parsed.summary.bySeverity.high, 0);
});

test("CLI writes minimal SARIF to --sarif path", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "env-guard-pcc-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const sarifPath = path.join(directory, "nested", "report.sarif");
  const result = run([
    "scan",
    "--root",
    "fixtures/workflow-secret",
    "--sarif",
    sarifPath,
    "--json",
  ]);
  assert.equal(result.status, 0);
  const stdout = JSON.parse(result.stdout);
  assert.equal(stdout.findings.length, 1);
  const doc = JSON.parse(fs.readFileSync(sarifPath, "utf8"));
  assert.equal(doc.version, "2.1.0");
  assert.equal(doc.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  assert.equal(doc.runs[0].results.length, 1);
  assert.equal(doc.runs[0].results[0].ruleId, "EG001-secret-to-egress");
  assert.equal(doc.runs[0].results[0].level, "error");
  assert.equal(doc.runs[0].results[0].properties.egressKind, "package-publish");
});

test("CLI human output includes witness, invariant, and honest limits", () => {
  const result = run(["scan", "--root", "fixtures/mcp-curl"]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Verdict: 1 WITNESS/);
  assert.match(result.stdout, /SERVICE_API_TOKEN \(\.mcp\.json:10\)/);
  assert.match(result.stdout, /\[HIGH\]/);
  assert.match(result.stdout, /invariant: violated/);
  assert.match(result.stdout, /no observed non-LLM dominator\/enforcement boundary/);
  assert.match(result.stdout, /Honest limits:/);
  assert.match(result.stdout, /Static lexical heuristic only/);
});

test("CLI never prints fixture secret values in human or JSON output", () => {
  const human = run(["scan", "--root", "fixtures"]);
  const json = run(["scan", "--root", "fixtures", "--json"]);
  assert.equal(human.status, 0);
  assert.equal(json.status, 0);
  assert.ok(JSON.parse(json.stdout).findings.length >= 8);
  for (const value of SECRET_VALUES) {
    assert.equal(human.stdout.includes(value), false);
    assert.equal(json.stdout.includes(value), false);
  }
});

test("CLI usage errors return exit code 2", () => {
  assert.equal(run(["scan", "--fail-on", "critical"]).status, 2);
  assert.equal(run(["scan", "--unknown"]).status, 2);
  assert.equal(run(["scan", "--root"]).status, 2);
  assert.equal(run(["bogus"]).status, 2);
  assert.equal(run(["scan", "--root", "does-not-exist"]).status, 2);
});

test("CLI help and version exit 0", () => {
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /node bin\/env-guard-pcc\.mjs scan/);
  assert.match(help.stdout, /--fail-on high\|medium\|low/);
  const version = run(["--version"]);
  assert.equal(version.status, 0);
  assert.equal(version.stdout.trim(), "1.0.0");
});

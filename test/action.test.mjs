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
const ACTION_PATH = path.join(PKG, "action.yml");
const ACTION_TEXT = fs.readFileSync(ACTION_PATH, "utf8");
const ACTION_LINES = ACTION_TEXT.split(/\r?\n/);

function unquote(value) {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function sectionLines(name) {
  const start = ACTION_LINES.findIndex((line) => new RegExp(`^${name}:\\s*$`).test(line));
  assert.notEqual(start, -1, `action.yml is missing top-level section "${name}:"`);
  const lines = [];
  for (let index = start + 1; index < ACTION_LINES.length; index += 1) {
    const line = ACTION_LINES[index];
    if (line.trim() !== "" && /^[A-Za-z0-9_-]+:/.test(line)) break;
    lines.push(line);
  }
  return lines;
}

function parseInputs() {
  const inputs = {};
  let current = null;
  for (const line of sectionLines("inputs")) {
    if (line.trim() === "" || line.trim().startsWith("#")) continue;
    const indent = line.match(/^( *)/)[1].length;
    if (indent === 2) {
      const match = line.match(/^  ([A-Za-z0-9_-]+):\s*$/);
      assert.ok(match, `unexpected inputs line: ${line}`);
      current = match[1];
      inputs[current] = {};
    } else if (indent === 4 && current) {
      const match = line.match(/^    ([A-Za-z0-9_-]+):\s*(.*)$/);
      assert.ok(match, `unexpected input property line: ${line}`);
      inputs[current][match[1]] = unquote(match[2]);
    }
  }
  return inputs;
}

function parseOutputs() {
  const outputs = {};
  let current = null;
  for (const line of sectionLines("outputs")) {
    if (line.trim() === "" || line.trim().startsWith("#")) continue;
    const indent = line.match(/^( *)/)[1].length;
    if (indent === 2) {
      const match = line.match(/^  ([A-Za-z0-9_-]+):\s*$/);
      assert.ok(match, `unexpected outputs line: ${line}`);
      current = match[1];
      outputs[current] = {};
    } else if (indent === 4 && current) {
      const match = line.match(/^    ([A-Za-z0-9_-]+):\s*(.*)$/);
      assert.ok(match, `unexpected output property line: ${line}`);
      outputs[current][match[1]] = unquote(match[2]);
    }
  }
  return outputs;
}

function extractRunScript() {
  const runs = sectionLines("runs");
  const runIndex = runs.findIndex((line) => /^\s+run:\s*\|\s*$/.test(line));
  assert.notEqual(runIndex, -1, "runs has no literal `run: |` block");
  const runIndent = runs[runIndex].match(/^( *)/)[1].length;
  const scriptLines = [];
  const blockIndent = runIndent + 2;
  for (let index = runIndex + 1; index < runs.length; index += 1) {
    const line = runs[index];
    if (line.trim() === "") {
      scriptLines.push("");
      continue;
    }
    const indent = line.match(/^( *)/)[1].length;
    if (indent <= runIndent) break;
    assert.ok(indent >= blockIndent, `unexpected run block indentation: ${line}`);
    scriptLines.push(line.slice(blockIndent));
  }
  return scriptLines.join("\n");
}

test("action.yml declares composite action metadata, inputs, outputs, and env wiring", () => {
  assert.match(ACTION_TEXT, /^name: EnvGuard PCC Attack-Graph Prover$/m);
  assert.match(ACTION_TEXT, /^description: .+$/m);
  assert.match(ACTION_TEXT, /^runs:\s*$/m);
  assert.match(ACTION_TEXT, /^  using: composite$/m);

  const branding = sectionLines("branding");
  for (const line of branding) {
    assert.match(line, /^  (icon|color): \S+$/);
  }
  assert.deepEqual(
    branding.filter((line) => line.trim() !== ""),
    ["  icon: shield", "  color: green"],
    "branding must be a schema-safe Feather icon and Marketplace color",
  );

  const inputs = parseInputs();
  assert.deepEqual(Object.keys(inputs), ["root", "sarif", "json", "fail-on"]);
  assert.equal(inputs.root.default, ".");
  assert.equal(inputs.sarif.default, "env-guard-pcc.sarif");
  assert.equal(inputs.json.default, "false");
  assert.equal(inputs["fail-on"].default, "high");

  const outputs = parseOutputs();
  assert.deepEqual(Object.keys(outputs), ["sarif-path", "verdict"]);
  assert.equal(outputs["sarif-path"].value, "${{ steps.scan.outputs.sarif-path }}");
  assert.equal(outputs.verdict.value, "${{ steps.scan.outputs.verdict }}");

  const runs = sectionLines("runs");
  for (const [envName, inputName] of [
    ["INPUT_ROOT", "root"],
    ["INPUT_SARIF", "sarif"],
    ["INPUT_JSON", "json"],
    ["INPUT_FAIL_ON", "fail-on"],
  ]) {
    assert.ok(
      runs.some((line) => line.includes(`${envName}: \${{ inputs.${inputName} }}`)),
      `runs env must map ${envName} to inputs.${inputName}`,
    );
  }
  assert.ok(
    runs.some((line) => line.includes("ACTION_PATH: ${{ github.action_path }}")),
    "runs env must expose github.action_path as ACTION_PATH",
  );
  assert.ok(
    runs.some((line) => /^\s+id:\s*scan\s*$/.test(line)),
    "scan step must have id: scan",
  );
  assert.ok(
    runs.some((line) => /^\s+shell:\s*bash\s*$/.test(line)),
    "scan step must use shell: bash",
  );
});

test("action.yml run script invokes the local CLI with quoted action path and flags", () => {
  const script = extractRunScript();
  assert.ok(script.includes('node "$ACTION_PATH/bin/env-guard-pcc.mjs"'));
  assert.ok(script.includes("args=(scan)"));
  assert.ok(script.includes("args+=(--root \"$INPUT_ROOT\")"));
  assert.ok(script.includes("args+=(--sarif \"$INPUT_SARIF\")"));
  assert.ok(script.includes('args+=(--json)'));
  assert.ok(script.includes('args+=(--fail-on "$fail_on")'));
  assert.ok(script.includes('INPUT_JSON:-false}" = "true"'));
  assert.ok(script.includes('"$fail_on" != "none"'));
  assert.ok(script.includes("exit \"$status\""));
  assert.ok(script.includes("GITHUB_OUTPUT"));
  assert.ok(script.includes("verdict=$verdict"));
  assert.ok(script.includes("sarif-path=$INPUT_SARIF"));
  assert.equal(script.includes("${{"), false, "run script must not interpolate expressions directly");
});

test("CLI flags matching action inputs behave as documented on fixtures", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "env-guard-pcc-action-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const inputs = parseInputs();
  const sarifPath = path.join(directory, inputs.sarif.default);

  function runLikeAction(overrides = {}) {
    const values = {
      root: inputs.root.default,
      sarif: sarifPath,
      json: inputs.json.default,
      "fail-on": inputs["fail-on"].default,
      ...overrides,
    };
    const args = ["scan"];
    if (values.root) args.push("--root", values.root);
    if (values.sarif) args.push("--sarif", values.sarif);
    if (values.json === "true") args.push("--json");
    if (values["fail-on"] !== "none" && values["fail-on"] !== "") {
      args.push("--fail-on", values["fail-on"]);
    }
    return spawnSync(process.execPath, [BIN, ...args], { cwd: PKG, encoding: "utf8" });
  }

  const high = runLikeAction({ root: "fixtures/skill-curl" });
  assert.equal(high.status, 1, "default fail-on high must fail on skill-curl");
  assert.match(high.stdout, /Verdict: 2 WITNESSES \(high 2, medium 0, low 0\)/);
  assert.equal(JSON.parse(fs.readFileSync(sarifPath, "utf8")).runs[0].results.length, 2);

  const jsonResult = runLikeAction({ root: "fixtures/skill-curl", json: "true" });
  assert.equal(jsonResult.status, 1);
  const parsed = JSON.parse(jsonResult.stdout);
  assert.equal(parsed.findings.length, 2);
  assert.equal(parsed.summary.bySeverity.high, 2);

  const reportOnly = runLikeAction({ root: "fixtures/skill-curl", "fail-on": "none" });
  assert.equal(reportOnly.status, 0, "fail-on none must omit --fail-on");
  assert.match(reportOnly.stdout, /Verdict: 2 WITNESSES/);

  const benign = runLikeAction({ root: "fixtures/benign" });
  assert.equal(benign.status, 0);
  assert.match(benign.stdout, /Verdict: NO WITNESSES/);

  const mediumOnly = runLikeAction({ root: "fixtures/medium-agents", "fail-on": "medium" });
  assert.equal(mediumOnly.status, 1);

  const invalid = runLikeAction({ "fail-on": "critical" });
  assert.equal(invalid.status, 2, "invalid fail-on must surface CLI exit code 2");
});

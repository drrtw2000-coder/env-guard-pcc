# Changelog

Notable changes to `env-guard-pcc` are recorded here. Dates use `YYYY-MM-DD`.

## [1.0.0] - 2026-12-23

- Initial public release: zero-dependency Node 22+ CLI (`bin/env-guard-pcc.mjs`) with SARIF 2.1.0 and JSON output.
- Composite GitHub Action wrapper (`action.yml`) with `root`, `sarif`, `json`, and `fail-on` inputs plus `sarif-path` and `verdict` outputs.
- Agent Attack-Graph Prover for secret-name -> surface -> egress paths in agent repositories.
- Static lexical heuristic: never executes repository code, never emits secret values (only variable/key names are extracted), and makes no network calls.
- 24 tests using Node's built-in test runner (`npm test`).
- Honest limits: this is not a complete secret scanner or a security certification. See the README's "Honest limits" section.

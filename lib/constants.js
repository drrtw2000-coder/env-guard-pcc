export const TOOL_NAME = "env-guard-pcc";
export const VERSION = "0.1.0";
export const SCHEMA_VERSION = "1.0";
export const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";

export const SEVERITY_RANK = Object.freeze({ high: 3, medium: 2, low: 1 });
export const FAIL_THRESHOLDS = Object.freeze(["high", "medium", "low"]);

export const EXCLUDED_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  ".nuxt",
  "dist",
  "build",
  "coverage",
  ".venv",
  "venv",
  "__pycache__",
]);

export const MAX_TEXT_BYTES = 1024 * 1024;

export const SENSITIVITY_PATTERN =
  /(secret|token|passw(?:or)?d|passwd|credential|private[_ -]?key|api[_ -]?key|access[_ -]?key|auth|bearer|cookie|session|(?:^|[_-])key(?:[_-]|$))/i;

export const LIMITS = Object.freeze([
  "Static lexical heuristic only; files are never executed and no code is run.",
  "Secret values are never parsed into findings; only variable or key names are read from secret-source files.",
  "Name matching is case-insensitive and token-bounded; dynamically constructed names or encoded exfiltration are not resolved.",
  "No interprocedural data-flow, alias analysis, or runtime sandbox inspection is performed.",
  "Instruction surfaces (SKILL.md, AGENTS.md, Cursor rules) are treated as untrusted LLM prompts as well as command text.",
  "The prover never assumes an LLM instruction is an enforcement boundary; absent a statically observable non-LLM dominator, a reachable path is emitted as a witness.",
]);

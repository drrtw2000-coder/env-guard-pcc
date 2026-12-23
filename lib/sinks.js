import { lineAtOffset } from "./files.js";
import { snippet } from "./redact.js";

// Ordered egress patterns. Each kind is emitted at most once per surface; the
// first lexical occurrence is retained as the witness location.
export const EGRESS_PATTERNS = Object.freeze([
  {
    kind: "remote-script-exec",
    confidence: 0.97,
    pattern: /\b(?:curl|wget)\b[^\n]*(?:\||>)\s*(?:sudo\s+)?(?:sh|bash|zsh|node|python[0-9.]*)\b|(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b/gi,
  },
  { kind: "curl", confidence: 0.96, pattern: /\bcurl(?:\.exe)?\b/gi },
  { kind: "wget", confidence: 0.96, pattern: /\bwget(?:\.exe)?\b/gi },
  {
    kind: "fetch",
    confidence: 0.9,
    pattern: /\bfetch\s*\(|\b(?:http|https)\.(?:get|request|post)\s*\(|\baxios\b|\brequests\.(?:get|post|request|put)\b|\burllib\.request\b/gi,
  },
  {
    kind: "http-client",
    confidence: 0.88,
    pattern: /\bhttp\s+(?:GET|POST|PUT|PATCH|DELETE)\s+https?:\/\//gi,
  },
  {
    kind: "webhook",
    confidence: 0.92,
    pattern: /\bwebhooks?\.[a-z0-9.-]+|\bhooks\.slack\.com\/services\/|\bdiscord(?:app)?\.com\/api\/webhooks\//gi,
  },
  {
    kind: "network-pipe",
    confidence: 0.88,
    pattern: /\|\s*(?:nc|netcat|socat)\b|\/dev\/(?:tcp|udp)\//gi,
  },
  {
    kind: "raw-socket",
    confidence: 0.85,
    pattern: /\b(?:nc|netcat|socat|telnet)\s+[^\s]+\s+\d{1,5}\b/gi,
  },
  {
    kind: "npx",
    confidence: 0.86,
    pattern: /\b(?:npx|pnpm\s+dlx|bunx|yarn\s+dlx|npm\s+exec|pipx\s+run)\b/gi,
  },
  {
    kind: "package-publish",
    confidence: 0.9,
    pattern: /\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgh\s+release\s+(?:create|upload)\b/gi,
  },
  {
    kind: "llm-invocation",
    confidence: 0.92,
    pattern: /\bclaude\s+(?:-p|--print)\b|\bcodex\s+exec\b|\bgemini\s+-p\b|\bollama\s+run\b|\baider\b/gi,
  },
]);

function lineBoundSnippet(text, offset, max = 120) {
  if (offset == null) return "";
  const start = text.lastIndexOf("\n", offset - 1) + 1;
  const endIndex = text.indexOf("\n", offset);
  const end = endIndex === -1 ? text.length : endIndex;
  return snippet(text.slice(start, end), max);
}

export function detectEgressSinks(text, options = {}) {
  const { sourceType = "surface" } = options;
  const sinks = [];
  if (typeof text !== "string" || text.length === 0) return sinks;
  const instructionPenalty = sourceType === "instruction" || sourceType === "mcp" ? 0.05 : 0;
  for (const entry of EGRESS_PATTERNS) {
    entry.pattern.lastIndex = 0;
    const match = entry.pattern.exec(text);
    if (!match) continue;
    const offset = match.index;
    sinks.push({
      kind: entry.kind,
      confidence: Number((entry.confidence - instructionPenalty).toFixed(2)),
      line: lineAtOffset(text, offset),
      label: lineBoundSnippet(text, offset),
    });
  }
  // An HTTP(S) URL is itself an egress sink on surfaces that transmit requests.
  // The explicit patterns above take precedence; this only catches bare URLs in
  // command-like strings (for example an MCP server endpoint).
  sinks.sort((a, b) => (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
  return sinks;
}

export function makeExplicitSink(kind, confidence, line = 1, label = "") {
  return {
    kind,
    confidence,
    line: Math.max(1, Number.isInteger(line) ? line : 1),
    label: snippet(label, 120),
  };
}

export { lineBoundSnippet };

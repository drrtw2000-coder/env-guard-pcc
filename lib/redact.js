// Redaction helpers. Findings may quote a command fragment, so literal credentials
// must be stripped before any text reaches a report, JSON document, or SARIF result.

const REDACTIONS = [
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}/gi, "$1 [REDACTED]"],
  [
    /\b(authorization|proxy-authorization|api[-_]?key|token|secret|password|passwd|credential|cookie)\b(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,&;]+)/gi,
    "$1$2[REDACTED]",
  ],
  [/([?&](?:token|key|secret|api_key|access_token|password|sig|signature)=)[^&\s"'`]+/gi, "$1[REDACTED]"],
  [/\b(?:ghp|gho|ghu|ghs|github_pat|npm|sk|pk|rk|xox[baprs])_[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]"],
  [/\bsk-[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]"],
  [/\bAKIA[0-9A-Z]{12,}\b/g, "[REDACTED]"],
  [/([A-Za-z_][A-Za-z0-9_]*\s*=\s*)(?!\[REDACTED\])(?:"[^"]*"|'[^']*'|[^\s;]+)/g, "$1[REDACTED]"],
  [/\b--(?:token|password|secret|api-key|auth)\s+[^\s"'`]+/gi, "--credential [REDACTED]"],
];

export function redactText(input) {
  let text = String(input ?? "");
  for (const [pattern, replacement] of REDACTIONS) {
    text = text.replace(pattern, replacement);
  }
  return text.replace(/\s+/g, " ").trim();
}

export function snippet(input, max = 140) {
  const clean = redactText(input);
  if (clean.length <= max) return clean;
  return `${clean.slice(0, max - 3)}...`;
}

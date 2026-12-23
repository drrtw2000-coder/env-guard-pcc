import { LIMITS, SEVERITY_RANK, TOOL_NAME, VERSION } from "./constants.js";

function witnessLine(finding) {
  const { secret, surface, sink } = finding.witness;
  return (
    `${secret.name} (${secret.source}:${secret.line})` +
    ` -> ${surface.label} [${surface.kind}] (${surface.file}:${surface.line})` +
    ` -> ${sink.kind} (${sink.file}:${sink.line})`
  );
}

export function formatHuman(result, options = {}) {
  const lines = [];
  const { summary } = result;
  lines.push(`${TOOL_NAME} ${VERSION} - Agent Attack-Graph Prover`);
  lines.push(`Root: ${result.root}`);
  lines.push(
    `Scanned ${summary.filesScanned} files (${summary.filesParsed} parsed): ` +
      `${summary.secrets} secret names, ${summary.surfaces} surfaces, ${summary.egressSinks} egress sinks, ` +
      `${summary.edges} graph edges`,
  );
  lines.push(
    `Verdict: ${summary.findings === 0 ? "NO WITNESSES" : `${summary.findings} WITNESS${summary.findings === 1 ? "" : "ES"}`}` +
      ` (high ${summary.bySeverity.high}, medium ${summary.bySeverity.medium}, low ${summary.bySeverity.low})`,
  );

  if (result.findings.length === 0) {
    lines.push("No reachable secret-name -> surface -> egress path lacking an observed non-LLM boundary was found.");
  }

  for (const finding of result.findings) {
    const { secret, surface, sink } = finding.witness;
    lines.push("");
    lines.push(`[${finding.severity.toUpperCase()}] ${finding.title}`);
    lines.push(`  id: ${finding.id} | confidence: ${finding.confidence.toFixed(2)} | sensitivity: ${finding.sensitivity}`);
    lines.push(`  witness: ${witnessLine(finding)}`);
    lines.push(
      `  secret: ${secret.name} (${secret.source}:${secret.line}) | ` +
        `surface: ${surface.kind} untrusted=${surface.untrusted}`,
    );
    lines.push(`  sink: ${sink.kind} at ${sink.file}:${sink.line} | ${sink.label}`);
    lines.push(`  invariant: violated - ${finding.violation}`);
  }

  if (result.warnings.length > 0) {
    lines.push("");
    lines.push("Warnings:");
    for (const warning of result.warnings) {
      lines.push(`  - ${warning.file}: ${warning.message}`);
    }
  }

  lines.push("");
  lines.push("Honest limits:");
  for (const limit of result.limits ?? LIMITS) {
    lines.push(`  - ${limit}`);
  }

  if (options.sarifPath) {
    lines.push("");
    lines.push(`SARIF: ${options.sarifPath}`);
  }
  return `${lines.join("\n")}\n`;
}

export function formatJson(result) {
  return `${JSON.stringify(result, null, 2)}\n`;
}

export function countAtOrAbove(result, threshold) {
  const minimum = SEVERITY_RANK[threshold];
  if (!minimum) return 0;
  return result.findings.filter((finding) => SEVERITY_RANK[finding.severity] >= minimum).length;
}

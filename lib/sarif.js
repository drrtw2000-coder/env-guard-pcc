import fs from "node:fs/promises";
import path from "node:path";
import { SARIF_SCHEMA, TOOL_NAME, VERSION } from "./constants.js";

const SARIF_RULE_ID = "EG001-secret-to-egress";

function sarifLevel(severity) {
  if (severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function escapeUriPath(relativeFile) {
  return encodeURI(relativeFile.split("/").map((part) => encodeURIComponent(part)).join("/"));
}

export function formatSarif(result) {
  const results = result.findings.map((finding) => {
    const { secret, surface, sink } = finding.witness;
    const messageText =
      `${finding.severity.toUpperCase()}: secret name ${secret.name} (${secret.source}:${secret.line}) ` +
      `reaches ${sink.kind} through ${surface.kind} ${surface.file}:${surface.line}. ` +
      `Confidence ${finding.confidence.toFixed(2)}. Witness: ${secret.name} -> ${surface.kind} -> ${sink.kind}. ` +
      `Invariant violated: ${finding.violation}`;
    return {
      ruleId: SARIF_RULE_ID,
      ruleIndex: 0,
      level: sarifLevel(finding.severity),
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: escapeUriPath(sink.file) },
            region: {
              startLine: Math.max(1, sink.line),
              startColumn: 1,
              endLine: Math.max(1, sink.line),
            },
          },
        },
      ],
      properties: {
        findingId: finding.id,
        severity: finding.severity,
        confidence: finding.confidence,
        sensitivity: finding.sensitivity,
        secretName: secret.name,
        secretSource: secret.source,
        secretLine: secret.line,
        surfaceId: surface.id,
        surfaceKind: surface.kind,
        surfaceFile: surface.file,
        surfaceLine: surface.line,
        egressKind: sink.kind,
        boundaryObserved: false,
        path: finding.path,
      },
    };
  });

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: VERSION,
            rules: [
              {
                id: SARIF_RULE_ID,
                name: "SecretToEgressWithoutNonLlmBoundary",
                shortDescription: {
                  text: "Reachable secret name reaches an egress sink without an observed non-LLM dominator.",
                },
                fullDescription: {
                  text:
                    "Every reachable secret-to-egress path must have a non-LLM dominator/enforcement boundary; " +
                    "otherwise the static prover emits this witness. The check is a lexical heuristic and does not execute code.",
                },
                defaultConfiguration: { level: "error" },
                properties: {
                  tags: ["security", "secrets", "agent-instructions", "egress"],
                },
              },
            ],
          },
        },
        results,
      },
    ],
  };
}

export function formatSarifJson(result) {
  return `${JSON.stringify(formatSarif(result), null, 2)}\n`;
}

export async function writeSarif(result, destination) {
  const absolute = path.resolve(process.cwd(), destination);
  await fs.mkdir(path.dirname(absolute), { recursive: true });
  await fs.writeFile(absolute, formatSarifJson(result), "utf8");
  return absolute;
}

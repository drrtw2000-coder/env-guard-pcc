import crypto from "node:crypto";
import { LIMITS, SEVERITY_RANK } from "./constants.js";
import { snippet } from "./redact.js";

const namePatternCache = new Map();

function namePattern(name) {
  const key = name.toLowerCase();
  let cached = namePatternCache.get(key);
  if (!cached) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    cached = new RegExp(`(?<![A-Za-z0-9_])${escaped}(?![A-Za-z0-9_])`, "i");
    namePatternCache.set(key, cached);
  }
  return cached;
}

function scopeMatches(secret, surface) {
  const scope = secret.scope;
  if (!scope) return true;
  if (scope.file && scope.file !== surface.file) return false;
  if (scope.surfaceId && scope.surfaceId !== surface.id) return false;
  return true;
}

function severityFor(secret, surface) {
  if (!surface.untrusted) return "low";
  return secret.sensitivity === "high" ? "high" : "medium";
}

function roundConfidence(...values) {
  const min = Math.min(...values);
  return Number(Math.max(0, Math.min(1, min)).toFixed(2));
}

function findingId(secretId, surfaceId, sinkId) {
  const digest = crypto.createHash("sha256").update(`${secretId}|${surfaceId}|${sinkId}`).digest("hex");
  return `EG-${digest.slice(0, 12)}`;
}

function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function buildAttackGraph(secrets, surfaces) {
  const nodes = [];
  const edges = [];
  const findings = [];
  const nodeById = new Map();

  for (const secret of secrets) {
    const node = {
      id: secret.id,
      type: "secret",
      class: "V_S",
      name: secret.name,
      source: secret.file,
      line: secret.line,
      secretKind: secret.kind,
      sensitivity: secret.sensitivity,
      confidence: secret.confidence,
    };
    nodes.push(node);
    nodeById.set(node.id, node);
  }

  for (const surface of surfaces) {
    const surfaceNode = {
      id: surface.id,
      type: "surface",
      class: "V_T",
      file: surface.file,
      line: surface.line,
      surfaceKind: surface.kind,
      label: surface.label,
      untrusted: surface.untrusted === true,
      confidence: surface.confidence,
      command: snippet(surface.commandSnippet ?? "", 140),
    };
    nodes.push(surfaceNode);
    nodeById.set(surfaceNode.id, surfaceNode);

    const boundSecrets = secrets.filter(
      (secret) => scopeMatches(secret, surface) && namePattern(secret.name).test(surface.matchText ?? ""),
    );

    for (const sink of surface.sinks) {
      const sinkId = `sink:${surface.id}#${sink.kind}`;
      const sinkNode = {
        id: sinkId,
        type: "egress",
        class: "V_E",
        egressKind: sink.kind,
        file: surface.file,
        line: sink.line,
        label: snippet(sink.label ?? sink.kind, 120),
        confidence: sink.confidence,
        surface: surface.id,
      };
      nodes.push(sinkNode);
      nodeById.set(sinkId, sinkNode);
      edges.push({
        from: surface.id,
        to: sinkId,
        kind: "reaches-egress",
      });

      for (const secret of boundSecrets) {
        edges.push({
          from: secret.id,
          to: surface.id,
          kind: "secret-name-referenced",
        });
        const severity = severityFor(secret, surface);
        const confidence = roundConfidence(secret.confidence, surface.confidence, sink.confidence);
        const id = findingId(secret.id, surface.id, sinkId);
        const witness = {
          secret: {
            id: secret.id,
            name: secret.name,
            source: secret.file,
            line: secret.line,
            sensitivity: secret.sensitivity,
          },
          surface: {
            id: surface.id,
            file: surface.file,
            line: surface.line,
            kind: surface.kind,
            label: surface.label,
            untrusted: surface.untrusted === true,
            command: snippet(surface.commandSnippet ?? "", 120),
          },
          sink: {
            id: sinkId,
            kind: sink.kind,
            file: surface.file,
            line: sink.line,
            label: snippet(sink.label ?? sink.kind, 120),
            confidence: sink.confidence,
          },
        };
        findings.push({
          id,
          title: `${secret.name} reaches ${sink.kind} via ${surface.kind} (${surface.file})`,
          severity,
          sensitivity: secret.sensitivity,
          confidence,
          reachable: true,
          untrustedExposure: surface.untrusted === true,
          boundaryObserved: false,
          invariantStatus: "violated",
          violation:
            "Reachable secret-to-egress path has no observed non-LLM dominator/enforcement boundary.",
          path: [secret.id, surface.id, sinkId],
          witness,
          limits: LIMITS,
        });
      }
    }
  }

  // Stable ordering for reproducible reports.
  const uniqueNodes = new Map();
  for (const node of nodes) uniqueNodes.set(node.id, node);
  const sortedNodes = [...uniqueNodes.values()].sort((a, b) => compareStrings(a.id, b.id));

  const uniqueEdges = new Map();
  for (const edge of edges) uniqueEdges.set(`${edge.from}|${edge.kind}|${edge.to}`, edge);
  const sortedEdges = [...uniqueEdges.values()].sort((a, b) =>
    compareStrings(a.from, b.from) || compareStrings(a.to, b.to) || compareStrings(a.kind, b.kind),
  );

  const seenFindings = new Set();
  const uniqueFindings = [];
  for (const finding of findings) {
    if (seenFindings.has(finding.id)) continue;
    seenFindings.add(finding.id);
    uniqueFindings.push(finding);
  }
  uniqueFindings.sort((a, b) => {
    return (
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      compareStrings(a.witness.secret.name, b.witness.secret.name) ||
      compareStrings(a.witness.secret.source, b.witness.secret.source) ||
      a.witness.secret.line - b.witness.secret.line ||
      compareStrings(a.witness.surface.file, b.witness.surface.file) ||
      compareStrings(a.witness.surface.id, b.witness.surface.id) ||
      compareStrings(a.witness.sink.kind, b.witness.sink.kind) ||
      compareStrings(a.witness.sink.id, b.witness.sink.id)
    );
  });

  const bySeverity = { high: 0, medium: 0, low: 0 };
  for (const finding of uniqueFindings) bySeverity[finding.severity] += 1;

  return {
    nodes: sortedNodes,
    edges: sortedEdges,
    findings: uniqueFindings,
    summary: {
      nodes: sortedNodes.length,
      edges: sortedEdges.length,
      secrets: sortedNodes.filter((node) => node.type === "secret").length,
      surfaces: sortedNodes.filter((node) => node.type === "surface").length,
      egressSinks: sortedNodes.filter((node) => node.type === "egress").length,
      findings: uniqueFindings.length,
      bySeverity,
    },
  };
}

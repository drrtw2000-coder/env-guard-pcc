import path from "node:path";
import { LIMITS, SCHEMA_VERSION, TOOL_NAME, VERSION } from "./constants.js";
import { listRepositoryFiles, readTextFile, toPosix } from "./files.js";
import { buildAttackGraph } from "./graph.js";
import {
  collectSecrets,
  isClaudeSettingsFile,
  isEnvFileName,
  isInstructionFile,
  isMcpFile,
  isTokenFile,
  isWorkflowFile,
} from "./secrets.js";
import { collectSurfaces } from "./surfaces.js";

function isRelevantFile(relativeFile) {
  return (
    isEnvFileName(relativeFile) ||
    isMcpFile(relativeFile) ||
    isWorkflowFile(relativeFile) ||
    isClaudeSettingsFile(relativeFile) ||
    isInstructionFile(relativeFile) ||
    isTokenFile(relativeFile)
  );
}

function portableRoot(absoluteRoot) {
  const relative = toPosix(path.relative(process.cwd(), absoluteRoot));
  if (!relative || relative === ".") return ".";
  if (relative.startsWith("..") || path.isAbsolute(relative)) return toPosix(absoluteRoot);
  return relative;
}

export async function scanRepository(root) {
  const { root: absoluteRoot, files } = await listRepositoryFiles(root);
  const candidateFiles = files.filter(isRelevantFile);
  const texts = new Map();
  for (const relativeFile of candidateFiles) {
    const text = await readTextFile(absoluteRoot, relativeFile);
    if (typeof text === "string") texts.set(relativeFile, text);
  }

  const secretResult = collectSecrets(candidateFiles, texts);
  const surfaceResult = collectSurfaces(candidateFiles, texts);
  const graph = buildAttackGraph(secretResult.secrets, surfaceResult.surfaces);

  const warnings = [...secretResult.warnings, ...surfaceResult.warnings].sort((a, b) =>
    a.file === b.file ? (a.message < b.message ? -1 : a.message > b.message ? 1 : 0) : a.file < b.file ? -1 : 1,
  );

  return {
    schemaVersion: SCHEMA_VERSION,
    tool: TOOL_NAME,
    version: VERSION,
    root: portableRoot(absoluteRoot),
    summary: {
      filesScanned: files.length,
      filesParsed: texts.size,
      ...graph.summary,
    },
    findings: graph.findings,
    graph: {
      formalism: "G=(V_S,V_T,V_E,E)",
      nodes: graph.nodes,
      edges: graph.edges,
    },
    warnings,
    limits: LIMITS,
  };
}

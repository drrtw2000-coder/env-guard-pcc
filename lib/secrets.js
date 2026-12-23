import { SENSITIVITY_PATTERN } from "./constants.js";
import { lineAtOffset } from "./files.js";

export function sensitivityFor(name) {
  return SENSITIVITY_PATTERN.test(name) ? "high" : "medium";
}

export function isEnvFileName(relativeFile) {
  const base = relativeFile.split("/").pop();
  return base.startsWith(".env");
}

export function isWorkflowFile(relativeFile) {
  return /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(relativeFile);
}

export function isTokenFile(relativeFile) {
  const lower = relativeFile.toLowerCase();
  const base = lower.split("/").pop();
  if ([".npmrc", ".netrc", ".pypirc", ".git-credentials", ".htpasswd"].includes(base)) return true;
  if (/(?:^|\/)\.aws\/credentials$/.test(lower)) return true;
  if (/(?:^|\/)\.docker\/config\.json$/.test(lower)) return true;
  return false;
}

export function isMcpFile(relativeFile) {
  return relativeFile.split("/").pop() === ".mcp.json";
}

export function isClaudeSettingsFile(relativeFile) {
  return /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/i.test(relativeFile);
}

export function isInstructionFile(relativeFile) {
  const base = relativeFile.split("/").pop().toLowerCase();
  if (base === "skill.md" || base === "agents.md") return true;
  return /(?:^|\/)\.cursor\/rules\/[^/]+\.mdc$/i.test(relativeFile);
}

function addSecret(secrets, seen, entry) {
  const sensitivity = entry.sensitivity ?? sensitivityFor(entry.name);
  const key = `${entry.file}|${entry.name.toLowerCase()}|${entry.scope?.surfaceId ?? ""}`;
  if (seen.has(key)) return;
  seen.add(key);
  secrets.push({
    id: `secret:${entry.file}#${entry.name}${entry.surfaceHint ? `@${entry.surfaceHint}` : ""}`,
    name: entry.name,
    kind: entry.kind,
    file: entry.file,
    line: entry.line ?? 1,
    sensitivity,
    confidence: entry.confidence ?? 0.95,
    scope: entry.scope ?? null,
    sourceLabel: entry.sourceLabel ?? entry.file,
  });
}

function parseEnvFile(relativeFile, text, secrets, seen) {
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const match = lines[index].match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (!match) continue;
    addSecret(secrets, seen, {
      name: match[1],
      kind: "env-name",
      file: relativeFile,
      line: index + 1,
      confidence: 0.98,
    });
  }
}

function parseMcpFile(relativeFile, text, secrets, seen) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return { error: "Invalid JSON in MCP configuration; server surfaces skipped." };
  }
  const servers = doc?.mcpServers ?? doc?.servers;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) return null;
  for (const serverName of Object.keys(servers).sort()) {
    const server = servers[serverName];
    if (!server || typeof server !== "object") continue;
    const surfaceId = `surface:${relativeFile}#mcp:${serverName}`;
    const scope = { file: relativeFile, surfaceId };
    const env = server.env;
    if (env && typeof env === "object" && !Array.isArray(env)) {
      for (const key of Object.keys(env).sort()) {
        const offset = text.indexOf(`"${key}"`);
        addSecret(secrets, seen, {
          name: key,
          kind: "mcp-env-name",
          file: relativeFile,
          line: lineAtOffset(text, offset),
          confidence: 0.96,
          scope,
          surfaceHint: serverName,
        });
      }
    }
    const headers = server.headers;
    if (headers && typeof headers === "object" && !Array.isArray(headers)) {
      for (const key of Object.keys(headers).sort()) {
        const offset = text.indexOf(`"${key}"`);
        addSecret(secrets, seen, {
          name: key,
          kind: "mcp-header-name",
          file: relativeFile,
          line: lineAtOffset(text, offset),
          confidence: 0.96,
          scope,
          surfaceHint: serverName,
        });
      }
    }
  }
  return null;
}

function parseWorkflowSecrets(relativeFile, text, secrets, seen) {
  const lines = text.split(/\r?\n/);
  const scope = { file: relativeFile };
  const refPattern = /\bsecrets(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])/g;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    for (const match of line.matchAll(refPattern)) {
      const name = match[1] ?? match[2];
      addSecret(secrets, seen, {
        name,
        kind: "workflow-secret-ref",
        file: relativeFile,
        line: index + 1,
        confidence: 0.97,
        scope,
      });
    }
    // A workflow env block key such as API_TOKEN is a secret source name even if
    // the value is supplied from another context. Values are never inspected.
        const envKey = line.match(/^\s+(?:-\s+)?([A-Za-z_][A-Za-z0-9_]*(?:token|secret|password|passwd|key|credential|auth)[A-Za-z0-9_]*)\s*:/i);
    if (envKey) {
      addSecret(secrets, seen, {
        name: envKey[1],
        kind: "workflow-env-key",
        file: relativeFile,
        line: index + 1,
        confidence: 0.9,
        sensitivity: "high",
        scope,
      });
    }
  }
}

function parseTokenFile(relativeFile, text, secrets, seen) {
  const lines = text.split(/\r?\n/);
  const addedBefore = seen.size;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (/^\s*[#;]/.test(line)) continue;
    const keyMatch = line.match(/^\s*(?:export\s+)?([^\s=#;]+)\s*=/);
    if (keyMatch) {
      const rawKey = keyMatch[1];
      const normalizedKey = rawKey.includes(":_") ? rawKey.slice(rawKey.lastIndexOf(":") + 1) : rawKey;
      if (SENSITIVITY_PATTERN.test(rawKey)) {
        addSecret(secrets, seen, {
          name: normalizedKey,
          kind: "token-file-key",
          file: relativeFile,
          line: index + 1,
          confidence: 0.92,
        });
      }
    }
    for (const ref of line.matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g)) {
      addSecret(secrets, seen, {
        name: ref[1],
        kind: "token-file-ref",
        file: relativeFile,
        line: index + 1,
        confidence: 0.9,
      });
    }
  }
  if (seen.size === addedBefore) {
    const base = relativeFile.split("/").pop().toLowerCase();
    const virtualName =
      base === ".npmrc"
        ? "NPMRC_AUTH_TOKEN"
        : base === ".aws/credentials" || /(?:^|\/)\.aws\/credentials$/.test(relativeFile.toLowerCase())
          ? "AWS_CREDENTIALS"
          : base === ".docker/config.json"
            ? "DOCKER_AUTH_CONFIG"
            : `${base.replace(/[^a-z0-9]+/gi, "_").replace(/^_|_$/g, "").toUpperCase() || "TOKEN"}_CREDENTIALS`;
    addSecret(secrets, seen, {
      name: virtualName,
      kind: "token-file",
      file: relativeFile,
      line: 1,
      confidence: 0.8,
      sensitivity: "high",
    });
  }
}

export function collectSecrets(files, texts) {
  const secrets = [];
  const seen = new Set();
  const warnings = [];
  for (const relativeFile of files) {
    const text = texts.get(relativeFile);
    if (typeof text !== "string") continue;
    if (isEnvFileName(relativeFile)) {
      parseEnvFile(relativeFile, text, secrets, seen);
    } else if (isMcpFile(relativeFile)) {
      const warning = parseMcpFile(relativeFile, text, secrets, seen);
      if (warning?.error) warnings.push({ file: relativeFile, message: warning.error });
    } else if (isWorkflowFile(relativeFile)) {
      parseWorkflowSecrets(relativeFile, text, secrets, seen);
    } else if (isTokenFile(relativeFile)) {
      parseTokenFile(relativeFile, text, secrets, seen);
    }
  }
  secrets.sort((a, b) =>
    a.file === b.file
      ? a.name === b.name
        ? a.kind < b.kind
          ? -1
          : a.kind > b.kind
            ? 1
            : 0
        : a.name < b.name
          ? -1
          : 1
      : a.file < b.file
        ? -1
        : 1,
  );
  return { secrets, warnings };
}

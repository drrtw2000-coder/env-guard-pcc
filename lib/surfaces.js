import {
  isClaudeSettingsFile,
  isInstructionFile,
  isMcpFile,
  isWorkflowFile,
} from "./secrets.js";
import { lineAtOffset } from "./files.js";
import { snippet } from "./redact.js";
import { detectEgressSinks, makeExplicitSink } from "./sinks.js";

function leadingSpaces(line) {
  const match = line.match(/^[ \t]*/);
  return match ? match[0].replace(/\t/g, "  ").length : 0;
}

function addLines(sinks, baseLine) {
  return sinks.map((sink) => ({
    ...sink,
    line: Math.max(1, baseLine + sink.line - 1),
  }));
}

function parseMcpSurfaces(relativeFile, text, warnings) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    warnings.push({ file: relativeFile, message: "Invalid JSON in MCP configuration; surfaces skipped." });
    return [];
  }
  const servers = doc?.mcpServers ?? doc?.servers;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) return [];
  const surfaces = [];
  for (const serverName of Object.keys(servers).sort()) {
    const server = servers[serverName];
    if (!server || typeof server !== "object") continue;
    const serverOffset = text.indexOf(`"${serverName}"`);
    const baseLine = lineAtOffset(text, serverOffset);
    const envKeys = server.env && typeof server.env === "object" && !Array.isArray(server.env)
      ? Object.keys(server.env).sort()
      : [];
    const headerKeys = server.headers && typeof server.headers === "object" && !Array.isArray(server.headers)
      ? Object.keys(server.headers).sort()
      : [];
    const args = Array.isArray(server.args) ? server.args.map((arg) => String(arg)) : [];
    const command = typeof server.command === "string" ? server.command : "";
    const url = typeof server.url === "string" ? server.url : "";
    const commandLine = [command, ...args].filter(Boolean).join(" ");
    const pieces = [
      { text: serverName, line: baseLine },
      { text: command },
      ...args.map((arg) => ({ text: arg })),
      { text: url },
      ...envKeys.map((key) => ({ text: key })),
      ...headerKeys.map((key) => ({ text: key })),
    ]
      .filter((piece) => piece.text)
      .map((piece) => {
        if (piece.line) return piece;
        const encoded = JSON.stringify(piece.text);
        const offset = text.indexOf(encoded) >= 0 ? text.indexOf(encoded) : text.indexOf(piece.text);
        return { ...piece, line: offset >= 0 ? lineAtOffset(text, offset) : baseLine };
      });
    const matchText = pieces.map((piece) => piece.text).join("\n");
    const sinks = detectEgressSinks(matchText, { sourceType: "mcp" }).map((sink) => ({
      ...sink,
      line: pieces[sink.line - 1]?.line ?? baseLine,
    }));
    if (url) {
      const urlOffset = text.indexOf(url);
      const urlLine = urlOffset >= 0 ? lineAtOffset(text, urlOffset) : baseLine;
      if (!sinks.some((sink) => sink.kind === "mcp-url")) {
        sinks.push(
          makeExplicitSink(
            "mcp-url",
            0.98,
            urlLine,
            `MCP server URL${server.type ? ` (${server.type})` : ""}: ${snippet(url, 80)}`,
          ),
        );
      }
    }
    sinks.sort((a, b) => (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
    surfaces.push({
      id: `surface:${relativeFile}#mcp:${serverName}`,
      file: relativeFile,
      line: baseLine,
      kind: "mcp-server",
      sourceType: "mcp",
      label: `MCP server ${serverName}`,
      untrusted: true,
      confidence: 0.95,
      matchText,
      commandSnippet: snippet(commandLine || url || `server ${serverName}`, 140),
      sinks,
    });
  }
  return surfaces;
}

function collectWorkflowRunBlocks(relativeFile, text) {
  const lines = text.split(/\r?\n/);
  const surfaces = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const match = line.match(/^([ \t]*)(?:-\s+)?run:\s*(.*)$/);
    if (!match) continue;
    const runLineIndex = index;
    const runIndent = leadingSpaces(match[1]);
    const inline = match[2].trim();
    let blockLines = [];
    let startLine = index + 1;
    if (inline === "" || /^[>|][+-]?$/.test(inline)) {
      const content = [];
      let cursor = index + 1;
      let firstLine = null;
      for (; cursor < lines.length; cursor += 1) {
        const candidate = lines[cursor];
        if (candidate.trim() === "") {
          content.push("");
          continue;
        }
        if (leadingSpaces(candidate) <= runIndent) break;
        if (firstLine == null) firstLine = cursor + 1;
        content.push(candidate.trim());
      }
      // Do not consume a trailing blank line that belongs to the next block.
      while (content.length > 0 && content[content.length - 1] === "") content.pop();
      blockLines = content;
      if (firstLine != null) startLine = firstLine;
      index = cursor - 1;
    } else {
      blockLines = [inline];
    }

    // Include env keys declared in the same step (they are passed to the run
    // block by the runner even when the command references them implicitly).
    const envKeys = [];
    for (let cursor = runLineIndex - 1; cursor >= 0; cursor -= 1) {
      const previous = lines[cursor];
      if (/^[ \t]*-\s+/.test(previous)) break;
      if (previous.trim() !== "" && leadingSpaces(previous) < runIndent) break;
      const envMatch = previous.match(
        /^\s+(?:-\s+)?([A-Za-z_][A-Za-z0-9_]*(?:token|secret|password|passwd|key|credential|auth)[A-Za-z0-9_]*)\s*:/i,
      );
      if (envMatch) envKeys.unshift(envMatch[1]);
    }

    const commandText = blockLines.join("\n");
    const matchText = [...envKeys, ...blockLines].filter(Boolean).join("\n");
    if (!matchText) continue;
    const sinks = addLines(detectEgressSinks(commandText, { sourceType: "workflow" }), startLine);
    surfaces.push({
      id: `surface:${relativeFile}#run:${index + 1}`,
      file: relativeFile,
      line: startLine,
      kind: "workflow-run-step",
      sourceType: "workflow",
      label: `workflow run block (${relativeFile.split("/").pop()})`,
      untrusted: true,
      confidence: 0.94,
      matchText,
      commandSnippet: snippet(blockLines.join(" "), 140),
      sinks,
    });
  }
  return surfaces;
}

function parseWorkflowSurfaces(relativeFile, text) {
  // collectWorkflowRunBlocks returns the run-block surfaces in its accumulator.
  return collectWorkflowRunBlocks(relativeFile, text);
}

function parseInstructionSurface(relativeFile, text) {
  const sinks = detectEgressSinks(text, { sourceType: "instruction" });
  sinks.push(
    makeExplicitSink(
      "llm-prompt",
      0.9,
      1,
      "instruction file is consumed as an LLM prompt",
    ),
  );
  sinks.sort((a, b) => (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
  return [
    {
      id: `surface:${relativeFile}#instruction`,
      file: relativeFile,
      line: 1,
      kind: "instruction",
      sourceType: "instruction",
      label: `instruction surface ${relativeFile}`,
      untrusted: true,
      confidence: 0.93,
      matchText: text,
      commandSnippet: snippet(text.slice(0, 300), 140),
      sinks,
    },
  ];
}

function walkHookCommands(value, output) {
  if (Array.isArray(value)) {
    for (const item of value) walkHookCommands(item, output);
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const [key, child] of Object.entries(value)) {
    if (key === "command" && typeof child === "string" && child.trim()) {
      output.push(child);
    } else {
      walkHookCommands(child, output);
    }
  }
}

function parseClaudeSettingsSurfaces(relativeFile, text, warnings) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    warnings.push({ file: relativeFile, message: "Invalid JSON in Claude settings; surfaces skipped." });
    return [];
  }
  const surfaces = [];
  const commands = [];
  walkHookCommands(doc?.hooks ?? {}, commands);
  const uniqueCommands = [...new Set(commands)].sort();
  for (let index = 0; index < uniqueCommands.length; index += 1) {
    const command = uniqueCommands[index];
    const encoded = command.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    const offset = text.indexOf(encoded) >= 0 ? text.indexOf(encoded) : text.indexOf(command);
    const line = offset >= 0 ? lineAtOffset(text, offset) : 1;
    const sinks = addLines(detectEgressSinks(command, { sourceType: "settings" }), line);
    surfaces.push({
      id: `surface:${relativeFile}#hook:${index + 1}`,
      file: relativeFile,
      line,
      kind: "claude-hook",
      sourceType: "settings",
      label: `Claude settings hook command #${index + 1}`,
      untrusted: true,
      confidence: 0.92,
      matchText: command,
      commandSnippet: snippet(command, 140),
      sinks,
    });
  }
  const allow = Array.isArray(doc?.permissions?.allow)
    ? doc.permissions.allow.filter((entry) => typeof entry === "string")
    : [];
  const deny = Array.isArray(doc?.permissions?.deny)
    ? doc.permissions.deny.filter((entry) => typeof entry === "string")
    : [];
  const allowlist = [...new Set([...allow, ...deny])].sort();
  if (allowlist.length > 0) {
    const matchText = allowlist.join("\n");
    const offset = text.indexOf("permissions");
    const line = offset >= 0 ? lineAtOffset(text, offset) : 1;
    surfaces.push({
      id: `surface:${relativeFile}#allowlist`,
      file: relativeFile,
      line,
      kind: "claude-allowlist",
      sourceType: "settings",
      label: "Claude settings permissions allow/deny list",
      untrusted: true,
      confidence: 0.88,
      matchText,
      commandSnippet: snippet(matchText, 140),
      sinks: addLines(detectEgressSinks(matchText, { sourceType: "settings" }), line),
    });
  }
  return surfaces;
}

export function collectSurfaces(files, texts) {
  const surfaces = [];
  const warnings = [];
  for (const relativeFile of files) {
    const text = texts.get(relativeFile);
    if (typeof text !== "string") continue;
    if (isMcpFile(relativeFile)) {
      surfaces.push(...parseMcpSurfaces(relativeFile, text, warnings));
    } else if (isWorkflowFile(relativeFile)) {
      surfaces.push(...parseWorkflowSurfaces(relativeFile, text));
    } else if (isClaudeSettingsFile(relativeFile)) {
      surfaces.push(...parseClaudeSettingsSurfaces(relativeFile, text, warnings));
    } else if (isInstructionFile(relativeFile)) {
      surfaces.push(...parseInstructionSurface(relativeFile, text));
    }
  }
  surfaces.sort((a, b) =>
    a.file === b.file
      ? a.line === b.line
        ? a.id < b.id
          ? -1
          : a.id > b.id
            ? 1
            : 0
        : a.line - b.line
      : a.file < b.file
        ? -1
        : 1,
  );
  return { surfaces, warnings };
}

export { parseWorkflowSurfaces };

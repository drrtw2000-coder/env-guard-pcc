import fs from "node:fs/promises";
import path from "node:path";
import { EXCLUDED_DIRS, MAX_TEXT_BYTES } from "./constants.js";

export function toPosix(relativePath) {
  return relativePath.split(path.sep).join("/");
}

export async function listRepositoryFiles(root) {
  const absoluteRoot = path.resolve(root);
  const stat = await fs.stat(absoluteRoot);
  if (!stat.isDirectory()) {
    throw new Error(`Root is not a directory: ${absoluteRoot}`);
  }

  const files = [];
  async function walk(directory, relativeDir) {
    let entries;
    try {
      entries = await fs.readdir(directory, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (EXCLUDED_DIRS.has(entry.name)) continue;
        await walk(path.join(directory, entry.name), relativeDir ? `${relativeDir}/${entry.name}` : entry.name);
      } else if (entry.isFile()) {
        files.push(relativeDir ? `${relativeDir}/${entry.name}` : entry.name);
      }
    }
  }

  await walk(absoluteRoot, "");
  files.sort();
  return { root: absoluteRoot, files };
}

export async function readTextFile(absoluteRoot, relativeFile) {
  const fullPath = path.resolve(absoluteRoot, relativeFile);
  const relativeCheck = path.relative(absoluteRoot, fullPath);
  if (relativeCheck.startsWith("..") || path.isAbsolute(relativeCheck)) {
    throw new Error(`Refusing to read outside root: ${relativeFile}`);
  }
  let handle;
  try {
    handle = await fs.open(fullPath, "r");
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_TEXT_BYTES) return null;
    const buffer = Buffer.alloc(stat.size);
    await handle.read(buffer, 0, stat.size, 0);
    let text = buffer.toString("utf8");
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    if (text.includes("\u0000")) return null;
    return text;
  } catch {
    return null;
  } finally {
    await handle?.close().catch(() => {});
  }
}

export function lineAtOffset(text, offset) {
  if (!Number.isInteger(offset) || offset < 0) return 1;
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

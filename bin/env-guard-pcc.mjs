#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { FAIL_THRESHOLDS, TOOL_NAME, VERSION } from "../lib/constants.js";
import { countAtOrAbove, formatHuman, formatJson } from "../lib/report.js";
import { scanRepository } from "../lib/scan.js";
import { writeSarif } from "../lib/sarif.js";

export const USAGE = `Usage:
  node bin/${TOOL_NAME}.mjs scan [--root <dir>] [--json] [--sarif <path>] [--fail-on high|medium|low]
  node bin/${TOOL_NAME}.mjs --help
  node bin/${TOOL_NAME}.mjs --version

Options for scan:
  --root <dir>          Repository or fixture directory to scan (default: current directory)
  --json                Emit the complete scan result as JSON on stdout
  --sarif <path>        Write a minimal SARIF 2.1.0 report to <path>
  --fail-on <level>     Exit 1 when at least one finding has severity >= level

Exit codes:
  0  scan completed and threshold (if any) was not met
  1  --fail-on threshold was met
  2  usage or configuration error
`;

function parseScanArgs(args) {
  const options = {
    command: "scan",
    root: process.cwd(),
    json: false,
    sarif: null,
    failOn: null,
  };
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--json") {
      options.json = true;
    } else if (arg === "--root" || arg.startsWith("--root=")) {
      const value = arg.startsWith("--root=") ? arg.slice("--root=".length) : args[++index];
      if (!value) throw new UsageError("--root requires a directory path");
      options.root = value;
    } else if (arg === "--sarif" || arg.startsWith("--sarif=")) {
      const value = arg.startsWith("--sarif=") ? arg.slice("--sarif=".length) : args[++index];
      if (!value) throw new UsageError("--sarif requires an output path");
      options.sarif = value;
    } else if (arg === "--fail-on" || arg.startsWith("--fail-on=")) {
      const value = arg.startsWith("--fail-on=") ? arg.slice("--fail-on=".length) : args[++index];
      if (!FAIL_THRESHOLDS.includes(value)) {
        throw new UsageError(`--fail-on must be one of: ${FAIL_THRESHOLDS.join(", ")}`);
      }
      options.failOn = value;
    } else {
      throw new UsageError(`unknown option: ${arg}`);
    }
  }
  return options;
}

class UsageError extends Error {}

export async function runCli(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h" || argv[0] === "help") {
    io.stdout.write(USAGE);
    return 0;
  }
  if (argv[0] === "--version" || argv[0] === "-v") {
    io.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (argv[0] !== "scan") {
    io.stderr.write(`${TOOL_NAME}: unknown command: ${argv[0]}\n\n${USAGE}`);
    return 2;
  }

  let options;
  try {
    options = parseScanArgs(argv.slice(1));
  } catch (error) {
    if (error instanceof UsageError) {
      io.stderr.write(`${TOOL_NAME}: ${error.message}\n\n${USAGE}`);
      return 2;
    }
    throw error;
  }

  let result;
  try {
    result = await scanRepository(options.root);
    if (options.sarif) {
      await writeSarif(result, options.sarif);
    }
  } catch (error) {
    io.stderr.write(`${TOOL_NAME}: scan failed: ${error.message}\n`);
    return 2;
  }

  if (options.json) {
    io.stdout.write(formatJson(result));
  } else {
    io.stdout.write(formatHuman(result, { sarifPath: options.sarif }));
  }

  if (options.failOn && countAtOrAbove(result, options.failOn) > 0) return 1;
  return 0;
}

const isDirectRun =
  Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isDirectRun) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error) => {
      process.stderr.write(`${TOOL_NAME}: unexpected error: ${error.message}\n`);
      process.exitCode = 2;
    });
}

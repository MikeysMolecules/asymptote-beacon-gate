#!/usr/bin/env node
import { scanPath, formatHuman, clean, VERSION, RULES } from "../src/scan.mjs";

function escapeJsonOutput(text) {
  return text.replace(/[\u007f-\u009f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

function usage() {
  return [
    "beacon-telemetry-gate " + VERSION,
    "Usage: beacon-telemetry-gate [path] [--json] [--fail-on error|warning|info] [--list-rules]",
    "",
    "Checks local Beacon JSON and JSONL telemetry.",
    "Reads local files only and never contacts a server.",
    "",
    "Exit codes: 0 pass, 1 findings at or above the fail level, 2 usage error, unreadable path, or incomplete scan.",
    "",
  ].join("\n");
}

// ABG-07: a reader that closes the pipe early (for example head) raises EPIPE.
// Keep the exit code the scan already chose, and never print a stack trace.
function onPipeError(err) {
  if (err && err.code === "EPIPE") {
    if (process.exitCode === undefined || process.exitCode === null) process.exitCode = 2;
    return;
  }
  process.exitCode = 2;
}
process.stdout.on("error", onPipeError);
process.stderr.on("error", onPipeError);

const args = process.argv.slice(2);
let json = false;
let failOn = "warning";
let target = null;
let stop = false;

function failUsage(message) {
  const wantsJson = json || args.includes("--json");
  if (wantsJson) {
    const payload = JSON.stringify({
      tool: "beacon-telemetry-gate",
      version: VERSION,
      error: message,
      exit_code: 2,
      verdict: "INCOMPLETE",
    }) + "\n";
    process.exitCode = 2;
    process.stdout.write(escapeJsonOutput(payload));
  } else {
    process.exitCode = 2;
    process.stderr.write(message.endsWith("\n") ? message : message + "\n");
  }
  stop = true;
}

for (let i = 0; i < args.length && !stop; i++) {
  const arg = args[i];
  if (arg === "--json") json = true;
  else if (arg === "--help" || arg === "-h") {
    process.exitCode = 0;
    process.stdout.write(usage());
    stop = true;
  } else if (arg === "--version" || arg === "-v") {
    process.exitCode = 0;
    process.stdout.write(VERSION + "\n");
    stop = true;
  } else if (arg === "--list-rules") {
    process.exitCode = 0;
    for (const id of Object.keys(RULES).sort()) {
      const r = RULES[id];
      process.stdout.write(id + "  " + r.severity.padEnd(7) + "  " + r.title + "\n");
    }
    stop = true;
  } else if (arg === "--fail-on") {
    const value = args[++i];
    if (!["error", "warning", "info"].includes(value)) {
      failUsage("beacon-telemetry-gate: --fail-on must be error, warning, or info");
    } else failOn = value;
  } else if (arg.startsWith("-") && arg !== "-") {
    failUsage("beacon-telemetry-gate: unknown option " + clean(arg));
  } else if (target === null) {
    if (arg.startsWith("--")) {
      failUsage("beacon-telemetry-gate: path looks like an option: " + clean(arg));
    } else target = arg;
  } else {
    failUsage("beacon-telemetry-gate: only one path is accepted");
  }
}

if (!stop) {
  if (target === null) target = ".";
  if (typeof target === "string" && target.startsWith("--")) {
    failUsage("beacon-telemetry-gate: path looks like an option: " + clean(target));
  }
}

if (!stop) {
  let report;
  try {
    report = scanPath(target, { failOn });
  } catch (err) {
    const message = err && err.message ? err.message : "scan failed";
    process.exitCode = 2;
    process.stderr.write("beacon-telemetry-gate: " + clean(message) + "\n");
    report = null;
  }
  if (report) {
    const out = json ? escapeJsonOutput(JSON.stringify(report, null, 2)) + "\n" : formatHuman(report);
    process.exitCode = report.exit_code;
    process.stdout.write(out);
  }
}

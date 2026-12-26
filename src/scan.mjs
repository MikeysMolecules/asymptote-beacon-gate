import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export const VERSION = "0.1.0";

const MAX_FILE_BYTES = 2_000_000;
const MAX_FILES = 20000;
const MAX_DEPTH = 40;
const MAX_FINDINGS = 5000;
const MAX_NESTING = 200;
const SKIP_DIRS = new Set([".git", "node_modules", "_work", ".venv", "venv", "__pycache__", ".hg", ".svn"]);
const SCAN_EXT = new Set([".json", ".jsonl", ".ndjson"]);

const COLLECTION_METHODS = new Set(["hook", "plugin", "otlp", "poll", "gateway", "proxy"]);
const FIDELITIES = new Set(["observed", "inferred"]);
const ORIGINS = new Set(["local", "cloud", "ci"]);
const RETENTIONS = new Set(["metadata", "redacted", "full"]);
const SEVERITIES = new Set(["info", "low", "medium", "high", "critical"]);
const KINDS = new Set(["agent_runtime", "beacon_system"]);

export const RULES = {
  ABG001: { severity: "error", title: "Line or document is not valid JSON", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/cli/beacon/internal/ci/validate.go" },
  ABG002: { severity: "error", title: "Event fails Beacon required fields", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/event.go" },
  ABG003: { severity: "warning", title: "schema_version is not 1.0", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/event.go" },
  ABG004: { severity: "error", title: "timestamp is missing or not a readable time", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/event.go" },
  ABG005: { severity: "error", title: "Secret shaped value remains in the event", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/cli/beacon/cmd/share_secrets.go" },
  ABG006: { severity: "warning", title: "Content marker disagrees with retention", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/content.go" },
  ABG007: { severity: "info", title: "Provenance marker is missing", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/provenance.go" },
  ABG008: { severity: "warning", title: "Duplicate event.id", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/identity.go" },
  ABG009: { severity: "warning", title: "content.hash is not a Beacon digest", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/content.go" },
  ABG010: { severity: "warning", title: "Enum field is outside the documented set", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/event.go" },
  ABG011: { severity: "warning", title: "Stored content does not match content.hash", source: "https://github.com/Asymptote-Labs/agent-beacon/blob/main/pkg/asymptoteobserve/content.go" },
  ABG090: { severity: "warning", title: "Input could not be read as Beacon telemetry", source: "local" },
  ABG091: { severity: "info", title: "Path skipped by a safety guard", source: "local" },
};

const SEV_RANK = { info: 1, warning: 2, error: 3 };

function nowMs() {
  return Number(process.hrtime.bigint() / 1000000n);
}

function isInside(root, candidate) {
  const rel = path.relative(root, candidate);
  return rel === "" || ((rel !== ".." && !rel.startsWith(".." + path.sep)) && !path.isAbsolute(rel));
}

function relOf(root, full) {
  const rel = path.relative(root, full);
  return rel === "" ? "." : rel.split(path.sep).join("/");
}

function looksBinary(buf) {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

class Collector {
  constructor() {
    this.findings = [];
    this.seen = new Set();
    this.truncated = false;
    this.droppedCounts = { error: 0, warning: 0, info: 0 };
  }
  add(id, file, line, message, severityOverride) {
    const rule = Object.hasOwn(RULES, id) ? RULES[id] : null;
    if (!rule) return;
    const severity = severityOverride || rule.severity;
    const key = id + "|" + file + "|" + line + "|" + message;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    if (this.findings.length >= MAX_FINDINGS) {
      this.truncated = true;
      if (Object.hasOwn(this.droppedCounts, severity)) this.droppedCounts[severity]++;
      return;
    }
    this.findings.push({ id, severity, title: rule.title, path: file, line, message, source: rule.source });
  }
}

function walk(rootReal, skipped) {
  const files = [];
  const seenDirs = new Set([rootReal]);
  const stack = [{ dir: rootReal, depth: 0 }];
  while (stack.length) {
    const { dir, depth } = stack.pop();
    if (depth > MAX_DEPTH) {
      skipped.push({ path: relOf(rootReal, dir), reason: "directory depth over " + MAX_DEPTH });
      continue;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      skipped.push({ path: relOf(rootReal, dir), reason: "unreadable directory" });
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      if (files.length >= MAX_FILES) {
        skipped.push({ path: relOf(rootReal, dir), reason: "file count limit " + MAX_FILES });
        return files;
      }
      const full = path.join(dir, ent.name);
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        skipped.push({ path: relOf(rootReal, full), reason: "unreadable" });
        continue;
      }
      if (st.isSymbolicLink()) {
        skipped.push({ path: relOf(rootReal, full), reason: "symlink not followed" });
        continue;
      }
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) {
          skipped.push({ path: relOf(rootReal, full), reason: "skipped directory " + ent.name });
          continue;
        }
        let real;
        try {
          real = fs.realpathSync(full);
        } catch {
          skipped.push({ path: relOf(rootReal, full), reason: "unreadable directory" });
          continue;
        }
        if (!isInside(rootReal, real)) {
          skipped.push({ path: relOf(rootReal, full), reason: "directory leaves the scan root" });
          continue;
        }
        if (seenDirs.has(real)) continue;
        seenDirs.add(real);
        stack.push({ dir: real, depth: depth + 1 });
        continue;
      }
      if (!st.isFile()) {
        skipped.push({ path: relOf(rootReal, full), reason: "not a regular file" });
        continue;
      }
      files.push({ full, rel: relOf(rootReal, full), size: st.size });
    }
  }
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return files;
}

function readRoot(target, skipped) {
  if (typeof target !== "string" || target.startsWith("--")) {
    return { error: "path looks like an option, not a file or directory" };
  }
  let st;
  try {
    st = fs.lstatSync(target);
  } catch {
    return { error: "path does not exist or cannot be read" };
  }
  if (st.isSymbolicLink()) {
    return { error: "path is a symlink, and symlinks are not followed" };
  }
  let real;
  try {
    real = fs.realpathSync(target);
  } catch {
    return { error: "path is a broken symlink or a symlink loop" };
  }
  let rst;
  try {
    rst = fs.statSync(real);
  } catch {
    return { error: "path cannot be read" };
  }
  if (rst.isDirectory()) {
    try {
      fs.accessSync(real, fs.constants.R_OK | fs.constants.X_OK);
      fs.readdirSync(real);
    } catch {
      return { error: "scan root directory cannot be read" };
    }
    return { kind: "dir", rootReal: real, files: walk(real, skipped) };
  }
  if (rst.isFile()) {
    try {
      fs.accessSync(real, fs.constants.R_OK);
    } catch {
      return { error: "scan root file cannot be read" };
    }
    const parent = path.dirname(real);
    return { kind: "file", rootReal: parent, files: [{ full: real, rel: path.basename(real), size: rst.size }] };
  }
  return { error: "path is not a regular file or directory" };
}

function readText(file, skipped) {
  if (file.size > MAX_FILE_BYTES) {
    skipped.push({ path: file.rel, reason: "file larger than " + MAX_FILE_BYTES + " bytes" });
    return null;
  }
  let fd;
  try {
    fd = fs.openSync(file.full, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      skipped.push({ path: file.rel, reason: "not a regular file" });
      return null;
    }
    const buf = Buffer.alloc(Math.min(st.size, MAX_FILE_BYTES + 1));
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    const data = buf.subarray(0, n);
    if (data.length > MAX_FILE_BYTES) {
      skipped.push({ path: file.rel, reason: "file larger than " + MAX_FILE_BYTES + " bytes" });
      return null;
    }
    if (looksBinary(data)) {
      skipped.push({ path: file.rel, reason: "binary file" });
      return null;
    }
    let text = data.toString("utf8");
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    return text;
  } catch {
    skipped.push({ path: file.rel, reason: "unreadable" });
    return null;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function str(value) {
  return typeof value === "string" ? value : "";
}

function nestingTooDeep(text) {
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inStr) {
      if (esc) esc = false;
      else if (c === 92) esc = true;
      else if (c === 34) inStr = false;
      continue;
    }
    if (c === 34) inStr = true;
    else if (c === 123 || c === 91) {
      depth++;
      if (depth > MAX_NESTING) return true;
    } else if (c === 125 || c === 93) {
      if (depth > 0) depth--;
    }
  }
  return false;
}

function timestampOk(value) {
  if (typeof value !== "string" || value.length < 10 || value.length > 40) return false;
  if (value.indexOf("T") < 0) return false;
  const ms = Date.parse(value);
  return Number.isFinite(ms);
}

function isLowerHex(value, len) {
  if (typeof value !== "string" || value.length !== len) return false;
  for (let i = 0; i < len; i++) {
    const c = value.charCodeAt(i);
    const hex = (c >= 48 && c <= 57) || (c >= 97 && c <= 102);
    if (!hex) return false;
  }
  return true;
}

// Beacon writes content.hash as 64 lowercase hex digits (hex.EncodeToString).
// Lens examples also use the sha256: prefix plus those 64 digits.
// Metadata-only keyed mode writes hmac: plus 64 lowercase hex digits.
// Short placeholders such as sha256:eee are not a digest.
function contentHashKind(value) {
  if (typeof value !== "string" || value === "") return null;
  if (isLowerHex(value, 64)) return "sha256";
  if (value.startsWith("sha256:") && isLowerHex(value.slice(7), 64)) return "sha256-prefixed";
  if (value.startsWith("hmac:") && isLowerHex(value.slice(5), 64)) return "hmac";
  return null;
}

function toNullProto(value, depth) {
  if (depth > MAX_NESTING || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    const out = [];
    for (let i = 0; i < value.length; i++) out.push(toNullProto(value[i], depth + 1));
    return out;
  }
  const out = Object.create(null);
  for (const key of Object.keys(value)) {
    Object.defineProperty(out, key, {
      value: toNullProto(value[key], depth + 1),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function isTokenChar(c) {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 45;
}

function hasPrefixedToken(text, prefix, minLen) {
  let from = 0;
  while (from < text.length) {
    const at = text.indexOf(prefix, from);
    if (at < 0) return false;
    let end = at + prefix.length;
    while (end < text.length && isTokenChar(text.charCodeAt(end))) end++;
    if (end - at >= minLen) return true;
    from = at + prefix.length;
  }
  return false;
}

function hasAwsKey(text) {
  let from = 0;
  while (from < text.length) {
    const at = text.indexOf("AKIA", from);
    if (at < 0) return false;
    if (at + 20 <= text.length) {
      let ok = true;
      for (let i = at + 4; i < at + 20; i++) {
        const c = text.charCodeAt(i);
        const good = (c >= 48 && c <= 57) || (c >= 65 && c <= 90);
        if (!good) { ok = false; break; }
      }
      if (ok) return true;
    }
    from = at + 4;
  }
  return false;
}

function secretShaped(text) {
  if (typeof text !== "string" || text.length < 8) return false;
  if (text.includes("[REDACTED]")) {
    // Still scan the rest. A redaction marker does not clear a second secret on the same string.
  }
  if (text.includes("-----BEGIN ") && text.includes("PRIVATE KEY-----")) return true;
  if (hasAwsKey(text)) return true;
  if (hasPrefixedToken(text, "ghp_", 24)) return true;
  if (hasPrefixedToken(text, "gho_", 24)) return true;
  if (hasPrefixedToken(text, "github_pat_", 30)) return true;
  if (hasPrefixedToken(text, "sk-", 24)) return true;
  if (hasPrefixedToken(text, "xoxb-", 20)) return true;
  if (hasPrefixedToken(text, "xoxp-", 20)) return true;
  return false;
}

function walkStrings(value, visit, depth) {
  if (depth > MAX_NESTING || value === null || value === undefined) return;
  if (typeof value === "string") {
    visit(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) walkStrings(item, visit, depth + 1);
    return;
  }
  if (typeof value === "object") {
    for (const key of Object.keys(value)) {
      visit(key);
      walkStrings(value[key], visit, depth + 1);
    }
  }
}

function contentTexts(event) {
  const out = [];
  if (isPlainObject(event.prompt) && typeof event.prompt.text === "string") out.push(event.prompt.text);
  const gen = event.gen_ai;
  if (isPlainObject(gen)) {
    for (const side of ["input", "output"]) {
      const block = gen[side];
      if (!isPlainObject(block)) continue;
      const messages = block.messages;
      if (!Array.isArray(messages)) continue;
      for (const msg of messages) {
        if (!isPlainObject(msg)) continue;
        if (typeof msg.content === "string") out.push(msg.content);
        if (Array.isArray(msg.parts)) {
          for (const part of msg.parts) {
            if (isPlainObject(part) && typeof part.content === "string") out.push(part.content);
            if (isPlainObject(part) && typeof part.text === "string") out.push(part.text);
          }
        }
      }
    }
  }
  if (isPlainObject(event.file) && typeof event.file.diff === "string") out.push(event.file.diff);
  return out;
}

function checkEvent(event, file, line, col, ids) {
  if (!isPlainObject(event)) {
    col.add("ABG002", file, line, "This item is not a JSON object, so it is not a Beacon event.");
    return;
  }
  const missing = [];
  if (event.vendor !== "beacon") missing.push("vendor must be beacon");
  if (event.product !== "endpoint-agent") missing.push("product must be endpoint-agent");
  if (str(event.schema_version).trim() === "") missing.push("schema_version is required");
  const info = isPlainObject(event.event) ? event.event : null;
  if (!info || str(info.kind).trim() === "" || str(info.action).trim() === "") missing.push("event.kind and event.action are required");
  if (str(event.severity).trim() === "") missing.push("severity is required");
  const endpoint = isPlainObject(event.endpoint) ? event.endpoint : null;
  if (!endpoint || str(endpoint.os).trim() === "") missing.push("endpoint.os is required");
  const harness = isPlainObject(event.harness) ? event.harness : null;
  if (!harness || str(harness.name).trim() === "") missing.push("harness.name is required");
  if (missing.length) {
    col.add("ABG002", file, line, "Required Beacon fields failed: " + missing.join("; ") + ".");
  }

  if (str(event.schema_version).trim() !== "" && event.schema_version !== "1.0") {
    col.add("ABG003", file, line, "schema_version is " + JSON.stringify(String(event.schema_version)).slice(0, 40) + ", and Beacon writes 1.0. Event.Validate only requires the field to be non-empty.");
  }

  if (!timestampOk(event.timestamp)) {
    col.add("ABG004", file, line, "timestamp is missing or is not a readable time. Beacon Event.Validate does not require timestamp.");
  }

  if (typeof event.origin === "string" && event.origin !== "" && !ORIGINS.has(event.origin)) {
    col.add("ABG010", file, line, "origin is outside local, cloud, or ci.");
  }
  if (typeof event.severity === "string" && event.severity !== "" && !SEVERITIES.has(event.severity)) {
    col.add("ABG010", file, line, "severity is outside info, low, medium, high, or critical.");
  }
  if (info && typeof info.kind === "string" && info.kind !== "" && !KINDS.has(info.kind)) {
    col.add("ABG010", file, line, "event.kind is outside agent_runtime or beacon_system.");
  }
  if (info && typeof info.fidelity === "string" && info.fidelity !== "" && !FIDELITIES.has(info.fidelity)) {
    col.add("ABG010", file, line, "event.fidelity is outside observed or inferred.");
  }
  if (harness && typeof harness.collection_method === "string" && harness.collection_method !== "" && !COLLECTION_METHODS.has(harness.collection_method)) {
    col.add("ABG010", file, line, "harness.collection_method is outside hook, plugin, otlp, poll, gateway, or proxy.");
  }

  const content = isPlainObject(event.content) ? event.content : null;
  if (content) {
    if (typeof content.retention === "string" && content.retention !== "" && !RETENTIONS.has(content.retention)) {
      col.add("ABG010", file, line, "content.retention is outside metadata, redacted, or full.");
    }
    if (content.retention === "metadata" && content.included === true) {
      col.add("ABG006", file, line, "content.retention is metadata, but content.included is true.");
    }
    if (content.retention === "full" && content.included === false) {
      col.add("ABG006", file, line, "content.retention is full, but content.included is false.");
    }
    const hashKind = typeof content.hash === "string" && content.hash !== "" ? contentHashKind(content.hash) : null;
    if (typeof content.hash === "string" && content.hash !== "" && hashKind === null) {
      col.add("ABG009", file, line, "content.hash is present but is not a Beacon digest. Accepted forms are 64 lowercase hex digits, sha256: plus 64 lowercase hex digits, or hmac: plus 64 lowercase hex digits.");
    }
    if ((hashKind === "sha256" || hashKind === "sha256-prefixed") && content.truncated !== true && content.included === true) {
      const texts = contentTexts(event);
      if (texts.length === 1) {
        const digest = crypto.createHash("sha256").update(texts[0], "utf8").digest("hex");
        const stored = hashKind === "sha256-prefixed" ? content.hash.slice(7) : content.hash;
        if (digest !== stored) {
          col.add("ABG011", file, line, "The one stored content field does not match content.hash. Beacon hashes the redacted text before truncation, so this check runs only when the marker is not truncated and exactly one content field is stored.");
        }
      }
    }
  }

  const kind = info ? str(info.kind) : "";
  if (kind === "agent_runtime") {
    if (!harness || str(harness.collection_method).trim() === "") {
      col.add("ABG007", file, line, "harness.collection_method is missing. Beacon leaves this provenance marker optional.");
    }
    if (!info || str(info.fidelity).trim() === "") {
      col.add("ABG007", file, line, "event.fidelity is missing. Beacon leaves this provenance marker optional, so a reader cannot tell an observed action from an inferred one.");
    }
  }

  if (info && typeof info.id === "string" && info.id !== "") {
    const prev = ids.get(info.id);
    if (prev !== undefined) {
      col.add("ABG008", file, line, "event.id " + JSON.stringify(info.id).slice(0, 80) + " was already seen at line " + prev + ".");
    } else {
      ids.set(info.id, line);
    }
  }

  let secret = false;
  walkStrings(event, (text) => {
    if (!secret && secretShaped(text)) secret = true;
  }, 0);
  if (secret) {
    col.add("ABG005", file, line, "A secret shaped value is present in this event. The value is not shown. Beacon redacts on write, and its optional share scan is a second net only before an upload.");
  }
}

const MAX_WRAPPER_DEPTH = 4;

function collectEvents(value, out, depth, file, line, col, state) {
  if (depth > MAX_WRAPPER_DEPTH) {
    col.add("ABG090", file, line, "Arrays or events wrappers nest deeper than " + MAX_WRAPPER_DEPTH + " levels, so the events inside were not checked.");
    state.unchecked = true;
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectEvents(item, out, depth + 1, file, line, col, state);
    return;
  }
  if (isPlainObject(value) && Array.isArray(value.events) && value.vendor === undefined) {
    for (const item of value.events) collectEvents(item, out, depth + 1, file, line, col, state);
    return;
  }
  out.push(value);
}


// ABG-04: JSON.parse keeps only the last of two duplicate object keys, so an
// earlier secret or a bad field can be shadowed. This walks the raw text once,
// compares decoded keys (so "\u0070rompt" equals "prompt"), and reports a duplicate.
function hasDuplicateKeys(text) {
  const stack = [];
  let expectKey = false;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) { i++; continue; }
    if (c === 123) {
      stack.push(new Set());
      expectKey = true;
      i++;
      continue;
    }
    if (c === 91) {
      stack.push(null);
      expectKey = false;
      i++;
      continue;
    }
    if (c === 125 || c === 93) {
      stack.pop();
      expectKey = false;
      i++;
      continue;
    }
    if (c === 44) {
      const top = stack.length ? stack[stack.length - 1] : null;
      expectKey = top instanceof Set;
      i++;
      continue;
    }
    if (c === 58) {
      expectKey = false;
      i++;
      continue;
    }
    if (c === 34) {
      let j = i + 1;
      let key = "";
      let closed = false;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (d === 92) {
          const e = text.charCodeAt(j + 1);
          if (e === 117) {
            const hex = text.slice(j + 2, j + 6);
            const code = /^[0-9a-fA-F]{4}$/.test(hex) ? parseInt(hex, 16) : NaN;
            if (Number.isNaN(code)) { key += "u"; j += 2; continue; }
            key += String.fromCharCode(code);
            j += 6;
            continue;
          }
          if (e === 110) key += "\n";
          else if (e === 116) key += "\t";
          else if (e === 114) key += "\r";
          else if (e === 98) key += "\b";
          else if (e === 102) key += "\f";
          else key += text[j + 1] === undefined ? "" : text[j + 1];
          j += 2;
          continue;
        }
        if (d === 34) { closed = true; break; }
        key += text[j];
        j++;
      }
      if (!closed) return false;
      const top = stack.length ? stack[stack.length - 1] : null;
      if (expectKey && top instanceof Set) {
        if (top.has(key)) return true;
        top.add(key);
      }
      expectKey = false;
      i = j + 1;
      continue;
    }
    // number, true, false, null, or anything else
    i++;
  }
  return false;
}

function scanDocument(text, file, col, state) {
  const trimmed = text.trim();
  if (trimmed === "") return 0;
  const ids = new Map();
  const ext = path.extname(file).toLowerCase();
  const asDocument = trimmed[0] === "[" || ext === ".json";

  if (asDocument) {
    if (nestingTooDeep(text)) {
      col.add("ABG090", file, 1, "This JSON nests deeper than " + MAX_NESTING + " levels, so it was not parsed.");
      state.unchecked = true;
      return 0;
    }
    if (hasDuplicateKeys(text)) {
      col.add("ABG090", file, 1, "This JSON repeats an object key, so an earlier value is hidden from the parsed view and was not checked.", "error");
    }
    try {
      const value = toNullProto(JSON.parse(text), 0);
      const events = [];
      collectEvents(value, events, 0, file, 1, col, state);
      let n = 0;
      for (let i = 0; i < events.length; i++) {
        checkEvent(events[i], file, i + 1, col, ids);
        n++;
      }
      return n;
    } catch {
      if (trimmed[0] === "[" || ext === ".json") {
        col.add("ABG001", file, 1, "This file is not valid JSON.");
        return 0;
      }
    }
  }

  let count = 0;
  let lineNo = 1;
  let start = 0;
  for (let i = 0; i <= text.length; i++) {
    if (i !== text.length && text.charCodeAt(i) !== 10) continue;
    let line = text.slice(start, i);
    if (line.endsWith("\r")) line = line.slice(0, -1);
    start = i + 1;
    const raw = line.trim();
    const current = lineNo;
    lineNo++;
    if (raw === "") continue;
    if (nestingTooDeep(raw)) {
      col.add("ABG090", file, current, "This line nests deeper than " + MAX_NESTING + " levels, so it was not parsed.");
      state.unchecked = true;
      continue;
    }
    if (hasDuplicateKeys(raw)) {
      col.add("ABG090", file, current, "This line repeats an object key, so an earlier value is hidden from the parsed view and was not checked.", "error");
    }
    let value;
    try {
      value = toNullProto(JSON.parse(raw), 0);
    } catch {
      col.add("ABG001", file, current, "This line is not valid JSON.");
      continue;
    }
    const events = [];
    collectEvents(value, events, 0, file, current, col, state);
    for (const event of events) {
      checkEvent(event, file, current, col, ids);
      count++;
    }
  }
  return count;
}

function shouldScan(rel, explicitFile) {
  if (explicitFile) return true;
  const ext = path.extname(rel).toLowerCase();
  return SCAN_EXT.has(ext);
}

export function scanPath(target, options = {}) {
  if (options === null || typeof options !== "object") options = {};
  const t0 = nowMs();
  const failOn = typeof options.failOn === "string" && Object.hasOwn(SEV_RANK, options.failOn) ? options.failOn : "warning";
  const skipped = [];
  const col = new Collector();
  const state = { unchecked: false };
  const root = readRoot(target, skipped);
  if (root.error) {
    return finish({
      tool: "beacon-telemetry-gate",
      version: VERSION,
      target: String(target),
      error: root.error,
      findings: [],
      skipped: [],
      summary: { files_scanned: 0, events_checked: 0, error: 0, warning: 0, info: 0 },
      droppedCounts: { error: 0, warning: 0, info: 0 },
      findings_truncated: false,
      complete: false,
      fail_on: failOn,
      failing_findings: 0,
      exit_code: 2,
      elapsed_ms: nowMs() - t0,
    });
  }

  let scanned = 0;
  let eventsChecked = 0;
  for (const file of root.files) {
    if (!shouldScan(file.rel, root.kind === "file")) {
      skipped.push({ path: file.rel, reason: "not a .json, .jsonl, or .ndjson file" });
      continue;
    }
    const text = readText(file, skipped);
    if (text === null) continue;
    scanned++;
    eventsChecked += scanDocument(text, file.rel, col, state);
  }
  for (const s of skipped) col.add("ABG091", s.path, 1, "Skipped: " + s.reason + ".");

  const incomplete = state.unchecked || col.truncated || skipped.some((s) => /^(?:directory depth over|file count limit|unreadable|file larger than|binary file|not a regular file|symlink)/.test(s.reason));
  const summary = {
    files_scanned: scanned,
    events_checked: eventsChecked,
    error: 0,
    warning: 0,
    info: 0,
    skipped_directories: skipped.filter((s) => s.reason.startsWith("skipped directory ")).length,
    skipped_non_telemetry_files: skipped.filter((s) => s.reason === "not a .json, .jsonl, or .ndjson file").length,
  };
  for (const f of col.findings) summary[f.severity]++;
  for (const sev of ["error", "warning", "info"]) summary[sev] += col.droppedCounts[sev];
  const threshold = SEV_RANK[failOn];
  let failing = 0;
  for (const f of col.findings) if (SEV_RANK[f.severity] >= threshold) failing++;
  for (const sev of ["error", "warning", "info"]) if (SEV_RANK[sev] >= threshold) failing += col.droppedCounts[sev];

  col.findings.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : a.line - b.line || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)));

  const exit_code = failing > 0 ? 1 : incomplete ? 2 : 0;
  return finish({
    tool: "beacon-telemetry-gate",
    version: VERSION,
    target: String(target),
    findings: col.findings,
    skipped,
    summary,
    droppedCounts: col.droppedCounts,
    findings_truncated: col.truncated,
    complete: !incomplete,
    fail_on: failOn,
    failing_findings: failing,
    exit_code,
    elapsed_ms: nowMs() - t0,
  });
}

function verdictFor(exitCode) {
  if (exitCode === 1) return "FAIL";
  if (exitCode === 2) return "INCOMPLETE";
  return "PASS";
}

function finish(report) {
  report.verdict = verdictFor(report.exit_code);
  return report;
}

export function clean(value) {
  return String(value).replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]/g, (c) => "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"));
}

export function formatHuman(report) {
  const lines = [];
  lines.push("beacon-telemetry-gate " + report.version);
  if (report.error) {
    lines.push("error: " + clean(report.error));
    lines.push("SUMMARY verdict=" + report.verdict + " exit=" + report.exit_code);
    lines.push("elapsed: " + report.elapsed_ms + " ms");
    return lines.join("\n") + "\n";
  }
  lines.push("target: " + clean(report.target));
  if (report.complete === false) lines.push("complete: false");
  if (report.findings.length === 0) lines.push("No findings.");
  for (const f of report.findings) {
    lines.push(clean(f.severity.toUpperCase() + " " + f.id + " " + f.path + ":" + f.line + " " + f.title + ". " + f.message));
  }
  const s = report.summary;
  lines.push("files scanned: " + s.files_scanned + ", events checked: " + s.events_checked + ", errors: " + s.error + ", warnings: " + s.warning + ", notes: " + s.info + ", fail on: " + report.fail_on);
  lines.push("SUMMARY verdict=" + report.verdict + " exit=" + report.exit_code);
  lines.push("elapsed: " + report.elapsed_ms + " ms");
  return lines.join("\n") + "\n";
}

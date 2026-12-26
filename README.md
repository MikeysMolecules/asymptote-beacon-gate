# beacon-telemetry-gate

Beacon writes agent activity as JSONL, and a saved log can miss a required field, drop a timestamp, keep a content marker that does not match the text, or still hold a secret shaped value. You or your AI coding bot can run this checker on a local file or folder, and it reports those problems without contacting any server.

## Give This to Your AI Coding Bot

```
Run beacon-telemetry-gate on this Beacon telemetry file or folder. Read the report. Do not change files unless I ask. Tell me each finding, whether it is an error, a warning, or a note, and the exit code.
```

## What it checks

This is a small MIT command line tool and a library with no package dependencies. It reads local JSON, JSONL, and NDJSON only.

* Required Beacon event fields from Event.Validate: vendor beacon, product endpoint-agent, schema_version, event.kind, event.action, severity, endpoint.os, and harness.name.
* A missing or unreadable timestamp. Beacon Event.Validate does not require timestamp, and CI validate does not either.
* schema_version that is present but is not 1.0.
* Secret shaped values left in an event, such as a private key block, an AWS access key id, a GitHub token, or an sk- token. The value is not printed. Beacon redacts on write, and its optional share scan is a second net only before an upload.
* content.retention that disagrees with content.included.
* content.hash that is not a Beacon digest. Accepted forms are 64 lowercase hex digits, sha256: plus 64 lowercase hex digits, and hmac: plus 64 lowercase hex digits.
* A stored content field that does not match content.hash, only when the marker is not truncated, content is included, the hash is a plain SHA-256, and exactly one content field is stored.
* Duplicate event.id values.
* Missing harness.collection_method or event.fidelity on an agent_runtime event. Those provenance markers are optional in Beacon, so they are notes.

## Run it

```
node bin/beacon-telemetry-gate.mjs /path/to/runtime.jsonl
node bin/beacon-telemetry-gate.mjs /path/to/folder --json
node bin/beacon-telemetry-gate.mjs /path/to/runtime.jsonl --fail-on info
```

Exit code 0 means no warning or error at the chosen level, and the scan was complete. Exit code 1 means findings at or above the fail level. Exit code 2 means the path or the options could not be used, or the scan was incomplete. An incomplete scan includes a file skipped because it is larger than 2000000 bytes, a binary file with a NUL byte, an unreadable file or folder, a symlink, a FIFO or other non regular file, a depth or file count cap, or findings truncated at 5000. Notes do not fail the default run. The report prints elapsed runtime in milliseconds.

The checker does not follow symlinks and does not print secret values.

When you scan a folder, these directory names are skipped and listed as ABG091 notes: .git, node_modules, _work, .venv, venv, __pycache__, .hg, and .svn. Files in a folder whose extension is not .json, .jsonl, or .ndjson are also listed as ABG091 notes. Those notes do not mark the scan incomplete. The summary counts them as skipped_directories and skipped_non_telemetry_files. A file named directly on the command line is still read even if its extension is different.

A JSON document, or a JSONL line, that nests deeper than 200 levels is not parsed. Arrays or events wrappers nested deeper than 4 levels are not unwrapped. In both cases the report adds ABG090 and marks the scan incomplete, so the exit code is 2 when no finding reaches the fail level. A repeated object key is reported as an ABG090 error, because JSON keeps only the last copy and an earlier secret or field would otherwise be hidden.

## License

MIT. See LICENSE.

// TCP reachability probe for the PostgreSQL flexible server, run from inside the
// VNet as a Container Apps job built on the migrator image.
//
// The migrator image is the core repository's apps/cna-web/Dockerfile `migrator`
// stage: node:<version>-alpine, the only added apk package is libc6-compat, and it
// runs `prisma migrate deploy` (prisma/migrate.sh). It carries Node and busybox and
// no other interpreter, so this probe is JavaScript on Node's own `node:net` and
// adds nothing to the image. Workflow 210 base64-encodes this file into the job's
// environment and pipes it into `node` on stdin, exactly as it pipes
// probe_foundry_path.py into the api image's python3.
//
// Prints exactly one verdict line and always exits 0 — the probe is informational
// and the migration job itself is the gate:
//   DB_REACHABLE                  the TCP connection was established
//   DB_UNREACHABLE <code>         the stack reported the endpoint cannot be reached
//   DB_PROBE_INDETERMINATE <why>  the probe could not decide; this is NOT a claim
//                                 that the database is unreachable
const net = require("node:net");

const host = process.env.CNA_DB_PROBE_HOST || "";
const port = Number(process.env.CNA_DB_PROBE_PORT);
const timeoutMs = Number(process.env.CNA_DB_PROBE_TIMEOUT_MS);

// Socket error codes that are evidence the endpoint really is not reachable from
// this replica. Anything else (a permission error, a file-descriptor exhaustion, a
// bug in this script) says nothing about the database, so it reports indeterminate
// rather than asserting a failure someone is about to debug.
const UNREACHABLE_CODES = new Set([
  "ECONNREFUSED",
  "ECONNRESET",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ETIMEDOUT",
]);

let reported = false;
function verdict(line) {
  if (reported) return;
  reported = true;
  console.log(line);
}

if (!host || !Number.isFinite(port) || port <= 0 || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
  verdict("DB_PROBE_INDETERMINATE missing-or-invalid-probe-inputs");
  process.exit(0);
}

const socket = net.connect({ host, port, timeout: timeoutMs });
socket.on("connect", () => {
  verdict("DB_REACHABLE");
  socket.destroy();
});
socket.on("timeout", () => {
  verdict("DB_UNREACHABLE ETIMEDOUT");
  socket.destroy();
});
socket.on("error", (error) => {
  const code = String((error && error.code) || "UNKNOWN");
  verdict((UNREACHABLE_CODES.has(code) ? "DB_UNREACHABLE " : "DB_PROBE_INDETERMINATE ") + code);
  socket.destroy();
});
socket.on("close", () => {
  verdict("DB_PROBE_INDETERMINATE closed-without-verdict");
});

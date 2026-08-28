#!/usr/bin/env node
// Collect Grok usage into one display-ready JSON record for omarchy.agents.
//
// JavaScript port of the Python collector that shipped with
// calmasacow/omarchy-grok-usage. Same record contract, same security rules:
//
//   - Local stats come from $GROK_HOME/sessions (default ~/.grok/sessions),
//     billed tokens on updates.jsonl turn_completed rows.
//   - Limits and plan come from the same CLI-proxy billing/settings endpoints
//     Grok uses for /usage, on https://cli-chat-proxy.grok.com only.
//   - Every file read is O_NOFOLLOW + O_NONBLOCK, regular files only, with a
//     size cap, so a planted symlink / FIFO / huge file never lands here.
//   - Writes go through an exclusive temp file, fsync, then rename.
//   - Authenticated requests refuse cross-origin redirects so the Grok token
//     is never forwarded off the billing host.
//
// No npm dependencies: Node built-ins only. Run under `node` from QML, or
// directly for debugging (./scripts/omarchy-agent-usage-grok.js).
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const https = require("https");
const crypto = require("crypto");

const AGENT_ID = "grok";
const AGENT_NAME = "Grok";
const AUTH_HELP = "Run `grok login` to restore subscription usage.";
const BILLING_HOST = "cli-chat-proxy.grok.com";
const BILLING_URL = "https://cli-chat-proxy.grok.com/v1/billing?format=credits";
const SETTINGS_URL = "https://cli-chat-proxy.grok.com/v1/settings";
const TOKEN_AUTH = "xai-grok-cli";
const PROBE_MIN_INTERVAL_SECONDS = 15;
const SCAN_REUSE_SECONDS = 20;
const LIMITS_ONLY_REUSE_SECONDS = 900;
const MAX_AUTH_BYTES = 64 * 1024;
const MAX_VERSION_BYTES = 8 * 1024;
const MAX_CACHE_BYTES = 256 * 1024;
const MAX_USAGE_RECORD_BYTES = 256 * 1024;
const MAX_SNAPSHOT_BYTES = 256 * 1024;
const MAX_DEFAULT_AGENT_BYTES = 256;
const MAX_REMOTE_BYTES = 1024 * 1024;
const MAX_STDOUT_BYTES = 1024 * 1024;
const MAX_SESSION_FILES = 400;
const MAX_JSONL_BYTES = 4 * 1024 * 1024;
const MAX_SUMMARY_BYTES = 64 * 1024;
const MAX_USAGE_FILES = 16;
const MAX_SNAPSHOT_FILES = 32;
const AGENT_ID_MAX_LEN = 64;
const MAX_REDIRECTS = 5;
const CREDENTIAL_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "x-xai-token-auth",
  "x-userid",
]);

// ------------------------------------------------------------------ URLs

function originOf(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  const scheme = (u.protocol || "").replace(/:$/, "").toLowerCase();
  const host = (u.hostname || "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") return null;
  if (!host) return null;
  let port = u.port ? Number(u.port) : scheme === "https" ? 443 : 80;
  if (!Number.isInteger(port)) return null;
  return { scheme, host, port };
}

function sameOrigin(current, next) {
  const left = originOf(current);
  const right = originOf(next);
  return (
    left !== null &&
    right !== null &&
    left.scheme === right.scheme &&
    left.host === right.host &&
    left.port === right.port
  );
}

function allowedRequestUrl(url) {
  const origin = originOf(url);
  return origin !== null && origin.scheme === "https" && origin.host === BILLING_HOST && origin.port === 443;
}

// ------------------------------------------------------------------ paths

function expandUser(p) {
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return os.homedir() + p.slice(1);
  return p;
}

function expandVars(p) {
  return String(p).replace(/\$(\w+|\{[^}]*\})/g, function (match, name) {
    const key = name.replace(/[{}]/g, "");
    return process.env[key] !== undefined ? process.env[key] : match;
  });
}

function grokHome() {
  const raw = process.env.GROK_HOME;
  if (raw) return expandVars(expandUser(raw));
  return os.homedir() + "/.grok";
}

function cacheRoot() {
  const base = process.env.XDG_CACHE_HOME || os.homedir() + "/.cache";
  const root = path.join(base, "omarchy", "agent-usage");
  fs.mkdirSync(root, { recursive: true });
  return root;
}

function usageDir() {
  const base = process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state");
  const dir = path.join(base, "omarchy", "agents", "usage");
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

// -------------------------------------------------------------- validation

function isSafeAgentId(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= AGENT_ID_MAX_LEN &&
    /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(value)
  );
}

// ------------------------------------------------------------- file trust
//
// Reads are O_NOFOLLOW + O_NONBLOCK, then fstat-verified as regular files and
// capped to `maxBytes`. A symlink, FIFO, device node, or oversized file throws
// instead of being followed / read / blocking.

function readFlags() {
  let flags = fs.constants.O_RDONLY;
  if (fs.constants.O_NOFOLLOW) flags |= fs.constants.O_NOFOLLOW;
  if (fs.constants.O_NONBLOCK) flags |= fs.constants.O_NONBLOCK;
  return flags;
}

function readFd(fd, maxBytes) {
  const chunks = [];
  let remaining = maxBytes + 1;
  while (remaining > 0) {
    const chunk = Buffer.alloc(Math.min(65536, remaining));
    const n = fs.readSync(fd, chunk, 0, chunk.length, null);
    if (n <= 0) break;
    chunks.push(chunk.subarray(0, n));
    remaining -= n;
  }
  const total = chunks.reduce(function (sum, c) { return sum + c.length; }, 0);
  if (total > maxBytes) return null;
  return Buffer.concat(chunks, total);
}

function openRegular(filePath, maxBytes) {
  const fd = fs.openSync(filePath, readFlags());
  try {
    const info = fs.fstatSync(fd);
    if (!info.isFile()) throw new Error("not a regular file");
    const data = readFd(fd, maxBytes);
    if (data === null) throw new Error("file too large");
    return data;
  } finally {
    fs.closeSync(fd);
  }
}

function readJsonObject(filePath, maxBytes) {
  try {
    const data = JSON.parse(openRegular(filePath, maxBytes).toString("utf8"));
    return data && typeof data === "object" && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}

function randomHex(bytes) {
  return crypto.randomBytes(bytes).toString("hex");
}

function writeJson(filePath, payload, mode) {
  if (mode === undefined) mode = 0o644;
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const raw = JSON.stringify(payload) + "\n";
  const tmp = path.join(
    path.dirname(filePath),
    "." + path.basename(filePath) + "." + randomHex(12) + ".tmp"
  );
  let flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL;
  if (fs.constants.O_NOFOLLOW) flags |= fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(tmp, flags, mode);
  try {
    fs.writeFileSync(fd, raw, "utf8");
    fs.fsyncSync(fd);
  } catch (err) {
    fs.closeSync(fd);
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
  fs.closeSync(fd);
  try {
    fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
}

function readFreshJson(filePath, maxAgeSeconds) {
  if (!(maxAgeSeconds > 0)) return null;
  let fd;
  try {
    fd = fs.openSync(filePath, readFlags());
  } catch {
    return null;
  }
  try {
    const info = fs.fstatSync(fd);
    if (!info.isFile()) return null;
    if (Date.now() / 1000 - info.mtimeMs / 1000 > maxAgeSeconds) return null;
    const data = readFd(fd, MAX_CACHE_BYTES);
    if (data === null) return null;
    const parsed = JSON.parse(data.toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

// ------------------------------------------------------------- output

function emitJson(payload, maxBytes) {
  if (maxBytes === undefined) maxBytes = MAX_STDOUT_BYTES;
  let raw;
  try {
    raw = JSON.stringify(payload);
  } catch {
    raw = '{"ok":false,"error":"serialization failed"}';
  }
  const buf = Buffer.from(raw + "\n", "utf8");
  if (buf.length > maxBytes) {
    process.stdout.write('{"ok":false,"error":"helper response too large"}\n');
    return 1;
  }
  process.stdout.write(raw + "\n");
  return 0;
}

// --------------------------------------------------------------- network

// Node's core https module never follows redirects, so every hop is checked
// here: same origin as the current URL and still the billing host over https.
function httpGet(url, headers, timeout) {
  return new Promise(function (resolve, reject) {
    let req;
    try {
      req = https.get(url, { headers: headers }, function (res) {
        const chunks = [];
        let size = 0;
        res.on("data", function (chunk) {
          if (size <= MAX_REMOTE_BYTES + 1) {
            const take = Math.min(chunk.length, MAX_REMOTE_BYTES + 1 - size);
            if (take > 0) chunks.push(chunk.subarray(0, take));
          }
          size += chunk.length;
        });
        res.on("end", function () {
          resolve({
            statusCode: res.statusCode,
            location: String(res.headers.location || ""),
            body: Buffer.concat(chunks),
            total: size,
          });
        });
        res.on("error", reject);
      });
    } catch (err) {
      reject(err);
      return;
    }
    req.setTimeout(timeout * 1000, function () { req.destroy(new Error("request timed out")); });
    req.on("error", reject);
  });
}

// Resolve a 3xx Location against the current URL, refusing anything that
// would leave the billing origin (scheme, host, or port change) or drop off
// https. Returning null means the hop is not a redirect.
function resolveRedirect(current, location) {
  let next;
  try {
    next = new URL(location, current).toString();
  } catch {
    throw new Error("bad redirect location");
  }
  if (!sameOrigin(current, next) || !allowedRequestUrl(next)) {
    const err = new Error("cross-origin redirect refused");
    err.statusCode = 302;
    throw err;
  }
  return next;
}

async function fetchJson(url, headers, timeout) {
  if (!allowedRequestUrl(url)) throw new Error("refusing unexpected billing host");
  let current = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const res = await httpGet(current, headers, timeout);
    if (res.statusCode >= 300 && res.statusCode < 400 && res.location) {
      current = resolveRedirect(current, res.location);
      continue;
    }
    if (res.statusCode >= 400) {
      const err = new Error("HTTP " + res.statusCode);
      err.statusCode = res.statusCode;
      throw err;
    }
    if (res.total > MAX_REMOTE_BYTES) throw new Error("response too large");
    let payload;
    try {
      payload = JSON.parse(res.body.toString("utf8"));
    } catch {
      throw new Error("invalid JSON body");
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new Error("invalid JSON object");
    return payload;
  }
  throw new Error("too many redirects");
}

// ------------------------------------------------------------ session scan

function clientVersion() {
  const data = readJsonObject(path.join(grokHome(), "version.json"), MAX_VERSION_BYTES);
  if (data) {
    const value = String(data.version || "").trim();
    if (value) return value;
  }
  return process.env.GROK_CLIENT_VERSION || "1.0.5";
}

function dateString(d) {
  return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
}

function localDateString() {
  return dateString(new Date());
}

function recentDateStrings() {
  const today = new Date();
  const out = [];
  for (let offset = 6; offset >= 0; offset--) {
    out.push(dateString(new Date(today.getFullYear(), today.getMonth(), today.getDate() - offset)));
  }
  return out;
}

// ISO timestamps may be naive (UTC) or offset; both land in local time for
// day bucketing, matching the Python `fromisoformat(...).astimezone().date()`.
function parseIso(value) {
  const raw = String(value === null || value === undefined ? "" : value).trim();
  if (!raw) return null;
  let s = raw.replace(/Z$/, "+00:00");
  if (!/[+-]\d{2}:?\d{2}$/.test(s)) s += "+00:00";
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : new Date(t);
}

function localDateFromTimestamp(value) {
  if (value === null || value === undefined) return localDateString();
  if (typeof value === "number") {
    try {
      const ms = value > 10000000000 ? value : value * 1000;
      return dateString(new Date(ms));
    } catch {
      return localDateString();
    }
  }
  const raw = String(value).trim();
  if (!raw) return localDateString();
  const parsed = parseIso(raw);
  return parsed ? dateString(parsed) : localDateString();
}

function number(value) {
  try {
    const n = parseFloat(value || 0);
    return Number.isNaN(n) ? 0 : Math.round(n);
  } catch {
    return 0;
  }
}

function emptyBucket() {
  return {
    inputTokens: 0,
    outputTokens: 0,
    cacheReadInputTokens: 0,
    cacheCreationInputTokens: 0,
  };
}

function emptyStats() {
  const recentDates = recentDateStrings();
  return {
    todayPrompts: 0,
    todaySessions: 0,
    todayTotalTokens: 0,
    todayTokensByModel: {},
    recentDays: recentDates.map(function (day) { return { date: day, messageCount: 0 }; }),
    totalPrompts: 0,
    totalSessions: 0,
    activeDays: 0,
    activeDates: [],
    modelUsage: {},
  };
}

function sessionIsSubagent(sessionDir) {
  for (const name of ["summary.json", "prompt_context.json"]) {
    const data = readJsonObject(path.join(sessionDir, name), MAX_SUMMARY_BYTES);
    if (!data) continue;
    const info = data.info && typeof data.info === "object" ? data.info : {};
    const candidates = [data.session_kind, data.sessionKind, data.kind, info.session_kind, info.sessionKind, info.kind];
    for (const raw of candidates) {
      const kind = String(raw === null || raw === undefined ? "" : raw).trim().toLowerCase();
      if (kind.startsWith("subagent")) return true;
    }
  }
  return false;
}

function turnUpdate(entry) {
  const params = entry.params && typeof entry.params === "object" ? entry.params : {};
  let update = params.update && typeof params.update === "object" ? params.update : {};
  if (!update || Object.keys(update).length === 0) {
    update = entry.update && typeof entry.update === "object" ? entry.update : {};
  }
  const kind = String(update.sessionUpdate || entry.event_name || "");
  if (kind !== "turn_completed" && kind.indexOf("turn_completed") === -1) return null;
  return update && Object.keys(update).length ? update : entry;
}

function promptIdOf(update, entry) {
  const meta = entry._meta && typeof entry._meta === "object" ? entry._meta : {};
  for (const raw of [update.prompt_id, update.promptId, meta.promptId, meta.prompt_id, entry.prompt_id]) {
    const value = String(raw === null || raw === undefined ? "" : raw).trim();
    if (value) return value;
  }
  return "";
}

function timestampOf(entry, update) {
  const meta = entry._meta && typeof entry._meta === "object" ? entry._meta : {};
  for (const raw of [entry.timestamp, meta.agentTimestampMs, update.timestamp, meta.turnStartMs]) {
    if (raw !== null && raw !== undefined && raw !== "") return raw;
  }
  return null;
}

function usageOf(update, entry) {
  for (const raw of [update.usage, entry.usage]) {
    if (raw && typeof raw === "object" && !Array.isArray(raw) && Object.keys(raw).length) return raw;
  }
  const flatKeys = ["inputTokens", "outputTokens", "cachedReadTokens", "cacheCreationTokens", "input_tokens", "output_tokens"];
  for (const key of flatKeys) if (key in update) return update;
  return null;
}

function tokenPair(usage, keys) {
  for (const key of keys) if (key in usage) return number(usage[key]);
  return 0;
}

function splitUsage(usage) {
  const rawInput = tokenPair(usage, ["inputTokens", "input_tokens"]);
  const outputTokens = tokenPair(usage, ["outputTokens", "output_tokens"]);
  const cacheRead = tokenPair(usage, ["cachedReadTokens", "cacheReadInputTokens", "cache_read_tokens", "cache_read_input_tokens"]);
  const cacheWrite = tokenPair(usage, ["cacheCreationTokens", "cacheCreationInputTokens", "cache_creation_tokens", "cache_creation_input_tokens"]);
  const inputTokens = Math.max(0, rawInput - cacheRead);
  return [inputTokens, outputTokens, cacheRead, cacheWrite];
}

function modelRows(usage) {
  const nested = usage.modelUsage || usage.model_usage;
  if (nested && typeof nested === "object" && !Array.isArray(nested) && Object.keys(nested).length) {
    const rows = [];
    for (const name of Object.keys(nested)) {
      const bucket = nested[name];
      if (bucket && typeof bucket === "object" && !Array.isArray(bucket)) rows.push([String(name || "grok"), bucket]);
    }
    if (rows.length) return rows;
  }
  const model = String(usage.model || usage.modelId || "grok-4.6-build");
  return [[model ? model : "grok-4.6-build", usage]];
}

// Walk directories without following symlinks, mirroring
// os.walk(followlinks=False) with the symlinked-dirnames prune.
function walkSessionDirs(root, onDir) {
  let lst;
  try {
    lst = fs.lstatSync(root);
  } catch {
    return;
  }
  if (!lst.isDirectory() || lst.isSymbolicLink()) return;
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    if (onDir(dir, entries) === false) return;
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      stack.push(path.join(dir, entry.name));
    }
  }
}

function scanSessions(sessionsPath) {
  const today = localDateString();
  const recentDates = recentDateStrings();
  const recent = {};
  for (const day of recentDates) recent[day] = { date: day, messageCount: 0 };

  const seen = new Set();
  const sessions = new Set();
  const activeDays = new Set();
  const todaySessions = new Set();
  const todayTokens = {};
  const usageByModel = {};
  let prompts = 0;
  let todayPromptCount = 0;
  let todayTokenTotal = 0;
  let filesSeen = 0;

  walkSessionDirs(sessionsPath, function (dir, entries) {
    if (filesSeen > MAX_SESSION_FILES) return false;
    let hasUpdates = false;
    for (const entry of entries) {
      if (entry.name === "updates.jsonl") { hasUpdates = true; break; }
    }
    if (!hasUpdates) return true;

    const filePath = path.join(dir, "updates.jsonl");
    let fileStat;
    try {
      fileStat = fs.lstatSync(filePath);
    } catch {
      return true;
    }
    if (fileStat.isSymbolicLink()) return true;
    filesSeen++;
    if (filesSeen > MAX_SESSION_FILES) return false;

    const sessionKey = path.basename(dir);
    if (sessionIsSubagent(dir)) return true;

    let raw;
    try {
      raw = openRegular(filePath, MAX_JSONL_BYTES);
    } catch (err) {
      process.stderr.write("omarchy-agent-usage-grok: ignoring " + filePath + ": " + err.message + "\n");
      return true;
    }

    try {
      const lines = raw.toString("utf8").split("\n");
      for (let lineNumber = 0; lineNumber < lines.length; lineNumber++) {
        const line = lines[lineNumber];
        if (line.indexOf("turn_completed") === -1) continue;
        let entry;
        try {
          entry = JSON.parse(line);
        } catch {
          continue;
        }
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
        const update = turnUpdate(entry);
        if (update === null) continue;
        const usage = usageOf(update, entry);
        if (!usage || typeof usage !== "object" || Array.isArray(usage)) continue;

        const promptId = promptIdOf(update, entry);
        if (promptId.startsWith("task-completed")) continue;
        const uniqueKey = promptId ? sessionKey + ":" + promptId : filePath + ":" + (lineNumber + 1);
        if (seen.has(uniqueKey)) continue;
        seen.add(uniqueKey);

        const day = localDateFromTimestamp(timestampOf(entry, update));
        let promptTotal = 0;
        let counted = false;
        for (const row of modelRows(usage)) {
          const model = row[0];
          const bucket = row[1];
          const parts = splitUsage(bucket);
          const inputTokens = parts[0];
          const outputTokens = parts[1];
          const cacheRead = parts[2];
          const cacheWrite = parts[3];
          const total = inputTokens + outputTokens + cacheRead + cacheWrite;
          if (total <= 0) continue;
          counted = true;
          promptTotal += total;
          let modelBucket = usageByModel[model];
          if (!modelBucket) modelBucket = usageByModel[model] = emptyBucket();
          modelBucket.inputTokens += inputTokens;
          modelBucket.outputTokens += outputTokens;
          modelBucket.cacheReadInputTokens += cacheRead;
          modelBucket.cacheCreationInputTokens += cacheWrite;
          if (day === today) todayTokens[model] = (todayTokens[model] || 0) + total;
        }
        if (!counted) continue;

        sessions.add(sessionKey);
        activeDays.add(day);
        prompts++;
        if (recent[day]) recent[day].messageCount += promptTotal;
        if (day === today) {
          todayPromptCount++;
          todaySessions.add(sessionKey);
          todayTokenTotal += promptTotal;
        }
      }
    } catch (err) {
      process.stderr.write("omarchy-agent-usage-grok: ignoring " + filePath + ": " + err.message + "\n");
    }
    return true;
  });

  return {
    todayPrompts: todayPromptCount,
    todaySessions: todaySessions.size,
    todayTotalTokens: todayTokenTotal,
    todayTokensByModel: todayTokens,
    recentDays: recentDates.map(function (day) { return recent[day]; }),
    modelUsage: usageByModel,
    totalPrompts: prompts,
    totalSessions: sessions.size,
    activeDays: activeDays.size,
    activeDates: Array.from(activeDays).sort(),
  };
}

function cachedScan(sessionsPath, maxAgeSeconds) {
  const cacheFile = path.join(cacheRoot(), "grok-scan.json");
  const cached = readFreshJson(cacheFile, maxAgeSeconds);
  if (cached !== null) return cached;
  // No fcntl.flock in Node core; the shell runs one collector at a time and
  // the scan is idempotent, so a concurrent run just recomputes the same data.
  const summary = scanSessions(sessionsPath);
  writeJson(cacheFile, summary);
  return summary;
}

// ------------------------------------------------------------------ billing

function oauthLogin() {
  const data = readJsonObject(path.join(grokHome(), "auth.json"), MAX_AUTH_BYTES);
  if (!data) return null;

  const now = new Date();
  let best = null;
  let bestExpiry = null;
  for (const entry of Object.values(data)) {
    if (!entry || typeof entry !== "object") continue;
    const mode = String(entry.auth_mode || "");
    if (mode !== "oidc" && mode !== "oauth" && mode !== "") continue;
    const key = String(entry.key || "").trim();
    if (key === "" || key.startsWith("sk-") || key.startsWith("xai-")) continue;
    const expires = parseIso(entry.expires_at);
    if (best === null) {
      best = entry;
      bestExpiry = expires;
      continue;
    }
    if (expires && (bestExpiry === null || expires > bestExpiry)) {
      best = entry;
      bestExpiry = expires;
    } else if (expires === null && bestExpiry !== null && bestExpiry < now) {
      best = entry;
      bestExpiry = expires;
    }
  }
  return best;
}

function centValue(raw) {
  if (typeof raw === "number") {
    if (!Number.isFinite(raw)) return null;
    return Math.max(0, raw / 100);
  }
  if (!raw || typeof raw !== "object") return null;
  const val = Number(raw.val);
  if (!Number.isFinite(val)) return null;
  return Math.max(0, val / 100);
}

function periodLabel(periodType) {
  const text = String(periodType).toUpperCase();
  if (text.indexOf("WEEK") !== -1) return "Weekly";
  if (text.indexOf("MONTH") !== -1) return "Monthly";
  if (text.indexOf("DAY") !== -1) return "Daily";
  return "Usage";
}

function limitWindowOpen(entry, now) {
  const resets = parseIso(entry.resetsAt);
  if (resets === null) return true;
  return resets > now;
}

function usableCachedLimits(cached) {
  const entries = cached.limits;
  if (!Array.isArray(entries)) return [];
  const now = new Date();
  return entries.filter(function (entry) {
    return entry && typeof entry === "object" && limitWindowOpen(entry, now);
  });
}

function parseLimits(config) {
  const limits = [];
  const period = config.currentPeriod && typeof config.currentPeriod === "object" ? config.currentPeriod : {};
  const periodType = String((period || {}).type || "");
  const resetsAt = String((period || {}).end || config.billingPeriodEnd || "");
  const startsAt = String((period || {}).start || config.billingPeriodStart || "");
  const label = periodType
    ? periodLabel(periodType)
    : String(config.billingPeriodEnd || "").toLowerCase().indexOf("week") !== -1
      ? "Weekly"
      : "Usage";

  let percent = null;
  const rawPercent = config.creditUsagePercent;
  if (rawPercent === null || rawPercent === undefined) {
    if (Object.keys(period).length || config.billingPeriodEnd) percent = 0;
  } else {
    const v = parseFloat(rawPercent);
    percent = Number.isNaN(v) ? null : Math.min(1, Math.max(0, v / 100));
  }

  if (percent === null) {
    const used = centValue(config.used);
    const cap = centValue(config.monthlyLimit);
    if (used !== null && cap && cap > 0) {
      percent = Math.min(1, used / cap);
      if (!periodType) label = "Monthly";
    }
  }

  if (percent !== null) {
    limits.push({ label: label + " limit", title: label, percent: percent, resetsAt: resetsAt, startsAt: startsAt });
  }

  const onCap = centValue(config.onDemandCap);
  const onUsed = centValue(config.onDemandUsed);
  if (onCap && onCap > 0 && onUsed !== null && onUsed > 0) {
    limits.push({ label: "On-demand", title: "On-demand", percent: Math.min(1, onUsed / onCap), resetsAt: resetsAt });
  }
  return limits;
}

function parseBalance(config) {
  const remaining = centValue(config.prepaidBalance);
  if (remaining === null || remaining <= 0) return null;
  return { remaining: remaining, funded: 0, spent: 0, currency: "USD", estimated: false };
}

function authHeaders(accessToken, userId) {
  const headers = {
    Authorization: "Bearer " + accessToken,
    "X-XAI-Token-Auth": TOKEN_AUTH,
    Accept: "application/json",
    "x-grok-client-version": clientVersion(),
  };
  if (userId) headers["x-userid"] = userId;
  return headers;
}

function jwtTierLabel(accessToken) {
  try {
    const parts = accessToken.split(".");
    if (parts.length < 2) return "";
    let payload = parts[1];
    payload += "=".repeat((4 - (payload.length % 4)) % 4);
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    const raw = data.tier;
    const mapping = { "5": "SuperGrok Heavy", "4": "SuperGrok Plus", "3": "SuperGrok" };
    const label = mapping[String(raw)] || "";
    if (label) return label;
    const text = String(data.subscription_tier || data.subscriptionTier || "");
    if (text.toLowerCase() === "supergrokpro") return "SuperGrok Pro";
    return text;
  } catch {
    return "";
  }
}

async function fetchTierDisplay(accessToken, userId) {
  try {
    const payload = await fetchJson(SETTINGS_URL, authHeaders(accessToken, userId), 10);
    for (const key of ["subscription_tier_display", "subscriptionTierDisplay", "subscription_tier"]) {
      const value = String(payload[key] || "").trim();
      if (value.toLowerCase() === "supergrokpro") return "SuperGrok Pro";
      if (value) return value;
    }
    return "";
  } catch {
    return "";
  }
}

async function parseTier(payload, config, accessToken, userId) {
  const display = accessToken ? await fetchTierDisplay(accessToken, userId) : "";
  if (display) return display;
  for (const key of ["subscriptionTier", "subscription_tier", "subscription_tier_display", "tier"]) {
    const value = payload[key] !== undefined ? payload[key] : config[key];
    if (value && !String(value).match(/^\d+$/)) {
      const text = String(value);
      return text.toLowerCase() === "supergrokpro" ? "SuperGrok Pro" : text;
    }
  }
  const jwtLabel = accessToken ? jwtTierLabel(accessToken) : "";
  if (jwtLabel) return jwtLabel;
  if (config.isUnifiedBillingUser === true) return "SuperGrok";
  return "";
}

async function probeBilling(accessToken, userId) {
  let payload;
  try {
    payload = await fetchJson(BILLING_URL, authHeaders(accessToken, userId), 15);
  } catch (err) {
    const code = err.statusCode;
    if (code === 401 || code === 403) {
      return { ok: false, auth: true, helpText: "Grok rejected the saved sign-in. Run `grok login`." };
    }
    if (code) return { ok: false, helpText: "Grok billing returned status " + code + "." };
    return { ok: false, transport: true, helpText: "Couldn't reach Grok's billing endpoint. Retrying shortly." };
  }
  const config = payload.config;
  if (!config || typeof config !== "object" || Array.isArray(config)) {
    return { ok: false, helpText: "Grok billing returned no credits config." };
  }
  const limits = parseLimits(config);
  const balance = parseBalance(config);
  if (!limits.length && !balance) {
    return { ok: false, helpText: "Grok billing returned no usage limits." };
  }
  return {
    ok: true,
    limits: limits,
    balance: balance,
    tierLabel: await parseTier(payload, config, accessToken, userId),
  };
}

async function collectLimits(force) {
  const result = {
    limits: [],
    balance: null,
    tierLabel: "",
    usageStatusText: "",
    authHelpText: AUTH_HELP,
  };
  const login = oauthLogin();
  const probeCache = path.join(cacheRoot(), "grok-limits.json");
  const cached = readFreshJson(probeCache, Infinity) || {};
  const fallbackLimits = usableCachedLimits(cached);
  const fallbackBalance = cached.balance && typeof cached.balance === "object" ? cached.balance : null;
  const fallbackTier = String(cached.tierLabel || "");

  if (login === null || !String((login.key || "")).trim()) {
    result.limits = fallbackLimits;
    result.balance = fallbackBalance;
    result.tierLabel = fallbackTier;
    result.usageStatusText = "Waiting for auth";
    return result;
  }

  const expires = parseIso(login.expires_at);
  const expired = expires !== null && expires <= new Date();
  const fetchedAt = number(cached.fetchedAtMs) / 1000;
  if (fallbackLimits.length && !force && !expired && Date.now() / 1000 - fetchedAt < PROBE_MIN_INTERVAL_SECONDS) {
    result.limits = fallbackLimits;
    result.balance = fallbackBalance;
    result.tierLabel = fallbackTier;
    result.authHelpText = "";
    return result;
  }

  const probe = await probeBilling(String(login.key || ""), String(login.user_id || ""));
  if (probe.ok) {
    const snapshot = {
      fetchedAtMs: Math.round(Date.now()),
      limits: probe.limits,
      balance: probe.balance,
      tierLabel: probe.tierLabel || "",
    };
    try {
      writeJson(probeCache, snapshot);
    } catch (err) {
      process.stderr.write("omarchy-agent-usage-grok: could not write cache (" + err.message + ")\n");
    }
    result.limits = probe.limits;
    result.balance = probe.balance;
    result.tierLabel = probe.tierLabel || "";
    result.authHelpText = "";
    return result;
  }

  result.limits = fallbackLimits;
  result.balance = fallbackBalance;
  result.tierLabel = fallbackTier;
  if (probe.transport) result.retryAdvised = true;
  if (expired || probe.auth) {
    result.usageStatusText = expired ? "Sign-in expired" : "Grok limits unavailable";
    result.authHelpText =
      "Grok's saved sign-in expired" +
      (fallbackLimits.length ? " — showing the last known limits." : ".") +
      " Run `grok login` to refresh it.";
  } else if (!fallbackLimits.length) {
    result.usageStatusText = "Grok limits unavailable";
    result.authHelpText = String(probe.helpText || AUTH_HELP);
  } else {
    result.authHelpText = "";
  }
  return result;
}

function buildRecord(stats, limits) {
  const record = {
    schemaVersion: 1,
    id: AGENT_ID,
    name: AGENT_NAME,
    updatedAt: new Date().toISOString(),
    ready: number(stats.totalPrompts) > 0 || (limits.limits && limits.limits.length > 0) || !!limits.balance,
    hasLocalStats: true,
    hasPromptStats: number(stats.totalPrompts) > 0,
    tierLabel: limits.tierLabel || "",
    usageStatusText: limits.usageStatusText || "",
    authHelpText: limits.authHelpText || "",
    limits: limits.limits || [],
  };
  if (limits.retryAdvised) record.retryAdvised = true;
  if (limits.balance) record.balance = limits.balance;
  Object.assign(record, stats);
  return record;
}

// ----------------------------------------------------------- QML helpers

function loadJsonFile(filePath, maxBytes) {
  const name = path.basename(filePath);
  if (!name.endsWith(".json") || !isSafeAgentId(name.slice(0, -5))) return null;
  return readJsonObject(filePath, maxBytes);
}

function listUsageRecords(usagePath) {
  const ids = [];
  let lst;
  try {
    lst = fs.lstatSync(usagePath);
  } catch {
    return { ids: ids };
  }
  if (!lst.isDirectory() || lst.isSymbolicLink()) return { ids: ids };
  let names;
  try {
    names = fs.readdirSync(usagePath).sort();
  } catch {
    return { ids: ids };
  }
  for (const name of names) {
    if (ids.length >= MAX_USAGE_FILES) break;
    if (!name.endsWith(".json")) continue;
    const agentId = name.slice(0, -5);
    if (!isSafeAgentId(agentId)) continue;
    const filePath = path.join(usagePath, name);
    let fileStat;
    try {
      fileStat = fs.lstatSync(filePath);
    } catch {
      continue;
    }
    if (fileStat.isSymbolicLink()) continue;
    try {
      openRegular(filePath, MAX_USAGE_RECORD_BYTES);
    } catch {
      continue;
    }
    ids.push(agentId);
  }
  return { ids: ids };
}

function loadSnapshots(syncPath) {
  const snapshots = [];
  let lst;
  try {
    lst = fs.lstatSync(syncPath);
  } catch {
    return { snapshots: snapshots };
  }
  if (!lst.isDirectory() || lst.isSymbolicLink()) return { snapshots: snapshots };
  let names;
  try {
    names = fs.readdirSync(syncPath).sort();
  } catch {
    return { snapshots: snapshots };
  }
  for (const name of names) {
    if (snapshots.length >= MAX_SNAPSHOT_FILES) break;
    if (!name.endsWith(".json") || name.indexOf("/") !== -1 || name === "." || name === "..") continue;
    if (name.startsWith(".")) continue;
    const filePath = path.join(syncPath, name);
    let fileStat;
    try {
      fileStat = fs.lstatSync(filePath);
    } catch {
      continue;
    }
    if (fileStat.isSymbolicLink()) continue;
    const data = readJsonObject(filePath, MAX_SNAPSHOT_BYTES);
    if (data !== null && data.providers && typeof data.providers === "object" && !Array.isArray(data.providers)) {
      snapshots.push(data);
    }
  }
  return { snapshots: snapshots };
}

function loadTextFile(filePath, maxBytes) {
  if (path.basename(filePath) !== "agent") return "";
  let text;
  try {
    text = openRegular(filePath, maxBytes).toString("utf8").trim();
  } catch {
    return "";
  }
  if (text.indexOf("\0") !== -1) return "";
  const line = (text.split("\n")[0] || "").trim();
  return isSafeAgentId(line) ? line : "";
}

// ------------------------------------------------------------------ main

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--force") args.force = true;
    else if (a === "--limits-only") args.limitsOnly = true;
    else if (a === "--write") args.write = true;
    else if (a === "--cache-seconds") args.cacheSeconds = parseFloat(argv[++i]);
    else if (a === "--load-json") args.loadJson = argv[++i];
    else if (a === "--load-text") args.loadText = argv[++i];
    else if (a === "--list-usage") args.listUsage = argv[++i];
    else if (a === "--load-snapshots") args.loadSnapshots = argv[++i];
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.loadJson !== undefined) {
    const data = loadJsonFile(args.loadJson, MAX_USAGE_RECORD_BYTES);
    return emitJson(data !== null ? { ok: true, record: data } : { ok: false });
  }
  if (args.loadText !== undefined) {
    const text = loadTextFile(args.loadText, MAX_DEFAULT_AGENT_BYTES);
    return emitJson({ ok: true, text: text });
  }
  if (args.listUsage !== undefined) return emitJson(listUsageRecords(args.listUsage));
  if (args.loadSnapshots !== undefined) return emitJson(loadSnapshots(args.loadSnapshots));

  let scanAge;
  if (args.force) scanAge = 0;
  else if (args.limitsOnly) scanAge = LIMITS_ONLY_REUSE_SECONDS;
  else scanAge = args.cacheSeconds !== undefined && !Number.isNaN(args.cacheSeconds) ? args.cacheSeconds : SCAN_REUSE_SECONDS;

  const stats = cachedScan(path.join(grokHome(), "sessions"), scanAge);
  const limits = await collectLimits(!!args.force);
  const record = buildRecord(stats, limits);
  if (args.write) writeJson(path.join(usageDir(), "grok.json"), record, 0o600);
  return emitJson(record);
}

if (require.main === module) {
  main()
    .then(function (code) { process.exit(code); })
    .catch(function (err) {
      process.stderr.write("omarchy-agent-usage-grok: " + (err && err.stack ? err.stack : String(err)) + "\n");
      process.exit(1);
    });
}

module.exports = {
  AGENT_ID: AGENT_ID,
  AGENT_NAME: AGENT_NAME,
  BILLING_HOST: BILLING_HOST,
  BILLING_URL: BILLING_URL,
  SETTINGS_URL: SETTINGS_URL,
  originOf: originOf,
  sameOrigin: sameOrigin,
  allowedRequestUrl: allowedRequestUrl,
  isSafeAgentId: isSafeAgentId,
  openRegular: openRegular,
  readJsonObject: readJsonObject,
  writeJson: writeJson,
  readFreshJson: readFreshJson,
  emitJson: emitJson,
  fetchJson: fetchJson,
  resolveRedirect: resolveRedirect,
  grokHome: grokHome,
  parseIso: parseIso,
  localDateFromTimestamp: localDateFromTimestamp,
  number: number,
  emptyBucket: emptyBucket,
  emptyStats: emptyStats,
  sessionIsSubagent: sessionIsSubagent,
  turnUpdate: turnUpdate,
  promptIdOf: promptIdOf,
  timestampOf: timestampOf,
  usageOf: usageOf,
  splitUsage: splitUsage,
  modelRows: modelRows,
  scanSessions: scanSessions,
  cachedScan: cachedScan,
  oauthLogin: oauthLogin,
  centValue: centValue,
  periodLabel: periodLabel,
  parseLimits: parseLimits,
  parseBalance: parseBalance,
  authHeaders: authHeaders,
  jwtTierLabel: jwtTierLabel,
  probeBilling: probeBilling,
  collectLimits: collectLimits,
  buildRecord: buildRecord,
  loadJsonFile: loadJsonFile,
  listUsageRecords: listUsageRecords,
  loadSnapshots: loadSnapshots,
  loadTextFile: loadTextFile,
};

#!/usr/bin/env node
// Security regression tests for the Grok usage collector, ported from the
// Python test suite that shipped with calmasacow/omarchy-grok-usage. Verifies
// the redirect / SSRF protections and the file-trust rules survive the
// JavaScript rewrite.
//
// Run with: node test/collector.test.js

var assert = require("assert");
var os = require("os");
var fs = require("fs");
var path = require("path");
var M = require("../scripts/omarchy-agent-usage-grok.js");

var failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log("ok  " + name);
  } catch (err) {
    failed++;
    console.error("FAIL " + name);
    console.error("    " + (err && err.message ? err.message : String(err)));
  }
}

// ------------------------------------------------------------ origin / SSRF

test("same origin https billing host", function() {
  var a = "https://cli-chat-proxy.grok.com/v1/billing";
  var b = "https://cli-chat-proxy.grok.com/v1/settings";
  assert.strictEqual(M.sameOrigin(a, b), true);
  assert.strictEqual(M.allowedRequestUrl(a), true);
});

test("scheme downgrade is cross-origin", function() {
  assert.strictEqual(
    M.sameOrigin("https://cli-chat-proxy.grok.com/v1/billing", "http://cli-chat-proxy.grok.com/v1/billing"),
    false
  );
});

test("host change is cross-origin", function() {
  assert.strictEqual(
    M.sameOrigin("https://cli-chat-proxy.grok.com/v1/billing", "https://evil.example/v1/billing"),
    false
  );
});

test("file url rejected", function() {
  assert.strictEqual(M.allowedRequestUrl("file:///etc/passwd"), false);
  assert.strictEqual(M.originOf("file:///etc/passwd"), null);
});

test("port change is cross-origin", function() {
  assert.strictEqual(
    M.sameOrigin("https://cli-chat-proxy.grok.com/v1/billing", "https://cli-chat-proxy.grok.com:8443/v1/billing"),
    false
  );
});

test("redirect to another host refused", function() {
  assert.throws(
    function() { M.resolveRedirect("https://cli-chat-proxy.grok.com/v1/billing", "https://evil.example/steal"); },
    /cross-origin redirect refused/
  );
});

test("redirect to http refused", function() {
  assert.throws(
    function() { M.resolveRedirect("https://cli-chat-proxy.grok.com/v1/billing", "http://cli-chat-proxy.grok.com/v1/billing"); },
    /cross-origin redirect refused/
  );
});

test("same-origin https redirect allowed", function() {
  var next = M.resolveRedirect(
    "https://cli-chat-proxy.grok.com/v1/billing",
    "https://cli-chat-proxy.grok.com/v1/billing?format=credits&next=1"
  );
  assert.ok(next.indexOf("https://cli-chat-proxy.grok.com/") === 0);
});

test("fetchJson refuses unexpected host before any request", function() {
  return M.fetchJson("https://evil.example/", { Authorization: "Bearer x" }, 1).then(
    function() { throw new Error("expected rejection"); },
    function(err) { assert.strictEqual(err.message, "refusing unexpected billing host"); }
  );
});

// ------------------------------------------------------------ file trust

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "grok-usage-test-"));
}

test("openRegular reads a regular file", function() {
  var dir = tmpdir();
  var p = path.join(dir, "ok.json");
  fs.writeFileSync(p, '{"a":1}\n');
  assert.strictEqual(M.openRegular(p, 1024).toString("utf8"), '{"a":1}\n');
  fs.rmSync(dir, { recursive: true, force: true });
});

test("openRegular refuses a symlink", function() {
  var dir = tmpdir();
  var target = path.join(dir, "secret");
  fs.writeFileSync(target, "token");
  var link = path.join(dir, "grok.json");
  fs.symlinkSync(target, link);
  assert.throws(function() { M.openRegular(link, 1024); });
  fs.rmSync(dir, { recursive: true, force: true });
});

test("openRegular refuses a fifo", function() {
  var dir = tmpdir();
  var fifo = path.join(dir, "pipe");
  require("child_process").execFileSync("mkfifo", [fifo]);
  assert.throws(function() { M.openRegular(fifo, 1024); });
  fs.rmSync(dir, { recursive: true, force: true });
});

test("openRegular refuses an oversized file", function() {
  var dir = tmpdir();
  var p = path.join(dir, "big.json");
  fs.writeFileSync(p, Buffer.alloc(64, 0x78));
  assert.throws(function() { M.openRegular(p, 8); });
  fs.rmSync(dir, { recursive: true, force: true });
});

test("loadJsonFile requires a safe basename", function() {
  var dir = tmpdir();
  var hidden = path.join(dir, ".env.json");
  fs.writeFileSync(hidden, '{"key":"nope"}');
  assert.strictEqual(M.loadJsonFile(hidden, 1024), null);
  var record = path.join(dir, "grok.json");
  fs.writeFileSync(record, '{"id":"grok","ready":true}');
  assert.strictEqual(M.loadJsonFile(record, 1024).id, "grok");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("listUsageRecords skips symlinks and unsafe names", function() {
  var dir = tmpdir();
  fs.writeFileSync(path.join(dir, "grok.json"), '{"id":"grok"}');
  fs.writeFileSync(path.join(dir, "..not.json"), "{}");
  fs.writeFileSync(path.join(dir, "secret.json"), '{"id":"secret"}');
  fs.symlinkSync(path.join(dir, "secret.json"), path.join(dir, "claude.json"));
  assert.deepStrictEqual(M.listUsageRecords(dir).ids, ["grok", "secret"]);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("loadTextFile only accepts the agent basename and a safe id", function() {
  var dir = tmpdir();
  var agent = path.join(dir, "agent");
  fs.writeFileSync(agent, "grok\n");
  assert.strictEqual(M.loadTextFile(agent, 256), "grok");
  fs.writeFileSync(agent, "../etc/passwd\n");
  assert.strictEqual(M.loadTextFile(agent, 256), "");
  var other = path.join(dir, "not-agent");
  fs.writeFileSync(other, "grok\n");
  assert.strictEqual(M.loadTextFile(other, 256), "");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("loadSnapshots skips symlinks", function() {
  var dir = tmpdir();
  var good = path.join(dir, "host.json");
  fs.writeFileSync(good, '{"providers":{"grok":{"todayPrompts":1}}}');
  var outside = path.join(os.tmpdir(), "grok-usage-outside-" + Date.now() + ".json");
  fs.writeFileSync(outside, '{"providers":{"evil":{}}}');
  fs.symlinkSync(outside, path.join(dir, "peer.json"));
  var snaps = M.loadSnapshots(dir).snapshots;
  assert.strictEqual(snaps.length, 1);
  assert.ok(snaps[0].providers.grok);
  fs.rmSync(outside, { force: true });
  fs.rmSync(dir, { recursive: true, force: true });
});

test("isSafeAgentId", function() {
  assert.strictEqual(M.isSafeAgentId("grok"), true);
  assert.strictEqual(M.isSafeAgentId("claude-4"), true);
  assert.strictEqual(M.isSafeAgentId(""), false);
  assert.strictEqual(M.isSafeAgentId("../grok"), false);
  assert.strictEqual(M.isSafeAgentId("grok/json"), false);
  assert.strictEqual(M.isSafeAgentId("-dash"), false);
  assert.strictEqual(M.isSafeAgentId("a".repeat(65)), false);
});

// ------------------------------------------------------------ session scan

test("scanSessions skips symlinked updates.jsonl", function() {
  var root = tmpdir();
  var real = path.join(root, "real");
  fs.mkdirSync(real);
  fs.writeFileSync(path.join(real, "updates.jsonl"), "{}\n");
  var linked = path.join(root, "linked");
  fs.mkdirSync(linked);
  fs.symlinkSync(path.join(real, "updates.jsonl"), path.join(linked, "updates.jsonl"));
  assert.strictEqual(M.scanSessions(root).totalPrompts, 0);
  fs.rmSync(root, { recursive: true, force: true });
});

test("scanSessions counts turn_completed tokens", function() {
  var root = tmpdir();
  var sess = path.join(root, "s1");
  fs.mkdirSync(sess);
  fs.writeFileSync(path.join(sess, "updates.jsonl"), [
    JSON.stringify({ event_name: "turn_completed", timestamp: new Date().toISOString(),
      usage: { inputTokens: 10, outputTokens: 5, cachedReadTokens: 2, cacheCreationTokens: 1 } }),
    JSON.stringify({ event_name: "turn_completed", timestamp: new Date().toISOString(),
      usage: { inputTokens: 1, outputTokens: 1 } })
  ].join("\n") + "\n");
  var stats = M.scanSessions(root);
  assert.strictEqual(stats.totalPrompts, 2);
  // bucket split: raw input = cache read + fresh input
  var model = stats.modelUsage["grok-4.6-build"];
  assert.ok(model, "model bucket present");
  assert.strictEqual(model.inputTokens, 8 + 1);
  assert.strictEqual(model.outputTokens, 6);
  fs.rmSync(root, { recursive: true, force: true });
});

// ------------------------------------------------------------ billing parse

test("centValue scales cents", function() {
  assert.strictEqual(M.centValue(150), 1.5);
  assert.strictEqual(M.centValue({ val: 250 }), 2.5);
  assert.strictEqual(M.centValue(null), null);
});

test("periodLabel maps window types", function() {
  assert.strictEqual(M.periodLabel("WEEK"), "Weekly");
  assert.strictEqual(M.periodLabel("monthly"), "Monthly");
  assert.strictEqual(M.periodLabel("day"), "Daily");
  assert.strictEqual(M.periodLabel("bogus"), "Usage");
});

test("parseLimits and parseBalance read the credits config", function() {
  var config = {
    currentPeriod: { type: "WEEK", start: "2026-08-25", end: "2026-09-01" },
    creditUsagePercent: 42.5,
    prepaidBalance: { val: 500 }
  };
  var limits = M.parseLimits(config);
  assert.strictEqual(limits.length, 1);
  assert.strictEqual(limits[0].label, "Weekly limit");
  assert.strictEqual(limits[0].percent, 0.425);
  var balance = M.parseBalance(config);
  assert.strictEqual(balance.remaining, 5);
});

test("jwtTierLabel decodes the tier claim", function() {
  var header = Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url");
  var payload = Buffer.from(JSON.stringify({ tier: "4" })).toString("base64url");
  var token = header + "." + payload + ".sig";
  assert.strictEqual(M.jwtTierLabel(token), "SuperGrok Plus");
});

test("oauthLogin skips api-key entries", function() {
  var dir = tmpdir();
  var authPath = path.join(dir, "auth.json");
  fs.writeFileSync(authPath, JSON.stringify({
    console: { auth_mode: "api_key", key: "sk-console-key", user_id: "u1" },
    oidc: { auth_mode: "oidc", key: "live-token", user_id: "u2", expires_at: "2030-01-01T00:00:00Z" }
  }));
  // Point GROK_HOME at the temp dir for the duration of this check.
  var old = process.env.GROK_HOME;
  process.env.GROK_HOME = dir;
  var login = M.oauthLogin();
  if (old === undefined) delete process.env.GROK_HOME; else process.env.GROK_HOME = old;
  assert.ok(login, "oidc entry selected");
  assert.strictEqual(login.key, "live-token");
  fs.rmSync(dir, { recursive: true, force: true });
});

// ------------------------------------------------------------ record shape

test("buildRecord shape matches the panel contract", function() {
  var stats = M.emptyStats();
  stats.totalPrompts = 3;
  var record = M.buildRecord(stats, { limits: [{ label: "Weekly limit", title: "Weekly", percent: 0.1, resetsAt: "" }], balance: null, tierLabel: "SuperGrok", usageStatusText: "", authHelpText: "" });
  assert.strictEqual(record.id, "grok");
  assert.strictEqual(record.name, "Grok");
  assert.strictEqual(record.hasLocalStats, true);
  assert.strictEqual(record.hasPromptStats, true);
  assert.strictEqual(record.ready, true);
  assert.strictEqual(record.totalPrompts, 3);
  assert.ok(Array.isArray(record.recentDays) && record.recentDays.length === 7);
});

if (failed) {
  console.error(failed + " failed");
  process.exit(1);
}
console.log("all passed");
